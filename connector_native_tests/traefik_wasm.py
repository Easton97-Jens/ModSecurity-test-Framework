"""On-demand real Traefik/Rust-Wasm SDK API investigation; no Native WAF or profile promotion."""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import re
import tomllib
from connector_native_tests import native_common, rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError
from modsecurity_test_framework.connector_context import ConnectorContext, ContextError
import traceback
PREFIX, TAIL = (b'first-prefix:', b'last\x00response-tail')
BODY = b'request\x00binary:' + bytes(range(256)) * 8
REPLY = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'

def birth(pid):
    return int(Path(f'/proc/{pid}/stat').read_bytes().rsplit(b') ', 1)[1].split()[19])

def require(condition, message="SDK host observation violates its declared contract"):
    if not condition:
        raise NativeLaneError(message)


FIXTURE_FILES = ('Cargo.toml', 'Cargo.lock', 'src/main.rs', 'src/transport.rs')
SDK_VERSION = '1.2.0'
SDK_CHECKSUM = '12b3699eceda2bc9a34ecf1682aee225032f3a3d53dea5db59bc6843c56a6e53'
PROFILE = 'traefik-rust-wasm-api'


def fixture_sources(root):
    actual = {str(path.relative_to(root)) for path in root.rglob('*') if path.is_file() or path.is_symlink()}
    require(actual == set(FIXTURE_FILES), 'Wasm fixture has missing or unreviewed sources')
    return {name: digest(root / name) for name in FIXTURE_FILES}


def fixture_graph(fixture_lock, parent_lock):
    """Keep the existing selected packages and one explicitly reviewed SDK delta."""
    selected = tomllib.loads(parent_lock.read_text())['package']
    allowed = {(p['name'], p['version'], p.get('checksum'), p['source']) for p in selected if 'source' in p}
    packages = tomllib.loads(fixture_lock.read_text())['package']
    seen = set()
    for package in packages:
        identity = (package['name'], package['version'], package.get('checksum'))
        require(identity not in seen, 'fixture lock repeats a package identity')
        seen.add(identity)
        if 'source' not in package:
            require(package['name'] == 'traefik-wasm-api-fixture', 'unreviewed path dependency in Wasm fixture')
        elif package['name'] == 'http-wasm-guest':
            require(identity == ('http-wasm-guest', SDK_VERSION, SDK_CHECKSUM), 'Wasm SDK identity or checksum changed')
            require(package['source'] == 'registry+https://github.com/rust-lang/crates.io-index', 'Wasm SDK source changed')
        else:
            require((*identity, package['source']) in allowed, 'Wasm fixture silently changes an existing selected dependency')
    require(('http-wasm-guest', SDK_VERSION, SDK_CHECKSUM) in seen, 'reviewed SDK missing from fixture lock')
    return {'packages': len(packages), 'registry_packages': sum('source' in p for p in packages),
            'sdk': {'name': 'http-wasm-guest', 'version': SDK_VERSION, 'checksum': SDK_CHECKSUM},
            'remaining_registry_packages_match_parent_lock': True}


def validate_selection(args):
    require(os.environ.get('ON_DEMAND_TESTS') == '1', 'explicit ON_DEMAND_TESTS=1 is required')
    require(re.fullmatch(r'[a-f0-9]{64}', args.traefik_sha256) is not None, 'exact lowercase Traefik SHA256 required')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.traefik_version) is not None, 'explicit Traefik release version required')
    require(bool(os.environ.get('RUSTUP_TOOLCHAIN')), 'explicit preinstalled RUSTUP_TOOLCHAIN is required')


class Lane(NativeLane):
    """Own the SDK test fixture, builds and real host observations separately."""

    def __init__(self, args):
        validate_selection(args)
        context = ConnectorContext.from_environment()
        require(context.profile == PROFILE, 'CONNECTOR_TEST_PROFILE must select the SDK API investigation')
        self.fixture = context.tests / 'connector_native_tests/fixtures/traefik_wasm_api'
        self.fixture_inputs = fixture_sources(self.fixture)
        self.parent_lock = digest(context.connector / 'Cargo.lock')
        self.graph = fixture_graph(self.fixture / 'Cargo.lock', context.connector / 'Cargo.lock')
        self.temporary_parent = private_parent(os.environ.get('TMPDIR', ''))
        artifact = native_common._artifact(args.traefik_binary)
        require(artifact['sha256'] == args.traefik_sha256, 'selected Traefik artifact digest differs')
        with args.traefik_binary.open('rb') as binary:
            require(binary.read(4) == b'\x7fELF' and os.access(args.traefik_binary, os.X_OK),
                    'selected Traefik must be an executable ELF')
        self.target = rust_invoke._cargo_target_dir(context) / 'traefik-wasm-api'
        super().__init__(args, profile=PROFILE, prefix='traefik-wasm-api-', stop_signal=signal.SIGTERM)
        require(self.context == context, 'SDK invocation context changed during admission')
        self.environment['CARGO_TARGET_DIR'] = str(self.target)
        self.environment['CARGO_INCREMENTAL'] = '0'
        self.environment['RUSTFLAGS'] = '-Dwarnings'
        self.guest = None
        self.receipt.update(evidence_kind='sdk_host_api_investigation',
            logical_profile_under_investigation='traefik-native-uds', native_transactions=0, native_events=0,
            native_engine_exercised=False, fixture_sources=self.fixture_inputs,
            fixture_lock_graph=self.graph, cases=[], runtime_inputs={})
        self.receipt['artifacts']['traefik'] = artifact

    def bindings(self):
        super().bindings()
        require(fixture_sources(self.fixture) == self.fixture_inputs, 'Wasm fixture changed during the invocation')
        require(digest(self.context.connector / 'Cargo.lock') == self.parent_lock, 'Parent lock changed during SDK investigation')
        for value in self.receipt['artifacts'].values():
            require(native_common._artifact(Path(value['path'])) == value, 'SDK host artifact changed')

    def execute(self):
        try:
            self.stage('toolchain-lookup', ['rustup', 'which', '--toolchain', self.environment['RUSTUP_TOOLCHAIN'], 'rustc'], timeout=10)
        except NativeLaneError:
            if self.receipt['stages'] and self.receipt['stages'][-1].get('exit_code'):
                self.receipt['status'] = 'BLOCKED'
            raise
        self.stage('rust-compiler', ['rustc', '--version', '--verbose'], timeout=10)
        compiler = (self.directory / 'rust-compiler.stdout').read_text()
        match = re.match(r'rustc ([0-9]+)\.([0-9]+)\.([0-9]+)', compiler)
        require(match is not None and tuple(map(int, match.groups())) >= (1, 90, 0), 'Rust compiler must support1.90')
        self.receipt['rust_compiler'] = compiler
        self.stage('wasm-target', ['rustc', '--target', 'wasm32-wasip1', '--print', 'target-libdir'], timeout=10)
        target_std = Path((self.directory / 'wasm-target.stdout').read_text().strip())
        if not target_std.is_absolute() or not target_std.is_dir():
            self.receipt['status'] = 'BLOCKED'
            raise NativeLaneError('preinstalled wasm32-wasip1 standard library is unavailable')
        manifest = str(self.fixture / 'Cargo.toml')
        self.stage('guest-metadata', ['cargo', 'metadata', '--locked', '--format-version', '1', '--manifest-path', manifest], timeout=30)
        metadata = json.loads((self.directory / 'guest-metadata.stdout').read_text())
        sdk = [p for p in metadata['packages'] if p['name'] == 'http-wasm-guest']
        require(len(sdk) == 1 and sdk[0]['version'] == SDK_VERSION
                and sdk[0]['source'] == 'registry+https://github.com/rust-lang/crates.io-index', 'resolved SDK differs from locked release')
        self.stage('guest-build', ['cargo', 'build', '--locked', '--target', 'wasm32-wasip1', '--manifest-path', manifest], timeout=300)
        self.guest = self.target / 'wasm32-wasip1/debug/traefik-wasm-api-fixture.wasm'
        with self.guest.open('rb') as binary:
            require(binary.read(8) == b'\0asm\x01\0\0\0', 'fixture build did not produce the declared Wasm artifact')
        self.receipt['artifacts']['guest'] = native_common._artifact(self.guest)
        self.stage('traefik-version', [str(self.args.traefik_binary), 'version'], timeout=10)
        version = (self.directory / 'traefik-version.stdout').read_text()
        require(re.search(r'^Version:\s*'+re.escape(self.args.traefik_version)+r'\s*$', version, re.MULTILINE),
                'actual Traefik release version differs')
        self.receipt['actual_traefik_version'] = version
        for transport in ('uds', 'tcp'):
            for buffered in (True, False):
                self.receipt['cases'].append(run_case(self, transport, buffered))
        self.receipt.update(status='PASS', http=20, successful_http=12,
            rejected_peer_controls=8, outbound_callback_attempts=32,
            scope='Real SDK host API callbacks and outbound sockets only; no Native WAF, Go replacement or profile acceptance.')
        return 0

    def record_input(self, path):
        self.receipt['runtime_inputs'][str(path)] = digest(path)

    def verify_final(self):
        self.bindings()
        require(self.receipt['evidence_kind'] == 'sdk_host_api_investigation'
                and self.receipt['native_engine_exercised'] is False
                and self.receipt['native_transactions'] == self.receipt['native_events'] == 0,
                'SDK evidence cannot promote Native engine transactions or profile acceptance')
        for path, sha in self.receipt['runtime_inputs'].items():
            require(digest(Path(path)) == sha, 'generated SDK host input changed')
        require(len(self.receipt['cases']) == 4 and all(c['status'] == 'PASS' for c in self.receipt['cases']),
                'SDK host matrix is incomplete')

def digest(path):
    return native_common._artifact(path)["sha256"]

def private_json(path, value):
    rust_invoke._write_json(path, value)

def private_text(path, value):
    native_common._private_file(path, value)

def free_port():
    with socket.socket() as test:
        test.bind(('127.0.0.1', 0))
        return test.getsockname()[1]

def host_identity(pid, executable):
    require(Path(f'/proc/{pid}/exe').resolve() == executable.resolve(), 'SDK host observation violates its declared contract')
    text = Path(f'/proc/{pid}/status').read_text()
    fields = {line.split(':', 1)[0]: line.split(':', 1)[1].split() for line in text.splitlines() if ':' in line}
    uid = list(map(int, fields['Uid']))
    gid = list(map(int, fields['Gid']))
    require(uid == [os.geteuid()] * 4 and gid == [os.getegid()] * 4, 'SDK host observation violates its declared contract')
    maps = Path(f'/proc/{pid}/maps').read_text()
    require('libmodsecurity' not in maps.lower(), 'SDK host observation violates its declared contract')
    return {'pid': pid, 'birth': birth(pid), 'uid': uid, 'gid': gid, 'executable': str(executable), 'executable_sha256': digest(executable), 'native_libmodsecurity_mapping_present': False}

def tcp_fd_proof(pid, peer_port, server_port):
    left = f'0100007F:{peer_port:04X}'
    right = f'0100007F:{server_port:04X}'
    rows = [line.split() for line in Path('/proc/net/tcp').read_text().splitlines()[1:]]
    inodes = {r[9] for r in rows if r[1] == left and r[2] == right and (r[3] == '01')}
    found = []
    for path in Path(f'/proc/{pid}/fd').iterdir():
        try:
            link = os.readlink(path)
        except FileNotFoundError:
            continue
        if any((link == f'socket:[{inode}]' for inode in inodes)):
            found.append({'fd': int(path.name), 'socket': link})
    require(len(found) == 1, 'TCP caller does not belong to selected host')
    return found[0]

class Peer(socketserver.StreamRequestHandler):

    def handle(self):
        self.request.settimeout(2)
        state = self.server.state
        try:
            pid = state['host_pid']
            require(pid and birth(pid) == state['host_birth'], 'SDK host observation violates its declared contract')
            if self.server.transport == 'uds':
                actual = struct.unpack('3i', self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                require(actual == (pid, os.geteuid(), os.getegid()), 'SDK host observation violates its declared contract')
                provenance = {'kernel_peer_pid': actual[0], 'uid': actual[1], 'gid': actual[2]}
            else:
                provenance = tcp_fd_proof(pid, self.client_address[1], self.server.server_address[1])
            first = self.rfile.readline(257)
            require(first in (b'POST /request HTTP/1.1\r\n', b'POST /response HTTP/1.1\r\n'), 'SDK host observation violates its declared contract')
            phase = first.split()[1].decode()
            headers = {}
            total = len(first)
            while True:
                line = self.rfile.readline(257)
                total += len(line)
                require(total <= 1024 and line.endswith(b'\r\n'), 'SDK host observation violates its declared contract')
                if line == b'\r\n':
                    break
                name, _, value = line[:-2].partition(b': ')
                require(name and name not in headers, 'SDK host observation violates its declared contract')
                headers[name] = value
            require(set(headers) == {b'Host', b'X-Probe-Identity', b'Content-Length', b'Connection'}, 'SDK host observation violates its declared contract')
            require(headers[b'Host'] == b'local-probe' and headers[b'Connection'] == b'close', 'SDK host observation violates its declared contract')
            length = int(headers[b'Content-Length'])
            require(0 <= length <= 65536, 'SDK host observation violates its declared contract')
            identity = headers[b'X-Probe-Identity'].decode('ascii')
            require(0 < len(identity) <= 128 and all((c.isalnum() or c == '-' for c in identity)), 'SDK host observation violates its declared contract')
            body = self.rfile.read(length)
            require(len(body) == length, 'SDK host observation violates its declared contract')
            item = {'phase': phase, 'identity': identity, 'body_bytes': length, 'body_sha256': hashlib.sha256(body).hexdigest(), 'host_birth': state['host_birth'], 'provenance': provenance, 'monotonic_ns': time.monotonic_ns()}
            with state['lock']:
                require(len(state['peer']) < 32, 'SDK host observation violates its declared contract')
                state['peer'].append(item)
            if identity.endswith('-timeout'):
                time.sleep(1)
                return
            reply = REPLY[:-2] + b'NO' if identity.endswith('-badack') else REPLY
            self.wfile.write(reply)
            self.wfile.flush()
        except Exception as error:
            with state['lock']:
                state['errors'].append({'component': 'peer', 'error': type(error).__name__})

class BoundedFixture:
    """Own every request thread with finite fixture admission and socket I/O."""

    daemon_threads = False
    block_on_close = True

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(8)
        self._workers = []
        self._worker_lock = threading.Lock()
        self._accepted = 0
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        with self._worker_lock:
            accepted = self._accepted < 32 and self._slots.acquire(blocking=False)
            if accepted:
                self._accepted += 1
        if not accepted:
            request.close()
            with self.state['lock']:
                self.state['errors'].append({'component': 'fixture', 'error': 'admission_limit'})
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, address):
        with self._worker_lock:
            self._workers.append(threading.current_thread())
        try:
            super().process_request_thread(request, address)
        finally:
            self._slots.release()

    def workers_gone(self):
        with self._worker_lock:
            return all(not worker.is_alive() for worker in self._workers)

    def handle_error(self, _request, _address):
        with self.state['lock']:
            self.state['errors'].append({'component': 'fixture', 'error': 'worker_error'})


class UnixPeer(BoundedFixture, socketserver.ThreadingUnixStreamServer):
    daemon_threads = False
    block_on_close = True
    transport = 'uds'

class TcpPeer(BoundedFixture, socketserver.ThreadingTCPServer):
    daemon_threads = False
    block_on_close = True
    transport = 'tcp'

class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        self.connection.settimeout(3)
        state = self.server.state
        try:
            length = int(self.headers.get('Content-Length', '0'))
            require(0 <= length <= 65536, 'SDK host observation violates its declared contract')
            body = self.rfile.read(length)
            require(len(body) == length, 'SDK host observation violates its declared contract')
            identity = self.headers.get('x-request-id')
            require(self.headers.get('x-rust-guest-request') == 'rust-abi-probe-v1', 'SDK host observation violates its declared contract')
            with state['lock']:
                state['origin'].append({'identity': identity, 'body_bytes': length, 'body_sha256': hashlib.sha256(body).hexdigest(), 'guest_request_marker': True})
            payload = PREFIX + TAIL
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            if self.path == '/stream':
                self.wfile.write(PREFIX)
                self.wfile.flush()
                state['origin_prefix'].set()
                require(state['release'].wait(2), 'bounded stream release missing')
            else:
                self.wfile.write(PREFIX)
            self.wfile.write(TAIL)
            self.wfile.flush()
            state['origin_eos'].set()
        except Exception as error:
            with state['lock']:
                state['errors'].append({'component': 'origin', 'error': type(error).__name__})
            self.close_connection = True

def client(port, identity, state, stream=False):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    try:
        connection.request('GET' if stream else 'POST', '/stream' if stream else '/binary', body=None if stream else BODY, headers={'Host': 'example.test', 'x-request-id': identity, 'x-rust-guest-request': 'untrusted-client'})
        response = connection.getresponse()
        expected_length = response.length
        prefix = response.read(len(PREFIX))
        before = not state['origin_eos'].is_set()
        state['client_prefix'].set()
        body = prefix + response.read(65537)
        require(len(body) <= 65536, 'SDK host observation violates its declared contract')
        eof = response.read(1)
        complete_length = expected_length is None or len(body) == expected_length
        return {'identity': identity, 'status': response.status, 'body_bytes': len(body),
                'body_sha256': hashlib.sha256(body).hexdigest(), 'first_prefix_before_origin_eos': before,
                'response_marker': response.getheader('x-rust-guest-response'),
                'content_length': response.getheader('content-length'),
                'transfer_encoding': response.getheader('transfer-encoding'), 'chunked': response.chunked,
                'parser_closed': response.isclosed(), 'truncated': not complete_length,
                'framing_complete': eof == b'' and response.isclosed() and complete_length}
    finally:
        connection.close()

def stop_host(process):
    process.send_signal(signal.SIGTERM)
    forced = False
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        forced = True
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)
    try:
        os.killpg(process.pid, 0)
        gone = False
    except ProcessLookupError:
        gone = True
    return {'exit_code': process.returncode, 'forced': forced, 'group_gone': gone}


class OriginServer(BoundedFixture, ThreadingHTTPServer):
    """Bound the origin's own request threads as well as its accept loop."""


def private_parent(value):
    """Validate the explicitly supplied short socket parent before allocation."""
    require(bool(value), 'TMPDIR must explicitly select an owned private socket parent')
    path = Path(value)
    require(path.is_absolute() and '..' not in path.parts and path.resolve(strict=True) == path,
            'socket parent must be an absolute physical path')
    observed = path.lstat()
    require(stat.S_ISDIR(observed.st_mode) and observed.st_uid == os.geteuid()
            and stat.S_IMODE(observed.st_mode) == 0o700, 'socket parent must be owned and0700')
    child = path
    for parent in path.parents:
        observed = parent.lstat()
        require(stat.S_ISDIR(observed.st_mode) and not stat.S_ISLNK(observed.st_mode),
                'socket ancestor is not a physical directory')
        if observed.st_mode & 0o022:
            require(observed.st_mode & stat.S_ISVTX and child.lstat().st_uid == os.geteuid(),
                    'socket ancestor permits replacement by another UID')
        child = parent
    require(len(os.fsencode(str(path / 'twapi-xxxxxxxx' / 'preflight.sock'))) < 108,
            'configured private socket root is too long')
    return path


def remove_socket(path, identity):
    """Remove only the exact socket created by this fixture."""
    if path is None or identity is None:
        return
    current = path.lstat()
    require(stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == identity,
            'fixture socket was replaced; preserving the new entry')
    path.unlink()


def settle_case(result):
    """Observations become PASS only after every owned resource is gone."""
    clean = result.get('cleanup_host') == {'exit_code': 0, 'forced': False, 'group_gone': True}
    passed = (result.get('status') == 'OBSERVATIONS_PASS' and clean
              and result.get('fixture_threads_gone') is True
              and result.get('private_uds_projection_removed') is True
              and result.get('errors') == [])
    result['status'] = 'PASS' if passed else 'FAIL'


def run_case(lane, transport, buffered):
    require(transport in ('uds', 'tcp') and type(buffered) is bool, 'closed SDK scenario selection')
    require(lane.deadline - time.monotonic() >= 75, 'insufficient remaining bounded lane time')
    lane.bindings()
    root, guest, host = (lane.directory, lane.guest, lane.args.traefik_binary)
    name = transport + ('-buffered' if buffered else '-streaming')
    directory = root / name
    directory.mkdir(mode=448)
    FW_TMP = lane.temporary_parent
    state = {'lock': threading.Lock(), 'peer': [], 'origin': [], 'errors': [], 'host_pid': None, 'host_birth': None, 'origin_prefix': threading.Event(), 'client_prefix': threading.Event(), 'release': threading.Event(), 'origin_eos': threading.Event()}
    process = peer = origin = short = socket_path = socket_identity = None
    servers = []
    result = {'name': name, 'transport': transport, 'buffered_response': buffered, 'status': 'FAIL', 'uid': list(os.getresuid()), 'gid': list(os.getresgid())}
    try:
        short = Path(tempfile.mkdtemp(prefix='twapi-', dir=FW_TMP))
        short.chmod(448)
        socket_path = short / 'peer.sock'
        preflight = [sys.executable, '-P', '-m', 'modsecurity_connector_ci.runtime.common.hostruntime_preflight', '--connector', 'traefik', '--profile', 'traefik-native', '--execution-context-only', '--runtime-root', str(directory), '--output-dir', str(directory / 'preflight'), '--uds-root', str(short), '--uds-path', str(short / 'preflight.sock')]
        check = subprocess.run(['rtk', 'bypass', *preflight], env=lane.environment, cwd=lane.context.tests, capture_output=True, timeout=30)
        lane.bindings()
        private_text(directory / 'preflight.stdout', check.stdout.decode())
        private_text(directory / 'preflight.stderr', check.stderr.decode())
        lane.receipt['stages'].append({'name': name + '-execution-context', 'argv': preflight, 'exit_code': check.returncode})
        result['preflight'] = str(directory / 'preflight')
        if check.returncode != 0:
            lane.receipt['status'] = 'BLOCKED'
            raise NativeLaneError('same-context host preflight blocked')
        proof = json.loads(check.stdout)
        require(proof['status'] == 'PASS', 'same-context host preflight did not pass')
        peer = UnixPeer(str(socket_path), Peer) if transport == 'uds' else TcpPeer(('127.0.0.1', 0), Peer)
        peer.state = state
        if transport == 'uds':
            socket_path.chmod(384)
            observed = socket_path.lstat()
            require(stat.S_ISSOCK(observed.st_mode) and stat.S_IMODE(observed.st_mode) == 384 and (observed.st_uid == os.geteuid()), 'private fixture socket mode/owner differs')
            socket_identity = (observed.st_dev, observed.st_ino)
        origin = OriginServer(('127.0.0.1', 0), Origin)
        origin.state = state
        for server in (peer, origin):
            thread = threading.Thread(target=lambda server=server: server.serve_forever(poll_interval=0.1), daemon=False)
            servers.append((server, thread))
            thread.start()
        plugin = directory / 'plugins-local/src/github.com/local/traefik-rust-host-api'
        plugin.mkdir(mode=448, parents=True)
        shutil.copyfile(guest, plugin / 'plugin.wasm')
        (plugin / 'plugin.wasm').chmod(384)
        private_text(plugin / '.traefik.yml', 'displayName: Rust host ABI probe\nruntime: wasm\ntype: middleware\nwasmPath: plugin.wasm\nsummary: Task-private Rust ABI and socket probe\ntestData:\n  unixPath: ""\n  tcpPort: 1\n  bufferResponse: true\n')
        port = free_port()
        admin_port = free_port()
        require(admin_port != port, 'SDK host observation violates its declared contract')
        static = {'global': {'checkNewVersion': False, 'sendAnonymousUsage': False}, 'log': {'level': 'DEBUG', 'format': 'json'}, 'api': {'insecure': True, 'dashboard': False}, 'entryPoints': {'web': {'address': f'127.0.0.1:{port}', 'transport': {'lifeCycle': {'graceTimeOut': '1s'}, 'respondingTimeouts': {'readTimeout': '3s', 'writeTimeout': '3s', 'idleTimeout': '1s'}}}, 'traefik': {'address': f'127.0.0.1:{admin_port}'}}, 'providers': {'file': {'filename': str(directory / 'dynamic.json'), 'watch': False}}, 'experimental': {'localPlugins': {'rustprobe': {'moduleName': 'github.com/local/traefik-rust-host-api'}}}}
        config = {'unixPath': str(socket_path) if transport == 'uds' else '', 'tcpPort': peer.server_address[1] if transport == 'tcp' else 0, 'bufferResponse': buffered}
        dynamic = {'http': {'routers': {'probe': {'entryPoints': ['web'], 'rule': 'Host(`example.test`)', 'middlewares': ['probe'], 'service': 'origin'}}, 'middlewares': {'probe': {'plugin': {'rustprobe': config}}}, 'services': {'origin': {'loadBalancer': {'servers': [{'url': f'http://127.0.0.1:{origin.server_port}'}]}}}}}
        private_json(directory / 'static.json', static)
        private_json(directory / 'dynamic.json', dynamic)
        for path in (directory / 'static.json', directory / 'dynamic.json', plugin / '.traefik.yml', plugin / 'plugin.wasm'):
            lane.record_input(path)
        with (directory / 'host.stdout').open('wb') as stdout, (directory / 'host.stderr').open('wb') as stderr:
            os.fchmod(stdout.fileno(), 384)
            os.fchmod(stderr.fileno(), 384)
            process = subprocess.Popen([str(host), '--configFile=' + str(directory / 'static.json')], cwd=directory, env={'PATH': os.defpath, 'TMPDIR': str(FW_TMP)}, stdout=stdout, stderr=stderr, start_new_session=True)
        limit = time.monotonic() + 8
        while True:
            require(process.poll() is None, 'selected host exited during startup')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                require(time.monotonic() < limit, 'host startup timeout')
                time.sleep(0.02)
        identity = host_identity(process.pid, host)
        state['host_pid'] = process.pid
        state['host_birth'] = identity['birth']
        result['host'] = identity
        readiness = []
        while True:
            control = http.client.HTTPConnection('127.0.0.1', admin_port, timeout=0.3)
            try:
                control.request('GET', '/api/http/routers/probe@file')
                response = control.getresponse()
                raw = response.read(32769)
                require(len(raw) <= 32768, 'SDK host observation violates its declared contract')
                value = json.loads(raw) if response.status == 200 else {}
                readiness.append({'status': response.status, 'router_status': value.get('status')})
                if response.status == 200 and value.get('status') == 'enabled':
                    break
                require(value.get('status') != 'disabled', 'selected router/plugin disabled')
            except (OSError, http.client.HTTPException):
                readiness.append({'status': 'not_ready'})
            finally:
                control.close()
            require(process.poll() is None and time.monotonic() < limit, 'router/plugin readiness timeout')
            time.sleep(0.02)
        result['control_readiness'] = {'endpoint': f'127.0.0.1:{admin_port}', 'path': '/api/http/routers/probe@file', 'observations': readiness, 'scope': 'startup metadata only; not a Native/product request'}
        first = client(port, name + '-binary', state)
        result['clients_observed'] = [first]
        require(first['status'] == 200 and first['body_sha256'] == hashlib.sha256(PREFIX + TAIL).hexdigest() and first['framing_complete'], 'SDK host observation violates its declared contract')
        state['origin_eos'].clear()
        state['client_prefix'].clear()
        holder = {}

        def streaming_client():
            try:
                holder['result'] = client(port, name + '-stream', state, True)
            except Exception as error:
                holder['error'] = type(error).__name__
        thread = threading.Thread(target=streaming_client)
        thread.start()
        try:
            require(state['origin_prefix'].wait(2), 'upstream prefix missing')
            if buffered:
                observed_early = state['client_prefix'].wait(0.2)
                require(not observed_early, 'buffered host unexpectedly released before callback')
            else:
                require(state['client_prefix'].wait(1), 'streaming first byte absent')
        finally:
            state['release'].set()
            thread.join(timeout=3)
        require(not thread.is_alive() and 'error' not in holder, 'SDK host observation violates its declared contract')
        second = holder['result']
        require(second['status'] == 200 and second['body_sha256'] == hashlib.sha256(PREFIX + TAIL).hexdigest() and second['framing_complete'], 'SDK host observation violates its declared contract')
        result['clients_observed'].append(second)
        require(second['first_prefix_before_origin_eos'] is (not buffered), 'SDK host observation violates its declared contract')
        failures = []
        for suffix in ('timeout', 'badack'):
            started = time.monotonic_ns()
            failed = client(port, name + '-' + suffix, state)
            failed['elapsed_ms'] = (time.monotonic_ns() - started) / 1000000.0
            result['clients_observed'].append(failed)
            require(failed['status'] == 502 and failed['body_sha256'] == hashlib.sha256(b'probe_failed').hexdigest() and failed['framing_complete'], 'SDK host observation violates its declared contract')
            require(not any((r['identity'] == failed['identity'] for r in state['origin'])), 'SDK host observation violates its declared contract')
            require(failed['elapsed_ms'] < 2000, 'failed peer did not terminate within outer bound')
            failures.append(failed)
        followup = client(port, name + '-followup', state)
        result['clients_observed'].append(followup)
        require(followup['status'] == 200 and followup['body_sha256'] == hashlib.sha256(PREFIX + TAIL).hexdigest() and followup['framing_complete'], 'SDK host observation violates its declared contract')
        with state['lock']:
            require(not state['errors'], 'SDK host observation violates its declared contract')
            require(len(state['peer']) == 8 and len(state['origin']) == 3, 'SDK host observation violates its declared contract')
        for observed in (first, second, followup):
            require(observed['response_marker'] == ('rust-abi-probe-v1' if buffered else None), 'SDK host observation violates its declared contract')
            records = [r for r in state['peer'] if r['identity'] == observed['identity']]
            require(sorted((r['phase'] for r in records)) == ['/request', '/response'], 'SDK host observation violates its declared contract')
            sent = b'' if observed is second else BODY
            require(next((r for r in records if r['phase'] == '/request'))['body_sha256'] == hashlib.sha256(sent).hexdigest(), 'SDK host observation violates its declared contract')
            response_body = PREFIX + TAIL if buffered else b''
            require(next((r for r in records if r['phase'] == '/response'))['body_sha256'] == hashlib.sha256(response_body).hexdigest(), 'SDK host observation violates its declared contract')
            original = next((r for r in state['origin'] if r['identity'] == observed['identity']))
            require(original['body_sha256'] == hashlib.sha256(sent).hexdigest(), 'SDK host observation violates its declared contract')
        require(host_identity(process.pid, host) == identity, 'SDK host observation violates its declared contract')
        result.update(status='OBSERVATIONS_PASS', clients=[first, second, followup], negative_controls=failures, peer_observations=state['peer'], origin_observations=state['origin'], limits='Only buffered mode reads response bytes; streaming callback observes zero response bytes. No native SDK/transactions/P4 guarantee.')
    except Exception as error:
        result.update(error=type(error).__name__, reason=str(error)[:512], traceback=traceback.format_exc())
        raise
    finally:
        state['release'].set()
        try:
            if process is not None:
                result['cleanup_host'] = stop_host(process)
            for server, thread in servers:
                if thread.ident is not None:
                    server.shutdown()
                server.server_close()
                thread.join(timeout=3)
            started = {id(server) for server, _ in servers}
            for server in (peer, origin):
                if server is not None and id(server) not in started:
                    server.server_close()
            result['fixture_threads_gone'] = all((not thread.is_alive() and server.workers_gone() for server, thread in servers))
            remove_socket(socket_path, socket_identity)
            if short is not None:
                short.rmdir()
            result['private_uds_projection_removed'] = short is None or not short.exists()
        finally:
            result['errors'] = state['errors']
            result['peer_observations'] = state['peer']
            result['origin_observations'] = state['origin']
            settle_case(result)
            private_json(directory / 'case.json', result)
    require(result['cleanup_host'] == {'exit_code': 0, 'forced': False, 'group_gone': True}, 'host cleanup was incomplete or forced')
    require(result['fixture_threads_gone'] and result['private_uds_projection_removed'], 'fixture resources remain live')
    require(result['status'] == 'PASS', 'SDK observations or owned cleanup were incomplete')
    lane.bindings()
    return result


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--traefik-binary', type=Path, required=True)
    parser.add_argument('--traefik-sha256', required=True)
    parser.add_argument('--traefik-version', required=True)
    return parser


def run_lane(args, *, lane_factory=None):
    previous_term = signal.signal(signal.SIGTERM, native_common.active._termination_requested)

    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired('Traefik Rust Wasm SDK investigation', 600)

    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    lane = None
    code = 2
    try:
        lane = (lane_factory or Lane)(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = interruption.code if isinstance(interruption, SystemExit) and isinstance(interruption.code, int) else 130
        if lane:
            lane.receipt.update(status='FAIL', reason='interrupted')
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status='FAIL', reason='bounded_stage_timeout')
    except (ValueError, OSError, subprocess.SubprocessError, http.client.HTTPException) as error:
        code = 1
        if lane:
            lane.receipt.update(status='BLOCKED' if lane.receipt.get('status') == 'BLOCKED' else 'FAIL',
                                reason=type(error).__name__, diagnostic_detail=str(error)[:512])
        else:
            print('Traefik SDK admission failed: '+str(error)[:256], file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                lane.receipt.update(status='FAIL', cleanup_or_final_check_error=type(error).__name__)
                code = 1
            lane.receipt['exit_code'] = code
            rust_invoke._write_json(lane.directory / 'summary.json', lane.receipt)
            print(f"Traefik Rust Wasm API lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL,
                            max(.001, previous_timer[0]-(time.monotonic()-started)), previous_timer[1])
    return code


def main(argv=None):
    parser = argument_parser()
    args = parser.parse_args(argv)
    try:
        validate_selection(args)
    except NativeLaneError as error:
        parser.error(str(error))
    return run_lane(args)


if __name__ == '__main__':
    raise SystemExit(main())
