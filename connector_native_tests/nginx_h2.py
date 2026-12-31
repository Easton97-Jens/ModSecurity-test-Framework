"""Explicit real NGINX/Rust Native TLS H2 lane using reviewed immutable artifacts."""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

from connector_native_tests import native_common, nginx_native, rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.connector_integration import read_contained
from tests.runners.native_h2_probe import WireClient

PROFILE = 'nginx-rust-native-h2'
BODY = b'ordinary-response\n'
DENIAL = b'blocked-response\n'
P4_BODY = b'rust-phase-4\n'
RULES = nginx_native.RULES + '''SecRule REQUEST_PROTOCOL "!@streq HTTP/2.0" "id:991006,phase:1,deny,status:501"
'''


def require(condition, reason):
    if not condition:
        raise NativeLaneError(reason)


def sha(path):
    return native_common._artifact(path)['sha256']


def private_json(path, value):
    rust_invoke._write_json(path, value)


def private_review(path, expected):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'review must be an absolute physical file')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600, 'review must be an owned private regular file')
    raw = read_contained(path.parent, path.name, maximum=256 * 1024)
    require(hashlib.sha256(raw).hexdigest() == expected, 'review digest differs')
    value = json.loads(raw)
    require(isinstance(value, dict), 'review must contain a JSON object')
    return value


def select_artifacts(args, context):
    """Select an existing real-host-qualified tuple before allocating a lane."""
    try:
        if _review_mode(args) == "build":
            require(context.profile == PROFILE, "CONNECTOR_TEST_PROFILE must select the Native H2 lane")
            from connector_native_tests.nginx_catalog import _select_build_artifacts
            selected = _select_build_artifacts(args, context)
            return {**selected, "artifacts": selected["document"]["artifacts"],
                    "provenance": {**selected["provenance"],
                                   "h2_host_qualification_from_build_review": False}}
        return _select_artifacts(args, context)
    except (KeyError, TypeError, IndexError) as error:
        raise NativeLaneError('qualified Native artifact review schema differs') from error


def _select_artifacts(args, context):
    require(context.profile == PROFILE, 'CONNECTOR_TEST_PROFILE must select the Native H2 lane')
    proof = private_review(args.native_review, args.native_review_sha256)
    require(proof.get('status') == 'PASS_BOUNDED_CURRENT_NGINX_NATIVE_MATRIX',
            'review must identify a qualified stock Native NGINX matrix')
    require(proof['source_binding']['connector_rust_source_sha256']
            == rust_invoke._rust_sources(context.connector), 'reviewed Root Rust source differs')
    require(isinstance(proof['matrix'], list) and 1 <= len(proof['matrix']) <= 8,
            'bounded reviewed host/compiler matrix required')
    selected = [row for row in proof['matrix'] if row['version'] == args.nginx_version
                and row['compiler'] == args.rust_version]
    require(len(selected) == 1, 'review does not select exactly one host/compiler tuple')
    row = selected[0]
    original = Path(row['receipt'])
    doc = private_review(original, row['receipt_sha256'])
    require(doc['status'] == 'PASS' and doc['exit_code'] == 0
            and doc['source_binding'] == proof['source_binding'], 'original Native tuple is not qualified')
    require(row['module'] == doc['artifacts']['module'], 'reviewed module identity differs')
    require(set(doc['artifacts']) == {'nginx', 'module', 'libmodsecurity'}, 'closed Native artifact tuple required')
    for artifact in doc['artifacts'].values():
        path = Path(artifact['path'])
        require(path.resolve(strict=True) == path and not path.is_relative_to(context.connector)
                and not path.is_relative_to(context.tests),
                'qualified artifact must remain outside source checkouts')
        require(native_common._artifact(path) == artifact, 'qualified Native artifact changed')
        with path.open('rb') as binary:
            require(binary.read(4) == b'\x7fELF', 'qualified artifact must be ELF')
    require(isinstance(doc['runtime_inputs'], dict) and len(doc['runtime_inputs']) <= 4096,
            'bounded qualified runtime input table required')
    for name, digest in doc['runtime_inputs'].items():
        require(sha(Path(name)) == digest, 'qualified host ABI/configuration input changed')
    return {'proof': proof, 'row': row, 'original': original, 'artifacts': doc['artifacts'],
            'qualified_inputs': doc['runtime_inputs']}


def _review_mode(args):
    native = getattr(args, 'native_review', None)
    build = getattr(args, 'build_review', None)
    require((native is None) != (build is None), 'exactly one review mode required')
    mode = 'build' if build is not None else 'native'
    selected = getattr(args, mode + '_review_sha256', None)
    require(isinstance(selected, str) and re.fullmatch(r'[a-f0-9]{64}', selected) is not None,
            'exact lowercase review SHA256 required')
    other = 'native' if mode == 'build' else 'build'
    require(getattr(args, other + '_review_sha256', None) is None, 'review modes cannot be mixed')
    require(mode == 'build' or getattr(args, 'original_build_receipt', None) is None,
            'original build receipt belongs only to build-review mode')
    return mode


def validate_args(args):
    require(os.environ.get('ON_DEMAND_TESTS') == '1', 'explicit ON_DEMAND_TESTS=1 required')
    _review_mode(args)
    for value in (args.nginx_version, args.rust_version):
        require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value) is not None,
                'explicit host/compiler release required')


def verify_wire(wire, cases):
    require(wire.get('alpn') == 'h2' and wire.get('tls_verified') is True
            and wire.get('tls_version') == 'TLSv1.3', 'verified TLS1.3/ALPNh2 required')
    require(len(wire['requests']) == len(cases), 'wire request count differs')
    require(not any(row['type'] == 7 for row in wire['frames']), 'GOAWAY cannot preserve stream follow-up')
    observed = []
    for case, sent in zip(cases, wire['requests'], strict=True):
        stream = str(case['stream'])
        require(sent['stream_id'] == case['stream'] and sent['path'] == case['path']
                and sent['transaction_id'] == case['name'] and sent['method'] == case['method'],
                'wire request association differs')
        status = wire['status'].get(stream)
        terminal = wire['terminal'].get(stream)
        require(status == case['status'] and terminal is not None, 'wire status/terminal differs')
        frames = [row for row in wire['frames'] if row['stream_id'] == case['stream']]
        require(terminal in frames, 'terminal lacks its original wire frame')
        size = wire['body_bytes'].get(stream, 0)
        digest = wire['body_sha256'].get(stream, hashlib.sha256(b'').hexdigest())
        if case['reset']:
            require(terminal['type'] == 3 and terminal.get('reset_code') in (2, 8),
                    'Strict/default late rule lacks actual RST_STREAM')
            require(0 <= size < len(P4_BODY), 'reset response is not physically shortened')
        else:
            require(terminal['type'] in (0, 1) and terminal['flags'] & 1,
                    'ordinary H2 stream lacks END_STREAM')
            require(size == len(case['body']) and digest == hashlib.sha256(case['body']).hexdigest(),
                    'physical H2 response bytes differ')
        observed.append({'name': case['name'], 'path': case['path'], 'stream_id': case['stream'],
                         'status': status, 'body_bytes': size, 'body_sha256': digest,
                         'terminal': terminal, 'method': case['method'], 'native': case['native']})
    resets = [row for row in observed if row['name'] == 'strict']
    followups = [row for row in wire['requests'] if row['transaction_id'] == 'follow-up']
    if resets:
        require(len(followups) == 1 and followups[0]['monotonic_ns'] > resets[0]['terminal']['monotonic_ns'],
                'follow-up was not sent after the original stream reset')
    return observed


def verify_host_and_native(directory, observations, worker_pids, run_id):
    """Use trusted URI/worker/access association, retaining original default native IDs."""
    access = [json.loads(line) for line in (directory / 'access.jsonl').read_text().splitlines()]
    require(len(access) == len(observations), 'host access count differs')
    events_path = directory / 'events.jsonl'
    info = events_path.lstat()
    require(info.st_uid == os.geteuid() and stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 1024 * 1024,
            'native journal must remain bounded/private')
    events = [json.loads(line) for line in events_path.read_text().splitlines()]
    require(len(events) <= 4096, 'native event count exceeds fixture bound')
    groups = native_common._validate_events(events, run_id, worker_pids)
    native_count = sum(row['native'] for row in observations)
    require(len(groups) == native_count, 'native transaction count differs')
    connections = {}
    for row in observations:
        records = [item for item in access if item['request_uri'] == row['path']]
        require(len(records) == 1, 'ambiguous host request association')
        host = records[0]
        require(host['protocol'] == 'HTTP/2.0' and host['alpn'] == 'h2'
                and host['status'] == row['status'] and host['pid'] in worker_pids,
                'host protocol/status/worker differs from the physical stream')
        connection = (host['pid'], host['connection'])
        require(connections.setdefault(row['wire'], connection) == connection,
                'streams do not share their original host connection')
        row['host_connection'] = host['connection']
        row['host_worker_pid'] = host['pid']
        transactions = [(identity, rows) for identity, rows in groups.items()
                        if rows[0].get('uri') == row['path']]
        require(len(transactions) == int(row['native']), 'native URI association differs')
        if transactions:
            identity, rows = transactions[0]
            pid = int(re.fullmatch(r'ngx-([1-9][0-9]*)-[1-9][0-9]*', identity)[1])
            require(pid == host['pid'], 'native owner differs from the actual host access worker')
            row['native_transaction_id'] = identity
            wanted = {'p1': ('991001', 'request_headers'), 'p2': ('991002', 'request_body'),
                      'p3': ('991003', 'response_headers'), 'reload-p1': ('991001', 'request_headers')}.get(row['name'])
            if wanted:
                decisions = [event for event in rows if event.get('event') == 'engine_decision'
                             and event.get('rule_id') == wanted[0] and event.get('phase') == wanted[1]]
                require(len(decisions) == 1 and decisions[0]['requested_action'] == 'deny',
                        'block lacks its original Native phase/rule decision')
            if row['name'] in ('safe', 'strict', 'default-off'):
                decisions = [event for event in rows if event.get('event') == 'engine_decision'
                             and event.get('rule_id') == '991004' and event.get('phase') == 'response_body']
                require(len(decisions) == 1 and decisions[0]['body_bytes_inspected'] == len(P4_BODY)
                        and decisions[0]['eos_seen'] is True, 'P4 lacks original byte/EOS evidence')
            if row['name'] == 'safe':
                actions = [event for event in rows if event.get('event') == 'phase4_intervention']
                require(len(actions) == 1 and actions[0]['actual_action'] == 'log_only',
                        'Safe lacks original observed host continuation')
    return {'transactions': native_count, 'events': len(events), 'cleanups': len(groups),
            'artifact': native_common._artifact(events_path), 'host_access': native_common._artifact(directory / 'access.jsonl'),
            'connections': {name: {'worker_pid': owner[0], 'connection': owner[1]}
                            for name, owner in connections.items()},
            'strict_reset_kind': 'physical_client_RST_STREAM',
            'separate_native_transport_event': 'not_promoted_from_client_frames'}


class Lane(NativeLane):
    def __init__(self, args):
        validate_args(args)
        context = ConnectorContext.from_environment()
        selected = select_artifacts(args, context)
        native_common.active.validate_output_root(context.connector, args.worker_parent)
        self.helper = context.tests / 'tests/runners/native_h2_probe.py'
        self.helper_sha = sha(self.helper)
        self.selected = selected
        self.connections = []
        self.key = None
        super().__init__(args, profile=PROFILE, prefix='nginx-h2-native-', stop_signal=signal.SIGQUIT)
        if _review_mode(args) == 'build':
            require(self.binding['connector_rust_source_sha256']
                    == selected['document']['connector_rust_source_sha256'],
                    'current H2 source changed after build artifact selection')
            self.receipt.update(artifacts=selected['artifacts'], build_provenance=selected['provenance'])
            self.inputs.update(selected['inputs'])
        else:
            self.receipt.update(artifacts=selected['artifacts'], native_review={
                'path': str(args.native_review), 'sha256': args.native_review_sha256,
                'qualified_root_source_sha256': selected['proof']['source_binding']['connector_rust_source_sha256'],
                'version': args.nginx_version, 'compiler': args.rust_version})
            self.inputs[args.native_review] = args.native_review_sha256
            self.inputs[selected['original']] = selected['row']['receipt_sha256']
            self.inputs.update({Path(name): digest for name, digest in selected['qualified_inputs'].items()})
        self.receipt.update(source_inputs={str(self.helper): self.helper_sha}, wire=[], client_observations=[])

    def bindings(self):
        super().bindings()
        require(sha(self.helper) == self.helper_sha, 'shared H2 client source changed')
        for value in self.receipt['artifacts'].values():
            require(native_common._artifact(Path(value['path'])) == value, 'qualified Native artifact changed')

    def workers(self, previous=None):
        until = time.monotonic() + 8
        while True:
            require(self.process.poll() is None, 'NGINX exited while waiting for workers')
            rows = native_common._workers(self.process.pid)
            if len(rows) == 2 and (previous is None or not ({row['pid'] for row in rows} & previous)):
                require(all(row['Uid'] == row['Gid'] == [65534] * 4 for row in rows),
                        'actual workers differ from the selected non-root identity')
                return rows
            require(time.monotonic() < until, 'NGINX worker start/reload deadline exceeded')
            time.sleep(.05)

    def wire(self, name, groups):
        output = self.directory / (name + '.json')
        connection = WireClient(self.port, self.directory / 'tls.crt', output)
        self.connections.append(connection)
        cases = []
        for batch in groups:
            selected = []
            for case in batch:
                method = case.get('method', 'GET')
                payload = case.get('request_body', b'')
                connection.request(case['stream'], case['path'], case['name'], body=payload,
                                   method=method, headers=case.get('headers', ()),
                                   content_type='application/x-www-form-urlencoded')
                case = dict(case, method=method)
                cases.append(case)
                selected.append(case['stream'])
            connection.wait(lambda: all(stream in connection.terminal for stream in selected))
        connection.close()
        self.connections.remove(connection)
        observed = verify_wire(json.loads(output.read_text()), cases)
        for row in observed:
            row['wire'] = name
        self.receipt['wire'].append({'path': str(output), 'sha256': sha(output)})
        self.receipt['client_observations'].extend(observed)

    def execute(self):
        artifact = self.receipt['artifacts']
        host, module = Path(artifact['nginx']['path']), Path(artifact['module']['path'])
        self.stage('host-version', [str(host), '-V'], 10)
        version = (self.directory / 'host-version.stdout').read_text() + (self.directory / 'host-version.stderr').read_text()
        require('nginx/' + self.args.nginx_version in version, 'actual NGINX release differs')
        self.stage('module-producer', ['readelf', '--string-dump=.comment', str(module)], 10)
        require('rustc version ' + self.args.rust_version + ' ' in (self.directory / 'module-producer.stdout').read_text(),
                'actual module compiler producer differs')
        worker, group = pwd.getpwnam('nobody'), grp.getgrnam('nogroup')
        require(worker.pw_uid == group.gr_gid == 65534, 'selected worker identity differs')
        self.worker_root = Path(tempfile.mkdtemp(prefix='nginx-h2-workers-', dir=self.args.worker_parent))
        self.worker_root.chmod(0o755)
        docroot, state = self.worker_root / 'www', self.worker_root / 'state'
        docroot.mkdir(mode=0o755)
        docroot.chmod(0o755)
        state.mkdir(mode=0o700)
        os.chown(state, worker.pw_uid, group.gr_gid)
        payloads = {name: BODY for name in ('allow', 'p1', 'p2', 'p3', 'unaffected', 'disabled',
                    'follow-up', 'head', 'reload-allow', 'reload-p1', 'reload-follow-up',
                    *(f'parallel-{index}' for index in range(4)))}
        payloads.update(error=DENIAL, safe=P4_BODY, strict=P4_BODY, **{'default-off': P4_BODY})
        for name, payload in payloads.items():
            path = docroot / name
            path.write_bytes(payload)
            path.chmod(0o444)
        self.key = self.directory / 'tls.key'
        certificate = self.directory / 'tls.crt'
        self.stage('fixture-tls', ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                   '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
                   '-addext', 'basicConstraints=critical,CA:TRUE', '-addext',
                   'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign',
                   '-addext', 'extendedKeyUsage=serverAuth', '-keyout', str(self.key), '-out', str(certificate)], 15)
        self.key.chmod(0o600)
        certificate.chmod(0o600)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            self.port = reservation.getsockname()[1]
        rules, config = self.directory / 'rules.conf', self.directory / 'nginx.conf'
        native_common._private_file(rules, RULES)
        quote = nginx_native._quote
        native_common._private_file(config, f'''load_module {quote(module)};
daemon off; master_process on; user nobody nogroup; worker_processes 2;
pid {quote(self.directory / 'nginx.pid')}; error_log {quote(self.directory / 'error.log')} notice;
events {{ worker_connections 128; }}
http {{
 log_format native_h2 escape=json '{{"request_uri":"$request_uri","status":$status,"protocol":"$server_protocol","alpn":"$ssl_alpn_protocol","pid":$pid,"connection":$connection,"requests":$connection_requests}}';
 access_log {quote(self.directory / 'access.jsonl')} native_h2;
 client_body_temp_path {quote(state / 'body')}; proxy_temp_path {quote(state / 'proxy')};
 fastcgi_temp_path {quote(state / 'fastcgi')}; uwsgi_temp_path {quote(state / 'uwsgi')}; scgi_temp_path {quote(state / 'scgi')};
 client_max_body_size 64k; client_body_buffer_size 1k; default_type text/plain; postpone_output 0;
 modsecurity on; modsecurity_rules_file {quote(rules)};
 modsecurity_phase4_log {quote(self.directory / 'events.jsonl')}; modsecurity_event_run_id {self.directory.name};
 server {{
  listen 127.0.0.1:{self.port} ssl; http2 on; ssl_protocols TLSv1.3;
  ssl_certificate {quote(certificate)}; ssl_certificate_key {quote(self.key)};
  server_name example.test; root {quote(docroot)}; error_page 403 /error;
  location = /error {{ internal; }} location = /p3 {{ add_header X-Rust-Phase 3 always; }}
  location = /safe {{ modsecurity_phase4_mode safe; }} location = /strict {{ modsecurity_phase4_mode strict; }}
  location = /disabled {{ modsecurity off; }}
 }}
}}
''')
        self.inputs.update({path: sha(path) for path in (rules, config, certificate)})
        preflight = [sys.executable, '-P', '-m', 'modsecurity_connector_ci.runtime.common.hostruntime_preflight',
                     '--execution-context-only', '--connector', 'nginx', '--profile', PROFILE,
                     '--runtime-root', str(self.directory), '--output-dir', str(self.directory / 'preflight'),
                     '--worker-user', 'nobody', '--worker-group', 'nogroup', '--require-root-master', '--require-chown',
                     '--worker-read', str(docroot / 'allow'), '--worker-write', str(state),
                     '--worker-deny', str(rules), '--worker-deny', str(config), '--port', str(self.port)]
        try:
            self.stage('preflight', preflight, 30)
        except NativeLaneError:
            self.receipt['status'] = 'BLOCKED'
            return 77
        self.stage('configuration', [str(host), '-p', str(self.directory) + '/', '-c', str(config), '-t'], 15)
        with rust_invoke._open_log(self.directory / 'host.stdout') as stdout, rust_invoke._open_log(self.directory / 'host.stderr') as stderr:
            self.process = subprocess.Popen([str(host), '-p', str(self.directory) + '/', '-c', str(config)],
                cwd=self.directory, env=self.environment, stdout=stdout, stderr=stderr, start_new_session=True)
        self.receipt['workers'] = self.workers()
        self.receipt['loaded_artifacts'] = [native_common._loaded_artifacts(self.process.pid, artifact)]

        def case(stream, name, *, status=200, body=BODY, reset=False, native=True, **extra):
            # Native evidence deliberately redacts query strings. Distinct,
            # synthetic path components preserve a one-to-one trusted join.
            return dict(stream=stream, name=name, path='/' + name,
                        status=status, body=body, reset=reset, native=native, **extra)

        self.wire('initial-wire', [
            [case(1, 'allow'), case(3, 'p1', status=403, body=DENIAL,
                  headers=(('x-rust-phase', '1'),)),
             case(5, 'p2', status=403, body=DENIAL, method='POST', request_body=b'marker=rust-phase-2'),
             case(7, 'p3', status=403, body=DENIAL)],
            [case(9, 'safe', body=P4_BODY), case(11, 'strict', reset=True),
             case(13, 'unaffected')],
            [case(15, 'default-off', reset=True)],
            [case(17, 'disabled', native=False)],
            [case(19, 'follow-up')],
            [case(21, 'head', method='HEAD', body=b'')],
            [case(23 + index * 2, 'parallel-' + str(index)) for index in range(4)],
        ])
        previous = {row['pid'] for row in self.receipt['workers']}
        os.kill(self.process.pid, signal.SIGHUP)
        self.receipt['reload_workers'] = self.workers(previous)
        self.receipt['loaded_artifacts'].append(native_common._loaded_artifacts(self.process.pid, artifact))
        self.wire('reload-wire', [[case(1, 'reload-allow'),
                  case(3, 'reload-p1', status=403, body=DENIAL, headers=(('x-rust-phase', '1'),)),
                  case(5, 'reload-follow-up')]])
        self.bindings()
        self.receipt.update(status='OBSERVATIONS_PASS', http=18,
            scope='Real Native TLS H2/ALPN and per-stream/host/native association; separate client reset evidence, no full profile promotion.')
        return 0

    def cleanup(self):
        forced = False
        errors = []
        try:
            for connection in list(self.connections):
                try:
                    connection.close()
                except (ValueError, OSError) as error:
                    errors.append(type(error).__name__)
                finally:
                    self.connections.remove(connection)
            if self.process is not None:
                if self.process.poll() is None:
                    try:
                        os.killpg(self.process.pid, signal.SIGQUIT)
                    except ProcessLookupError:
                        pass
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        forced = True
                        native_common.active._terminate_process_group(self.process)
                if native_common.active._process_group_exists(self.process.pid):
                    forced = True
                    native_common.active._terminate_process_group(self.process)
                self.receipt['cleanup'].update(master_exit_code=self.process.returncode,
                    forced_shutdown=forced, process_group_gone=not native_common.active._process_group_exists(self.process.pid))
            if self.worker_root is not None:
                shutil.rmtree(self.worker_root)
                self.receipt['cleanup']['worker_projection_removed'] = not self.worker_root.exists()
        finally:
            if self.key is not None and self.key.exists():
                self.key.unlink()
            self.receipt['cleanup']['private_tls_key_removed'] = self.key is None or not self.key.exists()
        if errors:
            self.receipt['cleanup']['wire_cleanup_errors'] = errors
            raise NativeLaneError('wire cleanup failed after host/key cleanup')

    def verify_final(self):
        self.bindings()
        require(self.receipt['status'] == 'OBSERVATIONS_PASS', 'Native H2 observations incomplete')
        require(self.receipt['cleanup'] == {'master_exit_code': 0, 'forced_shutdown': False,
                'process_group_gone': True, 'worker_projection_removed': True, 'private_tls_key_removed': True},
                'Native H2 cleanup incomplete or forced')
        require(len(self.receipt['client_observations']) == 18, 'Native H2 case count differs')
        pids = {row['pid'] for row in self.receipt['workers'] + self.receipt['reload_workers']}
        self.receipt['event_evidence'] = verify_host_and_native(self.directory,
            self.receipt['client_observations'], pids, self.directory.name)
        for path, digest in self.inputs.items():
            require(sha(path) == digest, 'Native H2 input changed')
        self.receipt['runtime_inputs'] = {str(path): digest for path, digest in self.inputs.items()}
        self.receipt['status'] = 'PASS'


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--native-review', type=Path)
    mode.add_argument('--build-review', type=Path)
    parser.add_argument('--native-review-sha256')
    parser.add_argument('--build-review-sha256')
    parser.add_argument('--original-build-receipt', type=Path)
    parser.add_argument('--nginx-version', required=True)
    parser.add_argument('--rust-version', required=True)
    parser.add_argument('--worker-parent', type=Path, required=True)
    return parser


def run_lane(args):
    previous_term = signal.signal(signal.SIGTERM, native_common.active._termination_requested)

    def timeout_requested(_signum, _frame):
        raise subprocess.TimeoutExpired('Native NGINX H2 invocation', 600)

    previous_alarm = signal.signal(signal.SIGALRM, timeout_requested)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started, lane, code = time.monotonic(), None, 2
    try:
        lane = Lane(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = interruption.code if isinstance(interruption, SystemExit) and isinstance(interruption.code, int) else 130
        if lane:
            lane.receipt.update(status='FAIL', reason='interrupted')
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status='FAIL', reason='bounded_stage_timeout')
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        code = 1
        if lane:
            lane.receipt.update(status='FAIL', reason=type(error).__name__, diagnostic_detail=str(error)[:512])
        else:
            print('Native H2 admission failed: ' + str(error)[:256], file=sys.stderr)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                code = 1
                lane.receipt.update(status='FAIL', cleanup_or_final_check_error=str(error)[:512])
            lane.receipt['exit_code'] = code
            private_json(lane.directory / 'summary.json', lane.receipt)
            print(f"Native NGINX H2 lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL, max(.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


def main(argv=None):
    parser = argument_parser()
    args = parser.parse_args(argv)
    try:
        validate_args(args)
    except NativeLaneError as error:
        parser.error(str(error))
    return run_lane(args)


if __name__ == '__main__':
    raise SystemExit(main())
