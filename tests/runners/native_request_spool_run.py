"""Opt-in native HTX request gate, framing, capacity and spool cleanup route.

Uses a supplied binary on loopback at tune.bufsize=65536. A PASS requires
exact backend replay after P2, zero backend admission before P2/after deny,
private unlinked CLOEXEC files and cleanup on completion, disconnect, timeout.
No host installation or runtime policy is changed.
"""
import argparse
import sys
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
import secrets
from pathlib import Path
import socket
import stat
import subprocess
import threading
import textwrap
import time

from modsecurity_test_framework.runners.native_held_response_run import prepare_output, quoted


def phase2_event_valid(event):
    # This producer deliberately reports an Engine decision, not a witnessed
    # host action. Client 403 and zero backend admission are checked separately.
    return (event.get('event') == 'engine_decision'
            and event.get('phase') == 'request_body' and event.get('rule_id') == '1998801'
            and event.get('requested_action') == 'deny' and event.get('http_status') == 403
            and event.get('actual_action') == '' and event.get('visible_http_status') == 0
            and event.get('transport_result') == 'not_observable' and event.get('eos_seen') is True)


def interim_continue(client):
    result = bytearray()
    deadline = time.monotonic() + 5
    while b'\r\n\r\n' not in result:
        if time.monotonic() >= deadline or len(result) >= 65536:
            raise TimeoutError('100-continue response did not finish within test limits')
        part = client.recv(min(1024, 65536 - len(result)))
        if not part:
            raise EOFError('connection closed before 100-continue headers completed')
        result.extend(part)
    return result.startswith(b'HTTP/1.1 100 ')


def backend_fence(backend, before):
    # A completed application response with this run's nonce proves that our
    # connection was accepted. Neither a handshake nor historical port reuse
    # can substitute an earlier forbidden host connection for this fence.
    client = http.client.HTTPConnection('127.0.0.1', backend.server_port, timeout=3)
    try:
        client.request('GET', backend.fence_path, headers={'Connection': 'close'})
        reply = client.getresponse()
        if (reply.status != 204 or reply.getheader('X-Framework-Fence') != backend.fence_path
                or reply.read() != b''):
            raise AssertionError('backend did not acknowledge the current fence nonce')
    finally:
        client.close()
    return backend.accepted == before + 1


def run(args):
    work = args.output
    (work / 'tmp').mkdir(mode=0o700)
    binary = args.host_binary
    received = {}
    lock = threading.Lock()
    results = []

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        accepted = 0

        def get_request(self):
            value = super().get_request()
            with lock:
                self.accepted += 1
            return value

    class Backend(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *_):
            pass

        def do_GET(self):
            valid = self.path == self.server.fence_path
            self.send_response(204 if valid else 404)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            if valid:
                self.send_header('X-Framework-Fence', self.server.fence_path)
            self.end_headers()
            self.close_connection = True

        def do_POST(self):
            digest = hashlib.sha256()
            count = 0
            trailers = {}
            with lock:
                received[self.path] = {'headers': True, 'bytes': 0}
            try:
                if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                    while True:
                        line = self.rfile.readline()
                        if not line:
                            raise EOFError('chunk length')
                        size = int(line.split(b';')[0], 16)
                        if size == 0:
                            while True:
                                line = self.rfile.readline()
                                if line == b'\r\n':
                                    break
                                if not line:
                                    raise EOFError('trailers')
                                name, value = line.decode().split(':', 1)
                                trailers[name.lower()] = value.strip()
                            break
                        chunk = self.rfile.read(size)
                        if len(chunk) != size or self.rfile.read(2) != b'\r\n':
                            raise EOFError('chunk payload')
                        digest.update(chunk)
                        count += len(chunk)
                else:
                    remaining = int(self.headers['Content-Length'])
                    while remaining:
                        chunk = self.rfile.read1(min(16384, remaining))
                        if not chunk:
                            raise EOFError('content length')
                        digest.update(chunk)
                        remaining -= len(chunk)
                        count += len(chunk)
                        with lock:
                            received[self.path]['bytes'] = count
                with lock:
                    received[self.path].update(bytes=count, sha256=digest.hexdigest(), trailers=trailers, complete=True)
                reply = json.dumps(received[self.path]).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(reply)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(reply)
            except (OSError, EOFError) as error:
                with lock:
                    received[self.path].update(bytes=count, complete=False, error=type(error).__name__)
            self.close_connection = True

    def free_port():
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            return reserve.getsockname()[1]

    def wait_for(predicate, description, seconds=5):
        deadline = time.monotonic() + seconds
        while True:
            if predicate():
                return
            if time.monotonic() > deadline:
                raise TimeoutError(description)
            threading.Event().wait(.01)

    backend = Server(('127.0.0.1', 0), Backend)
    backend.fence_path = '/framework-fence/' + secrets.token_hex(16)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    port, h2port = free_port(), free_port()
    rules = work / 'rules.conf'
    rules.write_text(textwrap.dedent('''
    SecRuleEngine On
    SecRequestBodyAccess On
    SecRequestBodyLimit 8388608
    SecRequestBodyNoFilesLimit 8388608
    SecRequestBodyLimitAction Reject
    SecResponseBodyAccess Off
    SecRule ARGS:payload "@contains MSC_REQUEST_DENY_MARKER" "id:1998801,phase:2,deny,status:403,log"
    ''').strip() + '\n')
    events = work / 'events.jsonl'
    config = work / 'haproxy.cfg'
    config.write_text(textwrap.dedent(f'''
    global
        tune.bufsize 65536
    defaults
        mode http
        timeout connect 3s
        timeout client 3s
        timeout server 5s
    frontend local
        bind 127.0.0.1:{port}
        bind 127.0.0.1:{h2port} proto h2
        option http-buffer-request
        filter modsecurity-htx rules-file {rules} phase4-mode safe request-body-mode buffered events-file {events}
        default_backend local_backend
    backend local_backend
        server app 127.0.0.1:{backend.server_port}
    ''').strip() + '\n')
    env = os.environ.copy()
    env['TMPDIR'] = str(work / 'tmp')
    preflight = [sys.executable, '-P', '-B', '-m',
        'modsecurity_connector_ci.runtime.common.hostruntime_preflight',
        '--execution-context-only', '--connector', 'haproxy', '--profile', 'native-request-spool',
        '--runtime-root', str(work), '--output-dir', str(work / 'preflight'), '--port', str(port), '--port', str(h2port)]
    with (work / 'preflight.log').open('wb') as log:
        code = subprocess.run(preflight, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    if code:
        (work / 'result.json').write_text(json.dumps({'status': 'BLOCKED', 'exit_code': code}) + '\n')
        backend.shutdown()
        backend.server_close()
        thread.join(timeout=10)
        return 77
    proxy = None

    def spool_files():
        assert proxy is not None and proxy.poll() is None
        values = []
        for path in Path(f'/proc/{proxy.pid}/fd').iterdir():
            try:
                target = os.readlink(path)
                if not target.startswith(str(work / 'tmp') + '/msconnector-request.'):
                    continue
                info = path.stat()
                fdinfo = Path(f'/proc/{proxy.pid}/fdinfo/{path.name}').read_text()
                flags = int(next(line.split()[1] for line in fdinfo.splitlines() if line.startswith('flags:')), 8)
                values.append({'bytes': info.st_size, 'mode': stat.S_IMODE(info.st_mode),
                               'links': info.st_nlink, 'cloexec': bool(flags & os.O_CLOEXEC), 'deleted': target.endswith(' (deleted)')})
            except FileNotFoundError:
                pass
        return values

    def headers(path, length, *, chunked=False, expect=False, trailer=False):
        result = f'POST {path} HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n'
        result += 'Transfer-Encoding: chunked\r\n' if chunked else f'Content-Length: {length}\r\n'
        if expect:
            result += 'Expect: 100-continue\r\n'
        if trailer:
            result += 'Trailer: X-Test\r\n'
        return (result + '\r\n').encode()

    def receive(client):
        result = bytearray()
        while True:
            data = client.recv(65536)
            if not data:
                break
            result.extend(data)
        first = bytes(result).split(b'\r\n', 1)[0].split()
        return int(first[1]), bytes(result)

    def record(name, passed, **details):
        results.append({'name': name, 'passed': bool(passed), **details})
        print(json.dumps(results[-1]), flush=True)

    try:
        with (work / 'proxy.log').open('wb') as log:
            subprocess.run([str(binary), '-c', '-f', str(config)], env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
            proxy = subprocess.Popen([str(binary), '-db', '-f', str(config)], env=env, stdout=log, stderr=subprocess.STDOUT)
            def ready():
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        return True
                except OSError:
                    return False
            wait_for(ready, 'proxy readiness')
            for size in (32768, 98304, 524288, 2097152):
                for chunked in (False, True):
                    path = f'/capacity-{size}-{int(chunked)}'
                    payload = b'payload=' + b'C' * (size - 8)
                    with socket.create_connection(('127.0.0.1', port), timeout=10) as client:
                        client.sendall(headers(path, size, chunked=chunked))
                        if chunked:
                            for pos in range(0, size, 8192):
                                chunk = payload[pos:pos + 8192]
                                client.sendall(f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n')
                            client.sendall(b'0\r\n\r\n')
                        else:
                            client.sendall(payload)
                        status, _ = receive(client)
                    observed = dict(received.get(path, {}))
                    record(path, status == 200 and observed.get('bytes') == size
                           and observed.get('sha256') == hashlib.sha256(payload).hexdigest(),
                           status=status, backend=observed)
                    wait_for(lambda: not spool_files(), 'capacity spool cleanup')
            for deny in (False, True):
                body = b'payload=' + b'A' * (524288 - 8)
                if deny:
                    marker = b'MSC_REQUEST_DENY_MARKER'
                    body = body[:-len(marker)] + marker
                path = '/pregate-deny' if deny else '/pregate-allow'
                before = backend.accepted
                with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                    client.sendall(headers(path, len(body)) + body[:131072])
                    wait_for(lambda: any(v['bytes'] >= 65536 for v in spool_files()), 'retained prefix')
                    files = spool_files()
                    private = all(v['mode'] == 0o600 and v['links'] == 0 and v['cloexec'] and v['deleted'] for v in files)
                    before_eom = backend.accepted == before and path not in received
                    client.sendall(body[131072:])
                    status, _ = receive(client)
                wait_for(lambda: not spool_files(), 'pre-gate spool cleanup')
                observed = dict(received.get(path, {}))
                intact = observed.get('bytes') == len(body) and observed.get('sha256') == hashlib.sha256(body).hexdigest()
                no_denied_connection = True
                if deny:
                    no_denied_connection = backend_fence(backend, before)
                record(path, before_eom and private and status == (403 if deny else 200)
                       and (not observed and no_denied_connection if deny else intact),
                       before_eom_no_backend=before_eom, no_denied_backend_connection=no_denied_connection,
                       private_files=files, status=status, backend=observed)
                wait_for(lambda: not spool_files(), 'spool cleanup')

            body = b'payload=' + b'B' * (98304 - 8)
            for index, name in enumerate(('trailer',) + ('halfclose',) * 20 + ('expect100',)):
                path = f'/{name}-{index}'
                with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                    client.sendall(headers(path, len(body), chunked=name == 'trailer', expect=name == 'expect100', trailer=name == 'trailer'))
                    interim = True
                    if name == 'expect100':
                        interim = interim_continue(client)
                    if name == 'trailer':
                        client.sendall(f'{len(body):x}\r\n'.encode() + body + b'\r\n0\r\nX-Test: preserved\r\n\r\n')
                    else:
                        client.sendall(body)
                    if name == 'halfclose':
                        client.shutdown(socket.SHUT_WR)
                    status, _ = receive(client)
                observed = dict(received.get(path, {}))
                intact = observed.get('bytes') == len(body) and observed.get('sha256') == hashlib.sha256(body).hexdigest()
                trailer_ok = name != 'trailer' or observed.get('trailers', {}).get('x-test') == 'preserved'
                record(name, status == 200 and interim and intact and trailer_ok, status=status, interim100=interim, backend=observed)
                wait_for(lambda: not spool_files(), 'spool cleanup')

            path = '/h2-large'
            payload = work / 'h2-payload.txt'
            payload.write_bytes(body)
            result = subprocess.run([str(args.curl), '--silent', '--show-error', '--http2-prior-knowledge', '--max-time', '10',
                                     '-H', 'Content-Type: application/x-www-form-urlencoded', '--data-binary', '@' + str(payload),
                                     '-w', '\n%{http_code}\n%{http_version}', f'http://127.0.0.1:{h2port}{path}'],
                                    env=env, capture_output=True, text=True)
            values = result.stdout.rsplit('\n', 2)
            observed = dict(received.get(path, {}))
            record('h2-large', result.returncode == 0 and values[-2:] == ['200', '2'] and observed.get('bytes') == len(body)
                   and observed.get('sha256') == hashlib.sha256(body).hexdigest(), exit_code=result.returncode, tail=values[-2:], backend=observed)

            for disconnect in (True, False):
                path = '/disconnect' if disconnect else '/timeout'
                before = backend.accepted
                client = socket.create_connection(('127.0.0.1', port), timeout=6)
                client.sendall(headers(path, 524288) + body)
                wait_for(lambda: bool(spool_files()), 'partial request spool')
                if disconnect:
                    client.close()
                    status = None
                else:
                    try:
                        status, _ = receive(client)
                    except OSError:
                        status = None
                    client.close()
                wait_for(lambda: not spool_files(), 'terminal spool cleanup', seconds=6)
                record(path, backend.accepted == before and path not in received and (status is None if disconnect else status == 408),
                       status=status, no_backend=backend.accepted == before, files_left=list((work / 'tmp').iterdir()))

            rule_events = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
            denied = [e for e in rule_events if e.get('rule_id') == '1998801'
                      and e.get('phase') == 'request_body']
            record('correlated-phase2-engine-decision', len(denied) == 1 and phase2_event_valid(denied[0]),
                   events=len(denied))
            path = '/followup'
            small = b'payload=healthy'
            with socket.create_connection(('127.0.0.1', port), timeout=5) as client:
                client.sendall(headers(path, len(small)) + small)
                status, _ = receive(client)
            record('followup', status == 200 and received.get(path, {}).get('bytes') == len(small), status=status)
    finally:
        if proxy is not None and proxy.poll() is None:
            proxy.terminate()
            try:
                proxy.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait(timeout=3)
        backend.shutdown()
        backend.server_close()
        thread.join(timeout=10)
        (work / 'result.json').write_text(json.dumps({'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                                                    'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                                    'connector_revision': os.environ.get('CONNECTOR_REVISION'),
                                                    'framework_revision': os.environ.get('FRAMEWORK_REVISION'),
                                                    'curl_sha256': hashlib.sha256(args.curl.read_bytes()).hexdigest(),
                                                    'results': results, 'cleanup_complete': proxy is None or proxy.poll() is not None}, indent=2) + '\n')
    return 0 if len(results) == 37 and all(r['passed'] for r in results) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--host-binary', type=Path, required=True)
    parser.add_argument('--curl', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    for name in ('host_binary', 'curl'):
        path = getattr(args, name).resolve(strict=True)
        if not path.is_file():
            parser.error(name + ' must be a file')
        setattr(args, name, path)
    quoted(args.output)
    if any(c.isspace() for c in str(args.output)):
        parser.error('HAProxy test paths must not contain whitespace')
    try:
        args.output = prepare_output(args.output)
    except ValueError as error:
        parser.error(str(error))
    return run(args)


if __name__ == '__main__':
    raise SystemExit(main())
