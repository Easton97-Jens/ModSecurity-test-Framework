"""Run small held P4 policy on a supplied Apache, NGINX or native HTX host.

This opt-in route uses fresh task-owned loopback hosts, real rule events and
the physical HTTP/2 neighbour witness. It neither builds nor installs hosts.
It does not replace HTTP/3, native-error, stability or throughput acceptance.
Exit 77 means a prerequisite is unavailable, never PASS.
"""
from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

from modsecurity_test_framework.runners import native_held_wire as wire

RULE_ID = "1998812"


def quoted(path):
    text = str(path)
    if any(c in text for c in '\"\r\n;{}'):
        raise ValueError("unsafe host configuration path")
    return '"' + text + '"'


def prepare_output(path):
    root = Path(os.environ["VERIFIED_RUN_ROOT"]).resolve(strict=True)
    output = path.absolute()
    if output == root or root not in output.parents or output.exists():
        raise ValueError("output must be a new directory below VERIFIED_RUN_ROOT")
    if output.parent.resolve(strict=True) != output.parent:
        raise ValueError("output ancestors must not contain symlinks")
    output.mkdir(mode=0o755)
    return output


def event_problems(events, mode, h1_id=None):
    """The fresh isolated log must contain exactly the exercised rule actions."""
    selected = [e for e in events if e.get("phase") == "response_body"
                and e.get("rule_id") == RULE_ID]
    problems = []
    if len(selected) != (1 if mode == "off" else 2):
        problems.append("missing or duplicate held rule event")
    identities = [e.get("transaction_id") for e in selected]
    if (any(not isinstance(identity, str) or not identity for identity in identities)
            or len(set(identities)) != len(identities)):
        problems.append("rule actions need distinct nonempty transaction identities")
    if h1_id is not None and identities.count(h1_id) != 1:
        problems.append("H1 rule action does not match the pre-H2 transaction")
    for event in selected:
        if (event.get("eos_seen") is not True or event.get("response_committed") is not False
                or event.get("late_intervention") is not False or event.get("body_started") is not False):
            problems.append("event is not a complete healthy held response")
        if mode != "off":
            expected = ("log_only", 200, False) if mode == "safe" else ("abort_connection", 0, True)
            actual = tuple(event.get(k) for k in ("actual_action", "visible_http_status", "connection_aborted"))
            if actual != expected:
                problems.append("held rule event contradicts client action")
    return problems


def live_socket(client):
    sock = client.sock
    if sock is None or sock.fileno() < 0:
        raise AssertionError("Safe requires a live physical socket")
    return sock


def h1_rule_identity(events):
    deadline = time.monotonic() + 2
    while True:
        try:
            rows = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
            selected = [e for e in rows if e.get("phase") == "response_body" and e.get("rule_id") == RULE_ID]
            if len(selected) == 1 and isinstance(selected[0].get("transaction_id"), str) and selected[0]["transaction_id"]:
                return selected[0]["transaction_id"]
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("H1 transaction event missing before H2 witness")
        time.sleep(.01)


def configuration(args, cell, private, worker, rules, events, port, backend):
    q = quoted
    if args.connector == "haproxy":
        # HAProxy's file and rule path tokens do not support arbitrary spaces.
        for path in (rules, events):
            if any(c.isspace() for c in str(path)):
                raise ValueError("HAProxy test paths must not contain whitespace")
            q(path)
        text = f"""global
    tune.bufsize 65536
defaults
    mode http
    timeout connect 3s
    timeout client 8s
    timeout server 12s
frontend local
    bind 127.0.0.1:{port}
    option http-buffer-request
    filter modsecurity-htx rules-file {rules} phase4-mode {args.mode} request-body-mode buffered events-file {events}
    default_backend app
backend app
    server local 127.0.0.1:{backend}
"""
        config = private / "haproxy.cfg"
        config.write_text(text)
        return [str(args.host_binary), "-c", "-f", str(config)], [str(args.host_binary), "-db", "-f", str(config)]
    if args.connector == "apache":
        loads = "\n".join(f"LoadModule {name}_module {q(args.modules_dir / ('mod_' + name + '.so'))}"
                          for name in ("mpm_event", "authz_core", "authz_host", "unixd", "proxy", "proxy_http", "http2"))
        text = f"""ServerRoot {q(cell)}
PidFile {q(private / 'run/httpd.pid')}
DefaultRuntimeDir {q(private / 'run')}
Listen 127.0.0.1:{port}
ServerName 127.0.0.1
ErrorLog {q(private / 'error.log')}
LogLevel warn
{loads}
LoadModule security3_module {q(args.module)}
User {args.worker_user}
Group {args.worker_group}
StartServers 1
ServerLimit 1
ThreadsPerChild 8
MaxRequestWorkers 8
MinSpareThreads 2
MaxSpareThreads 8
KeepAlive On
KeepAliveTimeout 10
MaxKeepAliveRequests 100
Protocols h2c http/1.1
H2Direct On
DocumentRoot {q(worker / 'htdocs')}
ProxyRequests Off
ProxyPass / http://127.0.0.1:{backend}/
<Location "/">
    Require all granted
    modsecurity on
    modsecurity_rules_file {q(rules)}
    modsecurity_phase4_mode {args.mode}
    modsecurity_phase4_log "worker/events.jsonl"
</Location>
"""
        config = private / "httpd.conf"
        config.write_text(text)
        command = [str(args.host_binary), "-d", str(private), "-f", str(config)]
        return command + ["-t"], command + ["-DFOREGROUND"]
    temps = "\n".join(f"    {name}_temp_path {q(worker / (name + '-temp'))};"
                      for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    text = f"""load_module {q(args.module)};
user {args.worker_user} {args.worker_group};
worker_processes 1;
daemon off;
master_process on;
pid {q(private / 'nginx.pid')};
error_log {q(private / 'error.log')} warn;
working_directory {q(cell)};
events {{ worker_connections 64; }}
http {{
    access_log off;
    default_type text/plain;
{temps}
    keepalive_timeout 10s;
    server {{
        listen 127.0.0.1:{port};
        http2 on;
        root {q(worker / 'htdocs')};
        location / {{
            proxy_pass http://127.0.0.1:{backend};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            modsecurity on;
            modsecurity_rules_file {q(rules)};
            modsecurity_phase4_mode {args.mode};
            modsecurity_phase4_log {q(events)};
        }}
    }}
}}
"""
    config = private / "nginx.conf"
    config.write_text(text)
    command = [str(args.host_binary), "-p", str(cell) + "/", "-e", str(private / "error.log"), "-c", str(config)]
    return command + ["-t"], command


def run_mode(args, backend, hold_seen, release_hold):
    cell = args.output / args.mode
    cell.mkdir(mode=0o755)
    private, worker = cell / "private", cell / "worker"
    private.mkdir(mode=0o700)
    worker.mkdir(mode=0o700)
    (private / "run").mkdir(mode=0o700)
    for name in ("tmp", "htdocs", "client_body-temp", "proxy-temp", "fastcgi-temp", "uwsgi-temp", "scgi-temp"):
        (worker / name).mkdir(mode=0o700)
    if args.connector != "haproxy":
        import grp
        import pwd
        uid, gid = pwd.getpwnam(args.worker_user).pw_uid, grp.getgrnam(args.worker_group).gr_gid
        if uid == 0 or gid == 0:
            raise ValueError("worker must have a non-root identity")
        for path in (worker, *worker.iterdir()):
            os.chown(path, uid, gid)
    events = worker / "events.jsonl" if args.connector == "apache" else private / "events.jsonl"
    rules = private / "rules.conf"
    rules.write_text(f"""SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction Reject
SecAuditEngine Off
SecTmpDir {quoted(worker / 'tmp')}
SecRule RESPONSE_BODY "@contains {wire.MARKER.decode()}" "id:{RULE_ID},phase:4,deny,status:403,log"
""")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    env = os.environ.copy()
    env.update(TMPDIR=str(worker / "tmp"), RUNNER_TEMP=str(private))
    preflight = [sys.executable, "-P", "-B", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                 "--execution-context-only", "--connector", args.connector, "--profile", "native-held-h1-h2",
                 "--runtime-root", str(args.output), "--output-dir", str(private / "preflight"), "--port", str(port)]
    if args.connector != "haproxy":
        preflight += ["--worker-user", args.worker_user, "--worker-group", args.worker_group,
                      "--require-root-master", "--require-chown", "--worker-read", str(worker / "htdocs"),
                      "--worker-write", str(worker / "tmp"), "--worker-deny", str(private)]
    with (private / "preflight.log").open("wb") as log:
        status = subprocess.run(preflight, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    if status:
        return [{"case": args.mode + "-preflight", "status": "BLOCKED", "exit_code": status}], 77
    check, command = configuration(args, cell, private, worker, rules, events, port, backend.server_port)
    results = []
    with (private / "config.log").open("wb") as log:
        subprocess.run(check, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    with (private / "host.log").open("wb") as log:
        proxy = subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT,
                                 cwd=cell, start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while True:
                if proxy.poll() is not None:
                    raise RuntimeError("host exited before readiness")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("host readiness")
                    release_hold.wait(.02)
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                client.request("GET", "/allow")
                reply = client.getresponse()
                if reply.status != 200 or reply.read() != wire.ORDINARY:
                    raise AssertionError("ordinary response changed")
                original_socket = live_socket(client) if args.mode == "safe" else client.sock
                client.request("GET", "/deny")
                if args.mode == "strict":
                    try:
                        reply = client.getresponse()
                    except (http.client.RemoteDisconnected, ConnectionResetError):
                        results.append({"case": "h1-strict", "physical_closed": True, "pass": True})
                    else:
                        raise AssertionError(f"Strict received HTTP status {reply.status}")
                else:
                    reply = client.getresponse()
                    body = reply.read()
                    if reply.status != (200 if args.mode == "safe" else 403):
                        raise AssertionError("unexpected held response status")
                    if (body != wire.MARKER if args.mode == "safe" else wire.MARKER in body):
                        raise AssertionError("unexpected held response body")
                    if args.mode == "safe":
                        if live_socket(client) is not original_socket:
                            raise AssertionError("Safe replaced physical connection")
                        client.request("GET", "/allow-follow-up")
                        reply = client.getresponse()
                        if reply.status != 200 or reply.read() != wire.ORDINARY or live_socket(client) is not original_socket:
                            raise AssertionError("Safe follow-up failed")
                    results.append({"case": "h1-" + args.mode, "original_forwarded": body == wire.MARKER, "pass": True})
            finally:
                client.close()
            h1_id = h1_rule_identity(events)
            if args.mode != "off":
                results.append(wire.check(port, args.mode, hold_seen, release_hold))
        finally:
            release_hold.set()
            if proxy.poll() is None:
                proxy.terminate()
            try:
                proxy.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(proxy.pid, signal.SIGKILL)
                proxy.wait(timeout=3)
            # Reap any task-owned workers left after a master exit.
            try:
                os.killpg(proxy.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if proxy.returncode not in (0, -signal.SIGTERM):
            raise AssertionError(f"host exited unexpectedly: {proxy.returncode}")
    values = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
    problems = event_problems(values, args.mode, h1_id)
    if problems:
        raise AssertionError("; ".join(problems))
    results.append({"case": "held-rule-events-" + args.mode, "pass": True})
    return results, 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--connector", choices=("apache", "nginx", "haproxy"), required=True)
    parser.add_argument("--host-binary", type=Path, required=True)
    parser.add_argument("--module", type=Path)
    parser.add_argument("--modules-dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--worker-user", default="nobody")
    parser.add_argument("--worker-group", default="nogroup")
    args = parser.parse_args(argv)
    for name in ("host_binary", "module", "modules_dir"):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.resolve(strict=True))
    if not args.host_binary.is_file():
        parser.error("--host-binary must be a file")
    if args.connector != "haproxy" and (args.module is None or os.geteuid() != 0):
        print("BLOCKED: Apache/NGINX require a supplied module and root master with non-root workers")
        return 77
    if args.connector == "apache" and args.modules_dir is None:
        parser.error("Apache requires --modules-dir")
    for name in (args.worker_user, args.worker_group):
        if not name or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in name):
            parser.error("invalid worker identity")
    try:
        args.output = prepare_output(args.output)
    except ValueError as error:
        parser.error(str(error))
    hold_seen, release_hold = threading.Event(), threading.Event()

    class Backend(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path.startswith("/hold"):
                hold_seen.set()
                if not release_hold.wait(10):
                    self.close_connection = True
                    return
            body = wire.MARKER if self.path.startswith("/deny") else wire.ORDINARY
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    backend.daemon_threads = True
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    results, status = [], 0
    receipt = {"connector": args.connector, "scope": "small-held-H1-H2; not release qualification",
               "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "wire_sha256": hashlib.sha256(Path(wire.__file__).read_bytes()).hexdigest(),
               "host_sha256": hashlib.sha256(args.host_binary.read_bytes()).hexdigest(),
               "module_sha256": hashlib.sha256(args.module.read_bytes()).hexdigest() if args.module else None,
               "connector_revision": os.environ.get("CONNECTOR_REVISION"),
               "framework_revision": os.environ.get("FRAMEWORK_REVISION"), "results": results}
    try:
        for args.mode in ("safe", "strict", "off"):
            release_hold.clear()
            values, status = run_mode(args, backend, hold_seen, release_hold)
            results.extend(values)
            if status:
                break
    except Exception as error:
        results.append({"case": getattr(args, "mode", "setup"), "pass": False,
                        "error": type(error).__name__, "detail": str(error)})
        status = 1
    finally:
        release_hold.set()
        backend.shutdown()
        backend.server_close()
        thread.join(timeout=10)
        receipt["exit_code"] = status
        (args.output / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"connector": args.connector, "exit_code": status, "controls": len(results)}))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
