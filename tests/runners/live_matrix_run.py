"""Run the P1-P4 lifecycle matrix against one connector host.

The runner starts a loopback backend and the host with the connector, sends
every matrix request over each selected protocol, and checks the status, the
delivered bytes, the rule log, and where the log was written. It records only
statuses, byte counts, and rule IDs; no body content leaves the run.

Exit status: 0 all cases pass, 1 a case fails, 2 usage error, 77 host or
client prerequisite missing.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from modsecurity_test_framework.runners import live_matrix as matrix
from modsecurity_test_framework.runners import live_matrix_hosts as hosts

EXIT_PASS, EXIT_FAIL, EXIT_USAGE, EXIT_PREREQ = 0, 1, 2, 77
FRAMEWORK_ROOT = Path(__file__).resolve().parents[2]
CURL_FLAGS = {
    "h1": ["--http1.1"],
    "h2c": ["--http2-prior-knowledge"],
    "h2": ["--http2", "--insecure"],
    "h3": ["--http3-only", "--insecure"],
}
SCHEME = {"h1": "http", "h2c": "http", "h2": "https", "h3": "https"}
# Requests that show where the log goes; the full matrix runs with "both".
ROUTING_CASES = (
    matrix.Case(1, "deny", "safe", "h1"),
    matrix.Case(4, "deny", "safe", "h1", "small"),
    matrix.Case(4, "deny", "safe", "h1", "large"),
)


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        query = dict(parse_qsl(urlsplit(self.path).query))
        headers, body = matrix.backend_response(query)
        self.send_response(200)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _serve
    do_POST = _serve

    def log_message(self, *args) -> None:  # noqa: D401 - silence the default log
        return


class BackendServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        # A strict cut-off closes the upstream connection on purpose.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_certificate(directory: Path) -> tuple[Path, Path]:
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def curl_has_http3(curl: str) -> bool:
    out = subprocess.run([curl, "--version"], capture_output=True, text=True).stdout
    return "HTTP3" in out


def send(curl: str, case: matrix.Case, port: int, request_id: str, timeout: int) -> dict:
    request = case.request()
    url = f"{SCHEME[case.protocol]}://127.0.0.1:{port}{request['path']}"
    command = [curl, "--silent", "--show-error", "--output", os.devnull, "--max-time", str(timeout)]
    command += CURL_FLAGS[case.protocol]
    command += ["--header", f"X-Matrix-Id: {request_id}", "--write-out", "%{json}"]
    if request["method"] == "POST":
        command += [
            "--header", "Content-Type: application/x-www-form-urlencoded",
            "--data-binary", str(request["body"]),
        ]
    command.append(url)
    done = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 5)
    try:
        info = json.loads(done.stdout or "{}")
    except json.JSONDecodeError:
        info = {}
    return {
        "status": info.get("http_code"),
        "http_version": info.get("http_version"),
        "bytes": info.get("size_download"),
        "location": info.get("redirect_url") or None,
        "exit_code": done.returncode,
    }


def jsonl_rules(path: Path) -> dict[str, set[int]]:
    found: dict[str, set[int]] = {}
    if not path.exists():
        return found
    for line in path.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = str(event.get("rule_id") or "")
        if rule.isdigit():
            found.setdefault(str(event.get("transaction_id")), set()).add(int(rule))
    return found


def error_log_rules(path: Path) -> dict[str, set[int]]:
    found: dict[str, set[int]] = {}
    if not path.exists():
        return found
    for line in path.read_text(errors="replace").splitlines():
        if "ModSecurity:" not in line or '[unique_id "' not in line:
            continue
        unique = line.split('[unique_id "', 1)[1].split('"', 1)[0]
        for part in line.split('[id "')[1:]:
            rule = part.split('"', 1)[0]
            if rule.isdigit():
                found.setdefault(unique, set()).add(int(rule))
    return found


def routing_problems(log_target: str, rule_id: int | None, own: set[int], general: set[int]) -> list[str]:
    if rule_id is None:
        return []
    want_own = log_target in ("own", "both")
    want_general = log_target in ("general", "both")
    problems = []
    if want_own and rule_id not in own:
        problems.append(f"rule {rule_id} missing from own Phase 4 log")
    if not want_own and own:
        problems.append(f"own Phase 4 log written although target is {log_target}")
    if want_general and rule_id not in general:
        problems.append(f"rule {rule_id} missing from general log")
    if not want_general and general:
        problems.append(f"general log written although target is {log_target}")
    return problems


class Host:
    def __init__(self, connector: str, binary: Path, module: Path, setup: hosts.HostSetup):
        self.connector, self.binary, self.module, self.setup = connector, binary, module, setup
        self.process: subprocess.Popen | None = None

    def start(self) -> str | None:
        work = self.setup.work
        for sub in ("logs", "tmp"):
            (work / sub).mkdir(parents=True, exist_ok=True)
        self.setup.phase4_log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        kind = hosts.HOSTS[self.connector]
        files = kind.render(self.setup, self.module)
        for name, text in files.items():
            (work / name).write_text(text)
        if self.setup.run_user:
            user = self.setup.run_user.split()[0]
            # The Phase 4 log directory stays with the master's user: the
            # connector refuses a log directory that another user owns.
            shutil.chown(work / "tmp", user=user)
            if kind.worker_opens_log:
                shutil.chown(self.setup.phase4_log.parent, user=user)
        base = kind.command(self.binary, self.setup, work / kind.config)
        check = subprocess.run(base + list(kind.check), capture_output=True, text=True)
        if check.returncode != 0:
            return (check.stderr or check.stdout).strip()[-800:]
        self.process = subprocess.Popen(
            base,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        tcp = [p for name, p in self.setup.ports.items() if name != "h3"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return f"host exited with {self.process.returncode}"
            if all(_listening(port) for port in tcp):
                time.sleep(0.2)
                return None
            time.sleep(0.1)
        return "host did not listen in time"

    def stop(self) -> None:
        process = self.process
        if process is None:
            return
        try:
            try:
                os.killpg(process.pid, hosts.HOSTS[self.connector].stop_signal)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        finally:
            # The master may have exited while workers still own listeners.
            # Its new session makes the entire host group ours to clean up.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            self.process = None


def _listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def run_block(args, label: str, mode: str, log_target: str, cases: list[matrix.Case],
              backend_port: int, tls: tuple[Path, Path] | None, results: list[dict]) -> str | None:
    work = args.output / "hosts" / label
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    protocols = sorted({case.protocol for case in cases}, key=matrix.PROTOCOLS.index)
    ports = {
        protocol: free_port(socket.SOCK_DGRAM if protocol == "h3" else socket.SOCK_STREAM)
        for protocol in protocols
    }
    rules = work / "rules.conf"
    rules.write_text(matrix.RULES)
    setup = hosts.HostSetup(
        work=work, mode=mode, log_target=log_target, backend_port=backend_port, ports=ports,
        rules_file=rules, phase4_log=work / "phase4-log" / "phase4.jsonl",
        tls_cert=tls[0] if tls else None, tls_key=tls[1] if tls else None,
        run_user="nobody nogroup" if os.geteuid() == 0 else None,
        extra={"modules_dir": str(args.modules_dir)} if args.modules_dir else {},
    )
    host = Host(args.connector, args.host_binary, args.module, setup)
    sent = []
    try:
        failure = host.start()
        if failure:
            return failure
        for number, case in enumerate(cases):
            request_id = f"{label}-{number}-{case.case_id}"
            curl = args.h3_curl if case.protocol == "h3" else args.curl
            sent.append((case, request_id, send(curl, case, ports[case.protocol], request_id, args.timeout)))
    finally:
        host.stop()
    own = jsonl_rules(setup.phase4_log)
    general = error_log_rules(setup.error_log)
    for case, request_id, observed in sent:
        own_ids, general_ids = own.get(request_id, set()), general.get(request_id, set())
        problems = matrix.evaluate(case, observed, own_ids | general_ids if log_target != "none" else {
            case.expected()["rule_id"]})
        problems += routing_problems(log_target, case.expected()["rule_id"], own_ids, general_ids)
        results.append({
            "case_id": case.case_id, "connector": args.connector, "mode": mode,
            "protocol": case.protocol, "log_target": log_target, "request_id": request_id,
            "expected": case.expected(), "observed": observed,
            "own_log_rules": sorted(own_ids), "general_log_rules": sorted(general_ids),
            "result": "FAIL" if problems else "PASS", "problems": problems,
        })
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--connector", choices=sorted(hosts.HOSTS), required=True)
    parser.add_argument("--host-binary", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--modes", default=",".join(matrix.MODES))
    parser.add_argument("--protocols", default=None,
                        help="default: every protocol the host supports natively")
    parser.add_argument("--log-targets", default=",".join(hosts.LOG_TARGETS))
    parser.add_argument("--curl", default="curl")
    parser.add_argument("--h3-curl", default=None)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--modules-dir", type=Path, default=None,
                        help="Apache: directory with the host modules")
    args = parser.parse_args(argv)

    modes = [m for m in args.modes.split(",") if m]
    supported = hosts.HOSTS[args.connector].protocols
    protocol_selection = args.protocols if args.protocols is not None else ",".join(supported)
    protocols = [p for p in protocol_selection.split(",") if p]
    targets = [t for t in args.log_targets.split(",") if t]
    if not modes or not protocols or not targets:
        parser.error("mode, protocol, and log target selections must not be empty")
    if not set(modes) <= set(matrix.MODES) or not set(protocols) <= set(matrix.PROTOCOLS) \
            or not set(targets) <= set(hosts.LOG_TARGETS):
        parser.error("unknown mode, protocol, or log target")
    unsupported = [p for p in protocols if p not in supported]
    if unsupported:
        print(f"live-matrix: {args.connector} has no native {', '.join(unsupported)}",
              file=sys.stderr)
        return EXIT_PREREQ
    args.output = args.output.resolve()
    if args.output == FRAMEWORK_ROOT or FRAMEWORK_ROOT in args.output.parents:
        parser.error("--output must lie outside the Framework checkout")
    args.host_binary = args.host_binary.resolve()
    args.module = args.module.resolve()
    if args.modules_dir is not None:
        args.modules_dir = args.modules_dir.resolve()
    for path in (args.host_binary, args.module):
        if not path.is_file():
            print(f"live-matrix: prerequisite missing: {path}", file=sys.stderr)
            return EXIT_PREREQ
    args.h3_curl = args.h3_curl or args.curl
    if "h3" in protocols and not curl_has_http3(args.h3_curl):
        print(f"live-matrix: {args.h3_curl} has no HTTP/3; pass --h3-curl", file=sys.stderr)
        return EXIT_PREREQ
    args.output.mkdir(parents=True, exist_ok=True)

    backend = BackendServer(("127.0.0.1", 0), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    results: list[dict] = []
    blocked: list[dict] = []
    try:
        tls = make_certificate(args.output) if {"h2", "h3"} & set(protocols) else None
        for mode in modes:
            label = f"{mode}-both"
            failure = run_block(args, label, mode, "both", list(matrix.cases([mode], protocols)),
                                backend.server_address[1], tls, results)
            if failure:
                blocked.append({"block": label, "reason": failure})
        for target in targets:
            if target == "both":
                continue
            label = f"safe-{target}"
            failure = run_block(args, label, "safe", target, list(ROUTING_CASES),
                                backend.server_address[1], tls, results)
            if failure:
                blocked.append({"block": label, "reason": failure})
    finally:
        backend.shutdown()
        backend.server_close()

    with (args.output / "results.jsonl").open("w") as handle:
        for record in results:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    failed = [r for r in results if r["result"] == "FAIL"]
    summary = {
        "connector": args.connector, "modes": modes, "protocols": protocols, "log_targets": targets,
        "cases": len(results), "passed": len(results) - len(failed), "failed": len(failed),
        "blocked": blocked,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    for record in failed:
        print(f"FAIL {record['request_id']}: {'; '.join(record['problems'])}")
    for item in blocked:
        print(f"BLOCKED {item['block']}: {item['reason']}")
    print(f"live-matrix {args.connector}: {summary['passed']} of {summary['cases']} passed, "
          f"{len(blocked)} host start(s) blocked")
    if not results:
        print("live-matrix: no requests were executed", file=sys.stderr)
    if not results or failed or blocked:
        return EXIT_FAIL
    return EXIT_PASS


if __name__ == "__main__":
    sys.exit(main())
