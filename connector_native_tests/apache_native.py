"""Exercise the selected Rust Apache module in an isolated Prefork H1 host.

This on-demand lane never changes the default inventory or escalates itself.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict, deque
import grp
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file,
    _request as _native_request, _validate_events, _workers,
)
from modsecurity_connector_ci.lib import active_test_inventory as active

PROFILE = "apache-rust-native-prefork-h1"


def profile(mpm):
    if mpm not in {"prefork", "worker", "event"}:
        raise NativeLaneError("unsupported Apache MPM selection")
    return f"apache-rust-native-{mpm}-h1"


def mpm_configuration(mpm):
    profile(mpm)
    common = "StartServers 2\nServerLimit 2\nMaxConnectionsPerChild 0\n"
    if mpm == "prefork":
        return common + "MinSpareServers 2\nMaxSpareServers 2\nMaxRequestWorkers 2\n"
    return common + "MinSpareThreads 3\nMaxSpareThreads 5\nThreadsPerChild 2\nMaxRequestWorkers 4\n"


def mpm_variant(configuration, selected, target):
    profile(selected)
    profile(target)
    return configuration.replace("mpm_" + selected, "mpm_" + target).replace(
        mpm_configuration(selected), mpm_configuration(target))


def _request(port, path="/allow", *, connection=None, **options):
    """Retain the actual client socket join without changing any HTTP input."""
    client = connection or http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        if client.sock is None:
            client.connect()
        origin = client.sock.getsockname()[1]
        result = _native_request(port, path, connection=client, **options)
        result["request"] = {"client_port": origin, "method": options.get("method", "GET"), "path": path}
        return result
    finally:
        if connection is None:
            client.close()


_WORKER_FAILURE_MESSAGES = {
    "worker_process_group_mismatch": "native host child escaped its owned process group",
    "worker_thread_credentials_mismatch": "Apache child thread credentials differ from its verified worker",
    "worker_process_count_mismatch": "actual Apache workers differ from preflight",
    "worker_process_credentials_mismatch": "actual Apache workers differ from preflight",
    "worker_reload_drain_timeout": "Apache graceful reload did not drain its workers",
    "worker_reload_credentials_mismatch": "reloaded Apache workers differ from preflight",
}


def _kernel_number(value):
    return value if type(value) is int and 0 <= value < 2**32 else None


def _kernel_numbers(values, limit):
    if not isinstance(values, (list, tuple)):
        return []
    return [value for value in values[:limit] if _kernel_number(value) is not None]


def _worker_error(code, master, *, workers=None, failed_thread=None, previous_worker_pids=None):
    # These are already-read numeric observations, never a later reconstruction.
    detail = {"code": code, "master_pid": _kernel_number(master),
              "snapshot_available": workers is not None}
    if workers is not None:
        detail["worker_count"] = len(workers)
        detail["workers"] = [{"pid": _kernel_number(worker.get("pid")),
            "Uid": _kernel_numbers(worker.get("Uid"), 4),
            "Gid": _kernel_numbers(worker.get("Gid"), 4),
            "thread_ids": _kernel_numbers(worker.get("thread_ids"), 64),
            "verified_pgid": _kernel_number(master)} for worker in workers[:8]]
    if failed_thread is not None:
        detail["failed_thread"] = {
            "worker_pid": _kernel_number(failed_thread.get("worker_pid")),
            "tid": _kernel_number(failed_thread.get("tid")),
            "Uid": _kernel_numbers(failed_thread.get("Uid"), 4),
            "Gid": _kernel_numbers(failed_thread.get("Gid"), 4)}
    if previous_worker_pids is not None:
        detail["previous_worker_pids"] = _kernel_numbers(previous_worker_pids, 8)
    error = NativeLaneError(_WORKER_FAILURE_MESSAGES[code])
    error._apache_worker_failure = detail
    return error


def _record_failure(lane, error):
    lane.receipt.update(status="FAIL", reason=type(error).__name__)
    detail = getattr(error, "_apache_worker_failure", None)
    if isinstance(detail, dict) and detail.get("code") in _WORKER_FAILURE_MESSAGES:
        lane.receipt["worker_observation_failure"] = detail


def observe_workers(master):
    try:
        workers = _workers(master)
    except NativeLaneError as error:
        if error.args != (_WORKER_FAILURE_MESSAGES["worker_process_group_mismatch"],):
            raise
        # The unchanged base guard does not expose its rejected child snapshot.
        raise _worker_error("worker_process_group_mismatch", master) from error
    for worker in workers:
        tasks = []
        for task in sorted(Path(f"/proc/{worker['pid']}/task").iterdir(), key=lambda p: int(p.name)):
            fields = {}
            for line in (task / "status").read_text().splitlines():
                if line.startswith(("Uid:", "Gid:")):
                    fields[line.split(":")[0]] = [int(value) for value in line.split()[1:]]
            if any(fields.get(key) != worker[key] for key in ("Uid", "Gid")):
                raise _worker_error("worker_thread_credentials_mismatch", master,
                    workers=workers, failed_thread={"worker_pid": worker["pid"],
                        "tid": int(task.name), "Uid": fields.get("Uid"), "Gid": fields.get("Gid")})
            tasks.append(int(task.name))
        worker["thread_ids"] = tasks
    return workers


def verified_workers(master, uid, gid):
    observed = observe_workers(master)
    if len(observed) != 2 or any(row.get("Uid") != [uid] * 4 or row.get("Gid") != [gid] * 4 for row in observed):
        code = "worker_process_count_mismatch" if len(observed) != 2 else "worker_process_credentials_mismatch"
        raise _worker_error(code, master, workers=observed)
    return observed


def validate_access(path, groups, workers, checks, mpm):
    """Join actual client sockets to Apache request TID and native TX owner."""
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() \
            or stat.S_IMODE(metadata.st_mode) & 0o077 or metadata.st_size > 1024 * 1024:
        raise NativeLaneError("Apache access observations are not bounded private output")
    worker_threads = {row["pid"]: set(row["thread_ids"]) for row in workers}
    by_origin, joined, owners, executed = defaultdict(deque), {}, {}, set()
    lines = path.read_text().splitlines()
    if len(lines) != len(checks):
        raise NativeLaneError("Apache access observations differ from actual client request count")
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 9:
            raise NativeLaneError("Apache access observation has an invalid field count")
        pid, tid, owner, identity, port, method, uri, status, size = fields
        try:
            pid, port, status, size = map(int, (pid, port, status, size))
            tid = int(tid) if identity != "-" else None
        except ValueError as error:
            raise NativeLaneError("Apache access observation has invalid numeric metadata") from error
        if pid not in worker_threads or not 1 <= port <= 65535 \
                or not 100 <= status <= 599 or not 0 <= size <= 64 * 1024:
            raise NativeLaneError("Apache request did not execute on an observed worker thread")
        row = {"worker_pid": pid, "frontend_tid": tid, "status": status, "body_length": size,
               "transaction_id": None, "owner_tid": None}
        if identity != "-":
            if tid not in worker_threads[pid] or (mpm == "prefork") != (tid == pid):
                raise NativeLaneError("Apache request thread differs from its selected MPM contract")
            try:
                owner = int(owner)
            except ValueError as error:
                raise NativeLaneError("Apache native owner thread is missing") from error
            if owner == tid or owner not in worker_threads[pid] or identity not in groups \
                    or not identity.startswith(f"httpd-{pid}-") or identity in joined:
                raise NativeLaneError("Apache native transaction escaped its observed thread owner")
            if pid in owners and owners[pid] != owner:
                raise NativeLaneError("Apache child has more than one native engine owner")
            origins = {(event.get("method"), event.get("uri")) for event in groups[identity]
                       if event.get("event") != "transaction_cleanup"}
            if origins != {(method, uri)}:
                raise NativeLaneError("Apache host and native original request differ")
            owners[pid] = owner
            row.update(transaction_id=identity, owner_tid=owner)
            joined[identity] = row
            executed.add((pid, tid))
        elif owner != "-":
            raise NativeLaneError("uninspected Apache request claims a native owner")
        by_origin[(port, method, uri)].append(row)
    if set(joined) != set(groups):
        raise NativeLaneError("Apache native transaction lacks one actual request observation")
    for check in checks:
        observed = check["observed"]
        origin = observed["request"]
        key = (origin["client_port"], origin["method"], origin["path"])
        if not by_origin[key]:
            raise NativeLaneError("actual Apache client socket is not present in the host output")
        row = by_origin[key].popleft()
        if row["status"] != observed["status"] or row["body_length"] != observed["body_length"]:
            raise NativeLaneError("Apache host status/bytes differ from the actual client")
        check.update({key: row[key] for key in ("transaction_id", "worker_pid", "frontend_tid", "owner_tid")})
    if any(by_origin.values()):
        raise NativeLaneError("Apache access output contains an unaccounted client request")
    return {"artifact": _artifact(path), "joined_transactions": len(joined),
            "executing_worker_threads": [{"pid": pid, "tid": tid} for pid, tid in sorted(executed)],
            "native_owners": [{"pid": pid, "tid": tid} for pid, tid in sorted(owners.items())]}

RULES = """SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRequestBodyLimit 131072
SecRule REQUEST_HEADERS:X-Rust-Phase "@streq 1" "id:992001,phase:1,deny,status:403"
SecRule ARGS:marker "@streq rust-phase-2" "id:992002,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:Content-Type "@streq application/x-rust-p3" "id:992003,phase:3,deny,status:403"
SecRule RESPONSE_BODY "@contains rust-phase-4" "id:992004,phase:4,deny,status:403"
SecRule REQUEST_HEADERS:X-Rust-Redirect "@streq yes" "id:992005,phase:1,redirect:https://redirect.invalid/keep%2Fbytes,status:307"
"""


def verify_empty_p4_precommit(groups):
    selected = [(identity, events) for identity, events in groups.items()
                if any(row.get("uri") == "/p4-empty" for row in events)]
    if len(selected) != 1:
        raise NativeLaneError("Apache empty P4 requires exactly one native transaction")
    identity, events = selected[0]
    decisions = [row for row in events if row.get("event") == "engine_decision"]
    actions = [row for row in events if row.get("event") == "phase4_intervention"]
    if len(decisions) != 1 or len(actions) != 1 or {
            (row.get("method"), row.get("uri")) for row in events
            if row.get("event") != "transaction_cleanup"} != {("HEAD", "/p4-empty")}:
        raise NativeLaneError("Apache empty P4 lacks its original HEAD decision and handled action")
    required = {"rule_id": "992006", "phase": "response_body", "http_status": 403,
                "requested_action": "deny", "body_bytes_seen": 0, "body_bytes_inspected": 0}
    for row in decisions + actions:
        if any(row.get(key) != value for key, value in required.items()) or \
                row.get("eos_seen") is not True or any(row.get(key) is not False
                for key in ("headers_sent", "body_started", "response_committed")):
            raise NativeLaneError("Apache empty P4 lacks actual zero-byte precommit EOS evidence")
    action = actions[0]
    if action.get("actual_action") != "deny" or action.get("visible_http_status") != 403 or \
            action.get("transport_result") != "http_status" or action.get("connection_aborted") is not False:
        raise NativeLaneError("Apache empty P4 did not complete its handled HTTP denial")
    return dict(required, transaction_id=identity, eos_seen=True, headers_sent=False,
                body_started=False, response_committed=False, actual_action="deny")


def quote(path):
    value = str(path)
    if not path.is_absolute() or any(c in value for c in '\\"$;{}\r\n\0'):
        raise NativeLaneError("Apache paths must be absolute literal paths")
    return '"' + value + '"'


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 65536:
            self.send_error(413)
            return
        payload = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        # Chunked framing makes withholding EOS externally observable even
        # after all body bytes passed Apache's progressive prefix chain.
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for chunk in (b"rust-p", b"hase-4\n"):
            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.flush()
            time.sleep(0.08)
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def log_message(self, _format, *_args):
        pass


class Lane(NativeLane):
    def __init__(self, args):
        self.mpm = getattr(args, "mpm", "prefork")
        self.empty_p4_precommit = getattr(args, "empty_p4_precommit", False)
        super().__init__(args, profile=profile(self.mpm), prefix="apache-native-", stop_signal=signal.SIGWINCH)
        self.receipt["mpm"] = {"selected": self.mpm, "configured_processes": 2,
                               "configured_request_threads_per_child": 1 if self.mpm == "prefork" else 2}
        self.backend = None
        self.backend_thread = None

    def reject_configuration(self, name, configuration, expected_hint, *, startup=False):
        binary = self.args.apache_prefix.resolve(strict=True) / "bin/httpd"
        command = [str(binary), "-f", str(configuration), "-DFOREGROUND" if startup else "-t"]
        try:
            self.stage(name, command, timeout=10)
        except NativeLaneError:
            self.bindings()
            stage = self.receipt["stages"][-1]
            if stage.get("name") != name or stage.get("exit_code") != 1:
                raise
            stage["expected_exit_code"] = 1
        else:
            raise NativeLaneError("unsupported Apache configuration was accepted")
        diagnostic = (self.directory / (name + ".stderr")).read_text()
        error_log = self.directory / "httpd-errors.log"
        if error_log.is_file():
            diagnostic += error_log.read_text()
        if expected_hint not in diagnostic:
            raise NativeLaneError("Apache rejection lacks the expected diagnostic")
        self.receipt.setdefault("configuration_rejections", []).append({"name": name, "status": "PASS", "expected_exit_code": 1})

    def mpm_controls(self, config):
        prefix = self.args.apache_prefix.resolve(strict=True)
        for mpm in ("worker", "event"):
            mpm_module = prefix / ("modules/mod_mpm_" + mpm + ".so")
            self.receipt["artifacts"]["apache_mpm_" + mpm] = _artifact(mpm_module)
            configuration = self.directory / ("mpm-" + mpm + ".conf")
            variant = mpm_variant(config, self.mpm, mpm)
            _private_file(configuration, variant)
            self.inputs[configuration] = rust_invoke._source_digest(configuration)
            name = "accept-mpm-" + mpm + "-syntax"
            self.stage(name, [str(prefix / "bin/httpd"), "-f", str(configuration), "-t"], timeout=10)
            if "Syntax OK" not in (self.directory / (name + ".stderr")).read_text():
                raise NativeLaneError("Apache syntax acceptance lacks its actual diagnostic")
            self.receipt.setdefault("configuration_acceptances", []).append({
                "name": name, "mpm": mpm, "status": "PASS", "expected_exit_code": 0,
                "evidence_kind": "configuration_syntax", "runtime_status": "NOT_RUN"})

    def write_primary_rules(self, path, *, state, worker, group):
        rules = RULES
        if getattr(self, "empty_p4_precommit", False):
            rules += 'SecRule REQUEST_URI "@streq /p4-empty" "id:992006,phase:4,deny,status:403"\n'
        _private_file(path, rules)

    def populate_document_root(self, docroot):
        """Allow explicit callers to add files before the unchanged host preflight."""
        if getattr(self, "empty_p4_precommit", False):
            (docroot / "p4-empty").write_bytes(b"")
            (docroot / "p4-empty").chmod(0o444)

    def backend_handler(self):
        return Echo

    def additional_proxy_configuration(self):
        return ""

    def prepare_runtime(self):
        prefix = self.args.apache_prefix.resolve(strict=True)
        if prefix.is_relative_to(self.context.connector):
            raise NativeLaneError("Apache SDK must be external")
        active.validate_output_root(self.context.connector, prefix)
        headers = sorted((prefix / "include").rglob("*.h"))
        if not headers or not (prefix / "include/ap_mmn.h").is_file():
            raise NativeLaneError("Apache SDK headers are absent")
        self.inputs.update({p: rust_invoke._source_digest(p) for p in headers})
        abi = hashlib.sha256(json.dumps({str(p.relative_to(prefix)): self.inputs[p] for p in headers}, sort_keys=True).encode()).hexdigest()
        target = rust_invoke._cargo_target_dir(self.context) / ("apache-abi-" + abi[:24])
        target.mkdir(mode=0o700, exist_ok=True)
        active.validate_output_root(self.context.connector, target)
        self.environment.update(APACHE_APXS=str(prefix / "bin/apxs"), CARGO_TARGET_DIR=str(target))
        self.receipt.update(apache_abi_identity=abi, cargo_target_dir=str(target))
        self.stage("build-module", ["cargo", "build", "--locked", "-p", "modsecurity-connector-apache"], 480)
        binary = prefix / "bin/httpd"
        module = target / "debug/libmodsecurity_connector_apache.so"
        self.receipt["artifacts"] = {"httpd": _artifact(binary), "apxs": _artifact(prefix / "bin/apxs"), "module": _artifact(module)}
        self.stage("host-version", [str(binary), "-V"])
        self.stage("module-loader", ["/usr/bin/ldd", str(module)])
        sdk = Path(self.environment["MODSECURITY_LIB_DIR"]).resolve(strict=True)
        actual = {p.resolve(strict=True) for p in sdk.glob("libmodsecurity.so.*") if p.is_file()}
        if len(actual) != 1 or str(sdk / "libmodsecurity.so") not in (self.directory / "module-loader.stdout").read_text():
            raise NativeLaneError("native module did not select the explicit libModSecurity SDK")
        self.receipt["artifacts"]["libmodsecurity"] = _artifact(next(iter(actual)))
        worker, group = pwd.getpwnam("nobody"), grp.getgrnam("nogroup")
        if worker.pw_uid == 0:
            raise NativeLaneError("root Apache workers are forbidden")
        active.validate_output_root(self.context.connector, self.args.worker_parent)
        self.worker_root = Path(tempfile.mkdtemp(prefix="apache-rust-workers-", dir=self.args.worker_parent))
        self.worker_root.chmod(0o755)
        docroot, state = self.worker_root / "www", self.worker_root / "state"
        docroot.mkdir(mode=0o755)
        state.mkdir(mode=0o700)
        for name, payload in {"allow": b"ordinary-response\n", "p3": b"ordinary-response\n", "p4": b"rust-phase-4\n"}.items():
            path = docroot / name
            path.write_bytes(payload)
            path.chmod(0o444)
        rules, events = self.directory / "rules.conf", self.directory / "events.jsonl"
        self.populate_document_root(docroot)
        self.write_primary_rules(rules, state=state, worker=worker, group=group)
        os.chown(state, worker.pw_uid, group.gr_gid)
        directory_rules = self.directory / "directory-rules.conf"
        _private_file(directory_rules, """SecRule REQUEST_HEADERS:X-Directory "@streq block" "id:992101,phase:1,deny,status:406"
SecRule ARGS:marker "@streq directory-block" "id:992102,phase:2,deny,status:406"
SecRule RESPONSE_BODY "@contains directory-phase-4" "id:992103,phase:4,deny,status:406"
""")
        for name in ("allow", "p4", "location/allow", "disabled/allow", "disabled/re-enabled/allow", "htaccess/allow"):
            path = docroot / "scoped" / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            path.write_bytes(b"directory-phase-4\n" if name == "p4" else b"ordinary-response\n")
            path.chmod(0o444)
        htaccess = docroot / "scoped/htaccess/.htaccess"
        htaccess.write_text("modsecurity off\n")
        htaccess.chmod(0o444)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        self.backend = ThreadingHTTPServer(("127.0.0.1", 0), self.backend_handler())
        self.backend.daemon_threads = True
        self.backend_thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.backend_thread.start()
        modules = ["mpm_" + self.mpm, "authz_core", "authz_host", "unixd", "mime", "proxy", "proxy_http", "log_config"]
        module_lines = []
        for name in modules:
            path = prefix / ("modules/mod_" + name + ".so")
            self.receipt["artifacts"]["apache_" + name] = _artifact(path)
            module_lines.append("LoadModule " + name + "_module " + quote(path))
        configuration = self.directory / "httpd.conf"
        _private_file(self.directory / "requests.log", "")
        config = "\n".join(module_lines) + f"""
LoadModule security3_module {quote(module)}
ServerRoot {quote(prefix)}
DefaultRuntimeDir {quote(state)}
PidFile {quote(self.directory / 'httpd.pid')}
ErrorLog {quote(self.directory / 'httpd-errors.log')}
LogLevel warn
CustomLog {quote(self.directory / 'requests.log')} "%P\t%{{modsecurity-rust-frontend-tid}}n\t%{{modsecurity-rust-owner-tid}}n\t%{{modsecurity-rust-id}}n\t%{{remote}}p\t%m\t%U%q\t%>s\t%B"
Listen 127.0.0.1:{port}
ServerName example.test
User nobody
Group nogroup
{mpm_configuration(self.mpm)}
Timeout 5
KeepAlive On
KeepAliveTimeout 1
DocumentRoot {quote(docroot)}
TypesConfig {quote(prefix / 'conf/mime.types')}
<Directory {quote(docroot)}>
    Require all granted
    ForceType text/plain
</Directory>
<Files p3>
    ForceType application/x-rust-p3
</Files>
{self.additional_proxy_configuration()}ProxyPass /stream-location-strict http://127.0.0.1:{self.backend.server_port}/
ProxyPass /stream http://127.0.0.1:{self.backend.server_port}/
ProxyPass /echo http://127.0.0.1:{self.backend.server_port}/
<Directory {quote(docroot / 'scoped')}>
    modsecurity on
    modsecurity_rules_file {quote(directory_rules)}
    modsecurity_phase4_log {quote(self.directory / 'scoped-events.jsonl')}
    modsecurity_engine_call_budget_ms 600000
</Directory>
<Directory {quote(docroot / 'scoped/disabled')}>
    modsecurity off
</Directory>
<Location /scoped/disabled/re-enabled>
    modsecurity on
</Location>
<Directory {quote(docroot / 'scoped/htaccess')}>
    AllowOverride None
    AllowOverrideList modsecurity
</Directory>
<Location /scoped/location>
    modsecurity_rules 'SecRule REQUEST_HEADERS:X-Location "@streq block" "id:992201,phase:1,deny,status:409"'
</Location>
<Location /stream-location-strict>
    modsecurity_phase4_mode strict
</Location>
<IfModule mod_security3.c>
modsecurity on
</IfModule>
modsecurity_rules_file {quote(rules)}
modsecurity_phase4_mode safe
modsecurity_phase4_log {quote(events)}
modsecurity_event_run_id {self.directory.name}
<VirtualHost 127.0.0.1:{port}>
    ServerName example.test
</VirtualHost>
<VirtualHost 127.0.0.1:{port}>
    ServerName strict.example.test
    modsecurity_phase4_mode strict
</VirtualHost>
<VirtualHost 127.0.0.1:{port}>
    ServerName off-mode.example.test
    modsecurity_phase4_mode off
</VirtualHost>
<VirtualHost 127.0.0.1:{port}>
    ServerName disabled.example.test
    modsecurity off
</VirtualHost>
"""
        _private_file(configuration, config)
        self.inputs.update({p: rust_invoke._source_digest(p) for p in (configuration, rules, directory_rules, prefix / "conf/mime.types")})
        preflight = [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight", "--execution-context-only", "--connector", "apache", "--profile", profile(self.mpm), "--runtime-root", str(self.directory), "--output-dir", str(self.directory / "preflight"), "--worker-user", "nobody", "--worker-group", "nogroup", "--require-root-master", "--require-chown", "--worker-read", str(docroot / "allow"), "--worker-read", str(htaccess), "--worker-write", str(state), "--worker-deny", str(rules), "--worker-deny", str(directory_rules), "--worker-deny", str(configuration), "--port", str(port)]
        try:
            self.stage("preflight", preflight)
        except NativeLaneError:
            self.receipt["status"] = "BLOCKED"
            return 77
        for name, directive, hint in (
            ("remote-rules", 'modsecurity_rules_remote fixture-key https://rules.invalid/example', "remote rule loading is disabled"),
            ("conflicting-ids", 'modsecurity_transaction_id fixed\nmodsecurity_transaction_id_expr "%{REQUEST_URI}"', "duplicate or conflicting ModSecurity directive"),
            ("invalid-run-id", 'modsecurity_event_run_id "invalid value"', "invalid ModSecurity directive value"),
        ):
            rejected = self.directory / (name + ".conf")
            baseline = config
            if name == "invalid-run-id":
                baseline = baseline.replace(f"modsecurity_event_run_id {self.directory.name}\n", "")
            _private_file(rejected, baseline + "\n" + directive + "\n")
            self.inputs[rejected] = rust_invoke._source_digest(rejected)
            self.reject_configuration("reject-" + name, rejected, hint)
        for name, directive, hint, startup in (
            ("directory-remote", f'<Directory {quote(docroot / "scoped")}>\nmodsecurity_rules_remote fixture-key https://rules.invalid/example\n</Directory>', "remote rule loading is disabled", False),
            ("directory-conflicting-ids", '<Location /conflict>\nmodsecurity_transaction_id fixed\nmodsecurity_transaction_id_expr "%{REQUEST_URI}"\n</Location>', "duplicate or conflicting ModSecurity directive", False),
            ("directory-unsafe-log", f'<Location /unsafe-log>\nmodsecurity_phase4_log {quote(state / "unsafe-events.jsonl")}\n</Location>', "Rust ModSecurity configuration or selected MPM rejected", True),
        ):
            rejected = self.directory / (name + ".conf")
            _private_file(rejected, config + "\n" + directive + "\n")
            self.inputs[rejected] = rust_invoke._source_digest(rejected)
            self.reject_configuration("reject-" + name, rejected, hint, startup=startup)
        self.mpm_controls(config)
        self.stage("configuration", [str(binary), "-f", str(configuration), "-t"])
        self.stage("selected-mpm", [str(binary), "-f", str(configuration), "-M"])
        loaded = (self.directory / "selected-mpm.stdout").read_text()
        if sum(f"mpm_{name}_module" in loaded for name in ("prefork", "worker", "event")) != 1 \
                or "mpm_" + self.mpm + "_module" not in loaded:
            raise NativeLaneError("loaded Apache MPM differs from the explicit selection")
        self.receipt["mpm"]["loaded"] = self.mpm
        self.bindings()
        with rust_invoke._open_log(self.directory / "host.stdout") as out:
            with rust_invoke._open_log(self.directory / "host.stderr") as err:
                self.process = subprocess.Popen([str(binary), "-f", str(configuration), "-DFOREGROUND"], cwd=self.directory, env=self.environment, stdout=out, stderr=err, start_new_session=True)
        ready = time.monotonic() + 8
        while True:
            if self.process.poll() is not None:
                raise NativeLaneError("Apache exited before readiness")
            try:
                result = _request(port)
                if result["status"] != 200:
                    raise NativeLaneError("Apache readiness returned an unexpected status")
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() > ready:
                    raise NativeLaneError("Apache readiness timed out") from None
                time.sleep(0.05)
        observed = verified_workers(self.process.pid, worker.pw_uid, group.gr_gid)
        self.receipt["workers"] = observed
        self.receipt["loaded_artifacts"] = [_loaded_artifacts(self.process.pid, self.receipt["artifacts"])]
        return port, result, observed, worker, group

    def execute(self):
        prepared = self.prepare_runtime()
        if isinstance(prepared, int):
            return prepared
        port, result, observed, worker, group = prepared
        self.check("allow", result, body=b"ordinary-response\n")
        keepalive = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            self.check("p1-block", _request(port, headers={"X-Rust-Phase": "1"}, connection=keepalive), status=403)
            self.check("keepalive-follow-up", _request(port, connection=keepalive), body=b"ordinary-response\n")
        finally:
            keepalive.close()
        self.check("p2-block", _request(port, "/echo", method="POST", body=b"marker=rust-phase-2", headers={"Content-Type": "application/x-www-form-urlencoded"}), status=403)
        self.check("p2-file-block", _request(port, "/echo", method="POST", body=b"padding=" + b"a" * 32000 + b"&marker=rust-phase-2", split=True, headers={"Content-Type": "application/x-www-form-urlencoded"}), status=403)
        payload = b"ordinary-echo-" + b"a" * 32000
        self.check("request-spool-replay", _request(port, "/echo", method="POST", body=payload, split=True, headers={"Content-Type": "application/octet-stream"}), body=payload)
        self.check("p3-block", _request(port, "/p3"), status=403)
        self.check("p4-safe", _request(port, "/p4"), body=b"rust-phase-4\n")
        self.check("p4-safe-stream", _request(port, "/stream"), body=b"rust-phase-4\n")
        self.check("p4-strict", _request(port, "/stream", headers={"Host": "strict.example.test"}), body=b"rust-phase-4\n", truncated=True)
        self.check("p4-mode-off-inspects", _request(port, "/stream", headers={"Host": "off-mode.example.test"}), body=b"rust-phase-4\n", truncated=True)
        self.check("head", _request(port, method="HEAD"), body=b"")
        if getattr(self, "empty_p4_precommit", False):
            self.check("p4-empty-precommit", _request(port, "/p4-empty", method="HEAD"), status=403, body=b"")
        self.check("disabled-vhost", _request(port, headers={"Host": "disabled.example.test", "X-Rust-Phase": "1"}), body=b"ordinary-response\n")
        self.check("redirect", _request(port, headers={"X-Rust-Redirect": "yes"}), status=307, location="https://redirect.invalid/keep%2Fbytes")
        self.check("directory-allow", _request(port, "/scoped/allow"), body=b"ordinary-response\n")
        self.check("directory-p1-block", _request(port, "/scoped/allow", headers={"X-Directory": "block"}), status=406)
        self.check("directory-global-first", _request(port, "/scoped/allow", headers={"X-Rust-Phase": "1", "X-Directory": "block"}), status=403)
        self.check("directory-disabled", _request(port, "/scoped/disabled/allow", headers={"X-Rust-Phase": "1", "X-Directory": "block"}), body=b"ordinary-response\n")
        self.check("htaccess-policy-rejected", _request(port, "/scoped/htaccess/allow"), status=500)
        if "Rust Apache .htaccess policies are unsupported" not in (self.directory / "httpd-errors.log").read_text():
            raise NativeLaneError("Apache .htaccess rejection did not reach the explicit native guard")
        self.check("directory-reenabled", _request(port, "/scoped/disabled/re-enabled/allow", headers={"X-Directory": "block"}), status=406)
        self.check("location-p1-block", _request(port, "/scoped/location/allow", headers={"X-Location": "block"}), status=409)
        self.check("directory-before-location", _request(port, "/scoped/location/allow", headers={"X-Directory": "block", "X-Location": "block"}), status=406)
        self.check("directory-p2-block", _request(port, "/scoped/allow", method="POST", body=b"marker=directory-block", headers={"Content-Type": "application/x-www-form-urlencoded"}), status=406)
        self.check("directory-p4-safe", _request(port, "/scoped/p4"), body=b"directory-phase-4\n")
        self.check("location-p4-strict", _request(port, "/stream-location-strict"), body=b"rust-phase-4\n", truncated=True)
        self.check("disabled-vhost-directory-on", _request(port, "/scoped/allow", headers={"Host": "disabled.example.test", "X-Directory": "block"}), status=406)
        self.check("directory-sibling", _request(port, headers={"X-Directory": "block"}), body=b"ordinary-response\n")
        self.check("location-sibling", _request(port, "/scoped/allow", headers={"X-Location": "block"}), body=b"ordinary-response\n")
        with ThreadPoolExecutor(max_workers=4) as executor:
            scoped_results = list(executor.map(lambda _: _request(port, "/scoped/location/allow"), range(4)))
        for number, result in enumerate(scoped_results):
            self.check(f"parallel-directory-{number}", result, body=b"ordinary-response\n")
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: _request(port), range(12)))
        for number, result in enumerate(results):
            self.check(f"parallel-allow-{number}", result, body=b"ordinary-response\n")
        previous = {row["pid"] for row in observed}
        os.kill(self.process.pid, signal.SIGUSR1)
        ready = time.monotonic() + 8
        while True:
            observed = observe_workers(self.process.pid)
            if len(observed) == 2 and not ({row["pid"] for row in observed} & previous):
                break
            if time.monotonic() > ready:
                raise _worker_error("worker_reload_drain_timeout", self.process.pid,
                    workers=observed, previous_worker_pids=sorted(previous))
            time.sleep(0.05)
        if any(row.get("Uid") != [worker.pw_uid] * 4 or row.get("Gid") != [group.gr_gid] * 4 for row in observed):
            raise _worker_error("worker_reload_credentials_mismatch", self.process.pid,
                workers=observed, previous_worker_pids=sorted(previous))
        self.receipt["reload_workers"] = observed
        self.receipt["loaded_artifacts"].append(_loaded_artifacts(self.process.pid, self.receipt["artifacts"]))
        self.check("reload-allow", _request(port), body=b"ordinary-response\n")
        self.check("reload-p1-block", _request(port, headers={"X-Rust-Phase": "1"}), status=403)
        self.check("reload-directory-p1", _request(port, "/scoped/location/allow", headers={"X-Directory": "block"}), status=406)
        return 0

    def cleanup(self):
        try:
            super().cleanup()
        finally:
            if self.backend is not None:
                self.backend.shutdown()
                self.backend.server_close()
                self.backend_thread.join(timeout=3)
                self.receipt["cleanup"]["echo_backend_stopped"] = not self.backend_thread.is_alive()

    def verify_runtime_artifacts(self):
        self.bindings()
        error_output = self.directory / "host.stderr"
        if error_output.exists() and (error_output.stat().st_size > 1024 * 1024 or
                "Rust ModSecurity native owner" in error_output.read_text()):
            raise NativeLaneError("Apache native owner cleanup failed or output exceeded its bound")
        if self.receipt["cleanup"].get("master_exit_code") != 0 or not self.receipt["cleanup"].get("echo_backend_stopped"):
            raise NativeLaneError("Apache or echo backend did not stop successfully")
        for record in self.receipt["artifacts"].values():
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("Apache artifact changed during invocation")
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("Apache rules/config/SDK changed during invocation")

    def verify_final(self):
        self.verify_runtime_artifacts()
        workers = self.receipt["workers"] + self.receipt["reload_workers"]
        rows, groups, event_artifacts = [], {}, []
        for name in ("events.jsonl", "scoped-events.jsonl"):
            events = self.directory / name
            observed = events.lstat()
            if not stat.S_ISREG(observed.st_mode) or observed.st_uid != os.getuid() or stat.S_IMODE(observed.st_mode) & 0o077 or observed.st_size > 1024 * 1024:
                raise NativeLaneError("Apache event log is not a bounded private regular file")
            part = [json.loads(line) for line in events.read_text().splitlines()]
            if len(part) > 4096:
                raise NativeLaneError("Apache event count exceeds fixture bound")
            scoped = name == "scoped-events.jsonl"
            # Canonical cleanup events intentionally omit request metadata.
            # Every phase/decision record must still match its prepared scope.
            if any(row.get("uri", "").startswith("/scoped/") != scoped
                   for row in part if row.get("event") != "transaction_cleanup"):
                raise NativeLaneError("Apache scope wrote to a different event destination")
            selected = _validate_events(part, self.directory.name, {row["pid"] for row in workers}, connector="apache", integration_mode="native-httpd-module", id_prefix="httpd")
            if groups.keys() & selected.keys():
                raise NativeLaneError("Apache transaction escaped its prepared event destination")
            rows.extend(part)
            groups.update(selected)
            event_artifacts.append(_artifact(events))
        if any(row.get("uri") in {"/scoped/disabled/allow", "/scoped/htaccess/allow"} for row in rows):
            raise NativeLaneError("disabled Apache directory started a transaction")
        if len(groups) != len(self.receipt["checks"]) - 3:
            raise NativeLaneError("Apache event transaction count differs from selected cases")
        decisions = [row for row in rows if row.get("event") == "engine_decision"]
        expected = {"992001": 3, "992002": 2, "992003": 1, "992004": 5, "992005": 1,
                    "992101": 5, "992102": 1, "992103": 1, "992201": 1}
        if getattr(self, "empty_p4_precommit", False):
            expected["992006"] = 1
        observed_rules = {rule: sum(row.get("rule_id") == rule for row in decisions) for rule in expected}
        if observed_rules != expected or len(decisions) != sum(expected.values()):
            raise NativeLaneError("Apache engine rule outcomes differ from actual selected cases")
        p4 = [row for row in decisions if row.get("rule_id") == "992004"]
        required = {"phase": "response_body", "body_bytes_seen": 13, "body_bytes_inspected": 13, "eos_seen": True, "headers_sent": True, "body_started": True, "response_committed": True}
        if any(any(row.get(key) != value for key, value in required.items()) for row in p4):
            raise NativeLaneError("Apache P4 evidence lacks actual prefix, byte or EOS observations")
        actions = [row for row in rows if row.get("event") == "phase4_intervention"]
        safe = [row for row in actions if row.get("actual_action") == "log_only"]
        aborted = [row for row in actions if row.get("actual_action") == "abort_connection"]
        directory_p4 = [row for row in decisions if row.get("rule_id") == "992103"]
        directory_required = dict(required, body_bytes_seen=18, body_bytes_inspected=18)
        if len(directory_p4) != 1 or any(directory_p4[0].get(key) != value for key, value in directory_required.items()):
            raise NativeLaneError("Apache scoped P4 lacks inherited inspection or EOS/commit evidence")
        if len(actions) != 6 + int(getattr(self, "empty_p4_precommit", False)) or len(safe) != 3 or len(aborted) != 3:
            raise NativeLaneError("Apache late outcomes differ from Safe/Strict/Off HTTP cases")
        if any(row.get("visible_http_status") != 200 or row.get("transport_result") != "log_only" for row in safe):
            raise NativeLaneError("Apache Safe evidence lacks accepted continuation")
        if any(row.get("visible_http_status") != 0 or row.get("connection_aborted") is not True or row.get("transport_result") != "connection_aborted" for row in aborted):
            raise NativeLaneError("Apache abort evidence invents an HTTP status or lacks a transport flag")
        self.receipt["thread_ownership"] = validate_access(self.directory / "requests.log", groups,
            workers, self.receipt["checks"], self.mpm)
        if getattr(self, "empty_p4_precommit", False):
            proof = verify_empty_p4_precommit(groups)
            checks = [check for check in self.receipt["checks"] if check["name"] == "p4-empty-precommit"]
            if len(checks) != 1 or checks[0]["transaction_id"] != proof["transaction_id"]:
                raise NativeLaneError("Apache empty P4 native decision differs from the actual client")
            self.receipt["empty_p4_precommit"] = proof
        self.receipt["event_evidence"] = {"artifacts": event_artifacts, "events": len(rows), "transactions": len(groups), "cleanups": len(groups), "integrity": "verified_common_projection_and_links", "prepared_destinations": 2}
        self.receipt["runtime_inputs"] = {str(path): digest for path, digest in self.inputs.items()}
        self.receipt["status"] = "PASS"


def argument_parser(*, native_regressions=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apache-prefix", type=Path, required=True)
    parser.add_argument("--worker-parent", type=Path, required=True)
    parser.add_argument("--mpm", choices=("prefork", "worker", "event"), default="prefork")
    if native_regressions:
        parser.add_argument("--empty-p4-precommit", action="store_true", help="add the synthetic zero-prefix P4 HEAD denial")
    return parser


def run_lane(args, *, lane_factory=None):
    previous_term = signal.signal(signal.SIGTERM, active._termination_requested)
    def expired(_signal, _frame):
        raise subprocess.TimeoutExpired("native Apache invocation", 600)
    previous_alarm = signal.signal(signal.SIGALRM, expired)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    lane = None
    code = 1
    try:
        lane = (lane_factory or Lane)(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = interruption.code if isinstance(interruption, SystemExit) and isinstance(interruption.code, int) else 130
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status="FAIL", reason="bounded_stage_timeout")
    except (ValueError, OSError, subprocess.SubprocessError, http.client.HTTPException) as error:
        if lane:
            _record_failure(lane, error)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                code = 1
                _record_failure(lane, error)
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native Apache lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL, max(0.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


def main(argv=None):
    return run_lane(argument_parser(native_regressions=True).parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
