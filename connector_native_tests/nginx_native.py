'''Build and exercise an explicitly selected native Rust NGINX module on demand.

This lane is separate from the standard inventory. It never escalates itself.
The caller must supply the actual approved root-master execution context.
'''
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import grp
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

from connector_native_tests import rust_invoke
from modsecurity_test_framework.connector_context import (
    ConnectorContext, framework_revision, validate_checkout,
)
from modsecurity_connector_ci.lib import active_test_inventory as active

PROFILE = "nginx-rust-native-h1"
RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRequestBodyLimit 131072
SecRule REQUEST_HEADERS:X-Rust-Phase "@streq 1" "id:991001,phase:1,deny,status:403"
SecRule ARGS:marker "@streq rust-phase-2" "id:991002,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:X-Rust-Phase "@streq 3" "id:991003,phase:3,deny,status:403"
SecRule RESPONSE_BODY "@contains rust-phase-4" "id:991004,phase:4,deny,status:403"
SecRule REQUEST_HEADERS:X-Rust-Redirect "@streq yes" "id:991005,phase:1,redirect:https://redirect.invalid/keep%2Fbytes,status:307"
'''


class NativeLaneError(ValueError):
    '''A native-lane input, binding or observed outcome is invalid.'''


def _quote(path: Path) -> str:
    value = str(path)
    if not path.is_absolute() or any(char in value for char in '\\"$;{}\r\n\0'):
        raise NativeLaneError("native NGINX paths must be absolute literal paths")
    return '"' + value + '"'


def _artifact(path: Path) -> dict[str, str]:
    if not path.is_absolute() or path.is_symlink():
        raise NativeLaneError("artifact must be an explicit regular absolute file")
    observed = path.lstat()
    if not stat.S_ISREG(observed.st_mode) or observed.st_mode & 0o022:
        raise NativeLaneError("artifact is not a protected regular file")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return {"path": str(path), "sha256": digest.hexdigest()}


def _framework_sources(root: Path) -> str:
    names = rust_invoke._git(
        root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
        "connector_native_tests", "modsecurity_test_framework",
        "connector_suite/modsecurity_connector_ci/runtime/common",
        "connector_suite/modsecurity_connector_ci/lib",
    )
    digest = hashlib.sha256()
    for raw in sorted(set(names.split(b"\0")) - {b""}):
        if not raw.endswith(b".py"):
            continue
        path = root / os.fsdecode(raw)
        digest.update(raw + b"\0" + rust_invoke._source_digest(path).encode() + b"\0")
    return digest.hexdigest()


def _binding(context: ConnectorContext) -> dict:
    if validate_checkout() != context.connector:
        raise NativeLaneError("Connector checkout changed")
    return {
        "connector_revision": context.revision,
        "connector_worktree_dirty": rust_invoke._dirty(context.connector),
        "connector_rust_source_sha256": rust_invoke._rust_sources(context.connector),
        "framework_revision": framework_revision(),
        "framework_worktree_dirty": rust_invoke._dirty(context.tests),
        "framework_source_sha256": _framework_sources(context.tests),
    }


def _private_file(path: Path, text: str) -> None:
    with rust_invoke._open_log(path) as output:
        output.write(text)


def _workers(master: int) -> list[dict]:
    children = Path(f"/proc/{master}/task/{master}/children").read_text().split()
    results = []
    for value in children:
        pid = int(value)
        fields = {}
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(("Uid:", "Gid:")):
                fields[line.split(":")[0]] = [int(item) for item in line.split()[1:]]
        if os.getpgid(pid) != master:
            raise NativeLaneError("NGINX child escaped its owned process group")
        results.append({"pid": pid, **fields})
    return results


def _request(port: int, path: str = "/allow", *, headers=None, body=None,
             method="GET", split=False, connection=None) -> dict:
    client = connection or http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    owned = connection is None
    headers = {"Host": "example.test", **(headers or {})}
    try:
        if split:
            client.putrequest(method, path, skip_host=True)
            for name, value in headers.items():
                client.putheader(name, value)
            client.putheader("Content-Length", str(len(body)))
            client.endheaders()
            midpoint = len(body) // 2
            client.send(body[:midpoint])
            time.sleep(0.03)
            client.send(body[midpoint:])
        else:
            client.request(method, path, body=body, headers=headers)
        response = client.getresponse()
        expected_length = response.length
        truncated = False
        try:
            payload = response.read(64 * 1024 + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = error.partial, True
        # A bounded HTTPResponse.read(amt) can return early EOF without
        # IncompleteRead. Preserve the parser's pre-read expected length.
        if expected_length is not None and len(payload) < expected_length:
            truncated = True
        if len(payload) > 64 * 1024:
            raise NativeLaneError("native response exceeds the fixture bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "location": response.getheader("Location"),
                "content_length": response.getheader("Content-Length")}
    finally:
        if owned:
            client.close()


def _validate_events(rows: list[dict], run_id: str, worker_pids: set[int]) -> dict[str, list[dict]]:
    # Reuse the existing Common event projection; this is a same-host evidence
    # consistency check, with file permissions providing the trust boundary.
    from modsecurity_test_framework.event_integrity import event_integrity_hash

    groups: dict[str, list[dict]] = {}
    prior_hashes: dict[int, set[int]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("run_id") != run_id or \
                row.get("connector") != "nginx" or \
                row.get("integration_mode") != "native-nginx-http-module":
            raise NativeLaneError("event provenance differs from the native invocation")
        identity = row.get("transaction_id", "")
        match = re.fullmatch(r"ngx-([1-9][0-9]*)-([1-9][0-9]*)", identity) if isinstance(identity, str) else None
        if match is None or int(match[1]) not in worker_pids:
            raise NativeLaneError("event transaction is not owned by an observed worker")
        pid = int(match[1])
        sequence, previous, observed_hash = (row.get(key) for key in (
            "sequence", "previous_event_hash", "event_hash"))
        if any(type(value) is not int or not 0 <= value < 2 ** 64
               for value in (sequence, previous, observed_hash)) or observed_hash == 0:
            raise NativeLaneError("event has invalid integrity counters")
        known = prior_hashes.setdefault(pid, {0})
        if previous not in known or observed_hash in known:
            raise NativeLaneError("event chain has a missing predecessor or replay")
        try:
            expected_hash = event_integrity_hash(row, previous)
        except (RuntimeError, ValueError, TypeError, KeyError) as error:
            raise NativeLaneError("event has an invalid Common projection") from error
        if observed_hash != expected_hash:
            raise NativeLaneError("event does not match its Common integrity hash")
        events = groups.setdefault(identity, [])
        if sequence != len(events) + 1 or \
                (events and events[-1].get("event") == "transaction_cleanup"):
            raise NativeLaneError("event transaction sequence is incomplete or already cleaned")
        events.append(row)
        known.add(observed_hash)
    if not groups:
        raise NativeLaneError("native event evidence is empty")
    for events in groups.values():
        cleanup = events[-1]
        if cleanup.get("event") != "transaction_cleanup" or cleanup.get("phase") != "logging" or \
                cleanup.get("status") != "ok" or cleanup.get("cleanup_reason") != "normal":
            raise NativeLaneError("native transaction did not finish logging and cleanup")
        if not any(row.get("event") == "engine_decision" for row in events):
            phases = [row.get("phase") for row in events[:-1]]
            if phases != ["request_headers", "request_body", "response_headers", "response_body"] or \
                    cleanup.get("eos_seen") is not True:
                raise NativeLaneError("allowed transaction lacks ordered phases or response EOS")
    return groups


def _event_evidence(path: Path, run_id: str, worker_pids: set[int]) -> dict:
    observed = path.lstat()
    if not stat.S_ISREG(observed.st_mode) or observed.st_uid != os.getuid() or \
            stat.S_IMODE(observed.st_mode) & 0o077 or observed.st_size > 1024 * 1024:
        raise NativeLaneError("native event log is not a bounded private regular file")
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    if len(rows) > 4096:
        raise NativeLaneError("native event count exceeds the fixture bound")
    groups = _validate_events(rows, run_id, worker_pids)
    if len(groups) != 26:
        raise NativeLaneError("native WAF transaction count differs from the selected HTTP cases")
    for uri in ("/safe", "/strict", "/mode-off"):
        selected = [events for events in groups.values() if events[0].get("uri") == uri]
        if len(selected) != 1:
            raise NativeLaneError("native P4 transaction evidence is ambiguous")
        events = selected[0]
        decisions = [row for row in events if row.get("event") == "engine_decision"
                     and row.get("phase") == "response_body"]
        if len(decisions) != 1 or any(decisions[0].get(key) != value for key, value in {
            "rule_id": "991004", "requested_action": "deny", "body_bytes_seen": 13,
            "body_bytes_inspected": 13, "eos_seen": True, "headers_sent": True,
            "response_committed": True,
        }.items()):
            raise NativeLaneError("native P4 engine evidence does not match the response")
        actions = [row for row in events if row.get("event") == "phase4_intervention"]
        if uri == "/safe" and (len(actions) != 1 or any(
            actions[0].get(key) != value for key, value in {
                "requested_action": "deny", "actual_action": "log_only",
                "transport_result": "log_only", "body_started": True,
                "visible_http_status": 200,
            }.items()
        )):
            raise NativeLaneError("Safe continuation lacks its observed host action")
        # Strict's client-visible truncation is proven by the HTTP receipt.
        # Do not synthesize a reset/abort event from the engine's request.
    return {"artifact": _artifact(path), "events": len(rows), "transactions": len(groups),
            "cleanups": len(groups), "integrity": "verified_common_projection_and_links",
            "p4_safe_host_action": "log_only", "p4_strict_client_result": "truncated",
            "p4_strict_transport_event": "not_observed"}


class Lane:
    def __init__(self, args):
        self.context = ConnectorContext.from_environment()
        if self.context.profile != PROFILE:
            raise NativeLaneError("CONNECTOR_TEST_PROFILE must select the native NGINX H1 lane")
        active.validate_output_root(self.context.connector, self.context.output)
        self.directory = Path(tempfile.mkdtemp(prefix="nginx-native-", dir=self.context.output))
        (self.directory / "logs").mkdir(mode=0o700)
        self.binding = _binding(self.context)
        self.receipt = {"schema_version": 1, "profile": PROFILE,
                        "source_binding": self.binding, "status": "NOT_RUN",
                        "checks": [], "stages": [], "cleanup": {}, "artifacts": {}}
        self.args = args
        self.environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
                                PYTHONSAFEPATH="1", CARGO_TERM_COLOR="never")
        self.environment.pop("LD_PRELOAD", None)
        self.environment.pop("LD_LIBRARY_PATH", None)
        self.worker_root = None
        self.process = None
        self.inputs: dict[Path, str] = {}
        self.deadline = time.monotonic() + 600

    def bindings(self):
        if _binding(self.context) != self.binding:
            raise NativeLaneError("selected sources changed during native invocation")

    def stage(self, name, command, timeout=60):
        self.bindings()
        stage = {"name": name, "argv": command, "exit_code": None}
        self.receipt["stages"].append(stage)
        remaining = min(timeout, self.deadline - time.monotonic())
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        with rust_invoke._open_log(self.directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(self.directory / f"{name}.stderr") as err:
                code = active._run_child(command, self.context.connector, self.environment,
                                         out, timeout=remaining, stderr=err)
        stage["exit_code"] = code
        self.bindings()
        if code:
            raise NativeLaneError(f"{name} exited with {code}")
        return code

    def check(self, name, result, *, status=200, body=None, truncated=False, location=None):
        observed = {key: value for key, value in result.items() if key != "body"}
        observed["body_length"] = len(result["body"])
        passed = result["status"] == status and result["truncated"] == truncated
        if body is not None:
            passed &= result["body"] == body
        if location is not None:
            passed &= result["location"] == location
        self.receipt["checks"].append({"name": name, "status": "PASS" if passed else "FAIL",
                                       "observed": observed})
        if not passed:
            raise NativeLaneError(f"native case failed: {name}")

    def execute(self):
        args = self.args
        target = rust_invoke._cargo_target_dir(self.context)
        source = args.nginx_source.resolve(strict=True)
        build = args.nginx_build.resolve(strict=True)
        if source.is_relative_to(self.context.connector) or build.is_relative_to(self.context.connector):
            raise NativeLaneError("NGINX source and build must be external")
        for path in (source, build):
            active.validate_output_root(self.context.connector, path)
        self.environment.update(NGINX_SOURCE_DIR=str(source), NGINX_BUILD_DIR=str(build))
        self.receipt["nginx_configuration"] = {
            "makefile": rust_invoke._source_digest(build / "Makefile"),
            "auto_config": rust_invoke._source_digest(build / "ngx_auto_config.h"),
            "source_header": rust_invoke._source_digest(source / "src/core/nginx.h"),
        }
        abi_identity = hashlib.sha256(json.dumps(
            self.receipt["nginx_configuration"], sort_keys=True).encode()).hexdigest()
        target = target / ("nginx-abi-" + abi_identity[:24])
        target.mkdir(mode=0o700, exist_ok=True)
        active.validate_output_root(self.context.connector, target)
        self.environment["CARGO_TARGET_DIR"] = str(target)
        self.receipt["cargo_target_dir"] = str(target)
        self.receipt["nginx_abi_identity"] = abi_identity
        # A separate ABI target requires a cold dependency build. Keep the
        # invocation under one 600-second budget; teardown has a separate
        # bounded grace period so it still runs after an invocation timeout.
        self.stage("build-module", ["cargo", "build", "--locked", "-p", "modsecurity-connector-nginx"], 480)
        binary, module = build / "nginx", target / "debug/libmodsecurity_connector_nginx.so"
        self.receipt["artifacts"] = {"nginx": _artifact(binary), "module": _artifact(module)}
        self.stage("host-version", [str(binary), "-V"])
        self.stage("module-loader", ["/usr/bin/ldd", str(module)])
        sdk = Path(self.environment["MODSECURITY_LIB_DIR"]).resolve(strict=True)
        libraries = list(sdk.glob("libmodsecurity.so.*"))
        actual = {path.resolve(strict=True) for path in libraries if path.is_file()}
        if len(actual) != 1:
            raise NativeLaneError("the selected SDK has ambiguous shared-library identity")
        selected_library = next(iter(actual))
        loader = (self.directory / "module-loader.stdout").read_text()
        if str(sdk / "libmodsecurity.so") not in loader:
            raise NativeLaneError("native module did not resolve the selected SDK library")
        self.receipt["artifacts"]["libmodsecurity"] = _artifact(selected_library)
        worker = pwd.getpwnam("nobody")
        group = grp.getgrnam("nogroup")
        if worker.pw_uid == 0:
            raise NativeLaneError("a root worker is forbidden")
        active.validate_output_root(self.context.connector, args.worker_parent)
        self.worker_root = Path(tempfile.mkdtemp(prefix="nginx-rust-workers-", dir=args.worker_parent))
        self.worker_root.chmod(0o755)
        docroot, state = self.worker_root / "www", self.worker_root / "state"
        docroot.mkdir(mode=0o755)
        state.mkdir(mode=0o700)
        os.chown(state, worker.pw_uid, group.gr_gid)
        for name, payload in {"allow": b"ordinary-response\n", "off": b"ordinary-response\n",
                              "p3": b"ordinary-response\n", "error": b"blocked-response\n",
                              "safe": b"rust-phase-4\n", "strict": b"rust-phase-4\n",
                              "mode-off": b"rust-phase-4\n"}.items():
            file = docroot / name
            file.write_bytes(payload)
            file.chmod(0o444)
        rules, events = self.directory / "rules.conf", self.directory / "events.jsonl"
        _private_file(rules, RULES)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        configuration = self.directory / "nginx.conf"
        _private_file(configuration, f'''load_module {_quote(module)};
daemon off;
master_process on;
user nobody nogroup;
worker_processes 2;
pid {_quote(self.directory / "nginx.pid")};
error_log {_quote(self.directory / "nginx-errors.log")} notice;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path {_quote(state / "body")};
    proxy_temp_path {_quote(state / "proxy")};
    fastcgi_temp_path {_quote(state / "fastcgi")};
    uwsgi_temp_path {_quote(state / "uwsgi")};
    scgi_temp_path {_quote(state / "scgi")};
    client_max_body_size 64k;
    client_body_buffer_size 1k;
    default_type text/plain;
    postpone_output 0;
    modsecurity on;
    modsecurity_rules_file {_quote(rules)};
    modsecurity_phase4_log {_quote(events)};
    modsecurity_event_run_id {self.directory.name};
    server {{
        listen 127.0.0.1:{port};
        server_name example.test;
        root {_quote(docroot)};
        error_page 403 /error;
        location = /error {{ internal; }}
        location = /p3 {{ add_header X-Rust-Phase 3 always; }}
        location = /safe {{ modsecurity_phase4_mode safe; }}
        location = /strict {{ modsecurity_phase4_mode strict; }}
        location = /off {{ modsecurity off; }}
        location = /internal {{ try_files /missing /allow; }}
    }}
}}
''')
        self.inputs = {path: rust_invoke._source_digest(path) for path in (
            configuration, rules, build / "Makefile", build / "ngx_auto_config.h",
            source / "src/core/nginx.h",
        )}
        preflight = [sys.executable, "-P", "-m",
                     "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                     "--execution-context-only", "--connector", "nginx", "--profile", PROFILE,
                     "--runtime-root", str(self.directory),
                     "--output-dir", str(self.directory / "preflight"),
                     "--worker-user", "nobody", "--worker-group", "nogroup",
                     "--require-root-master", "--require-chown",
                     "--worker-read", str(docroot / "allow"), "--worker-write", str(state),
                     "--worker-deny", str(rules), "--worker-deny", str(configuration),
                     "--port", str(port)]
        try:
            self.stage("preflight", preflight)
        except NativeLaneError:
            self.receipt["status"] = "BLOCKED"
            return 77
        self.stage("configuration", [str(binary), "-p", str(self.directory) + "/", "-c", str(configuration), "-t"])
        self.bindings()
        stdout = rust_invoke._open_log(self.directory / "host.stdout")
        stderr = rust_invoke._open_log(self.directory / "host.stderr")
        try:
            self.process = subprocess.Popen(
                [str(binary), "-p", str(self.directory) + "/", "-c", str(configuration)],
                cwd=self.directory, env=self.environment, stdout=stdout, stderr=stderr,
                start_new_session=True,
            )
        finally:
            stdout.close()
            stderr.close()
        ready = time.monotonic() + 8
        while True:
            if self.process.poll() is not None:
                raise NativeLaneError("NGINX exited before readiness")
            try:
                result = _request(port)
                if result["status"] != 200:
                    raise NativeLaneError("NGINX readiness returned an unexpected status")
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() > ready:
                    raise NativeLaneError("NGINX readiness timed out") from None
                time.sleep(0.05)
        observed_workers = _workers(self.process.pid)
        if len(observed_workers) != 2 or any(
            row.get("Uid") != [worker.pw_uid] * 4 or row.get("Gid") != [group.gr_gid] * 4
            for row in observed_workers
        ):
            raise NativeLaneError("actual NGINX worker identity does not match the preflight")
        self.receipt["workers"] = observed_workers
        self.check("allow", result, body=b"ordinary-response\n")
        keepalive = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            self.check("p1-block", _request(port, headers={"X-Rust-Phase": "1"}, connection=keepalive), status=403)
            self.check("keepalive-follow-up", _request(port, connection=keepalive), body=b"ordinary-response\n")
        finally:
            keepalive.close()
        self.check("p2-block", _request(port, method="POST", body=b"marker=rust-phase-2",
                   headers={"Content-Type": "application/x-www-form-urlencoded"}), status=403)
        self.check("p2-file-async", _request(port, method="POST",
                   body=b"padding=" + b"a" * 32000 + b"&marker=rust-phase-2", split=True,
                   headers={"Content-Type": "application/x-www-form-urlencoded"}), status=403)
        self.check("p3-block", _request(port, "/p3"), status=403)
        self.check("p4-safe", _request(port, "/safe"), body=b"rust-phase-4\n")
        self.check("p4-strict", _request(port, "/strict"), truncated=True)
        self.check("p4-default-off-inspects", _request(port, "/mode-off"), truncated=True)
        self.check("head", _request(port, method="HEAD"), body=b"")
        self.check("off-override", _request(port, "/off", headers={"X-Rust-Phase": "1"}), body=b"ordinary-response\n")
        self.check("internal-redirect", _request(port, "/internal"), body=b"ordinary-response\n")
        self.check("redirect", _request(port, headers={"X-Rust-Redirect": "yes"}), status=307,
                   location="https://redirect.invalid/keep%2Fbytes")
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: _request(port), range(12)))
        for number, result in enumerate(results):
            self.check(f"parallel-allow-{number}", result, body=b"ordinary-response\n")
        previous = {row["pid"] for row in observed_workers}
        os.kill(self.process.pid, signal.SIGHUP)
        ready = time.monotonic() + 8
        while True:
            observed = _workers(self.process.pid)
            if len(observed) == 2 and not ({row["pid"] for row in observed} & previous):
                break
            if time.monotonic() > ready:
                raise NativeLaneError("NGINX reload did not replace and drain its workers")
            time.sleep(0.05)
        if any(row.get("Uid") != [worker.pw_uid] * 4 or row.get("Gid") != [group.gr_gid] * 4
               for row in observed):
            raise NativeLaneError("reloaded NGINX worker identity differs from the preflight")
        self.receipt["reload_workers"] = observed
        self.check("reload-allow", _request(port), body=b"ordinary-response\n")
        self.check("reload-p1-block", _request(port, headers={"X-Rust-Phase": "1"}), status=403)
        self.bindings()
        return 0

    def verify_final(self):
        self.bindings()
        if self.receipt["cleanup"].get("master_exit_code") != 0:
            raise NativeLaneError("NGINX master did not exit successfully")
        for artifact in self.receipt["artifacts"].values():
            if artifact != _artifact(Path(artifact["path"])):
                raise NativeLaneError("native artifact changed during invocation")
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("native configuration or rules changed during invocation")
        self.receipt["runtime_inputs"] = {str(path): digest for path, digest in self.inputs.items()}
        workers = self.receipt["workers"] + self.receipt["reload_workers"]
        self.receipt["event_evidence"] = _event_evidence(
            self.directory / "events.jsonl", self.directory.name, {row["pid"] for row in workers})
        self.receipt["status"] = "PASS"

    def cleanup(self):
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    os.killpg(self.process.pid, signal.SIGQUIT)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    active._terminate_process_group(self.process)
            elif active._process_group_exists(self.process.pid):
                active._terminate_process_group(self.process)
            self.receipt["cleanup"]["master_exit_code"] = self.process.returncode
            self.receipt["cleanup"]["process_group_gone"] = not active._process_group_exists(self.process.pid)
            if not self.receipt["cleanup"]["process_group_gone"]:
                raise NativeLaneError("task-owned NGINX process group survived cleanup")
        if self.worker_root is not None:
            shutil.rmtree(self.worker_root)
            self.receipt["cleanup"]["worker_projection_removed"] = not self.worker_root.exists()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx-source", required=True, type=Path)
    parser.add_argument("--nginx-build", required=True, type=Path)
    parser.add_argument("--worker-parent", required=True, type=Path)
    args = parser.parse_args(argv)
    previous_sigterm = signal.signal(signal.SIGTERM, active._termination_requested)
    def timeout_requested(_signum, _frame):
        raise subprocess.TimeoutExpired("native NGINX invocation", 600)
    previous_alarm = signal.signal(signal.SIGALRM, timeout_requested)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    lane = None
    code = 2
    try:
        lane = Lane(args)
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
            lane.receipt.update(status="FAIL", reason=type(error).__name__)
        code = 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
            except (ValueError, OSError, subprocess.SubprocessError):
                lane.receipt.update(status="FAIL", cleanup_error=True)
                code = 1
            if code == 0:
                try:
                    lane.verify_final()
                except (ValueError, OSError) as error:
                    lane.receipt.update(status="FAIL", reason=type(error).__name__)
                    code = 1
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native NGINX lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
    signal.signal(signal.SIGTERM, previous_sigterm)
    signal.signal(signal.SIGALRM, previous_alarm)
    if previous_timer[0]:
        signal.setitimer(signal.ITIMER_REAL,
                         max(0.001, previous_timer[0] - (time.monotonic() - started)),
                         previous_timer[1])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
