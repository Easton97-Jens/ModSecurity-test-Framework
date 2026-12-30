"""On-demand actual Rust HAProxy direct HTX / Core / native SDK HTTP/1 lane.

This bounded fixture does not qualify the complete direct profile,
H2/H3, CPU workers, hard-hang isolation, full configuration parity or load.
"""
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import signal
import sys
import tempfile
import threading
import time

from connector_native_tests import haproxy_native as native
from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLaneError, _artifact, _loaded_artifacts, _private_file,
)
from modsecurity_connector_ci.lib import active_test_inventory as active

PROFILE = "haproxy-rust-htx-direct-native"


class Lane(native.Lane):
    def __init__(self, args):
        super().__init__(args, profile=PROFILE, prefix="haproxy-direct-native-")
        self.receipt["qualification_scope"] = "bounded-direct-http1-single-owner"
        self.request_cases = {}

    def configuration_guards(self):
        rules = self.directory / "guard-rules.conf"
        _private_file(rules, native.RULES)
        self.input(rules)
        options = f"rules-file {rules} events-file {self.directory}/guard-events.jsonl phase4-mode safe"
        prefix = "global\n    nbthread {threads}\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client 2s\n    timeout server 2s\nfrontend config_guard\n    bind 127.0.0.1:19099\n    filter modsecurity-htx "
        suffix = "\n    default_backend application\nbackend application\n    server app 127.0.0.1:19100\n"
        cases = {
            "valid-safe": (options, 1, True),
            "valid-off": (options.replace("phase4-mode safe", "phase4-mode off"), 1, True),
            "default-off": (options.replace(" phase4-mode safe", ""), 1, True),
            "last-phase4": (options + " phase4-mode off", 1, True),
            "strict": (options.replace("phase4-mode safe", "phase4-mode strict"), 1, False),
            "invalid-mode": (options.replace("phase4-mode safe", "phase4-mode unknown"), 1, False),
            "duplicate-rules": (options + f" rules-file {rules}", 1, False),
            "duplicate-events": (options + f" events-file {self.directory}/duplicate.jsonl", 1, False),
            "mixed-modes": (options + f" response-companion-socket {self.socket_root}/mixed.sock", 1, False),
            "missing-value": ("rules-file", 1, False),
            "multiple-threads": (options, 2, False),
        }
        self.receipt["configuration_checks"] = []
        for name, (value, threads, success) in cases.items():
            path = self.directory / f"guard-{name}.cfg"
            _private_file(path, prefix.format(threads=threads) + value + suffix)
            self.input(path)
            command = [str(self.host), "-c", "-f", str(path)]
            with rust_invoke._open_log(self.directory / f"guard-{name}.stdout") as out:
                with rust_invoke._open_log(self.directory / f"guard-{name}.stderr") as err:
                    result = active._run_child(command, self.context.connector, self.environment, out, timeout=10, stderr=err)
            self.receipt["configuration_checks"].append({"name": name, "exit_code": result, "expected_success": success})
            if result != (0 if success else 1):
                raise NativeLaneError("actual direct native configuration control failed")
            self.bindings()
        invalid = self.directory / "guard-invalid-rules.conf"
        _private_file(invalid, "NotAModSecurityDirective\n")
        self.input(invalid)
        self.receipt["startup_refusals"] = []
        for name, selected in (("missing-rules", self.directory / "guard-missing-rules.conf"), ("invalid-rules", invalid)):
            path = self.directory / f"startup-{name}.cfg"
            _private_file(path, prefix.format(threads=1) + f"rules-file {selected}" + suffix)
            self.input(path)
            command = [str(self.host), "-db", "-f", str(path)]
            with rust_invoke._open_log(self.directory / f"startup-{name}.stdout") as out:
                with rust_invoke._open_log(self.directory / f"startup-{name}.stderr") as err:
                    result = active._run_child(command, self.context.connector, self.environment, out, timeout=10, stderr=err)
            self.receipt["startup_refusals"].append({"name": name, "exit_code": result, "expected_exit_code": 1})
            if result != 1:
                raise NativeLaneError("direct invalid native rules did not produce controlled startup refusal")
            self.bindings()

    def prepare_native_host(self):
        """Verify the selected build/SDK/compiler and native execution context."""
        review_path = self.input(self.args.haproxy_build_review)
        if _artifact(review_path)["sha256"] != self.args.haproxy_build_review_sha256 or review_path.stat().st_size > 65536:
            raise NativeLaneError("selected direct build review differs or exceeds bound")
        review = json.loads(review_path.read_text())
        root = self.context.connector
        contract_path = self.input(root / "connectors/haproxy/htx-overlay/version-contract.json")
        builder = self.input(root / "modsecurity-connectors/haproxy/tools/build-native.py")
        contract = json.loads(contract_path.read_text())
        native.verify_review(review, self.binding, contract, _artifact(builder)["sha256"])
        if review.get("native_engine_feature") is not True or \
                review.get("cargo_lock_sha256") != native.sha256((root / "Cargo.lock").read_bytes()) or \
                review.get("version_contract_sha256") != _artifact(contract_path)["sha256"]:
            raise NativeLaneError("direct engine feature, lock or version contract differs")
        library = (Path(self.environment["MODSECURITY_LIB_DIR"]) / "libmodsecurity.so").resolve(strict=True)
        sdk = _artifact(library)
        if review.get("native_sdk") != sdk:
            raise NativeLaneError("reviewed direct SDK differs from selected native library")
        self.input(library)
        self.receipt["artifacts"]["libmodsecurity"] = sdk
        for name in ("haproxy", "rust_staticlib"):
            record = review["artifacts"][name]
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("reviewed direct native artifact differs")
            self.input(Path(record["path"]))
            self.receipt["artifacts"][name] = record
        self.host = Path(review["artifacts"]["haproxy"]["path"])
        self.stage("host-version", [self.host, "-vv"])
        if not (self.directory / "host-version.stdout").read_text().startswith(f"HAProxy version {contract['version']}"):
            raise NativeLaneError("actual direct HAProxy version differs")
        self.stage("rust-compiler", ["rustc", "--version", "--verbose"])
        compiler = (self.directory / "rust-compiler.stdout").read_text().strip()
        if compiler != review["rust_compiler"]:
            raise NativeLaneError("selected direct filter compiler differs")
        self.receipt.update(rust_compiler=compiler, host_build_review_sha256=_artifact(review_path)["sha256"])
        self.stage("sdk-identity", ["cargo", "test", "--locked", "-p", "modsecurity-rs", "--test", "engine_lifecycle", "engine_is_libmodsecurity_3_0_18_or_newer", "--", "--exact", "--nocapture"], timeout=180)
        diagnostic = (self.directory / "sdk-identity.stderr").read_text()
        match = re.search(r"LIBMODSECURITY_RUNTIME_VERSION=([0-9]+\.[0-9]+\.[0-9]+)", diagnostic)
        if match is None or match[1] != self.args.modsecurity_version:
            raise NativeLaneError("actual direct modsecurity-rs SDK version differs")
        self.receipt["sdk_identity_probe_version"] = match[1]
        temporary = Path(os.environ["TMP_ROOT"]).resolve(strict=True)
        active.validate_output_root(root, temporary)
        self.socket_root = Path(tempfile.mkdtemp(prefix="hpd-", dir=temporary))
        self.stage("host-context", [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
            "--execution-context-only", "--connector", "haproxy", "--profile", PROFILE,
            "--runtime-root", self.directory, "--output-dir", self.directory / "preflight",
            "--uds-root", self.socket_root, "--uds-path", self.socket_root / "safe.sock"])

    def execute(self):
        self.prepare_native_host()
        self.configuration_guards()
        self.origin = native.Origin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, name="haproxy-direct-native-origin")
        self.origin_thread.start()
        self.scenario("off")
        self.scenario("safe")
        self.scenario("safe", native_limit=True)
        self.scenario("safe", request_limit=True)
        self.scenario("safe", late_drop=True)
        self.scenario("safe", disconnect="client")
        self.scenario("safe", disconnect="upstream")
        self.scenario("safe", graceful_stop=True)
        self.receipt["origin_errors"] = list(self.origin.errors)
        self.receipt["origin_observations"] = list(self.origin.observed)
        if self.origin.errors:
            raise NativeLaneError("actual direct fixture origin reported an error")
        observed = Counter(row["case"] for row in self.origin.observed)
        expected = Counter(check["name"] for scenario in self.receipt["scenarios"]
            for check in scenario["checks"] if not check["name"].endswith("-p1") and check["name"] not in self.request_cases)
        dispatch = {}
        for name, body in self.request_cases.items():
            rows = [row for row in self.origin.observed if row["case"] == name]
            if len(rows) > 1 or any(row["body_length"] != len(body) or row["body_sha256"] != native.sha256(body) for row in rows):
                raise NativeLaneError("direct streaming request-body dispatch repeats or alters original bytes")
            expected[name] = len(rows)
            dispatch[name] = len(rows)
        self.receipt["request_body_application_dispatch_count"] = dispatch
        if observed != expected or any(row["original_request_id"] != "original-header" for row in self.origin.observed):
            raise NativeLaneError("actual direct upstream requests or original headers differ")
        self.receipt.update(status="PASS", http_count=sum(len(s["checks"]) for s in self.receipt["scenarios"]),
            transaction_count=sum(len(s["native_transactions"]) for s in self.receipt["scenarios"]),
            original_event_count=sum(s["original_event_count"] for s in self.receipt["scenarios"]))
        return 0

    def scenario(self, mode, *, native_limit=False, request_limit=False, late_drop=False, disconnect=None, graceful_stop=False):
        label = disconnect + "-safe" if disconnect else "response-limit-safe" if native_limit else "request-limit-safe" if request_limit else "drop-safe" if late_drop else "drain-safe" if graceful_stop else mode
        abort_on_close = "    option abortonclose\n" if disconnect == "client" else ""
        directory = self.directory / label
        directory.mkdir(mode=0o700)
        events = directory / "events.jsonl"
        rules = directory / "rules.conf"
        text = native.RULES
        if native_limit:
            text = text.replace("SecResponseBodyLimit 1048576", "SecResponseBodyLimit 8")
        if request_limit:
            text = text.replace("SecRequestBodyLimit 1048576", "SecRequestBodyLimit 8").replace("SecRequestBodyNoFilesLimit 1048576", "SecRequestBodyNoFilesLimit 8")
        if late_drop:
            text = text.replace("id:884004,phase:4,deny,status:403,chain", "id:884004,phase:4,drop,chain")
        _private_file(rules, text)
        self.input(rules)
        front = native.free_port()
        config = directory / "haproxy.cfg"
        _private_file(config, f'''global
    nbthread 1
    maxconn 64
    log stdout format raw local0
defaults
    mode http
    log global
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend rust_front
    bind 127.0.0.1:{front}
    unique-id-format haproxy-htx-%rt
    log-format "rust-case=%[var(txn.rust_case)] transaction=%ID status=%ST"
    filter modsecurity-htx rules-file {rules} events-file {events} phase4-mode {mode}
    http-request set-var(txn.rust_case) req.hdr(X-Rust-Case)
    default_backend application
backend application
{abort_on_close}    server app 127.0.0.1:{self.origin.server_port}
''')
        self.input(config)
        self.stage(label + "-config", [self.host, "-c", "-f", config])
        host_name = label + "-host"
        environment = dict(self.environment, MSCONNECTOR_HAPROXY_HTX_RUN_ID=self.directory.name)
        host = self.launch(host_name, [self.host, "-db", "-f", config], environment)
        self.ready(host, front, host_name)
        host_pid = self.native_pid(host, self.host)
        mapped = _loaded_artifacts(host_pid, self.receipt["artifacts"], names=("haproxy", "libmodsecurity"))
        late_path = "/client-cancel" if disconnect == "client" else "/upstream-close" if disconnect == "upstream" else "/late"
        special = native_limit or request_limit or late_drop or disconnect or graceful_stop
        cases = [("late", late_path, b"", None, "GET", 200,
            None if disconnect else "abort_connection" if native_limit else "log_only",
            None if native_limit or disconnect else "884004", True)]
        if request_limit:
            cases = [("p2", "/p2-wait", b"pad=123456789012", None, "POST", 403, "deny", None, False)]
        if not special:
            cases = [
                ("allow", "/allow", b"", None, "GET", 200, None, None, False),
                ("p1", "/allow", b"", 1, "GET", 403, "deny", "884001", False),
                ("p2", "/p2-wait", b"stage=2", None, "POST", 403, "deny", "884002", False),
                ("p3", "/p3", b"", None, "GET", 403, "deny", "884003", False),
                ("redirect", "/redirect", b"", None, "GET", 302, "redirect", "884006", False),
                *cases,
                ("head", "/allow", b"", None, "HEAD", 200, None, None, False),
                ("bodyless204", "/204", b"", None, "GET", 204, None, None, False),
                ("bodyless304", "/304", b"", None, "GET", 304, None, None, False),
                ("interim", "/interim", b"", None, "GET", 200, None, None, False),
                ("interim-p3", "/interim-p3", b"", None, "GET", 403, "deny", "884003", False),
                ("interim-late", "/interim-late", b"", None, "GET", 200, "log_only", "884004", True),
                ("interim-coalesced", "/interim-coalesced", b"", None, "GET", 200, None, None, False),
            ]
        expectations, checks = {}, []
        for short, path, request_body, stage, method, status, action, rule, late in cases:
            name = label + "-" + short
            barrier = native.Barrier() if late else None
            if barrier:
                self.origin.barriers[name] = barrier
            request_barrier = None
            header_barrier = None
            if short == "p2":
                request_barrier = native.Barrier()
                self.origin.barriers[name] = request_barrier
                self.request_cases[name] = request_body
            if short in ("p3", "interim-p3", "redirect"):
                header_barrier = native.Barrier()
                self.origin.header_barriers[name] = header_barrier
            midstream = []
            def drain_host():
                os.kill(host_pid, signal.SIGUSR1)
                midstream.append({"native_host_pid": host_pid, "signal": "SIGUSR1", "active_response": True})
            try:
                observed = native.exchange(front, name, path, body=request_body, stage=stage, method=method,
                    barrier=barrier, client_cancel=disconnect == "client", after_prefix=drain_host if graceful_stop else None)
            finally:
                if request_barrier:
                    request_barrier.finish.set()
                if header_barrier:
                    header_barrier.finish.set()
            if disconnect == "client":
                deadline = time.monotonic() + 2
                found = False
                while time.monotonic() < deadline:
                    if events.exists():
                        with events.open("rb") as source:
                            raw = source.read(1024 * 1024 + 1)
                        if len(raw) > 1024 * 1024:
                            raise NativeLaneError("direct cancel evidence exceeds its bound")
                        found = any(json.loads(line).get("event") == "client_cancel"
                            for line in raw.splitlines(keepends=True) if line.endswith(b"\n"))
                        if found:
                            break
                    time.sleep(.01)
                barrier.finish.set()
                if not found:
                    raise NativeLaneError("actual reset was not observed on its original direct owner")
            incomplete = bool(native_limit or disconnect) and late
            body = native.PREFIX + native.TAIL if late else b"" if method == "HEAD" or status in (204, 304) else native.ORDINARY if status == 200 else None
            native.verify_physical(observed, status=status, body=body, late=late, incomplete=incomplete,
                location="https://example.test/next" if short == "redirect" else None)
            phases = ["request_headers"]
            if short != "p1":
                phases.append("request_body")
            if short not in ("p1", "p2"):
                phases.append("response_headers")
            if short not in ("p1", "p2", "p3", "interim-p3", "redirect"):
                phases.append("response_body")
            expectations[name] = {"name": name, "phases": phases, "action": action,
                "rule": rule, "visible": 0 if incomplete else status, "http_status": status,
                "error": "client_cancel" if disconnect == "client" else "upstream_disconnect" if disconnect == "upstream" else "body_limit" if native_limit or request_limit else None,
                "error_phase": "request_body" if request_limit else "response_body",
                "unfinished_response": bool(disconnect),
                "request_bytes": len(request_body) if short != "p1" else None,
                "response_bytes": len(native.PREFIX) if disconnect else len(body) if body is not None and "response_body" in phases else None}
            check = {"name": name, "body_length": len(observed["body"]),
                **{key: observed[key] for key in ("status", "message_framing_complete", "first_byte_before_eos", "first_prefix_bytes")}}
            checks.append(check)
            self.receipt["http_observations"].append(check)
        if not special:
            def parallel(index):
                name = label + f"-parallel-{index}"
                return name, native.exchange(front, name, "/allow")
            with ThreadPoolExecutor(max_workers=4) as executor:
                results = list(executor.map(parallel, range(4)))
            for name, observed in results:
                native.verify_physical(observed, body=native.ORDINARY)
                expectations[name] = {"name": name, "phases": ["request_headers", "request_body", "response_headers", "response_body"], "action": None, "rule": None, "visible": 200, "http_status": 200, "request_bytes": 0, "response_bytes": len(native.ORDINARY)}
                checks.append({"name": name, "status": 200, "body_length": len(native.ORDINARY), "message_framing_complete": True})
        if not graceful_stop:
            name = label + "-follow"
            observed = native.exchange(front, name, "/health")
            native.verify_physical(observed, body=b"ok")
            expectations[name] = {"name": name, "phases": ["request_headers", "request_body", "response_headers", "response_body"], "action": None, "rule": None, "visible": 200, "http_status": 200, "request_bytes": 0, "response_bytes": 2}
            checks.append({"name": name, "status": 200, "body_length": 2, "message_framing_complete": True})
        if graceful_stop:
            # The actual SIGUSR1 was delivered while this response was open.
            # Wait for that drain; a second signal can hit native teardown
            # after its handler was removed and is a different test stimulus.
            host.wait(timeout=6)
        teardown = [self.stop(host_name, host, signal.SIGUSR1)]
        associations = {}
        log = (self.directory / f"{host_name}.stdout").read_text()
        for name, identity, status in re.findall(r"rust-case=([a-z0-9-]+) transaction=(haproxy-htx-[0-9]+) status=([0-9]+)", log):
            if name in associations:
                raise NativeLaneError("actual direct host repeats request association")
            associations[name] = (identity, int(status))
        if set(associations) != set(expectations) or len({v[0] for v in associations.values()}) != len(expectations):
            raise NativeLaneError("actual direct case-to-transaction association is incomplete")
        if any(associations[name][1] != case["http_status"] for name, case in expectations.items()):
            raise NativeLaneError("actual direct host status differs from client observation")
        raw = events.read_bytes()
        if len(raw) > 1024 * 1024 or not raw.endswith(b"\n") or events.lstat().st_mode & 0o077:
            raise NativeLaneError("direct events are not bounded, private and complete")
        rows = [json.loads(line) for line in raw.splitlines()]
        expected = {associations[name][0]: case for name, case in expectations.items()}
        transactions = native.verify_events(rows, run_id=self.directory.name, host_pid=host_pid,
            expected=expected, integration_mode="htx-filter", transaction_pattern=r"haproxy-htx-[0-9]+")
        self.receipt["scenarios"].append({"name": label, "checks": checks,
            "native_transactions": transactions, "original_event_count": len(rows),
            "loaded_sdk": mapped, "teardown": teardown, "native_host_pid": host_pid,
            "host_wrapper_pid": host.pid, "midstream_teardown": midstream})
        self.bindings()

    def cleanup(self):
        super().cleanup()
        # server_close has now joined every origin request thread. A producer
        # error arriving during teardown must remain visible and fail the run.
        if self.origin is not None:
            self.receipt["origin_errors"] = list(self.origin.errors)
            self.receipt["origin_observations"] = list(self.origin.observed)
            if self.origin.errors:
                raise NativeLaneError("actual direct fixture origin reported an error after cleanup")


def main(argv=None):
    return native.main(argv, lane_factory=Lane)


if __name__ == "__main__":
    raise SystemExit(main())
