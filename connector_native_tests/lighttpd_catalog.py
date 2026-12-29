"""Run two unchanged original P1 YAMLs on separate Rust lighttpd profiles.

Stock uses one original request per one-shot sidecar process. Patched uses its
reviewed native ABI-2 host. This is not a full-profile or buffered-P2 lane.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import threading
import time

from connector_native_tests import catalog_cases, lighttpd_patched_native as patched
from connector_native_tests import lighttpd_stock_native as stock, rust_invoke
from connector_native_tests.native_common import NativeLaneError, _artifact, _loaded_artifacts, _private_file
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.runners import runner_core as core

CASE_NAMES = ("deny_header_marker_403", "deny_with_alternative_status")
MAX_OUTPUT = 1024 * 1024


def selection(paths, framework):
    selected = catalog_cases.load_cases(paths, framework)
    if any("request_body_buffered" in case.document.get("required_capabilities", []) for case in selected):
        raise NativeLaneError("lighttpd streaming profiles cannot satisfy buffered request-body catalogue cases")
    expected = {(framework / "tests/cases/no-crs-baseline" / (name + ".yaml")).resolve() for name in CASE_NAMES}
    if len(selected) != 2 or {case.path for case in selected} != expected or any(case.phase != "phase1" for case in selected):
        raise NativeLaneError("lighttpd catalogue requires exactly the two original baseline P1 cases")
    return selected


def materialize_rules(selected, framework, directory):
    selected.verify_unchanged()
    rules, audit = directory / "rules.conf", directory / "audit.log"
    audit_directory = directory / "audit"
    audit_directory.mkdir(mode=0o700)
    core.write_rules_file(selected.document, rules, output_root=directory,
        audit_log_file=audit, audit_log_dir=audit_directory,
        rules_preamble_file=framework / "tests/rules/no-crs-baseline.conf")
    _private_file(audit, "")
    return rules, audit


def private_bytes(path, value):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(value)


def private_output(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > MAX_OUTPUT:
        raise NativeLaneError("lighttpd catalogue output is not bounded and private")
    with path.open("rb") as source:
        raw = source.read(MAX_OUTPUT + 1)
    if len(raw) > MAX_OUTPUT:
        raise NativeLaneError("lighttpd catalogue output exceeds its bound")
    return raw


def request(port, selected):
    selected.verify_unchanged()
    document = selected.document
    body = core.request_body_bytes(document)
    entries = core.request_header_entries(document)
    if "host" not in {name.lower() for name, _ in entries}:
        entries = [*entries, ("Host", "example.test")]
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.putrequest(document["request"].get("method", "GET"), document["request"]["path"],
                          skip_host=True, skip_accept_encoding=True)
        for name, value in entries:
            client.putheader(name, str(value))
        client.endheaders(body or None)
        response = client.getresponse()
        length, truncated = response.length, False
        try:
            payload = response.read(catalog_cases.MAX_ENTITY + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = error.partial, True
        truncated |= length is not None and len(payload) < length
        if len(payload) > catalog_cases.MAX_ENTITY:
            raise NativeLaneError("lighttpd original response exceeds its bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "transport": "http_status", "identity": response.getheader("X-Msconnector-Host-Transaction-Id")}
    finally:
        client.close()


def case_events(selected, rows, *, route, run_id, host_pid, response_identity=None):
    identities = {row.get("transaction_id") for row in rows}
    if len(identities) != 1:
        raise NativeLaneError("lighttpd original exchange has missing or extra native transactions")
    identity = next(iter(identities))
    if any((row.get("uri"), row.get("method")) !=
           (selected.document["request"]["path"], selected.document["request"]["method"])
           for row in rows if row.get("event") != "transaction_cleanup"):
        raise NativeLaneError("lighttpd native transaction changed the original request")
    if route == "stock":
        # The unchanged Core fallback is per Runtime, not PID-bearing. A new
        # one-shot process and its snapshot bind this first original exchange.
        if identity != "lighttpd-1":
            raise NativeLaneError("stock first original transaction lost its Core fallback identity")
        result = stock.verify_events(rows, identity=identity, run_id=run_id,
            phases=["request_headers"], action="rate_limit" if selected.expect["status"] == 429 else "deny",
            visible=selected.expect["status"], rule=str(selected.expect["rule_id"]),
            error=False, committed=False)
        return identity, {"case": selected.case_id, "transaction_id": identity,
            "native_owner_pid": host_pid, "original_event_count": len(rows), **result}
    if route != "patched" or not isinstance(identity, str) or \
            not re.fullmatch(rf"lighttpd-{host_pid}-[1-9][0-9]*", identity) or response_identity != identity:
        raise NativeLaneError("patched original response lost its trusted native host identity")
    expected = {identity: {"name": selected.case_id, "phases": ["request_headers"],
        "action": "deny", "rule": str(selected.expect["rule_id"]), "visible": selected.expect["status"]}}
    result = patched.verify_events(rows, run_id=run_id, host_pid=host_pid,
        expected=expected, connector="lighttpd", integration_mode="patched-native-lighttpd",
        transaction_pattern=rf"lighttpd-{host_pid}-[1-9][0-9]*")
    return identity, result[0]


class CatalogueInputs:
    def __init__(self, args, *, selected):
        for case in selected:
            case.verify_unchanged()
        super().__init__(args)
        self.selected = tuple(selected)
        self.receipt.update(selection_mode="existing_framework_yaml", catalogue_route=args.route,
            qualification_scope="two-original-p1-http1-single-owner",
            catalogue=[case.binding() for case in self.selected],
            original_rules_requests_expectations=True, added_correlation_header=None)
        for case in self.selected:
            self.input(case.path)
        for relative in ("tests/rules/no-crs-baseline.conf", "tests/cases/no-crs-baseline/catalog.json",
                         "ci/lib/runtime_path_safety.py", "ci/lib/generated_report_utils.py"):
            self.input(self.context.tests / relative)
        for directory in ("tests/runners", "tests/normalizers"):
            for path in sorted((self.context.tests / directory).glob("*.py")):
                self.input(path)

    def original_inputs(self, selected):
        directory = self.directory / selected.case_id
        directory.mkdir(mode=0o700)
        rules, audit = materialize_rules(selected, self.context.tests, directory)
        self.input(rules)
        return directory, rules, audit

    def original_response(self, selected, directory, port):
        observed = request(port, selected)
        body = directory / "response.body"
        private_bytes(body, observed["body"])
        projection = {key: value for key, value in observed.items() if key != "body"}
        projection.update(body_length=len(observed["body"]),
                          body_sha256=hashlib.sha256(observed["body"]).hexdigest())
        check = {"name": selected.case_id, "catalogue": selected.binding(), "body_path": str(body),
                 "body_artifact": _artifact(body), "observed": projection, "status": "FAIL"}
        self.receipt["checks"].append(check)
        return observed, check

    def original_finish(self, selected, check, directory, audit, *, pid, route, mapped, teardown):
        events = directory / "events.jsonl"
        raw = private_output(events)
        if not raw.endswith(b"\n"):
            raise NativeLaneError("lighttpd original event output is incomplete")
        rows = [stock.decode_json(line) for line in raw.splitlines()]
        identity, transaction = case_events(selected, rows, route=route,
            run_id=self.directory.name, host_pid=pid, response_identity=check["observed"]["identity"])
        private_output(audit)
        errors = catalog_cases.assert_observation(selected, check["observed"],
            body_file=Path(check["body_path"]), audit_file=audit, rows=rows)
        check.update(transaction_id=identity, native_owner_pid=pid, errors=errors,
                     audit_rule_id=selected.expect["rule_id"], audit_artifact=_artifact(audit),
                     status="FAIL" if errors else "PASS")
        if errors:
            raise NativeLaneError("unchanged lighttpd original failed: " + selected.case_id)
        self.input(events)
        self.input(audit)
        self.receipt["scenarios"].append({"name": selected.case_id, "native_owner_pid": pid,
            "loaded_sdk": mapped, "native_transactions": [transaction],
            "original_event_count": len(rows), "event_artifact": _artifact(events), "teardown": teardown})
        return identity

    def verify_final(self):
        self.bindings()
        for record in self.receipt["artifacts"].values():
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("selected lighttpd catalogue artifact changed")
        if len(self.receipt["checks"]) != 2 or any(check["status"] != "PASS" for check in self.receipt["checks"]):
            raise NativeLaneError("lighttpd catalogue lost one of its original cases")
        self.receipt.update(status="PASS", http_count=2, transaction_count=2,
            original_event_count=sum(item["original_event_count"] for item in self.receipt["scenarios"]),
            runtime_inputs={str(path): digest for path, digest in self.inputs.items()})


class StockLane(CatalogueInputs, stock.Lane):
    def execute(self):
        self.prepare_native_host()
        host, upstream, access = self.start_host("original-stock-host")
        self.access_paths = [access]
        for selected in self.selected:
            directory, rules, audit = self.original_inputs(selected)
            events, configuration = directory / "events.jsonl", directory / "runtime.conf"
            _private_file(configuration, f"enabled=on\nrules_file={rules}\n"
                "request_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode=off\n"
                f"event_path={events}\nmax_event_json_bytes=16384\n")
            self.input(configuration)
            name = selected.case_id + "-service"
            process, port, path, binding, mapped = self.start_service(name, configuration, upstream)
            _, check = self.original_response(selected, directory, port)
            snapshot = self.snapshot(path)
            if mapped != _loaded_artifacts(process.pid, self.receipt["artifacts"]):
                raise NativeLaneError("stock original service mapping changed during exchange")
            self.stop(name, process)
            identity = self.original_finish(selected, check, directory, audit, pid=process.pid,
                route="stock", mapped=mapped, teardown=self.receipt["cleanup"][name])
            stock.verify_snapshot(snapshot, identity=identity, binding=binding, allow=False,
                request_bytes=0, response_bytes=0, phases=["P1"],
                decision="rate_limit" if selected.expect["status"] == 429 else "block",
                contract_action="rate_limit" if selected.expect["status"] == 429 else "deny", error_class="none")
            self.receipt["scenarios"][-1].update(snapshot=snapshot, snapshot_artifact=_artifact(path))
        self.receipt["hosts"][0]["final_mappings"] = self.host_maps(host, proxy=False)
        self.stop("original-stock-host", host)
        return 0

    def verify_final(self):
        for path in self.access_paths:
            raw = path.read_bytes()
            if len(raw) > MAX_OUTPUT or raw:
                raise NativeLaneError("stock original P1 denial reached the lighttpd backend")
        self.receipt.update(backend_requests=0, origin_observations=[],
            protected_attestation_profile_claimed=False, native_patched_plugin_qualified=False)
        super().verify_final()


class OriginalOrigin(patched.Origin):
    def __init__(self):
        super().__init__()
        self.RequestHandlerClass = OriginalOriginHandler


class OriginalOriginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self):
        with self.server.lock:
            self.server.observed.append({"method": self.command, "path": self.path})
            self.server.errors.append("unexpected original P1 origin dispatch")
        self.send_error(502)
        self.close_connection = True

    do_GET = respond


class PatchedLane(CatalogueInputs, patched.Lane):
    def execute(self):
        self.prepare_native_host()
        self.origin = OriginalOrigin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, name="lighttpd-catalogue-origin")
        self.origin_thread.start()
        for selected in self.selected:
            directory, rules, audit = self.original_inputs(selected)
            port = patched.free_port()
            config = self.configuration(directory, rules, port=port, upstream=self.origin.server_port)
            name = selected.case_id + "-host"
            self.stage(name + "-configuration", [self.host, "-tt", "-f", config, "-m", self.modules])
            environment = dict(self.environment, MSCONNECTOR_LIGHTTPD_NATIVE_RUN_ID=self.directory.name)
            process = self.launch(name, [self.host, "-D", "-f", config, "-m", self.modules], environment)
            native_pid = self.ready(process, port, directory / "host.pid")
            mapped = _loaded_artifacts(native_pid, self.receipt["artifacts"], names=("lighttpd", "module", "libmodsecurity"))
            _, check = self.original_response(selected, directory, port)
            teardown = self.stop(name, process)
            self.original_finish(selected, check, directory, audit, pid=native_pid,
                route="patched", mapped=mapped, teardown=teardown)
        if self.origin.observed or self.origin.errors:
            raise NativeLaneError("patched original P1 denial reached the origin")
        return 0


def run_lane(args, *, selected, lane_factory=None):
    previous_term = signal.signal(signal.SIGTERM, active._termination_requested)
    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("lighttpd original catalogue lane", 600)
    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started, lane, code = time.monotonic(), None, 1
    try:
        factory = lane_factory or {"stock": StockLane, "patched": PatchedLane}[args.route]
        lane = factory(args, selected=selected)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = interruption.code if isinstance(interruption, SystemExit) and isinstance(interruption.code, int) else 130
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status="FAIL", reason="bounded_stage_timeout")
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        code = 1
        if lane:
            lane.receipt.update(status="FAIL", reason=type(error).__name__)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                if code == 0:
                    lane.verify_final()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                lane.receipt.update(status="FAIL", cleanup_error=type(error).__name__)
                code = 1
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native lighttpd catalogue: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL, max(.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--route", choices=("stock", "patched"), required=True)
    parser.add_argument("--case", type=Path, action="append", required=True)
    parser.add_argument("--lighttpd-build-review", type=Path, required=True)
    parser.add_argument("--lighttpd-build-review-sha256", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    args = parser.parse_args(argv)
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("lighttpd catalogue requires explicit ON_DEMAND_TESTS=1")
    try:
        selected = selection(args.case, ConnectorContext.from_environment().tests)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return run_lane(args, selected=selected)


if __name__ == "__main__":
    raise SystemExit(main())
