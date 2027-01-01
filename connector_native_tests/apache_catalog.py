"""Run the baseline trio, original pass-through singletons or explicit original P3/P4 cases on Rust Apache."""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import shutil
import re
import stat

from connector_native_tests import apache_native, catalog_cases, rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact, _validate_events,
)
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.runners import runner_core as core


CASE_NAMES = (
    "deny_header_marker_403", "deny_with_alternative_status", "deny_request_body_marker_403",
)
PHASE3_PATH = "tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml"
PHASE4_PATH = "tests/cases/no-crs-baseline/deny_response_body_marker_403.yaml"
SINGLETON_PATHS = (
    "tests/cases/response/body/response_body_pass.yaml",
    "tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml",
    PHASE3_PATH,
)
_request = apache_native._request
MAX_OUTPUT = 1024 * 1024


def selection(paths, framework, *, buffered_p4=False):
    phase3 = framework / PHASE3_PATH
    candidate = (paths[0] if paths[0].is_absolute() else framework / paths[0]) if len(paths) == 1 else None
    if type(buffered_p4) is not bool:
        raise NativeLaneError("Apache buffered P4 selection must be boolean")
    buffered_paths = {(framework / PHASE4_PATH).resolve(), (framework / SINGLETON_PATHS[0]).resolve()}
    if buffered_p4 and (candidate is None or candidate.resolve() not in buffered_paths):
        raise NativeLaneError("Apache buffered P4 requires its exact original deny or allow singleton")
    selected = catalog_cases.load_cases(paths, framework,
        origin_response_headers=candidate is not None and candidate.resolve() == phase3.resolve(),
        origin_response_content_type=buffered_p4)
    expected = {(framework / "tests/cases/no-crs-baseline" / (name + ".yaml")).resolve()
                for name in CASE_NAMES}
    if len(selected) == 1 and selected[0].path in {
            (framework / name).resolve() for name in SINGLETON_PATHS} | ({
                (framework / PHASE4_PATH).resolve()} if buffered_p4 else set()):
        return selected
    if {case.path for case in selected} != expected:
        raise NativeLaneError("Apache catalogue requires the baseline trio or one allowed original singleton")
    if any(case.document["rules"] != selected[0].document["rules"] for case in selected):
        raise NativeLaneError("Apache catalogue requires the originals' identical rule blocks")
    return selected


def request(port, selected):
    document = selected.document
    body = core.request_body_bytes(document)
    return _request(port, document["request"]["path"],
                    method=document["request"].get("method", "GET"),
                    headers=core.request_headers(document), body=body or None)


def case_groups(selected, rows, run_id, worker_pids):
    groups = _validate_events(rows, run_id, worker_pids, connector="apache",
                              integration_mode="native-httpd-module", id_prefix="httpd")
    if len(groups) != len(selected) + 1:
        raise NativeLaneError("Apache catalogue requires the selected original transactions and one readiness")
    by_path = {}
    for identity, events in groups.items():
        requests = {(row.get("uri"), row.get("method")) for row in events
                    if row.get("event") != "transaction_cleanup"}
        if len(requests) != 1:
            raise NativeLaneError("Apache native transaction changed its original request identity")
        path_method = next(iter(requests))
        if path_method in by_path:
            raise NativeLaneError("Apache request has more than one native transaction")
        by_path[path_method] = identity
    try:
        readiness = by_path.pop(("/allow", "GET"))
        cases = {case.case_id: by_path.pop((case.document["request"]["path"],
                                          case.document["request"]["method"])) for case in selected}
    except KeyError as error:
        raise NativeLaneError("Apache original case or separate readiness transaction is missing") from error
    if by_path:
        raise NativeLaneError("Apache catalogue has an unaccounted native transaction")
    if any(row.get("event") == "engine_decision" for row in groups[readiness]):
        raise NativeLaneError("Apache readiness received a native intervention")
    return groups, cases, readiness


def original_request_body_errors(selected, rows):
    """P2 offers/retains the whole request before content; inspected stays0 by contract."""
    if selected.phase != "phase2":
        return []
    decisions = [row for row in rows if row.get("event") == "engine_decision"]
    outcomes = [row for row in rows if row.get("event") == "phase2_intervention"]
    size = len(core.request_body_bytes(selected.document))
    expected = {"phase": "request_body", "rule_id": str(selected.expect["rule_id"]),
                "http_status": selected.expect["status"], "requested_action": "deny",
                "body_bytes_seen": size, "body_bytes_inspected": 0}
    valid = len(decisions) == len(outcomes) == 1 and all(
        all(row.get(key) == value for key, value in expected.items())
        and row.get("eos_seen") is True and row.get("body_truncated") is False
        and all(row.get(key) is False for key in ("headers_sent", "body_started", "response_committed"))
        and row.get("body_limit_outcome") in {None, "", "none", "at_limit"}
        for row in decisions + outcomes)
    if valid:
        outcome = outcomes[0]
        valid = outcome.get("actual_action") == "deny" \
            and outcome.get("visible_http_status") == selected.expect["status"] \
            and outcome.get("transport_result") == "http_status" \
            and outcome.get("connection_aborted") is False
    return [] if valid else ["Apache original P2 lacks complete offered-body/EOS or actual pre-content denial"]


def buffered_capture_contract(selected):
    """Exact-location directives leave readiness and streaming defaults unchanged."""
    selected.verify_unchanged()
    if selected.phase != "phase4":
        raise NativeLaneError("buffered Apache materialization requires an original P4 case")
    target = selected.document["request"]["path"]
    pattern = re.escape(target).replace(r"\-", "-")
    directives = (f'<LocationMatch "^{pattern}$">\n'
                  '    modsecurity_response_body_mode buffered\n'
                  f'    modsecurity_response_capture_limit {catalog_cases.MAX_ENTITY}\n'
                  '</LocationMatch>\n')
    return directives, {"mode": "buffered", "capture_limit": catalog_cases.MAX_ENTITY,
                        "path": target, "directives_sha256": hashlib.sha256(directives.encode()).hexdigest()}


def original_response_body_errors(selected, rows, body_file):
    """Require the real complete P4 before replay or before a generated denial."""
    payload = core.response_body(selected.document).encode()
    size = len(payload)
    disruptive = selected.expect.get("intervention") in {"deny", "block", "redirect"}
    decisions = [row for row in rows if row.get("event") == "engine_decision"]
    outcomes = [row for row in rows if row.get("event") == "phase4_intervention"]
    if disruptive:
        required = {"phase": "response_body", "rule_id": str(selected.expect["rule_id"]),
                    "http_status": selected.expect["status"], "requested_action": "deny"}
        evidence = decisions + outcomes
        valid = len(decisions) == len(outcomes) == 1
    else:
        required = {"phase": "response_body", "requested_action": "allow"}
        evidence = [row for row in rows if row.get("event") == "phase_complete"
                    and row.get("phase") == "response_body"]
        valid = not decisions and not outcomes and len(evidence) == 1
    required.update(body_bytes_seen=size, body_bytes_inspected=size, original_http_status=200)
    valid = valid and all(all(row.get(key) == value for key, value in required.items())
        and row.get("eos_seen") is True and row.get("body_truncated") is False
        and all(row.get(key) is False for key in ("headers_sent", "body_started", "response_committed"))
        and row.get("body_limit_outcome") in {None, "", "none", "at_limit"} for row in evidence)
    if valid and disruptive:
        outcome = outcomes[0]
        valid = outcome.get("actual_action") == "deny" \
            and outcome.get("visible_http_status") == selected.expect["status"] \
            and outcome.get("transport_result") == "http_status" \
            and outcome.get("connection_aborted") is False
    body = output_bytes(body_file)
    valid = valid and (payload not in body if disruptive else body == payload)
    return [] if valid else ["Apache original P4 lacks complete precommit inspection, denial or exact once replay"]


def private_bytes(path, payload):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(payload)


def output_bytes(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) & 0o077 \
            or metadata.st_size > MAX_OUTPUT:
        raise NativeLaneError("Apache catalogue output is not a bounded private regular file")
    with path.open("rb") as source:
        raw = source.read(MAX_OUTPUT + 1)
    if len(raw) > MAX_OUTPUT:
        raise NativeLaneError("Apache catalogue output exceeds its bound")
    return raw


class Lane(apache_native.Lane):
    def __init__(self, args):
        if os.environ.get("ON_DEMAND_TESTS") != "1":
            raise NativeLaneError("Apache catalogue requires explicit ON_DEMAND_TESTS=1")
        buffered_p4 = getattr(args, "buffered_p4", False)
        selected = selection(args.case, ConnectorContext.from_environment().tests, buffered_p4=buffered_p4)
        super().__init__(args)
        self.selected, self.buffered_p4 = selected, buffered_p4
        self.environment["CARGO_NET_OFFLINE"] = "true"
        self.receipt.update(selection_mode="existing_framework_yaml",
                            catalogue=[case.binding() for case in selected],
                            original_rules_requests_expectations=True,
                            added_correlation_header=None)
        for case in selected:
            self.input(case.path)
        for directory in ("tests/runners", "tests/normalizers"):
            for path in sorted((self.context.tests / directory).glob("*.py")):
                self.input(path)
        for name in ("ci/lib/runtime_path_safety.py", "ci/lib/generated_report_utils.py"):
            self.input(self.context.tests / name)
        if len(selected) == 3 or selected[0].path in {
                (self.context.tests / PHASE3_PATH).resolve(), (self.context.tests / PHASE4_PATH).resolve()}:
            for name in ("tests/rules/no-crs-baseline.conf", "tests/cases/no-crs-baseline/catalog.json"):
                self.input(self.context.tests / name)

    def input(self, path):
        self.inputs[path] = rust_invoke._source_digest(path)

    def bindings(self):
        super().bindings()
        for case in getattr(self, "selected", ()):
            case.verify_unchanged()
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("Apache catalogue source or static input changed")

    def write_primary_rules(self, path, *, state, worker, group):
        for case in self.selected:
            case.verify_unchanged()
        if any(case.document["rules"] != self.selected[0].document["rules"] for case in self.selected):
            raise NativeLaneError("Apache original rule blocks differ")
        self.audit_file = audit_dir = preamble = None
        if len(self.selected) == 3 or (getattr(self, "buffered_p4", False)
                and self.selected[0].path == (self.context.tests / PHASE4_PATH).resolve()):
            audit_dir = state / "audit"
            audit_dir.mkdir(mode=0o700)
            self.audit_file = state / "audit.log"
            preamble = self.context.tests / "tests/rules/no-crs-baseline.conf"
        elif self.selected[0].path == (self.context.tests / PHASE3_PATH).resolve():
            preamble = self.context.tests / "tests/rules/no-crs-baseline.conf"
        rendered = self.worker_root / "catalogue-rules.conf"
        core.write_rules_file(self.selected[0].document, rendered, output_root=self.worker_root,
                              audit_log_file=self.audit_file, audit_log_dir=audit_dir,
                              rules_preamble_file=preamble)
        if self.audit_file is not None:
            private_bytes(self.audit_file, b"")
        raw = rendered.read_bytes()
        private_bytes(path, raw)
        if path.read_bytes() != raw:
            raise NativeLaneError("Apache materialized rules changed during private transfer")
        rendered.unlink()
        if audit_dir is not None:
            os.chown(audit_dir, worker.pw_uid, group.gr_gid)
            self.receipt["audit_materialization"] = {
                "source_path": str(self.audit_file), "storage_directory": str(audit_dir),
                "rules_path": str(path), "rules_sha256": hashlib.sha256(raw).hexdigest(),
                "shared_identical_original_rules": True,
                "worker_uid": worker.pw_uid, "worker_gid": group.gr_gid}
        else:
            self.receipt["rules_materialization"] = {
                "rules_path": str(path), "rules_sha256": hashlib.sha256(raw).hexdigest(),
                "rules_preamble": _artifact(preamble) if preamble is not None else None,
                "audit_log_file": None, "audit_log_dir": None}

    def populate_document_root(self, docroot):
        if len(self.selected) == 1:
            return
        for case in self.selected:
            path = docroot / case.document["request"]["path"].lstrip("/")
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            path.write_bytes(core.response_body(case.document).encode())
            path.chmod(0o444)

    def backend_handler(self):
        if len(self.selected) == 3:
            lane = self
            lane.receipt["backend_requests"] = []
            original = super().backend_handler()

            class ObservedEcho(original):
                def do_POST(self):
                    lane.receipt["backend_requests"].append({"method": self.command, "path": self.path})
                    return super().do_POST()

                def do_GET(self):
                    lane.receipt["backend_requests"].append({"method": self.command, "path": self.path})
                    return super().do_GET()

            return ObservedEcho
        lane = self
        document = self.selected[0].document
        payload = core.response_body(document).encode()
        target = document["request"]["path"]
        headers = catalog_cases.origin_response_header_entries(document)
        buffered = getattr(self, "buffered_p4", False)
        content_type = catalog_cases.origin_response_content_type_value(document) if buffered else "text/plain"
        self.receipt["backend_requests"] = []
        if buffered:
            self.receipt["backend_responses"] = []

        class Original(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                lane.receipt["backend_requests"].append({"method": self.command, "path": self.path})
                if self.path != target:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                written = self.wfile.write(payload)
                if buffered:
                    lane.receipt["backend_responses"].append({
                        "method": self.command, "path": self.path, "status": 200,
                        "content_type": content_type, "content_length": len(payload),
                        "body_sha256": hashlib.sha256(payload).hexdigest(), "bytes_written": written})

            def log_message(self, _format, *_args):
                pass

        return Original

    def additional_proxy_configuration(self):
        if len(self.selected) == 3:
            return super().additional_proxy_configuration()
        target = self.selected[0].document["request"]["path"]
        if target == "/":
            proxy = f'ProxyPassMatch "^/$" http://127.0.0.1:{self.backend.server_port}/\n'
        else:
            pattern = re.escape(target).replace(r"\-", "-")
            proxy = f'ProxyPassMatch "^({pattern})$" http://127.0.0.1:{self.backend.server_port}$1\n'
        if not getattr(self, "buffered_p4", False):
            return proxy
        directives, contract = buffered_capture_contract(self.selected[0])
        self.receipt["response_capture_configuration"] = contract
        return proxy + directives

    def verify_buffered_origin(self):
        selected = self.selected[0]
        _, contract = buffered_capture_contract(selected)
        if self.receipt.get("response_capture_configuration") != contract:
            raise NativeLaneError("Apache original P4 lacks its actual bounded buffered configuration")
        document = selected.document
        payload = core.response_body(document).encode()
        expected = {"method": document["request"]["method"], "path": document["request"]["path"],
                    "status": 200, "content_type": catalog_cases.origin_response_content_type_value(document),
                    "content_length": len(payload), "body_sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes_written": len(payload)}
        if self.receipt.get("backend_responses") != [expected]:
            raise NativeLaneError("Apache original P4 lacks one complete unchanged origin response")

    def prepare_compiler(self):
        tools = {}
        for name in ("rustc", "cargo"):
            executable = shutil.which(name, path=self.environment.get("PATH"))
            if executable is None:
                raise NativeLaneError("Apache catalogue requires installed physical Rust tools")
            physical = Path(executable).resolve(strict=True)
            if physical.name != name:
                raise NativeLaneError("Apache catalogue requires physical tools without rustup aliases")
            tools[name] = _artifact(physical)
        self.stage("rust-compiler", [tools["rustc"]["path"], "--version", "--verbose"])
        self.receipt["compiler_tools"] = tools
        self.receipt["rust_compiler"] = (self.directory / "rust-compiler.stdout").read_text().strip()

    def execute(self):
        self.prepare_compiler()
        prepared = self.prepare_runtime()
        if isinstance(prepared, int):
            return prepared
        port, ready, _, _, _ = prepared
        if ready["body"] != b"ordinary-response\n" or ready["truncated"]:
            raise NativeLaneError("Apache catalogue readiness response differs")
        self.receipt["readiness"] = {key: value for key, value in ready.items() if key != "body"}
        self.receipt["readiness"]["body_length"] = len(ready["body"])
        module = self.receipt["artifacts"]["module"]["path"]
        self.stage("module-producer", ["/usr/bin/readelf", "-p", ".comment", module])
        producer = (self.directory / "module-producer.stdout").read_text().strip()
        version = self.receipt["rust_compiler"].splitlines()[0].split()[1]
        if "rustc version " + version + " " not in producer:
            raise NativeLaneError("Apache module producer differs from the selected physical compiler")
        self.receipt["module_producer"] = producer
        for index, case in enumerate(self.selected, 1):
            case.verify_unchanged()
            response = request(port, case)
            body = self.directory / f"case-{index}.body"
            private_bytes(body, response["body"])
            public = {key: value for key, value in response.items() if key != "body"}
            public.update(body_length=len(response["body"]),
                          body_sha256=hashlib.sha256(response["body"]).hexdigest())
            self.receipt["checks"].append({"name": case.case_id, "catalogue": case.binding(),
                                           "body_path": str(body), "observed": public,
                                           "status": "NOT_VERIFIED"})
        return 0

    def cleanup(self):
        # Stop and drain through the existing owner before retaining worker output.
        # Then invoke its unchanged projection cleanup, with no live host remaining.
        worker_root = self.worker_root
        self.worker_root = None
        try:
            super().cleanup()
        finally:
            self.worker_root = worker_root
        audit = getattr(self, "audit_file", None)
        if audit is not None and audit.exists():
            raw = output_bytes(audit)
            metadata = audit.stat()
            private_bytes(self.directory / "audit.log", raw)
            self.receipt["audit_output"] = {
                "source_path": str(audit), "owner_uid": metadata.st_uid,
                "owner_gid": metadata.st_gid, "bytes": len(raw),
                "retained": _artifact(self.directory / "audit.log")}
        NativeLane.cleanup(self)

    def verify_final(self):
        self.verify_runtime_artifacts()
        if not self.receipt["cleanup"].get("process_group_gone") or \
                not self.receipt["cleanup"].get("worker_projection_removed"):
            raise NativeLaneError("Apache catalogue cleanup is incomplete")
        for tool in self.receipt["compiler_tools"].values():
            if _artifact(Path(tool["path"])) != tool:
                raise NativeLaneError("Apache physical compiler tool changed")
        event_file = self.directory / "events.jsonl"
        rows = [json.loads(line) for line in output_bytes(event_file).splitlines()]
        if len(rows) > 4096:
            raise NativeLaneError("Apache event count exceeds its existing bound")
        scoped = self.directory / "scoped-events.jsonl"
        if scoped.exists() and output_bytes(scoped):
            raise NativeLaneError("Apache catalogue unexpectedly executed a scoped fixture")
        workers = {worker["pid"] for worker in self.receipt["workers"]}
        groups, cases, readiness = case_groups(self.selected, rows, self.directory.name, workers)
        audit = None
        if len(self.selected) == 3:
            if self.receipt.get("backend_requests") != []:
                raise NativeLaneError("Apache original early-denial trio reached its echo origin")
            audit = self.directory / "audit.log"
            if _artifact(audit) != self.receipt["audit_output"]["retained"]:
                raise NativeLaneError("retained original audit output changed")
        elif self.receipt.get("backend_requests") != [{
                "method": self.selected[0].document["request"]["method"],
                "path": self.selected[0].document["request"]["path"]}]:
            raise NativeLaneError("Apache singleton requires exactly one original backend request")
        if getattr(self, "buffered_p4", False):
            self.verify_buffered_origin()
            if self.selected[0].expect.get("audit_log", {}).get("required"):
                audit = self.directory / "audit.log"
                if self.receipt.get("audit_output", {}).get("retained") != _artifact(audit):
                    raise NativeLaneError("retained original P4 audit output changed or is absent")
        self.verify_catalogue(groups, cases, audit)
        self.receipt["thread_ownership"] = apache_native.validate_access(
            self.directory / "requests.log", groups, self.receipt["workers"],
            [{"name": "readiness", "observed": self.receipt["readiness"]}, *self.receipt["checks"]], self.mpm)
        self.receipt["readiness"]["native_transaction_id"] = readiness
        self.receipt["event_evidence"] = {
            "artifacts": [_artifact(event_file)], "events": len(rows),
            "transactions": len(groups), "cleanups": len(groups),
            "original_case_transactions": len(cases), "extra_readiness_transactions": 1,
            "observed_worker_pids": sorted(workers),
            "original_case_executing_worker_pids": sorted({int(value.split("-")[1]) for value in cases.values()}),
            "integrity": "verified_common_projection_and_links"}
        self.receipt["runtime_inputs"] = {str(path): digest for path, digest in self.inputs.items()}
        self.receipt["status"] = "PASS"

    def verify_catalogue(self, groups, cases, audit):
        if len(self.receipt["checks"]) != len(self.selected):
            raise NativeLaneError("Apache catalogue lacks a selected client observation")
        for selected, check in zip(self.selected, self.receipt["checks"], strict=True):
            if check["name"] != selected.case_id or check["catalogue"] != selected.binding():
                raise NativeLaneError("Apache result changed its original case identity or expectations")
            identity = cases[selected.case_id]
            errors = catalog_cases.assert_observation(
                selected, check["observed"], body_file=Path(check["body_path"]),
                audit_file=audit, rows=groups[identity])
            errors.extend(original_request_body_errors(selected, groups[identity]))
            if getattr(self, "buffered_p4", False):
                errors.extend(original_response_body_errors(selected, groups[identity], Path(check["body_path"])))
            check.update(transaction_id=identity, worker_pid=int(identity.split("-")[1]), errors=errors,
                         status="FAIL" if errors else "PASS")
            if audit is not None:
                check.update(audit_rule_id=selected.expect["rule_id"],
                             audit_artifact=self.receipt["audit_output"]["retained"])
            if errors:
                raise NativeLaneError("unchanged Apache original failed: " + selected.case_id)


def main(argv=None):
    parser = apache_native.argument_parser()
    parser.description = __doc__
    parser.add_argument("--case", type=Path, action="append", required=True,
                        help="select the baseline trio or exactly one allowed original pass-through/P3-header YAML")
    parser.add_argument("--buffered-p4", action="store_true",
                        help="opt into complete bounded P4 for the exact original deny or allow singleton")
    args = parser.parse_args(argv)
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("Apache catalogue requires explicit ON_DEMAND_TESTS=1")
    try:
        selection(args.case, ConnectorContext.from_environment().tests,
                  buffered_p4=getattr(args, "buffered_p4", False))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return apache_native.run_lane(args, lane_factory=Lane)


if __name__ == "__main__":
    raise SystemExit(main())
