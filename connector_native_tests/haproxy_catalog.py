"""Run exactly two unchanged original P1 YAMLs on native Rust HAProxy HTTP/1.

The caller shares the existing direct profile's single-owner preparation and
cleanup. It does not qualify Strict, buffered P2, threads, reload or SPOP.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import threading

from connector_native_tests import catalog_cases, haproxy_direct_native, haproxy_native as native
from connector_native_tests.native_common import NativeLaneError, _artifact, _loaded_artifacts, _private_file
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.runners import runner_core as core


CASE_NAMES = ("deny_header_marker_403", "deny_with_alternative_status")
MAX_OUTPUT = 1024 * 1024


def selection(paths, framework):
    selected = catalog_cases.load_cases(paths, framework)
    if any("request_body_buffered" in case.document.get("required_capabilities", []) for case in selected):
        raise NativeLaneError("HAProxy direct streaming cannot satisfy buffered request-body catalogue cases")
    expected = {(framework / "tests/cases/no-crs-baseline" / (name + ".yaml")).resolve() for name in CASE_NAMES}
    if len(selected) != 2 or {case.path for case in selected} != expected or any(case.phase != "phase1" for case in selected):
        raise NativeLaneError("HAProxy catalogue requires exactly the two original baseline P1 cases")
    if any(case.document["rules"] != selected[0].document["rules"] for case in selected):
        raise NativeLaneError("HAProxy original P1 rule blocks differ")
    return selected


def materialize_rules(selected, framework, directory):
    for case in selected:
        case.verify_unchanged()
    if any(case.document["rules"] != selected[0].document["rules"] for case in selected):
        raise NativeLaneError("HAProxy original P1 rule blocks differ")
    rules = directory / "rules.conf"
    audit = directory / "audit.log"
    audit_directory = directory / "audit"
    audit_directory.mkdir(mode=0o700)
    core.write_rules_file(selected[0].document, rules, output_root=directory,
                          audit_log_file=audit, audit_log_dir=audit_directory,
                          rules_preamble_file=framework / "tests/rules/no-crs-baseline.conf")
    _private_file(audit, "")
    return rules, audit


def assert_original(selected, response, *, body_file, audit_file, rows):
    return catalog_cases.assert_observation(selected, response, body_file=body_file,
                                            audit_file=audit_file, rows=rows)


def request(port, selected):
    selected.verify_unchanged()
    document = selected.document
    body = core.request_body_bytes(document)
    entries = core.request_header_entries(document)
    names = {name.lower() for name, _ in entries}
    if "host" not in names:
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
            raise NativeLaneError("HAProxy original response exceeds its bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "transport": "http_status"}
    finally:
        client.close()


def case_groups(selected, rows, access, *, run_id, host_pid):
    associations = {}
    pattern = r"catalogue-path=(\S+) method=(\S+) transaction=(haproxy-htx-[0-9]+) status=([0-9]+)"
    for path, method, identity, status in re.findall(pattern, access):
        key = path, method
        if key in associations:
            raise NativeLaneError("HAProxy repeats an original case association")
        associations[key] = identity, int(status)
    wanted = {(case.document["request"]["path"], case.document["request"]["method"]): case for case in selected}
    if set(associations) != set(wanted) or len({value[0] for value in associations.values()}) != len(selected):
        raise NativeLaneError("HAProxy original access associations are missing, extra or repeated")
    expected = {}
    for key, case in wanted.items():
        identity, status = associations[key]
        if status != case.expect["status"]:
            raise NativeLaneError("HAProxy access status differs from the original expectation")
        expected[identity] = {"name": case.case_id, "phases": ["request_headers"],
                              "action": "deny", "rule": str(case.expect["rule_id"]), "visible": status}
    transactions = native.verify_events(rows, run_id=run_id, host_pid=host_pid,
        expected=expected, integration_mode="htx-filter", transaction_pattern=r"haproxy-htx-[0-9]+")
    groups = {identity: [row for row in rows if row["transaction_id"] == identity] for identity in expected}
    for key, (identity, _) in associations.items():
        if any((row.get("uri"), row.get("method")) != key
               for row in groups[identity] if row.get("event") != "transaction_cleanup"):
            raise NativeLaneError("HAProxy native transaction changed the original request")
    return groups, transactions


def verify_no_origin(observed, errors):
    if observed or errors:
        raise NativeLaneError("HAProxy original P1 denial reached the origin")


def private_bytes(path, value):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(value)


def output_bytes(path):
    if path.lstat().st_mode & 0o077 or path.stat().st_size > MAX_OUTPUT:
        raise NativeLaneError("HAProxy catalogue output is not bounded and private")
    with path.open("rb") as source:
        value = source.read(MAX_OUTPUT + 1)
    if len(value) > MAX_OUTPUT:
        raise NativeLaneError("HAProxy catalogue output exceeds its bound")
    return value


class OriginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self):
        with self.server.lock:
            self.server.observed.append({"method": self.command, "path": self.path})
            self.server.errors.append("unexpected original P1 origin dispatch")
        self.send_error(502)
        self.close_connection = True

    do_GET = respond


class Origin(native.Origin):
    def __init__(self):
        super().__init__()
        self.RequestHandlerClass = OriginHandler


class Lane(haproxy_direct_native.Lane):
    def __init__(self, args, *, selected):
        for case in selected:
            case.verify_unchanged()
        super().__init__(args)
        self.selected = selected
        self.receipt.update(qualification_scope="two-original-p1-http1-single-owner",
            selection_mode="existing_framework_yaml", catalogue=[case.binding() for case in selected],
            original_rules_requests_expectations=True, added_correlation_header=None)
        for case in selected:
            self.input(case.path)
        for relative in ("tests/rules/no-crs-baseline.conf", "tests/cases/no-crs-baseline/catalog.json"):
            self.input(self.context.tests / relative)
        for directory in ("tests/runners", "tests/normalizers"):
            for path in sorted((self.context.tests / directory).glob("*.py")):
                self.input(path)
        for relative in ("ci/lib/runtime_path_safety.py", "ci/lib/generated_report_utils.py"):
            self.input(self.context.tests / relative)

    def execute(self):
        self.prepare_native_host()
        rules, audit = materialize_rules(self.selected, self.context.tests, self.directory)
        self.input(rules)
        self.receipt["rules_materialization"] = {"rules": _artifact(rules),
            "preamble": _artifact(self.context.tests / "tests/rules/no-crs-baseline.conf"),
            "audit_path": str(audit), "audit_directory": str(self.directory / "audit"),
            "shared_identical_original_rules": True}
        self.origin = Origin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, name="haproxy-catalogue-origin")
        self.origin_thread.start()
        front = native.free_port()
        events = self.directory / "events.jsonl"
        config = self.directory / "haproxy.cfg"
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
frontend original_p1
    bind 127.0.0.1:{front}
    unique-id-format haproxy-htx-%rt
    log-format "catalogue-path=%HU method=%HM transaction=%ID status=%ST"
    filter modsecurity-htx rules-file {rules} events-file {events} phase4-mode off
    default_backend application
backend application
    server app 127.0.0.1:{self.origin.server_port}
''')
        self.input(config)
        self.stage("original-p1-config", [self.host, "-c", "-f", config])
        environment = dict(self.environment, MSCONNECTOR_HAPROXY_HTX_RUN_ID=self.directory.name)
        name = "original-p1-host"
        host = self.launch(name, [self.host, "-db", "-f", config], environment)
        self.ready(host, front, name)
        host_pid = self.native_pid(host, self.host)
        mapped = _loaded_artifacts(host_pid, self.receipt["artifacts"], names=("haproxy", "libmodsecurity"))
        for case in self.selected:
            observed = request(front, case)
            body = self.directory / (case.case_id + ".body")
            private_bytes(body, observed["body"])
            projection = {key: value for key, value in observed.items() if key != "body"}
            projection.update(body_length=len(observed["body"]), body_sha256=hashlib.sha256(observed["body"]).hexdigest())
            self.receipt["checks"].append({"name": case.case_id, "catalogue": case.binding(),
                "body_path": str(body), "body_artifact": _artifact(body), "observed": projection, "status": "FAIL"})
            self.bindings()
        teardown = self.stop(name, host, signal.SIGUSR1)
        verify_no_origin(self.origin.observed, self.origin.errors)
        raw = output_bytes(events)
        if not raw.endswith(b"\n"):
            raise NativeLaneError("HAProxy original event output is incomplete")
        rows = [json.loads(line) for line in raw.splitlines()]
        groups, transactions = case_groups(self.selected, rows, output_bytes(self.directory / (name + ".stdout")).decode(),
            run_id=self.directory.name, host_pid=host_pid)
        output_bytes(audit)
        by_name = {row["case"]: row["transaction_id"] for row in transactions}
        for selected, check in zip(self.selected, self.receipt["checks"], strict=True):
            selected.verify_unchanged()
            if check["catalogue"] != selected.binding():
                raise NativeLaneError("HAProxy original catalogue binding changed")
            identity = by_name[selected.case_id]
            errors = assert_original(selected, check["observed"], body_file=Path(check["body_path"]),
                                     audit_file=audit, rows=groups[identity])
            check.update(transaction_id=identity, errors=errors, status="FAIL" if errors else "PASS",
                         audit_rule_id=selected.expect["rule_id"], audit_artifact=_artifact(audit))
            if errors:
                raise NativeLaneError("unchanged HAProxy original failed: " + selected.case_id)
        self.receipt.update(status="PASS", http_count=2, transaction_count=len(groups),
            original_event_count=len(rows), origin_observations=list(self.origin.observed), origin_errors=list(self.origin.errors),
            event_artifact=_artifact(events), audit_artifact=_artifact(audit))
        self.receipt["scenarios"].append({"name": "original-p1", "native_transactions": transactions,
            "native_host_pid": host_pid, "loaded_sdk": mapped, "teardown": [teardown]})
        self.bindings()
        return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--case", type=Path, action="append", required=True)
    parser.add_argument("--haproxy-build-review", type=Path, required=True)
    parser.add_argument("--haproxy-build-review-sha256", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    args = parser.parse_args(argv)
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("HAProxy catalogue requires explicit ON_DEMAND_TESTS=1")
    try:
        selected = selection(args.case, ConnectorContext.from_environment().tests)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    native_arguments = ["--haproxy-build-review", str(args.haproxy_build_review),
        "--haproxy-build-review-sha256", args.haproxy_build_review_sha256,
        "--modsecurity-version", args.modsecurity_version]
    return native.main(native_arguments, lane_factory=lambda actual: Lane(actual, selected=selected))


if __name__ == "__main__":
    raise SystemExit(main())
