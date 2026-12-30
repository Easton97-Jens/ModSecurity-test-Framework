"""Functional original-case materialization/assertions; synthetic input is no host proof."""
from __future__ import annotations

from contextlib import redirect_stderr
from copy import deepcopy
import http.client
import io
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from connector_native_tests import catalog_cases, haproxy_catalog as catalog
from connector_native_tests.native_common import NativeLaneError
from modsecurity_test_framework.event_integrity import event_integrity_hash
from modsecurity_test_framework.runners import runner_core as core
from tests.connector_adapter import test_haproxy_native_lane as native_tests


FRAMEWORK = Path(__file__).resolve().parents[2]
CASES = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_with_alternative_status"))
P2 = Path("tests/cases/no-crs-baseline/deny_request_body_marker_403.yaml")


def original_rows(selected, run_id="catalogue-unit"):
    """Explicit synthetic Common rows, including native action and one P5."""
    template = native_tests.HAProxyDirectEventEvidenceTests.rows()[0]
    rows, previous = [], 0
    for number, case in enumerate(selected, 1):
        for sequence, event in enumerate(("engine_decision", "phase1_intervention", "transaction_cleanup"), 1):
            cleanup = event == "transaction_cleanup"
            row = deepcopy(template)
            row.update(transaction_id=f"haproxy-htx-{number}", run_id=run_id,
                       event=event, phase="logging" if cleanup else "request_headers",
                       sequence=sequence, previous_event_hash=previous,
                       uri="" if cleanup else case.document["request"]["path"],
                       method="" if cleanup else case.document["request"]["method"],
                       rule_id=str(case.expect["rule_id"]),
                       http_status=0 if cleanup else case.expect["status"],
                       actual_action="deny" if event == "phase1_intervention" else "",
                       visible_http_status=case.expect["status"] if event == "phase1_intervention" else 0,
                       connection_aborted=False, cleanup_reason="normal" if cleanup else None,
                       status="ok" if cleanup else "blocked")
            row["event_hash"] = previous = event_integrity_hash(row, previous)
            rows.append(row)
    return rows


def access_log(selected):
    return "\n".join(f"catalogue-path={case.document['request']['path']} method=GET "
                     f"transaction=haproxy-htx-{number} status={case.expect['status']}"
                     for number, case in enumerate(selected, 1)) + "\n"


class Wire:
    def __init__(self, response):
        self.response = response
        self.sent = bytearray()

    def sendall(self, value):
        self.sent.extend(value)

    def makefile(self, mode):
        return io.BytesIO(self.response)

    def close(self):
        pass


class HAProxyCatalogueTests(unittest.TestCase):
    def setUp(self):
        self.selected = catalog_cases.load_cases(list(CASES), FRAMEWORK)

    def test_materialized_rules_preserve_original_preamble_and_audit_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            rules, audit = catalog.materialize_rules(self.selected, FRAMEWORK, directory)
            original = self.selected[0].document["rules"].replace("@@AUDIT_LOG@@", str(audit))
            original = original.replace("@@AUDIT_LOG_DIR@@", str(directory / "audit"))
            preamble = (FRAMEWORK / "tests/rules/no-crs-baseline.conf").read_text()
            self.assertEqual(rules.read_text(), preamble + original)
            self.assertEqual(rules.stat().st_mode & 0o777, 0o600)
            self.assertEqual(audit.stat().st_mode & 0o777, 0o600)
            self.assertEqual(audit.read_bytes(), b"")
            self.assertEqual((directory / "audit").stat().st_mode & 0o777, 0o700)

    def test_original_audit_requirement_cannot_be_replaced_by_correct_http_status(self):
        selected = self.selected[0]
        with tempfile.TemporaryDirectory() as temporary:
            body, audit = Path(temporary) / "body", Path(temporary) / "audit"
            body.write_bytes(b"")
            audit.write_text("unrelated nonempty audit record\n")
            errors = catalog.assert_original(selected, {"status": 403, "body": b""},
                body_file=body, audit_file=audit,
                rows=[{"event": "engine_decision", "phase": "request_headers",
                       "rule_id": "1100001", "http_status": 403}])
        self.assertTrue(any("audit log field" in error for error in errors), errors)

    def test_only_the_two_original_p1_cases_are_selected(self):
        selected = catalog.selection(list(CASES), FRAMEWORK)
        self.assertEqual([case.document for case in selected], [core.load_case(FRAMEWORK / path) for path in CASES])
        self.assertEqual([(case.expect["rule_id"], case.expect["status"]) for case in selected],
                         [(1100001, 403), (1100002, 429)])
        for paths in ([CASES[0]], [CASES[0], CASES[0]], [*CASES, P2]):
            with self.subTest(paths=paths), self.assertRaises(NativeLaneError):
                catalog.selection(paths, FRAMEWORK)

    def test_original_request_is_serialized_without_fixture_correlation_headers(self):
        factory = http.client.HTTPConnection
        for selected in self.selected:
            with self.subTest(case=selected.case_id):
                wire = Wire(f"HTTP/1.1 {selected.expect['status']} Denied\r\nContent-Length: 0\r\n\r\n".encode())
                client = factory("127.0.0.1", 1)
                client.sock = wire
                with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
                    result = catalog.request(1, selected)
                head, body = bytes(wire.sent).split(b"\r\n\r\n", 1)
                lines = io.BytesIO(head + b"\r\n\r\n")
                self.assertEqual(lines.readline().decode().strip(),
                                 f"GET {selected.document['request']['path']} HTTP/1.1")
                headers = list(http.client.parse_headers(lines).items())
                self.assertEqual(headers, [*core.request_header_entries(selected.document), ("Host", "example.test")])
                self.assertEqual(body, core.request_body_bytes(selected.document))
                self.assertEqual(result["status"], selected.expect["status"])
                self.assertFalse(result["truncated"])

    def test_truncated_original_response_stays_a_failure(self):
        factory = http.client.HTTPConnection
        wire = Wire(b"HTTP/1.1 403 Denied\r\nContent-Length: 8\r\n\r\nshort")
        client = factory("127.0.0.1", 1)
        client.sock = wire
        with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
            result = catalog.request(1, self.selected[0])
        self.assertTrue(result["truncated"])

    def test_original_assertions_require_client_status_native_rule_phase_and_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            body, audit = Path(temporary) / "body", Path(temporary) / "audit"
            body.write_bytes(b"")
            for case in self.selected:
                audit.write_text(f"id={case.expect['rule_id']} {case.expect['audit_log']['message']}\n")
                observed = {"status": case.expect["status"], "body": b""}
                rows = [{"event": "engine_decision", "phase": "request_headers",
                         "rule_id": str(case.expect["rule_id"]), "http_status": case.expect["status"]}]
                self.assertEqual(catalog.assert_original(case, observed, body_file=body, audit_file=audit, rows=rows), [])
                variants = [(dict(observed, status=200), rows),
                            (observed, [dict(rows[0], rule_id="9999")]),
                            (observed, [dict(rows[0], phase="request_body")]),
                            (dict(observed, truncated=True), rows)]
                for response, changed in variants:
                    with self.subTest(case=case.case_id, response=response, rows=changed):
                        self.assertTrue(catalog.assert_original(case, response, body_file=body, audit_file=audit, rows=changed))

    def test_native_associations_require_exact_originals_and_one_normal_cleanup(self):
        rows = original_rows(self.selected)
        groups, transactions = catalog.case_groups(self.selected, rows, access_log(self.selected),
                                                   run_id="catalogue-unit", host_pid=123)
        self.assertEqual(set(groups), {"haproxy-htx-1", "haproxy-htx-2"})
        self.assertEqual([row["cleanup_count"] for row in transactions], [1, 1])
        for changed in (rows[:-1], [*rows, rows[-1]], [dict(rows[0], event_hash=0), *rows[1:]],
                        [dict(rows[0], uri="/different"), *rows[1:]]):
            with self.subTest(rows=changed), self.assertRaises(NativeLaneError):
                catalog.case_groups(self.selected, changed, access_log(self.selected),
                                    run_id="catalogue-unit", host_pid=123)
        for log in (access_log(self.selected).splitlines()[0] + "\n",
                    access_log(self.selected) + access_log(self.selected).splitlines()[0] + "\n",
                    access_log(self.selected).replace("status=429", "status=403")):
            with self.subTest(log=log), self.assertRaises(NativeLaneError):
                catalog.case_groups(self.selected, rows, log, run_id="catalogue-unit", host_pid=123)

    def test_valid_hashes_cannot_substitute_a_different_original_request(self):
        rows = original_rows(self.selected)
        for row in rows:
            if row["transaction_id"] == "haproxy-htx-1" and row["event"] != "transaction_cleanup":
                row["uri"] = "/substituted-original"
        rows = native_tests.HAProxyEventEvidenceTests.rehash(rows)
        with self.assertRaisesRegex(NativeLaneError, "original request"):
            catalog.case_groups(self.selected, rows, access_log(self.selected),
                                run_id="catalogue-unit", host_pid=123)

    def test_any_origin_dispatch_prevents_catalogue_acceptance(self):
        with self.assertRaisesRegex(NativeLaneError, "origin"):
            catalog.verify_no_origin([{"method": "GET", "path": "/no-crs/deny"}], [])
        with self.assertRaisesRegex(NativeLaneError, "origin"):
            catalog.verify_no_origin([], ["unexpected origin request"])
        catalog.verify_no_origin([], [])

    def test_changed_original_source_is_rejected_before_rule_materialization(self):
        with tempfile.TemporaryDirectory() as temporary:
            framework = Path(temporary)
            for path in CASES:
                (framework / path).parent.mkdir(parents=True, exist_ok=True)
                (framework / path).write_bytes((FRAMEWORK / path).read_bytes())
            selected = catalog.selection(list(CASES), framework)
            (framework / CASES[0]).write_text((framework / CASES[0]).read_text() + "\n# changed\n")
            output = framework / "output"
            output.mkdir(mode=0o700)
            with self.assertRaisesRegex(NativeLaneError, "changed"):
                catalog.materialize_rules(selected, FRAMEWORK, output)
            self.assertEqual(list(output.iterdir()), [])

    def test_buffered_p2_is_rejected_before_any_native_lane(self):
        arguments = ["--haproxy-build-review", "/not-opened", "--haproxy-build-review-sha256", "0" * 64,
                     "--modsecurity-version", "3.0.19", "--case", str(P2)]
        context = SimpleNamespace(tests=FRAMEWORK)
        with mock.patch.dict(os.environ, ON_DEMAND_TESTS="1"), \
                mock.patch.object(catalog.ConnectorContext, "from_environment", return_value=context), \
                mock.patch.object(catalog.native, "main") as runner, \
                redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit) as caught:
            catalog.main(arguments)
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("buffered", output.getvalue())
        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
