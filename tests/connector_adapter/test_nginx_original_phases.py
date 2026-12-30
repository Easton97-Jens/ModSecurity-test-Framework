"""Private pure regressions; synthetic rows never constitute native evidence."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from connector_native_tests import catalog_cases, nginx_catalog as catalog
from connector_native_tests.native_common import NativeLaneError, _artifact
from modsecurity_test_framework.event_integrity import event_integrity_hash
from modsecurity_test_framework.runners import runner_core as core

FRAME = Path(os.environ["FRAMEWORK_ROOT"])
PREFIX = Path("tests/cases/no-crs-baseline")
NAMES = {
    "phase2": "deny_request_body_marker_403",
    "phase3": "deny_response_header_marker_403",
    "phase4": "deny_response_body_marker_403",
}
P1 = ("deny_header_marker_403", "deny_with_alternative_status")
COMPLETED_PHASES = {
    "phase2": ("request_headers",),
    "phase3": ("request_headers", "request_body"),
    "phase4": ("request_headers", "request_body", "response_headers"),
}


def original(phase):
    path = FRAME / PREFIX / (NAMES[phase] + ".yaml")
    document = core.load_case(path)
    return catalog_cases.CatalogCase(
        path, document, _artifact(path), core.runtime_case_id(document, path),
        core.effective_expect(document), phase,
    )


class Wire:
    def __init__(self):
        self.sent = bytearray()

    def sendall(self, value):
        self.sent.extend(value)

    def getsockname(self):
        return ("127.0.0.1", 43210)

    def makefile(self, _mode):
        return io.BytesIO(b"HTTP/1.1 403 Denied\r\nContent-Length: 0\r\n\r\n")

    def close(self):
        pass


def origin_handler(case):
    handler = object.__new__(catalog.OriginHandler)
    request = case.document["request"]
    handler.command, handler.path = request["method"], request["path"]
    handler.client_address = ("127.0.0.1", 54321)
    handler.headers = http.client.parse_headers(io.BytesIO(b"Content-Length: 0\r\n\r\n"))
    handler.rfile, handler.wfile = io.BytesIO(b""), io.BytesIO()
    handler.server = SimpleNamespace(
        observed=[], errors=[], cases={(request["method"], request["path"]): case},
    )
    handler.send_response = mock.Mock()
    handler.send_header = mock.Mock()
    handler.end_headers = mock.Mock()
    handler.send_error = mock.Mock()
    return handler


def rehash(rows):
    previous = 0
    for sequence, row in enumerate(rows, 1):
        row.update(sequence=sequence, previous_event_hash=previous)
        row["event_hash"] = previous = event_integrity_hash(row, previous)
    return rows


def events(case, *, changes=None, completed_phases=None, completed_changes=None):
    template = json.loads((FRAME / "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json").read_text())["common"][0]
    phase = {"phase2": "request_body", "phase3": "response_headers", "phase4": "response_body"}[case.phase]
    intervention = {"phase2": "phase2_intervention", "phase3": "phase3_intervention", "phase4": "phase4_intervention"}[case.phase]
    prefix = COMPLETED_PHASES[case.phase] if completed_phases is None else completed_phases
    steps = [("phase_complete", completed) for completed in prefix]
    steps += [("engine_decision", phase), (intervention, phase), ("transaction_cleanup", "logging")]
    size = len(core.response_body(case.document).encode()) if case.phase == "phase4" else 0
    rows = []
    for name, event_phase in steps:
        cleanup, action, completed = name == "transaction_cleanup", name == intervention, name == "phase_complete"
        original_status = 200 if event_phase == "response_headers" or (
            not completed and case.phase in {"phase3", "phase4"}) else 0
        row = dict(template, connector="nginx", integration_mode="native-nginx-http-module",
            run_id="original-unit", transaction_id="ngx-123-1", event=name,
            phase=event_phase, status="ok" if cleanup or completed else "blocked",
            method="" if cleanup else case.document["request"]["method"],
            uri="" if cleanup else case.document["request"]["path"],
            action="allow" if completed else "none" if cleanup else "deny",
            requested_action="allow" if completed else "none" if cleanup else "deny",
            actual_action="deny" if action else "",
            rule_id="" if completed else str(case.expect["rule_id"]),
            http_status=0 if cleanup or completed else case.expect["status"],
            visible_http_status=case.expect["status"] if action else original_status,
            transport_result="http_status" if action else "", cleanup_reason="normal" if cleanup else None,
            original_http_status=original_status, response_committed=False, headers_sent=False, body_started=False,
            body_bytes_seen=0 if completed or cleanup else size,
            body_bytes_inspected=0 if completed or cleanup else size,
            eos_seen=event_phase == "request_body" if completed else True,
            connection_aborted=False, client_disconnected=False, upstream_disconnected=False)
        if completed and completed_changes:
            row.update(completed_changes)
        if changes and not cleanup and not completed:
            row.update(changes)
        rows.append(row)
    return rehash(rows)


def access(case, *, body_bytes=0, client_port=43210):
    return [dict(method=case.document["request"]["method"], uri=case.document["request"]["path"],
        status=case.expect["status"], pid=123, protocol="HTTP/1.1", connection=1, requests=1,
        client_port=client_port, body_bytes_sent=body_bytes)]


class OriginalPhaseMaterializationTests(unittest.TestCase):
    def test_exact_singleton_p2_p3_p4_is_loaded_without_rewriting_originals(self):
        for phase in NAMES:
            with self.subTest(phase=phase):
                path = PREFIX / (NAMES[phase] + ".yaml")
                try:
                    selected = catalog.selection([path], FRAME)
                except NativeLaneError as error:
                    self.fail(f"unchanged {phase} original lacks its real materializer: {error}")
                self.assertEqual(len(selected), 1)
                self.assertEqual(selected[0].document, core.load_case(FRAME / path))
                self.assertEqual(selected[0].phase, phase)
                selected[0].verify_unchanged()

    def test_original_pair_and_refusal_of_mixed_or_duplicate_selection_remain(self):
        paths = [PREFIX / (name + ".yaml") for name in P1]
        self.assertEqual([case.case_id for case in catalog.selection(paths, FRAME)], list(P1))
        for rejected in ([paths[0]], [paths[0], paths[0]],
                         [paths[0], PREFIX / (NAMES["phase2"] + ".yaml")]):
            with self.subTest(selection=rejected), self.assertRaises(NativeLaneError):
                catalog.selection(rejected, FRAME)

    def test_original_p2_wire_keeps_body_and_has_real_client_endpoint(self):
        case, wire = original("phase2"), Wire()
        client = http.client.HTTPConnection("127.0.0.1", 1)
        client.sock = wire
        with mock.patch.object(catalog.http.client, "HTTPConnection", return_value=client):
            observed = catalog.request(1, case)
        head, payload = bytes(wire.sent).split(b"\r\n\r\n", 1)
        headers = http.client.parse_headers(io.BytesIO(head.split(b"\r\n", 1)[1] + b"\r\n\r\n"))
        self.assertEqual(payload, core.request_body_bytes(case.document))
        self.assertEqual(headers.get_all("Content-Length"), [str(len(payload))])
        self.assertNotIn("X-Request-ID", headers)
        self.assertIn("request", observed, "the real client endpoint is missing from access association")
        self.assertEqual(observed["request"]["client_port"], 43210)
        self.assertEqual(observed["request"]["method"], "POST")
        self.assertEqual(observed["request"]["path"], case.document["request"]["path"])

    def test_original_p3_header_is_emitted_by_the_actual_origin_method(self):
        case = original("phase3")
        handler = origin_handler(case)
        handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        handler.send_header.assert_any_call("X-Modsec-Upstream", "block")
        handler.send_error.assert_not_called()
        self.assertEqual(handler.server.observed[0]["path"], case.document["request"]["path"])

    def test_original_p4_literal_body_and_content_type_are_emitted(self):
        case = original("phase4")
        handler = origin_handler(case)
        handler.do_GET()
        handler.send_response.assert_called_once_with(200)
        handler.send_header.assert_any_call("Content-Type", "text/plain")
        self.assertEqual(handler.wfile.getvalue(), b"no-crs-response-body-marker")
        handler.send_header.assert_any_call("Content-Length", str(len(handler.wfile.getvalue())))

    def test_original_rules_and_audit_preamble_are_not_reconstructed(self):
        import tempfile
        for phase in NAMES:
            case = original(phase)
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                rules, audit = catalog.materialize_rules(case, FRAME, directory)
                local = case.document["rules"].replace("@@AUDIT_LOG@@", str(audit))
                local = local.replace("@@AUDIT_LOG_DIR@@", str(directory / "audit"))
                self.assertEqual(rules.read_text(), (FRAME / "tests/rules/no-crs-baseline.conf").read_text() + local)


class OriginalPhaseEvidenceTests(unittest.TestCase):
    def finalizer_fixture(self, directory, phase):
        case = original(phase)
        lane = object.__new__(catalog.Lane)
        lane.directory = directory / "original-unit"
        lane.directory.mkdir()
        lane.selected, lane.inputs = (case,), {}
        lane.bindings = mock.Mock()
        lane.audit, lane.events = lane.directory / "audit.log", lane.directory / "events.jsonl"
        lane.events.write_text("".join(json.dumps(row) + "\n" for row in events(case)))
        audit = case.expect.get("audit_log", {})
        lane.audit.write_text(f'[id "{audit.get("rule_id", case.expect["rule_id"])}"] [msg "{audit.get("message", "")}"]')
        body = lane.directory / "client.body"
        body.write_bytes(b"")
        for path in (lane.events, lane.audit, body):
            path.chmod(0o600)
        (lane.directory / "access.jsonl").write_text(json.dumps(access(case)[0]) + "\n")
        (lane.directory / "access.jsonl").chmod(0o600)
        request_body = core.request_body_bytes(case.document)
        observation = dict(status=403, body_sha256=hashlib.sha256(b"").hexdigest(),
            body_length=0, truncated=False, transport="http_status", request={
                "method": case.document["request"]["method"], "path": case.document["request"]["path"],
                "client_port": 43210, "body_length": len(request_body),
                "body_sha256": hashlib.sha256(request_body).hexdigest()})
        lane.receipt = {"workers": [{"pid": 123}], "client_observations": [{
            "case_id": case.case_id, "observed": observation, "body_artifact": _artifact(body)}],
            "readiness": {"tcp_connections": 1, "http_requests_sent": 0}}
        upstream = []
        if phase in {"phase3", "phase4"}:
            payload = core.response_body(case.document).encode()
            upstream = [{"method": case.document["request"]["method"], "path": case.document["request"]["path"],
                "request_body_length": len(request_body), "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
                "response_body_length": len(payload), "response_body_sha256": hashlib.sha256(payload).hexdigest(),
                "response_headers": catalog_cases.origin_response_header_entries(case.document),
                "response_content_type": case.document.get("response", {}).get("content_type", "text/plain")}]
        lane.origin = SimpleNamespace(observed=upstream, errors=[])
        return lane

    def test_real_phase_labels_rule_status_and_normal_p5_are_joined(self):
        for phase in NAMES:
            case = original(phase)
            with self.subTest(phase=phase):
                try:
                    result, _ = catalog.original_events([case], events(case), access(case),
                        run_id="original-unit", workers={123})
                except NativeLaneError as error:
                    self.fail(f"original phase-specific transaction join is missing: {error}")
                self.assertEqual(result[0]["transaction_id"], "ngx-123-1")
                self.assertEqual(result[0]["native_owner_pid"], 123)
                self.assertEqual(result[0]["events"], events(case))
                self.assertEqual([row["phase"] for row in result[0]["events"][:-3]],
                                 list(COMPLETED_PHASES[phase]))

    def test_missing_extra_or_wrong_completed_phase_prefix_is_rejected(self):
        for phase in NAMES:
            case, prefix = original(phase), COMPLETED_PHASES[phase]
            for invalid in (prefix[1:], prefix + (prefix[-1],), ("logging",) + prefix[1:]):
                with self.subTest(phase=phase, prefix=invalid), self.assertRaises(NativeLaneError):
                    catalog.original_events([case], events(case, completed_phases=invalid), access(case),
                        run_id="original-unit", workers={123})

    def test_reordered_completed_phase_prefix_is_rejected(self):
        for phase in NAMES:
            case = original(phase)
            rows = events(case)
            rows[0], rows[1] = rows[1], rows[0]
            with self.subTest(phase=phase), self.assertRaises(NativeLaneError):
                catalog.original_events([case], rehash(rows), access(case),
                    run_id="original-unit", workers={123})

    def test_completed_phase_status_action_or_request_drift_is_rejected(self):
        for phase in NAMES:
            case = original(phase)
            for change in ({"status": "blocked"}, {"requested_action": "deny"},
                           {"method": "OTHER"}, {"uri": "/unexpected"}):
                with self.subTest(phase=phase, change=change), self.assertRaises(NativeLaneError):
                    catalog.original_events([case], events(case, completed_changes=change), access(case),
                        run_id="original-unit", workers={123})

    def test_rehashed_p4_late_partial_or_no_eos_is_rejected(self):
        case = original("phase4")
        for change in ({"headers_sent": True}, {"body_started": True}, {"response_committed": True},
                       {"eos_seen": False}, {"body_bytes_seen": 1}, {"body_bytes_inspected": 1}):
            with self.subTest(change=change), self.assertRaises(NativeLaneError):
                catalog.original_events([case], events(case, changes=change), access(case),
                    run_id="original-unit", workers={123})

    def test_wrong_rule_phase_or_extra_transaction_remains_rejected(self):
        case = original("phase3")
        for change in ({"phase": "response_body"}, {"rule_id": "1100301"}, {"http_status": 429}):
            with self.subTest(change=change), self.assertRaises(NativeLaneError):
                catalog.original_events([case], events(case, changes=change), access(case),
                    run_id="original-unit", workers={123})

    def test_actual_finalizer_requires_original_assertions_and_exact_origin_count(self):
        import tempfile
        for phase in NAMES:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                lane = self.finalizer_fixture(Path(temporary), phase)
                try:
                    lane.verify_final()
                except NativeLaneError as error:
                    self.fail(f"original phase/client/Origin/P5 finalizer is missing: {error}")
                self.assertEqual(lane.receipt["original_transactions"], 1)
                self.assertEqual(lane.receipt["normal_cleanups"], 1)
                self.assertEqual(lane.receipt["backend_requests"], int(phase != "phase2"))
                self.assertEqual(lane.receipt["client_observations"][0]["original_assertions"], "PASS")

    def test_finalizer_rejects_wrong_client_port_or_access_body_bytes(self):
        import tempfile
        for field, value in (("client_port", 43211), ("body_bytes_sent", 1)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                lane = self.finalizer_fixture(Path(temporary), "phase3")
                path = lane.directory / "access.jsonl"
                row = json.loads(path.read_text())
                row[field] = value
                path.write_text(json.dumps(row) + "\n")
                with self.assertRaises(NativeLaneError):
                    lane.verify_final()

    def test_finalizer_rejects_unexpected_or_wrong_original_origin_request(self):
        import tempfile
        for phase in NAMES:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                lane = self.finalizer_fixture(Path(temporary), phase)
                lane.origin.observed.append({"method": "GET", "path": "/unexpected"})
                with self.assertRaises(NativeLaneError):
                    lane.verify_final()


if __name__ == "__main__":
    unittest.main()
