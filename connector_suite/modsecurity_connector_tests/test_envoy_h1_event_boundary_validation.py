"""Contract tests for the untested Envoy H1 event-boundary validator.

The harness module binds one long-metadata request and one event-budget request
to correlated audit, completion and Common event evidence.  These tests pin the
pure validation semantics offline: request-path framing, redaction, JSONL line
limits and the fail-closed rejection of tampered evidence.
"""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from connector_suite.adapters.envoy.harness import envoy_h1_event_boundary as boundary
from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1


PARENT_REVISION = "a" * 40
FRAMEWORK_REVISION = "b" * 40
RUN_ID = "event-boundary-run"
RULE_ID_TEXT = "1100402"
TRANSACTION_HEADER_LINE = f"transaction_id_header={phase1.TRANSACTION_HEADER}"
WRITER_LIMIT_LINE = f"max_event_json_bytes={boundary.EVENT_JSON_BYTES}"
AUDIT_PARTS_LINE = "SecAuditLogParts AHZ"
SERVICE_EXIT = 0
RELEASED = "released"
HELD = "held"
QUERY_MARKER = "?probe=non-sensitive"
LONG_QUERY = "long-query"
BUDGET_QUERY = "budget"
VARIANT_SIZES = {LONG_QUERY: 512, BUDGET_QUERY: 165}
CLEANUP_IDENTITY_ERROR = "cleanup or source identity differs"
WRITER_CONFIG_ERROR = "writer or transaction correlation"


def artifacts_root() -> Path:
    """Return the run-scoped offline artifact parent for this test module."""

    root = Path("/var/tmp/codex/ModSecurity-conector/runs/"
                "claude-fw-lightenv-20261214-a1/event-boundary")
    root.mkdir(parents=True, exist_ok=True)
    return root


def jsonl_bytes(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def boundary_event(**overrides):
    """Return one valid native request phase_complete event."""

    event = {
        "event": "phase_complete",
        "phase": "request_headers",
        "transaction_id": "tx",
        "run_id": RUN_ID,
        "connector": "envoy",
        "integration_mode": "ext_proc",
        "method": "GET",
        "status": "ok",
        "action": "allow",
        "uri": boundary.request_path(LONG_QUERY)[:boundary.URI_BYTES - 1],
        "truncated": True,
        "redacted": False,
        "body_bytes_seen": 0,
        "body_bytes_inspected": 0,
    }
    event.update(overrides)
    return event


def cleanup_event(**overrides):
    event = {
        "event": "transaction_cleanup",
        "transaction_id": "tx",
        "run_id": RUN_ID,
        "connector": "envoy",
        "integration_mode": "ext_proc",
        "cleanup_reason": "normal",
        "status": "ok",
        "eos_seen": True,
    }
    event.update(overrides)
    return event


def audit_transaction(path, transaction_id, **overrides):
    transaction = {
        "unique_id": transaction_id,
        "request": {"method": "GET", "uri": path},
        "response": {"http_code": 200},
        "messages": [{"details": {"ruleId": RULE_ID_TEXT}}],
        "is_interrupted": False,
    }
    transaction.update(overrides)
    return transaction


def completion_row(transaction_id, **overrides):
    row = {
        "transaction_id": transaction_id,
        "event": "ext_proc_stream_complete",
        "integration_mode": "ext_proc",
        "rule_evaluation": "libmodsecurity",
        "close_reason": "response_end_of_stream",
    }
    row.update(overrides)
    return row


def cleanup_report(evidence_overrides=None, **overrides):
    evidence = {
        "private_tls_removed": True,
        "active_upstream_handlers": 0,
        "process_returncodes": {"envoy": 0, "service": SERVICE_EXIT},
        "ports": {"listen": RELEASED, "service": RELEASED,
                  "admin": RELEASED, "fixture": RELEASED},
    }
    if evidence_overrides:
        evidence.update(evidence_overrides)
    report = {
        "status": "PASS",
        "cleanup": "PASS",
        "run_id": RUN_ID,
        "scenario": "event_metadata_truncation",
        "source_revisions": {"parent": PARENT_REVISION, "framework": FRAMEWORK_REVISION},
        "cleanup_evidence": evidence,
    }
    report.update(overrides)
    return report


def audit_line_for(variant):
    path = boundary.request_path(variant)
    transaction_id = f"{RUN_ID}-{variant}"
    return jsonl_bytes([{
        "unique_id": transaction_id,
        "transaction": audit_transaction(path, transaction_id),
    }])


def bundle_writer_config():
    return {
        "common.conf": f"{TRANSACTION_HEADER_LINE}\n{WRITER_LIMIT_LINE}\n".encode(),
        phase1.PHASE1_RULES_FILE: f"{AUDIT_PARTS_LINE}\n".encode(),
        "service.json": json.dumps(
            {"transaction_id_header": phase1.TRANSACTION_HEADER}).encode(),
        "host.yaml": b"stat_prefix: event-boundary\n",
    }


def sealed_bundle(root, *, wire_status=200):
    """Write the complete nine-file boundary bundle and return its digests."""

    path = boundary.request_path(LONG_QUERY)
    transaction_id = f"{RUN_ID}-{LONG_QUERY}"
    payload = bundle_writer_config()
    payload.update({
        phase1.WIRE_FILE: json.dumps({
            "run_id": RUN_ID,
            "requests": [{"variant": LONG_QUERY, "path": path,
                          "alpn": phase1.H1_ALPN, "http_status": wire_status,
                          "complete": True}],
        }).encode(),
        "audit.jsonl": audit_line_for(LONG_QUERY),
        "completion.jsonl": jsonl_bytes([completion_row(transaction_id)]),
        "common.jsonl": jsonl_bytes([
            boundary_event(transaction_id=transaction_id),
            cleanup_event(transaction_id=transaction_id),
        ]),
        "report.json": json.dumps(cleanup_report()).encode(),
    })
    hashes = {}
    for leaf, value in payload.items():
        (root / leaf).write_bytes(value)
        hashes[leaf] = hashlib.sha256(value).hexdigest()
    return payload, hashes


class EnvoyH1EventBoundaryRequestTests(unittest.TestCase):
    def test_request_paths_keep_the_variant_prefix_and_query(self):
        for variant, size in VARIANT_SIZES.items():
            with self.subTest(variant=variant):
                path = boundary.request_path(variant)
                self.assertTrue(path.startswith(f"/no-crs/event/{variant}/"))
                self.assertEqual(len(path), size + len(QUERY_MARKER))
                self.assertTrue(path.endswith(QUERY_MARKER))

    def test_read_lines_decodes_every_jsonl_record(self):
        rows = boundary.read_lines(b'{"a": 1}\n{"a": 2}\n')
        self.assertEqual(rows, [{"a": 1}, {"a": 2}])
        self.assertEqual(boundary.read_lines(b""), [])
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            boundary.read_lines(b'{"a": 1, "a": 2}\n')

    def test_event_rows_bind_the_expected_transactions(self):
        raw = jsonl_bytes([boundary_event(), cleanup_event()])
        rows = boundary.event_rows(raw, RUN_ID, {"tx"})
        self.assertEqual(sorted(rows), ["tx"])
        self.assertEqual(len(rows["tx"]), 2)

    def test_event_rows_reject_unframed_lines(self):
        unframed = json.dumps(boundary_event()).encode()
        self.assertFalse(unframed.endswith(b"\n"))
        with self.assertRaisesRegex(ValueError, "configured writer limit"):
            boundary.event_rows(unframed, RUN_ID, {"tx"})

    def test_event_rows_reject_oversized_lines(self):
        oversized = b"x" * (boundary.EVENT_JSON_BYTES + 1) + b"\n"
        with self.assertRaisesRegex(ValueError, "configured writer limit"):
            boundary.event_rows(oversized, RUN_ID, {"tx"})


class EnvoyH1EventBoundaryRedactionTests(unittest.TestCase):
    def test_event_rows_reject_the_unredacted_query(self):
        leaked = boundary_event()
        leaked["uri"] = boundary.request_path(LONG_QUERY)
        for marker in (b"non-sensitive", b"probe="):
            with self.subTest(marker=marker):
                raw = jsonl_bytes([leaked])
                self.assertIn(marker, raw)
                with self.assertRaisesRegex(ValueError, "unredacted query"):
                    boundary.event_rows(raw, RUN_ID, {"tx"})

    def test_event_rows_reject_foreign_identity_fields(self):
        for field, value in (
            ("run_id", "other-run"),
            ("connector", "traefik"),
            ("integration_mode", "composite"),
            ("transaction_id", "unknown-tx"),
        ):
            with self.subTest(field=field):
                event = boundary_event()
                event[field] = value
                raw = jsonl_bytes([event])
                with self.assertRaisesRegex(
                        ValueError, "unexpected native event or unredacted query"):
                    boundary.event_rows(raw, RUN_ID, {"tx"})


class EnvoyH1EventBoundaryTransactionTests(unittest.TestCase):
    def baseline(self):
        path = boundary.request_path(LONG_QUERY)
        transaction_id = f"{RUN_ID}-{LONG_QUERY}"
        return {
            "events": [boundary_event(transaction_id=transaction_id),
                       cleanup_event(transaction_id=transaction_id)],
            "audit": audit_transaction(path, transaction_id),
            "completion": completion_row(transaction_id),
            "path": path,
            "transaction_id": transaction_id,
        }

    def accept(self, parts):
        return boundary.validate_transaction(
            parts["events"], parts["audit"], parts["completion"], parts["path"],
            parts["transaction_id"],
            uri=parts["path"][:boundary.URI_BYTES - 1], truncated=True, redacted=False)

    def test_accepts_the_complete_boundary_witness(self):
        event = self.accept(self.baseline())
        self.assertEqual(event["event"], "phase_complete")
        self.assertEqual(event["phase"], "request_headers")
        self.assertEqual(event["action"], "allow")

    def test_requires_one_normal_end_of_stream_cleanup(self):
        parts = self.baseline()
        without_cleanup = [parts["events"][0]]
        for events in (
            without_cleanup,
            [*parts["events"], cleanup_event(status="aborted")],
            [boundary_event(transaction_id=parts["transaction_id"]),
             cleanup_event(cleanup_reason="reset")],
        ):
            with self.subTest(events=len(events)):
                parts["events"] = events
                with self.assertRaisesRegex(ValueError, "normal end-of-stream cleanup"):
                    self.accept(parts)

    def test_requires_the_exact_truncated_uri_witness(self):
        parts = self.baseline()
        mutations = (
            {"uri": parts["path"][:boundary.URI_BYTES]},
            {"truncated": False},
            {"redacted": True},
            {"method": "POST"},
            {"action": "block"},
            {"body_bytes_seen": 1},
            {"body_bytes_inspected": None},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                parts["events"] = [boundary_event(transaction_id=parts["transaction_id"],
                                                  **overrides), parts["events"][1]]
                with self.assertRaisesRegex(ValueError, "URI boundary"):
                    self.accept(parts)

    def test_requires_the_correlated_audit_witness(self):
        parts = self.baseline()
        mutations = (
            {"messages": []},
            {"is_interrupted": True},
            {"request": {"method": "GET", "uri": "/other", "headers": {}}},
            {"response": {"http_code": 200, "body": ""}},
            {"response": {"http_code": 502}},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                parts["audit"] = audit_transaction(
                    parts["path"], parts["transaction_id"], **overrides)
                with self.assertRaisesRegex(
                        ValueError, "complete request and original rule"):
                    self.accept(parts)

    def test_requires_the_native_completion_witness(self):
        parts = self.baseline()
        mutations = (
            {"close_reason": "request_immediate_response"},
            {"rule_evaluation": "builtin"},
            {"transaction_id": "other-tx"},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                parts["completion"] = dict(
                    completion_row(parts["transaction_id"]), **overrides)
                with self.assertRaisesRegex(
                        ValueError, "native ext_proc completion differs"):
                    self.accept(parts)


class EnvoyH1EventBoundaryIndexTests(unittest.TestCase):
    def test_index_requires_exactly_one_entry_per_transaction(self):
        row = {"unique_id": "tx-0"}
        self.assertEqual(boundary.index_transactions([row], "unique_id", {"tx-0"}),
                         {"tx-0": row})
        with self.assertRaisesRegex(ValueError, "one entry per expected transaction"):
            boundary.index_transactions([row, row], "unique_id", {"tx-0"})
        with self.assertRaisesRegex(ValueError, "one entry per expected transaction"):
            boundary.index_transactions([row], "unique_id", {"tx-0", "tx-1"})
        with self.assertRaisesRegex(ValueError, "one entry per expected transaction"):
            boundary.index_transactions([row], "unique_id", {"other"})


class EnvoyH1EventBoundaryReportTests(unittest.TestCase):
    def assert_rejected(self, report):
        raw = json.dumps(report).encode()
        with self.assertRaisesRegex(ValueError, CLEANUP_IDENTITY_ERROR):
            boundary.assert_report(raw, run_id=RUN_ID,
                                   scenario="event_metadata_truncation",
                                   parent_revision=PARENT_REVISION,
                                   framework_revision=FRAMEWORK_REVISION,
                                   service_exit=SERVICE_EXIT)

    def test_accepts_the_declared_cleanup_and_identity(self):
        boundary.assert_report(json.dumps(cleanup_report()).encode(), run_id=RUN_ID,
                               scenario="event_metadata_truncation",
                               parent_revision=PARENT_REVISION,
                               framework_revision=FRAMEWORK_REVISION,
                               service_exit=SERVICE_EXIT)

    def test_rejects_mismatched_run_identity(self):
        mutations = (
            {"status": "FAIL"},
            {"cleanup": "NOT_RUN"},
            {"run_id": "other"},
            {"scenario": "event_json_limit"},
            {"source_revisions": {"parent": PARENT_REVISION, "framework": "wrong"}},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                self.assert_rejected(cleanup_report(**overrides))

    def test_rejects_mismatched_cleanup_evidence(self):
        mutations = (
            {"private_tls_removed": False},
            {"active_upstream_handlers": 2},
            {"process_returncodes": {"envoy": 0, "service": 3}},
            {"process_returncodes": {"envoy": 0}},
            {"ports": {"listen": HELD, "service": RELEASED,
                       "admin": RELEASED, "fixture": RELEASED}},
            {"ports": {"listen": RELEASED, "service": RELEASED,
                       "admin": RELEASED}},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                self.assert_rejected(cleanup_report(evidence_overrides=overrides))


class EnvoyH1EventBoundaryWriterConfigTests(unittest.TestCase):
    def raws(self, **overrides):
        raws = bundle_writer_config()
        raws.update(overrides)
        return raws

    def test_accepts_the_bounded_writer_configuration(self):
        boundary.assert_writer_config(self.raws(), boundary.EVENT_JSON_BYTES)

    def test_rejects_a_changed_writer_limit_or_header(self):
        mutations = (
            {"common.conf": b"max_event_json_bytes=2048\n"},
            {"common.conf": b"transaction_id_header=other-header\n"},
            {"service.json": b'{"transaction_id_header": "other-header"}'},
            {phase1.PHASE1_RULES_FILE: b"SecAuditLogParts ABZ\n"},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                raws = self.raws(**overrides)
                with self.assertRaisesRegex(ValueError, WRITER_CONFIG_ERROR):
                    boundary.assert_writer_config(raws, boundary.EVENT_JSON_BYTES)

    def test_rejects_a_duplicated_transaction_header_line(self):
        raws = self.raws()
        raws["common.conf"] = (
            f"{TRANSACTION_HEADER_LINE}\n{TRANSACTION_HEADER_LINE}\n"
            f"{WRITER_LIMIT_LINE}\n").encode()
        with self.assertRaisesRegex(ValueError, WRITER_CONFIG_ERROR):
            boundary.assert_writer_config(raws, boundary.EVENT_JSON_BYTES)


class EnvoyH1EventBoundaryBundleTests(unittest.TestCase):
    def validate(self, root, **overrides):
        arguments = {
            "run_id": RUN_ID,
            "parent_revision": PARENT_REVISION,
            "framework_revision": FRAMEWORK_REVISION,
        }
        arguments.update(overrides)
        return boundary.validate_case(root, "event_metadata_truncation", **arguments)

    def test_accepts_the_sealed_boundary_bundle(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            _, hashes = sealed_bundle(root)
            proof = self.validate(root, expected_sha256=hashes)
            self.assertEqual(proof["actual_status"], 200)
            self.assertEqual(proof["transaction_id"], f"{RUN_ID}-{LONG_QUERY}")
            self.assertEqual(proof["facts"]["rule_id"], boundary.RULE_ID)
            self.assertEqual(proof["facts"]["phase"], 1)
            self.assertEqual(proof["facts"]["alpn"], phase1.H1_ALPN)
            self.assertFalse(proof["facts"]["fallback_used"])
            self.assertEqual(proof["event"]["uri"],
                             boundary.request_path(LONG_QUERY)[:boundary.URI_BYTES - 1])

    def test_rejects_tampered_wire_or_retained_digests(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            payload, hashes = sealed_bundle(root)
            tampered = json.dumps({
                "run_id": RUN_ID,
                "requests": [{"variant": LONG_QUERY,
                              "path": boundary.request_path(LONG_QUERY),
                              "alpn": phase1.H1_ALPN, "http_status": 502,
                              "complete": True}],
            }).encode()
            (root / phase1.WIRE_FILE).write_bytes(tampered)
            with self.assertRaisesRegex(ValueError, "complete HTTP/1.1 responses"):
                self.validate(root)
            (root / phase1.WIRE_FILE).write_bytes(payload[phase1.WIRE_FILE])
            altered = dict(hashes)
            altered[phase1.WIRE_FILE] = "0" * 64
            with self.assertRaisesRegex(ValueError, "retained P1 bundle digest"):
                self.validate(root, expected_sha256=altered)

    def test_budget_case_delegates_to_the_budget_validator(self):
        delegate = mock.MagicMock(return_value="budget-proof")
        module_name = "connector_suite.adapters.envoy.harness.envoy_h1_event_json_budget"
        with tempfile.TemporaryDirectory() as work:
            replacement = mock.MagicMock(validate_case=delegate)
            with mock.patch.dict(sys.modules, {module_name: replacement}):
                result = boundary.validate_case(
                    Path(work), "event_json_limit", run_id=RUN_ID,
                    parent_revision=PARENT_REVISION,
                    framework_revision=FRAMEWORK_REVISION)
        self.assertEqual(result, "budget-proof")
        self.assertEqual(delegate.call_count, 1)


if __name__ == "__main__":
    unittest.main()
