"""Guards against promoting incomplete/mismatched stock-host evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from connector_native_tests import lighttpd_stock_native as native
from modsecurity_test_framework.event_integrity import event_integrity_hash


class StockEvidenceAdmissionTests(unittest.TestCase):
    def test_duplicate_json_keys_nonfinite_numbers_and_nonobjects_are_rejected(self):
        self.assertEqual(native.decode_json('{"observed":true}'), {"observed": True})
        for raw in ('{"observed":false,"observed":true}', '{"observed":NaN}', '[]'):
            with self.subTest(raw=raw), self.assertRaises(native.NativeLaneError):
                native.decode_json(raw)

    def test_catalog_coverage_cannot_silently_drop_or_repeat_a_case(self):
        cases = [SimpleNamespace(name=name) for name in sorted(native.CATALOG_CASE_NAMES)]
        native.verify_catalog_selection(cases)
        for selected in (cases[:-1], cases + cases[:1], cases[:-1] + cases[:1]):
            with self.assertRaises(native.NativeLaneError):
                native.verify_catalog_selection(selected)


class StockPhysicalEvidenceTests(unittest.TestCase):
    @staticmethod
    def observed(incomplete=False):
        return {"status": 200, "body": native.PREFIX + native.TAIL,
                "message_framing_complete": not incomplete,
                "framing_error": "IncompleteRead" if incomplete else None,
                "first_byte_before_eos": True, "first_prefix_bytes": len(native.PREFIX)}

    def test_sent_payload_and_successful_http_framing_are_independent(self):
        for incomplete in (False, True):
            native.verify_physical(self.observed(incomplete), native.PREFIX + native.TAIL,
                                   incomplete=incomplete, late=True)

    def test_a_status_without_first_bytes_before_eos_cannot_prove_late_behavior(self):
        for key, value in (("first_byte_before_eos", False), ("first_prefix_bytes", 0)):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                native.verify_physical(observed, native.PREFIX + native.TAIL,
                                       incomplete=True, late=True)

    def test_normal_eof_or_a_local_reply_cannot_prove_strict_incomplete_framing(self):
        for key, value in (("status", 403), ("message_framing_complete", True),
                           ("message_framing_complete", None),
                           ("framing_error", None), ("body", native.PREFIX + b"unowned")):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                native.verify_physical(observed, native.PREFIX + native.TAIL,
                                       incomplete=True, late=True)

    def test_partial_prefix_does_not_claim_missing_bytes_were_delivered(self):
        observed = self.observed(True)
        observed["body"] = native.PREFIX
        native.verify_physical(observed, native.PREFIX + native.TAIL,
                               incomplete=True, late=True)
        with self.assertRaises(native.NativeLaneError):
            native.verify_physical(observed, native.PREFIX + native.TAIL,
                                   incomplete=False, late=True)


class StockEventEvidenceTests(unittest.TestCase):
    @staticmethod
    def rows():
        fixture = Path(__file__).resolve().parents[2] / \
            "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        base = json.loads(fixture.read_text())["common"][0]
        base.update(connector="lighttpd", integration_mode="stock-lighttpd-sidecar",
            run_id="stock-fixture", transaction_id="lt-123-1", action="allow",
            requested_action="allow", actual_action="", rule_id="", reason="",
            http_status=0, response_committed=False, connection_aborted=False,
            client_disconnected=False, upstream_disconnected=False,
            cleanup_reason=None, status="ok", event="phase_complete")
        rows = []
        for phase in native.PHASES + ["logging"]:
            row = copy.deepcopy(base)
            row["phase"] = phase
            if phase == "logging":
                row.update(event="transaction_cleanup", cleanup_reason="normal", eos_seen=True)
            rows.append(row)
        return StockEventEvidenceTests.rehash(rows)

    @staticmethod
    def rehash(rows):
        previous = 0
        for sequence, row in enumerate(rows, 1):
            row.update(sequence=sequence, previous_event_hash=previous)
            row["event_hash"] = previous = event_integrity_hash(row, previous)
        return rows

    @staticmethod
    def verify(rows, **kwargs):
        return native.verify_events(rows, identity="lt-123-1", run_id="stock-fixture",
            phases=native.PHASES, action=kwargs.get("action"),
            visible=kwargs.get("visible", 200), rule=kwargs.get("rule"),
            error=kwargs.get("error", False), committed=kwargs.get("committed", True))

    def late(self):
        rows = self.rows()
        decision = copy.deepcopy(rows[-2])
        decision.update(event="engine_decision", action="deny", requested_action="deny",
                        rule_id="993004", response_committed=True)
        outcome = copy.deepcopy(decision)
        outcome.update(event="MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
            actual_action="abort_connection", visible_http_status=0,
            transport_result="connection_aborted", connection_aborted=True)
        rows[-1:-1] = [decision, outcome]
        return self.rehash(rows)

    def test_original_allow_requires_phase_order_integrity_and_exact_cleanup(self):
        self.assertEqual(self.verify(self.rows())["cleanup_count"], 1)

    def test_tampering_and_missing_predecessor_fail_before_promotion(self):
        for key, value in (("event_hash", 1), ("previous_event_hash", 19), ("sequence", 9)):
            rows = self.rows()
            rows[2][key] = value
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                self.verify(rows)

    def test_a_rehashed_foreign_identity_or_peer_disconnect_still_fails(self):
        for key, value in (("transaction_id", "lt-999-1"), ("run_id", "foreign"),
                           ("connector", "envoy"), ("client_disconnected", True),
                           ("upstream_disconnected", True)):
            rows = self.rows()
            rows[2][key] = value
            self.rehash(rows)
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                self.verify(rows)

    def test_duplicate_cleanup_or_out_of_order_phase_is_not_complete(self):
        for mutation in ("duplicate", "missing", "order"):
            rows = self.rows()
            if mutation == "duplicate":
                rows.append(copy.deepcopy(rows[-1]))
            elif mutation == "missing":
                rows.pop()
            else:
                rows[1], rows[2] = rows[2], rows[1]
            self.rehash(rows)
            with self.subTest(mutation=mutation), self.assertRaises(native.NativeLaneError):
                self.verify(rows)

    def test_actual_stop_is_distinct_from_engine_rule_history(self):
        self.verify(self.late(), action="abort_connection", visible=0, rule="993004")

    def test_repeated_or_unobserved_host_actions_cannot_pass(self):
        for mutation in ("repeat", "not_committed", "wrong_status", "boolean_status", "no_stop"):
            rows = self.late()
            if mutation == "repeat":
                rows.insert(-1, copy.deepcopy(rows[-2]))
            elif mutation == "not_committed":
                rows[-2]["response_committed"] = False
            elif mutation == "wrong_status":
                rows[-2]["visible_http_status"] = 200
            elif mutation == "boolean_status":
                rows[-2]["visible_http_status"] = False
            else:
                rows[-2]["connection_aborted"] = False
            if mutation != "boolean_status":
                self.rehash(rows)
            with self.subTest(mutation=mutation), self.assertRaises(native.NativeLaneError):
                self.verify(rows, action="abort_connection", visible=0, rule="993004")

    def test_safe_native_reject_requires_limit_cause_and_error_cleanup(self):
        rows = self.late()
        rows[-3].update(event="body_limit", rule_id="")
        rows[-2]["rule_id"] = ""
        rows[-1].update(status="error", cleanup_reason="transaction_error")
        self.rehash(rows)
        self.verify(rows, action="abort_connection", visible=0, error=True)
        rows[-3]["event"] = "engine_decision"
        self.rehash(rows)
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows, action="abort_connection", visible=0, error=True)


class StockSnapshotEvidenceTests(unittest.TestCase):
    @staticmethod
    def record():
        return {"schema_version": 1, "connector": "lighttpd",
            "connector_profile": "lighttpd-stock-sidecar", "integration_mode": "traffic-owning-sidecar",
            "transport_version": "HTTP/1.1", "phase_observation": "runtime_snapshot_after_cleanup",
            "transaction_id_sha256": native.sha256(b"lt-123-1"),
            "receipt_binding_sha256": native.sha256(b"a" * 64),
            "cleanup_status": "complete", "cleanup_complete": True,
            "payloads_persisted": False, "opaque_handles_persisted": False,
            "observed_phase_sequence": ["P1", "P2", "P3", "P4"],
            "request_body_bytes": 3, "response_body_bytes": 8,
            "engine_decision": "allow", "actual_host_action": "allow",
            "response_committed": True, "visible_http_status": 200}

    @staticmethod
    def verify(record, allow=True):
        native.verify_snapshot(record, identity="lt-123-1", binding="a" * 64,
            allow=allow, request_bytes=3, response_bytes=8,
            phases=["P1", "P2", "P3", "P4"], decision="allow" if allow else "block",
            contract_action="deny", error_class="none")

    def test_complete_live_allow_keeps_hashed_operator_binding(self):
        self.verify(self.record())

    def test_a_foreign_receipt_or_unfinished_allow_is_rejected(self):
        for key, value in (("receipt_binding_sha256", "b" * 64),
                           ("transaction_id_sha256", "c" * 64),
                           ("cleanup_complete", False), ("response_committed", False),
                           ("observed_phase_sequence", ["P1", "P2", "P3"]),
                           ("payloads_persisted", True), ("request_body_bytes", True),
                           ("schema_version", True), ("response_body_bytes", False)):
            record = self.record()
            record[key] = value
            with self.subTest(key=key), self.assertRaises(native.NativeLaneError):
                self.verify(record)

    def test_nonallow_preserves_contract_without_inventing_a_snapshot_host_action(self):
        record = self.record()
        record.update(schema_version=2, receipt_kind="non_allow", engine_decision="block",
                      contract_action="deny", error_class="none")
        record.pop("actual_host_action")
        self.verify(record, allow=False)
        record["actual_host_action"] = "abort_connection"
        with self.assertRaises(native.NativeLaneError):
            self.verify(record, allow=False)


if __name__ == "__main__":
    unittest.main()
