"""Regression guards for source-bound Envoy host and physical-action evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

import yaml

from connector_native_tests import envoy_native as native
from modsecurity_test_framework.event_integrity import event_integrity_hash


class EnvoyConfigurationTests(unittest.TestCase):
    @staticmethod
    def source():
        # A representative source-template shape; actual host runs always load
        # and hash the selected Parent template rather than this unit fixture.
        return yaml.safe_dump({
            "static_resources": {"listeners": [{
                "filter_chains": [{"filters": [{"typed_config": {
                    "http_filters": [{
                        "name": "envoy.filters.http.ext_proc",
                        "typed_config": {
                            "processing_mode": {"request_body_mode": "STREAMED",
                                                "response_body_mode": "STREAMED"},
                            "failure_mode_allow": False, "allow_mode_override": False,
                            "message_timeout": "0.2s",
                        }}]}}]}]}]}})

    def render(self, source=None, mode="streaming"):
        return yaml.safe_load(native.render_configuration(
            source or self.source(), ports={"service": 9001, "upstream": 9002},
            certificate=Path("/external/tls/certificate.pem"),
            key=Path("/external/tls/private.key"), version="1.40.2",
            request_mode=mode))

    @staticmethod
    def manager(configuration):
        return configuration["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]

    def test_explicit_correlation_retains_the_transport_failure_controls(self):
        manager = self.manager(self.render())
        self.assertTrue(manager["preserve_external_request_id"])
        processor = manager["http_filters"][0]["typed_config"]
        self.assertEqual(processor["message_timeout"], "0.2s")
        self.assertFalse(processor["failure_mode_allow"])
        self.assertFalse(processor["allow_mode_override"])
        self.assertEqual(processor["metadata_options"]["receiving_namespaces"]["untyped"],
                         ["msconnector"])

    def test_buffered_requests_do_not_change_streaming_responses(self):
        processor = self.manager(self.render(mode="buffered"))["http_filters"][0]["typed_config"]
        self.assertEqual(processor["processing_mode"],
                         {"request_body_mode": "BUFFERED", "response_body_mode": "STREAMED"})

    def test_unqualified_modes_and_changed_source_controls_are_rejected(self):
        with self.assertRaises(native.NativeLaneError):
            self.render(mode="none")
        source = self.source().replace("failure_mode_allow: false", "failure_mode_allow: true")
        with self.assertRaises(native.NativeLaneError):
            self.render(source)
        with self.assertRaises(native.NativeLaneError):
            self.render(self.source() + "\nunresolved: '@UNSUPPLIED@'\n")


class EnvoyPhysicalEvidenceTests(unittest.TestCase):
    @staticmethod
    def observed(truncated=False):
        return {"status": 200, "body": native.PREFIX if truncated else native.PREFIX + native.LATE,
                "truncated": truncated, "first_byte_before_eos": True,
                "first_prefix_bytes": len(native.PREFIX),
                "framing_error": "IncompleteRead" if truncated else None}

    def test_actual_prefix_can_support_safe_completion_or_strict_truncation(self):
        for truncated in (False, True):
            with self.subTest(truncated=truncated):
                native.verify_physical_observation(
                    self.observed(truncated), expected_body=native.PREFIX + native.LATE,
                    expected_status=200, truncated=truncated, late=True)

    def test_late_action_requires_the_client_barrier_even_with_expected_status(self):
        for key, value in (("first_byte_before_eos", False), ("first_prefix_bytes", 0)):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical_observation(
                        observed, expected_body=native.PREFIX + native.LATE,
                        expected_status=200, truncated=True, late=True)

    def test_local_reply_or_missing_transport_error_cannot_be_promoted_to_an_abort(self):
        for key, value in (("status", 500), ("body", native.PREFIX + b"foreign-data"),
                           ("truncated", False), ("framing_error", None)):
            observed = self.observed(True)
            observed[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_physical_observation(
                        observed, expected_body=native.PREFIX + native.LATE,
                        expected_status=200, truncated=True, late=True)


    def test_sent_payload_and_completed_http_message_are_separate_observations(self):
        observed = self.observed(True)
        observed["body"] = native.PREFIX + native.LATE
        native.verify_physical_observation(
            observed, expected_body=native.PREFIX + native.LATE,
            expected_status=200, truncated=True, late=True)
        with self.assertRaises(native.NativeLaneError):
            native.verify_physical_observation(
                observed, expected_body=native.PREFIX + native.LATE,
                expected_status=200, truncated=False, late=True)


class EnvoyEventEvidenceTests(unittest.TestCase):
    @staticmethod
    def rows():
        fixture = Path(__file__).resolve().parents[2] / \
            "connector_suite/adapters/composite_harness/fixtures/h2-strict-metadata.json"
        base = json.loads(fixture.read_text())["common"][0]
        base.update(connector="envoy", integration_mode="ext_proc", run_id="envoy-fixture",
                    transaction_id="envoy-123-1", action="allow", requested_action="allow",
                    actual_action="none", rule_id="", reason="", http_status=0,
                    response_committed=False, connection_aborted=False,
                    client_disconnected=False, upstream_disconnected=False,
                    cleanup_reason=None, status="ok", event="phase_complete")
        rows = []
        previous = 0
        for index, phase in enumerate(("request_headers", "request_body", "response_headers",
                                       "response_body", "logging"), 1):
            row = copy.deepcopy(base)
            row.update(phase=phase, sequence=index, previous_event_hash=previous)
            if phase == "logging":
                row.update(event="transaction_cleanup", cleanup_reason="normal", eos_seen=True)
            row["event_hash"] = previous = event_integrity_hash(row, previous)
            rows.append(row)
        return rows

    @staticmethod
    def cases():
        return [{"transaction_id": "envoy-123-1", "name": "allow", "late": False}]

    @staticmethod
    def rehash(rows):
        previous = 0
        for row in rows:
            row["previous_event_hash"] = previous
            row["event_hash"] = previous = event_integrity_hash(row, previous)
        return rows

    def verify(self, rows):
        return native.verify_events(rows, "envoy-fixture", 123, self.cases())

    def test_complete_native_transaction_uses_the_independent_common_projection(self):
        observed = self.verify(self.rows())
        self.assertEqual(observed, {"transactions": 1, "events": 5,
                                   "cleanup_reasons": {"normal": 1},
                                   "original_hashes_verified": True})

    def test_changed_native_fields_fail_original_hash_verification(self):
        rows = self.rows()
        rows[0]["http_status"] = 451
        with self.assertRaises(native.NativeLaneError):
            self.verify(rows)

    def test_rehashed_records_cannot_change_operator_or_transaction_ownership(self):
        for key, value in (("run_id", "client-run"), ("transaction_id", "envoy-456-1"),
                           ("connector", "other")):
            rows = self.rows()
            for row in rows:
                row[key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_missing_duplicate_or_wrong_cleanup_cannot_pass_even_after_rehash(self):
        missing = self.rows()[:-1]
        duplicate = self.rows()
        duplicate.append(copy.deepcopy(duplicate[-1]))
        duplicate[-1]["sequence"] = 6
        wrong = self.rows()
        wrong[-1]["cleanup_reason"] = "transaction_error"
        for rows in (missing, duplicate, wrong):
            with self.subTest(length=len(rows)):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_rpc_events_cannot_invent_the_clients_physical_abort(self):
        for key, value in (("event", "host_action"), ("connection_aborted", True)):
            rows = self.rows()
            rows[3][key] = value
            with self.subTest(key=key):
                with self.assertRaises(native.NativeLaneError):
                    self.verify(self.rehash(rows))

    def test_redirect_is_distinct_from_deny_in_native_rule_evidence(self):
        rows = self.rows()
        rows.pop(3)
        for index, row in enumerate(rows, 1):
            row["sequence"] = index
        rows[2].update(event="engine_decision", action="redirect", requested_action="redirect",
                       rule_id="992005", http_status=307,
                       reason="ModSecurity rule requested an intervention")
        cases = [{"transaction_id": "envoy-123-1", "name": "redirect",
                  "rule_id": "992005", "requested_action": "redirect", "native_http_status": 307}]
        observed = native.verify_events(
            self.rehash(rows), "envoy-fixture", 123, cases)
        self.assertEqual(observed["transactions"], 1)
        rows[2].update(action="deny", requested_action="deny", http_status=403)
        with self.assertRaises(native.NativeLaneError):
            native.verify_events(self.rehash(rows), "envoy-fixture", 123, cases)


    def test_native_limit_retains_its_typed_event_and_error_cleanup(self):
        rows = self.rows()
        rows[3].update(event="body_limit", action="deny", requested_action="deny",
                       http_status=403, rule_id="", reason="response_body_limit_exceeded",
                       body_limit_outcome="reject", eos_seen=True, response_committed=True)
        rows[-1].update(status="error", cleanup_reason="transaction_error")
        cases = [{"transaction_id": "envoy-123-1", "name": "native-limit",
                  "native_limit": True, "late": True}]
        observed = native.verify_events(self.rehash(rows), "envoy-fixture", 123, cases)
        self.assertEqual(observed["cleanup_reasons"], {"transaction_error": 1})
        for position, field, value in ((3, "event", "engine_decision"),
                                       (4, "status", "ok"), (3, "rule_id", "992004")):
            changed = copy.deepcopy(rows)
            changed[position][field] = value
            with self.subTest(field=field):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_events(self.rehash(changed), "envoy-fixture", 123, cases)



class EnvoyHostCauseTests(unittest.TestCase):
    def test_strict_host_error_is_distinct_from_a_timeout_and_visible_status(self):
        cases = [{"transaction_id": "envoy-123-1", "late": True}]
        clients = [{"transaction_id": "envoy-123-1", "observed": {"status": 200}}]
        rows = [{"transaction_id": "envoy-123-1", "http_status": 500,
                 "response_body_bytes": 18, "flags": "LR",
                 "details": "ext_proc_error_gRPC_error_10{late_rule}"}]
        observed = native.verify_host_log(rows, cases, clients, "strict")
        self.assertEqual(observed["observed"]["envoy-123-1"]["client_visible_status"], 200)
        self.assertEqual(observed["observed"]["envoy-123-1"]["http_status"], 500)
        rows[0]["details"] = "ext_proc_error_gRPC_error_4{deadline}"
        with self.assertRaises(native.NativeLaneError):
            native.verify_host_log(rows, cases, clients, "strict")

    def test_host_records_require_the_original_case_and_native_reject_code(self):
        cases = [{"transaction_id": "envoy-123-1", "native_limit": True}]
        clients = [{"transaction_id": "envoy-123-1", "observed": {"status": 200}}]
        row = {"transaction_id": "envoy-123-1", "http_status": 500,
               "response_body_bytes": 22, "flags": "LR",
               "details": "ext_proc_error_gRPC_error_9{native_reject}"}
        self.assertEqual(native.verify_host_log([row], cases, clients, "safe")["transactions"], 1)
        for records in ([], [row, row], [{**row, "transaction_id": "envoy-456-1"}]):
            with self.subTest(count=len(records)):
                with self.assertRaises(native.NativeLaneError):
                    native.verify_host_log(records, cases, clients, "safe")


if __name__ == "__main__":
    unittest.main()
