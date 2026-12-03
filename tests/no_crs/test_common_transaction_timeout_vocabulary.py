"""Preserve Common transaction timeouts as bounded technical error metadata."""
import copy
import unittest

from tests.no_crs.test_configtest_receipt import no_crs


class CommonTransactionTimeoutVocabularyTests(unittest.TestCase):
    def event(self):
        return {
            "connector": "traefik", "integration_mode": "forwardAuth",
            "event": "engine_timeout", "message_id": "MSCONN_EVENT_ENGINE_TIMEOUT",
            "transaction_id": "mrc1-safe-p1-allow-followup", "phase": 4,
            "status": "error", "timeout_stage": "transaction",
            "http_status": 504, "original_http_status": 200,
            "visible_http_status": 200, "response_committed": True,
            "headers_sent": True, "eos_seen": True,
        }

    def test_exact_common_transaction_timeout_validates_without_mutation(self):
        event = self.event()
        original = copy.deepcopy(event)
        self.assertEqual(no_crs.canonical_event_errors(
            event, connector="traefik", integration_mode="forwardAuth"), [])
        self.assertEqual(event, original)
        self.assertEqual(event["event"], "engine_timeout")
        self.assertEqual(event["status"], "error")
        self.assertEqual(event["http_status"], 504)

    def test_unknown_transaction_timeout_stages_remain_rejected(self):
        for stage in ("transaction_error", "TRANSACTION", "made_up"):
            with self.subTest(stage=stage):
                event = self.event()
                event["timeout_stage"] = stage
                self.assertTrue(no_crs.canonical_event_errors(event))

    def test_source_error_still_fails_with_successful_client_case(self):
        event = self.event()
        self.assertEqual(no_crs.canonical_event_errors(event), [])
        records = [{"case_id": "allow_without_marker", "status": "PASS",
                    "live_executed": True}]
        self.assertEqual(no_crs.aggregate_status(
            records, 0, source_failure=True), ("FAIL", False))
        self.assertTrue(no_crs.status_source_failure_errors({
            "source_statuses": ["FAIL"], "source_failure": False}))
