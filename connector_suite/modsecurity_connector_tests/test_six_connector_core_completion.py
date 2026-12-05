from __future__ import annotations
import importlib.util
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

import unittest
from pathlib import Path
from unittest import mock


ROOT = connector_root()
checker = load_source(source_path('ci/checks/evidence/check-six-connector-core-completion.py', root=ROOT))


class SixConnectorCoreCompletionTest(unittest.TestCase):
    @staticmethod
    def strict_fixture() -> dict[str, object]:
        return {
            "requested_action": "deny", "actual_action": "abort_connection",
            "late_intervention": True, "late_intervention_mode": "strict",
            "headers_sent": True, "body_started": True, "response_committed": True,
            "connection_aborted": True, "http_status": 403, "original_http_status": 200,
            "visible_http_status": 200, "transport_result": "connection_aborted", "eos_seen": True,
        }

    def test_named_apache_core_requires_strict_instead_of_buffered_rule_observed(self) -> None:
        identity = {"selection_profile": "apache_h1_v1", "downstream_protocol": "http1"}
        result = dict(identity, status="PASS")
        errors: list[str] = []
        with mock.patch.object(checker, "load_json", return_value=identity):
            cases = checker.profile_core_cases(Path("unused"), "apache", result, errors)
        self.assertEqual(errors, [])
        self.assertEqual(len(cases), 8)
        self.assertNotIn("phase4_rule_observed", cases)
        self.assertIn(checker.STRICT_CASE_ID, cases)
        self.assertIn("phase4_deny_after_commit_log_only_safe", cases)
        self.assertEqual(checker.profile_core_cases(Path("unused"), "apache", {}, []), checker.CORE_CASES)

    def test_named_core_rejects_changed_identity_protocol_or_nonpass_result(self) -> None:
        errors: list[str] = []
        with mock.patch.object(checker, "load_json", return_value={"selection_profile": "full_catalog"}):
            checker.profile_core_cases(Path("unused"), "apache",
                                       {"selection_profile": "apache_h1_v1", "status": "NOT_EXECUTED"}, errors)
        self.assertIn("identities differ", ";".join(errors))
        self.assertIn("downstream http1", ";".join(errors))
        self.assertIn("not PASS", ";".join(errors))

    def test_strict_core_requires_real_committed_abort_at_eos(self) -> None:
        event = self.strict_fixture()
        self.assertTrue(checker.strict_event(event))
        for field, invalid in (("actual_action", "log_only"), ("eos_seen", False),
                               ("response_committed", False), ("connection_aborted", False),
                               ("visible_http_status", 403)):
            with self.subTest(field=field):
                self.assertFalse(checker.strict_event(dict(event, **{field: invalid})))
        errors, _, _ = checker.phase4_evidence_errors("apache", {}, require_strict=True)
        self.assertIn("P4 Strict lacks", ";".join(errors))
        errors, _, _ = checker.phase4_evidence_errors(
            "apache", {checker.STRICT_CASE_ID: [event]}, require_strict=True)
        self.assertNotIn("P4 Strict lacks", ";".join(errors))

    def test_safe_event_requires_real_post_commit_log_only_semantics(self) -> None:
        event = {
            "requested_action": "deny",
            "actual_action": "log_only",
            "late_intervention": True,
            "late_intervention_mode": "safe",
            "headers_sent": True,
            "body_started": True,
            "response_committed": True,
            "connection_aborted": False,
            "http_status": 403,
            "original_http_status": 200,
            "visible_http_status": 200,
            "transport_result": "log_only",
        }
        self.assertTrue(checker.safe_event(event))
        event["visible_http_status"] = 403
        self.assertFalse(checker.safe_event(event))

    def test_barrier_event_requires_upstream_pause_and_no_buffer_when_requested(self) -> None:
        event = {
            "client_first_byte_received": True,
            "first_byte_before_response_end": True,
            "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False,
            "response_committed": True,
            "first_chunk_size": 1,
            "no_full_response_buffering": True,
        }
        self.assertTrue(checker.barrier_event(event, require_no_buffer=True))
        event["no_full_response_buffering"] = False
        self.assertFalse(checker.barrier_event(event, require_no_buffer=True))
        self.assertTrue(checker.barrier_event(event, require_no_buffer=False))



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
