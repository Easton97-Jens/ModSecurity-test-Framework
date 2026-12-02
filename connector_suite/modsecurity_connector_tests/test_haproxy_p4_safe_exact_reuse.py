"""A live HTX Safe intervention may satisfy one narrower generic P4 claim."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from modsecurity_test_framework.connector_context import load_source, test_root

collector = load_source(test_root() / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py")
baseline = load_source(test_root() / "ci/checks/catalog/no_crs_baseline.py")


class HAProxyP4SafeExactReuseTest(unittest.TestCase):
    @staticmethod
    def event(**changes):
        event = {
            "connector": "haproxy", "event": "native_htx_phase4_late_intervention",
            "integration_mode": "native-htx-filter", "run_id": "unit-haproxy-p4",
            "transaction_id": "haproxy-htx-17", "phase": 4, "rule_id": 1100301,
            "message_id": "HAPROXY_HTX_NATIVE_LATE_LOG_ONLY", "status": "blocked",
            "requested_action": "deny", "actual_action": "log_only",
            "late_intervention": True, "late_intervention_mode": "safe",
            "headers_sent": True, "body_started": True, "response_committed": True,
            "eos_seen": True, "connection_aborted": False, "http_status": 403,
            "original_http_status": 200, "visible_http_status": 200,
            "transport_result": "log_only",
        }
        event.update(changes)
        return event

    def collect(self, root: Path, events: list[dict], **changes):
        event_path = root / "phase4-events.jsonl"
        event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
        result_path = root / "source-results.jsonl"
        row = {
            "case_id": "phase4_deny_after_commit_log_only_safe",
            "status": "PASS", "live_executed": True, "actual_status": 200,
            "observed_rule_ids": [1100301], "transaction_id": "haproxy-htx-17",
            "run_id": "unit-haproxy-p4", "integration_mode": "native-htx-filter",
            "connector_phase4_log_path": str(event_path),
        }
        row.update(changes)
        result_path.write_text(json.dumps(row) + "\n")
        return collector.case_observations(
            [result_path], "haproxy", "1100001",
            {
                "phase4_deny_after_commit_log_only_safe": (None, "1100301", 4),
                "phase4_deny_after_commit_log_only": (None, "1100301", 4),
            },
            allowed_source_root=root,
        )[0]

    def test_one_real_safe_event_reuses_exact_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = self.collect(Path(directory), [self.event()])
        by_id = {row["case_id"]: row for row in rows}
        self.assertEqual(set(by_id), {
            "phase4_deny_after_commit_log_only_safe",
            "phase4_deny_after_commit_log_only",
        })
        self.assertEqual({row["status"] for row in rows}, {"PASS"})
        self.assertEqual({tuple(row["transaction_ids"]) for row in rows}, {("haproxy-htx-17",)})
        self.assertTrue(all(row["event_metadata_verified"] for row in rows))
        catalog = {case["case_id"]: case for case in baseline.catalog_cases(baseline.load_catalog())}
        normalized = baseline.normalize_case_record(
            by_id["phase4_deny_after_commit_log_only"], "haproxy", catalog,
            [self.event()], "native-htx-filter",
        )
        self.assertEqual(normalized["status"], "PASS", normalized["reason"])
        self.assertEqual(normalized["actual_action"], "log_only")
        self.assertEqual(normalized["late_intervention_mode"], "safe")

    def test_foreign_or_incomplete_decision_never_reuses(self):
        controls = [
            [self.event(late_intervention_mode="strict")],
            [self.event(eos_seen=False)],
            [self.event(actual_action="abort_connection")],
            [self.event(message_id="OTHER_NATIVE_MESSAGE")],
            [self.event(phase=3)],
            [self.event(response_committed=False)],
            [self.event(event="native_htx_phase3_precommit")],
            [self.event(transaction_id="other")],
            [self.event(), self.event()],
            [self.event(run_id="foreign")],
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for events in controls:
                with self.subTest(events=events):
                    try:
                        rows = self.collect(root, events)
                    except ValueError:
                        continue
                    self.assertNotIn("phase4_deny_after_commit_log_only",
                                     {row["case_id"] for row in rows})

    def test_failed_base_status_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = self.collect(Path(directory), [self.event()], status="FAIL")
        self.assertEqual([row["case_id"] for row in rows],
                         ["phase4_deny_after_commit_log_only_safe"])


if __name__ == "__main__":
    unittest.main()
