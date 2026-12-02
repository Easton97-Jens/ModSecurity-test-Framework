"""A live HTX Safe intervention may satisfy one narrower generic P4 claim."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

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

    def collect_native_summary(self, root: Path, events: list[dict], **summary_changes):
        event_path = root / "native-events.jsonl"
        event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
        summary = {"status": "PASS", "rule_evaluation": "libmodsecurity_host_runtime",
                   "integration_mode": "native-htx-filter", "phase4_safe_status": 200}
        summary.update(summary_changes)
        args = SimpleNamespace(
            connector="haproxy", source_events=[event_path], source_results_jsonl=[],
            catalog=test_root() / "tests/cases/no-crs-baseline/catalog.json",
            expected_rule_id="1100001", allowed_native_operation_root=None,
        )
        with mock.patch.dict(os.environ, {"NO_CRS_RUN_ID": "unit-haproxy-p4"}):
            cases, evidence, _, _ = collector.collector_cases_and_events(args, root, [summary])
        return {case["case_id"]: case for case in cases}, evidence

    def test_native_summary_path_reuses_original_safe_event(self):
        with tempfile.TemporaryDirectory() as directory:
            by_id, evidence = self.collect_native_summary(Path(directory), [self.event()])
        self.assertEqual(by_id["phase4_deny_after_commit_log_only_safe"]["status"], "PASS")
        alias = by_id["phase4_deny_after_commit_log_only"]
        self.assertEqual(alias["transaction_ids"], ["haproxy-htx-17"])
        catalog = {case["case_id"]: case for case in baseline.catalog_cases(baseline.load_catalog())}
        normalized = baseline.normalize_case_record(
            alias, "haproxy", catalog, evidence["records"], "native-htx-filter",
        )
        self.assertEqual(normalized["status"], "PASS", normalized["reason"])
        self.assertEqual(normalized["actual_action"], "log_only")

    def test_native_summary_path_rejects_derived_transaction_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = self.event(transaction_id="raw-actual-safe")
            derived = self.event(transaction_id="derived-other-safe")
            source_path = root / "native-events.jsonl"
            source_path.write_text(json.dumps(original) + "\n")
            decision_path = root / "row-events.jsonl"
            phase1 = {**derived, "event": "native_htx_phase1_intervention",
                      "phase": 1, "rule_id": 1100001,
                      "message_id": "HAPROXY_HTX_NATIVE_DENY",
                      "actual_action": "deny", "visible_http_status": 403}
            decision_path.write_text(json.dumps(phase1) + "\n" + json.dumps(derived) + "\n")
            rows_path = root / "rows.jsonl"
            rows_path.write_text(json.dumps({
                "case_id": "deny_header_marker_403", "status": "PASS",
                "actual_status": 403, "live_executed": True,
                "transaction_id": "derived-other-safe",
                "decision_log_path": str(decision_path),
            }) + "\n")
            args = SimpleNamespace(
                connector="haproxy", source_events=[source_path],
                source_results_jsonl=[rows_path],
                catalog=test_root() / "tests/cases/no-crs-baseline/catalog.json",
                expected_rule_id="1100001", allowed_native_operation_root=None,
            )
            summary = {"status": "PASS", "rule_evaluation": "libmodsecurity_host_runtime",
                       "integration_mode": "native-htx-filter", "phase4_safe_status": 200}
            with mock.patch.dict(os.environ, {"NO_CRS_RUN_ID": "unit-haproxy-p4"}):
                cases, evidence, _, _ = collector.collector_cases_and_events(args, root, [summary])
        self.assertNotIn("phase4_deny_after_commit_log_only",
                         {case["case_id"] for case in cases})
        self.assertEqual(evidence["event_validation_errors"], [])
        self.assertEqual(len([event for event in evidence["records"]
                              if event.get("event") == "native_htx_phase4_late_intervention"]), 2)

    def test_native_summary_path_rejects_foreign_or_incomplete_sources(self):
        controls = [
            ([self.event(late_intervention_mode="strict")], {}),
            ([self.event(eos_seen=False)], {}),
            ([self.event(), self.event()], {}),
            ([self.event(run_id="foreign")], {}),
            ([self.event()], {"status": "FAIL"}),
            ([self.event()], {"phase4_safe_status": 403}),
            ([self.event()], {"integration_mode": "spoe-spop-agent"}),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for events, summary in controls:
                with self.subTest(events=events, summary=summary):
                    by_id, _ = self.collect_native_summary(root, events, **summary)
                    self.assertNotIn("phase4_deny_after_commit_log_only", by_id)



if __name__ == "__main__":
    unittest.main()
