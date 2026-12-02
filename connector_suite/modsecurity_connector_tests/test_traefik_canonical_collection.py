"""Contract fixtures for scoped Traefik H1 collection; these are not host receipts."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from modsecurity_test_framework.connector_context import load_source, test_root

FRAMEWORK = test_root()
collector = load_source(FRAMEWORK / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py")
baseline = load_source(FRAMEWORK / "ci/checks/catalog/no_crs_baseline.py")
RUN = "traefik-contract-fixture"
REVISION = "a" * 40


class TraefikCanonicalCollectionTest(unittest.TestCase):
    def collect(self, root, profile, mode, mutation=None):
        catalog = baseline.load_catalog()
        selected = baseline.selected_catalog_cases(catalog, "no_crs_baseline", profile)
        case_by_id = {case["case_id"]: case for case in selected}
        event_path = root / "events.jsonl"
        rows, events = [], []
        for case in selected:
            case_id = case["case_id"]
            transaction = "fixture-" + case_id
            phase = case["phase"]
            status = case.get("expected_status") or 200
            row = {"run_id": RUN, "source_revision": REVISION, "case_id": case_id,
                   "request_id": transaction, "transaction_id": transaction,
                   "evidence_type": "traefik_http_client_probe", "integration_mode": mode,
                   "actual_status": status, "status": "PASS", "live_executed": True,
                   "decision_log_path": str(event_path)}
            rows.append(row)
            if case.get("expected_rule_id") is None:
                continue
            late = phase == 4
            events.append({"connector": "traefik", "integration_mode": mode,
                "event": f"phase{phase}_intervention",
                "message_id": ("MSCONN_EVENT_PHASE4_LATE_INTERVENTION" if late else
                               "MSCONN_EVENT_RESPONSE_BLOCKED" if phase == 3 else "MSCONN_EVENT_REQUEST_BLOCKED"),
                "transaction_id": transaction, "rule_id": str(case["expected_rule_id"]),
                "phase": {1: "request_headers", 2: "request_body", 3: "response_headers", 4: "response_body"}[phase],
                "status": "blocked", "requested_action": "deny", "actual_action": "log_only" if late else "deny",
                "http_status": 403 if late else status, "original_http_status": 200,
                "visible_http_status": status, "late_intervention": late,
                "late_intervention_mode": "safe", "headers_sent": late,
                "body_started": late, "response_committed": late, "eos_seen": late,
                "connection_aborted": False, "transport_result": "log_only" if late else "http_status"})
        sentinel = {**rows[0], "case_id": "traefik_phase4_allow_sentinel",
                    "request_id": "fixture-sentinel", "transaction_id": "fixture-sentinel",
                    "actual_status": 200, "promotion_allowed": False}
        rows.append(sentinel)
        if mutation:
            events = mutation(events)
        event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
        probes = root / "probe-observations.jsonl"
        probes.write_text("".join(json.dumps(row) + "\n" for row in rows))
        summary = {"run_id": RUN, "source_revision": REVISION, "integration_mode": mode,
                   "probe_observations_path": str(probes)}
        self.assertEqual(len(collector.native_probe_observations([summary], root)), len(selected) + 1)
        loaded = collector.native_probe_rows([summary], root)
        self.assertEqual({row["case_id"] for row in loaded}, set(case_by_id))
        expectations = {case["case_id"]: (case.get("expected_status"), case.get("expected_rule_id"), case["phase"])
                        for case in selected}
        normalized = []
        for row in loaded:
            observations, raw_events = collector.case_row_observations(row, "traefik", expectations, root, [], None)
            canonical_events = [collector.sanitized_event(event) for event in raw_events]
            for observation in observations:
                record = baseline.normalize_case_record(observation, "traefik", case_by_id, canonical_events, mode)
                if record is not None:
                    normalized.append(record)
        return normalized, set(case_by_id)

    def test_typed_rows_and_structured_events_pass_both_selected_h1_profiles(self):
        for profile, mode, count in (("traefik_native_h1_v1", "native-traefik-middleware", 6),
                                     ("traefik_mrc1_h1_v1", "forwardAuth", 5)):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                records, selected = self.collect(Path(temporary), profile, mode)
                self.assertEqual(len(records), count)
                self.assertTrue(all(record["status"] == "PASS" for record in records), records)
                self.assertEqual(baseline.aggregate_status(records, 0, selected_case_ids=selected)[0], "PASS")
                self.assertNotIn("traefik_phase4_allow_sentinel", {record["case_id"] for record in records})

    def test_missing_or_misattributed_p4_event_cannot_pass_selected_h1(self):
        mutations = {
            "missing": lambda events: [event for event in events if event["phase"] != "response_body"],
            "wrong_transaction": lambda events: [dict(event, transaction_id="foreign") if event["phase"] == "response_body" else event for event in events],
            "wrong_rule": lambda events: [dict(event, rule_id="1100201") if event["phase"] == "response_body" else event for event in events],
            "wrong_phase": lambda events: [dict(event, phase="response_headers") if event["phase"] == "response_body" else event for event in events],
        }
        for profile, mode in (("traefik_native_h1_v1", "native-traefik-middleware"),
                              ("traefik_mrc1_h1_v1", "forwardAuth")):
            for name, mutation in mutations.items():
                with self.subTest(profile=profile, mutation=name), tempfile.TemporaryDirectory() as temporary:
                    records, selected = self.collect(Path(temporary), profile, mode, mutation)
                    p4 = next(record for record in records if record["case_id"] == "phase4_deny_after_commit_log_only_safe")
                    self.assertEqual(p4["status"], "FAIL", p4)
                    self.assertEqual(baseline.aggregate_status(records, 0, selected_case_ids=selected)[0], "FAIL")


if __name__ == "__main__":
    unittest.main()
