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


def sentinel_fixture(root, row):
    from modsecurity_test_framework.traefik_sentinel_proof import FILES, digest
    from modsecurity_test_framework.phase4_sentinel_rules import sentinel_audit_overlay
    base = FRAMEWORK / "tests/rules/no-crs-baseline.conf"
    audit = root / FILES["audit"]
    audit.write_text(f'[id "1100399"] [unique_id "{row["transaction_id"]}"]\n')
    (root / FILES["rules"]).write_bytes(base.read_bytes())
    overlay = (f'Include {json.dumps(str(base))}\n'
        "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n"
        "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts H\n"
        f'SecAuditLog {json.dumps(str(audit))}\n' + sentinel_audit_overlay(base))
    (root / FILES["overlay"]).write_text(overlay)
    row["native_sentinel_proof"] = {
        "version": 1, **{key: row[key] for key in ("run_id", "source_revision", "request_id", "transaction_id")},
        "loaded_base_rules": str(base), "loaded_audit_path": str(audit),
        "files": {name: str(root / leaf) for name, leaf in FILES.items()},
        "hashes": {name: digest((root / leaf).read_bytes()) for name, leaf in FILES.items()}}
    row["diagnostic_wire_observation"] = {"transaction_id": row["transaction_id"], "sentinel": True,
        "http_status": 200, "terminal": "complete_http_entity", "body_bytes": 24,
        "upstream_body_bytes": 24, "body_sha256": "a" * 64, "upstream_body_sha256": "a" * 64,
        "first_byte_before_upstream_eos": True, "followup_status": 200, "followup_connection_reused": True,
        "followup_transaction_id": row["transaction_id"] + "-followup", "followup_body_bytes": 24, "phase4_mode": "safe"}
    common = {"run_id": row["run_id"], "connector": "traefik", "integration_mode": row["integration_mode"],
              "transaction_id": row["transaction_id"], "status": "ok"}
    return [{**common, "event": "phase_complete", "message_id": "MSCONN_EVENT_TRANSACTION_PHASE",
             "phase": "response_body", "requested_action": "allow", "eos_seen": True},
            {**common, "event": "transaction_cleanup", "message_id": "MSCONN_EVENT_TRANSACTION_CLEANUP",
             "phase": "logging", "cleanup_reason": "normal", "eos_seen": True}]


class TraefikCanonicalCollectionTest(unittest.TestCase):
    def collect(self, root, profile, mode, mutation=None):
        phase4_mode = "off" if profile == "traefik_mrc1_h1_off_v1" else "safe"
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
            if phase4_mode == "off":
                row["phase4_mode"] = phase4_mode
            if case_id == "traefik_phase4_allow_sentinel":
                events.extend(sentinel_fixture(root, row))
                row["diagnostic_wire_observation"]["phase4_mode"] = phase4_mode
                continue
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
                "late_intervention_mode": phase4_mode, "headers_sent": late,
                "body_started": late, "response_committed": late, "eos_seen": late,
                "connection_aborted": False, "transport_result": "log_only" if late else "http_status"})
        sentinel = {**rows[0], "case_id": "traefik_phase4_allow_sentinel",
                    "request_id": "fixture-sentinel", "transaction_id": "fixture-sentinel",
                    "actual_status": 200, "promotion_allowed": False}
        if "traefik_phase4_allow_sentinel" not in case_by_id:
            rows.append(sentinel)
        if mutation:
            events = mutation(events)
        event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
        probes = root / "probe-observations.jsonl"
        probes.write_text("".join(json.dumps(row) + "\n" for row in rows))
        summary = {"run_id": RUN, "source_revision": REVISION, "integration_mode": mode,
                   "phase4_mode": phase4_mode, "probe_observations_path": str(probes)}
        self.assertEqual(len(collector.native_probe_observations([summary], root)), len(selected) + ("traefik_phase4_allow_sentinel" not in case_by_id))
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
        for profile, mode, count in (("traefik_native_h1_v1", "native-traefik-middleware", 7),
                                     ("traefik_mrc1_h1_v1", "forwardAuth", 6)):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                records, selected = self.collect(Path(temporary), profile, mode)
                self.assertEqual(len(records), count)
                self.assertTrue(all(record["status"] == "PASS" for record in records), records)
                self.assertEqual(baseline.aggregate_status(records, 0, selected_case_ids=selected)[0], "PASS")
                self.assertIn("traefik_phase4_allow_sentinel", {record["case_id"] for record in records})

    def test_off_collection_uses_own_case_and_rejects_safe_event(self):
        profile = "traefik_mrc1_h1_off_v1"
        with tempfile.TemporaryDirectory() as temporary:
            records, selected = self.collect(Path(temporary), profile, "forwardAuth")
            self.assertEqual(len(records), 6)
            self.assertNotIn("phase4_deny_after_commit_log_only_safe", selected)
            self.assertTrue(all(record["status"] == "PASS" for record in records), records)
        for mode in ("safe", "strict"):
            def mutate(events):
                return [dict(event, late_intervention_mode=mode)
                        if event.get("rule_id") == "1100301" else event for event in events]
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                records, selected = self.collect(Path(temporary), profile, "forwardAuth", mutate)
                p4 = next(record for record in records if record["case_id"] == "traefik_phase4_off_log_only")
                self.assertEqual(p4["status"], "FAIL", p4)
                self.assertEqual(baseline.aggregate_status(records, 0, selected_case_ids=selected)[0], "FAIL")

    def test_mrc1_off_ledger_rejects_safe_or_missing_mode_binding(self):
        identity = {"connector": "traefik", "integration_mode": "forwardAuth", "run_id": RUN,
                    "connector_commit": REVISION, "selection_profile": "traefik_mrc1_h1_off_v1"}
        row = {"run_id": RUN, "source_revision": REVISION, "integration_mode": "forwardAuth",
               "case_id": "traefik_phase4_off_log_only", "request_id": "off-request",
               "transaction_id": "off-request", "actual_status": 200, "status": "PASS",
               "live_executed": True, "evidence_type": "traefik_http_client_probe",
               "decision_log_path": "/unit/events.jsonl", "body_bytes": 24, "body_sha256": "a" * 64,
               "response_complete": True, "followup_status": 200,
               "followup_transaction_id": "off-request-followup", "followup_same_connection": True,
               "first_byte_before_response_end": True, "phase4_mode": "off"}
        baseline._validate_traefik_request_observation_ledger_row(row, identity)
        for mode in ("safe", "strict", None):
            changed = dict(row)
            if mode is None:
                changed.pop("phase4_mode")
            else:
                changed["phase4_mode"] = mode
            with self.subTest(mode=mode), self.assertRaises(baseline.ContractError):
                baseline._validate_traefik_request_observation_ledger_row(changed, identity)
        with self.assertRaises(baseline.ContractError):
            baseline._validate_traefik_request_observation_ledger_row(
                row, {**identity, "selection_profile": "traefik_mrc1_h1_v1"})

    def test_missing_or_misattributed_p4_event_cannot_pass_selected_h1(self):
        mutations = {
            "missing": lambda events: [event for event in events if event.get("rule_id") != "1100301"],
            "wrong_transaction": lambda events: [dict(event, transaction_id="foreign") if event.get("rule_id") == "1100301" else event for event in events],
            "wrong_rule": lambda events: [dict(event, rule_id="1100201") if event.get("rule_id") == "1100301" else event for event in events],
            "wrong_phase": lambda events: [dict(event, phase="response_headers") if event.get("rule_id") == "1100301" else event for event in events],
        }
        for profile, mode in (("traefik_native_h1_v1", "native-traefik-middleware"),
                              ("traefik_mrc1_h1_v1", "forwardAuth")):
            for name, mutation in mutations.items():
                with self.subTest(profile=profile, mutation=name), tempfile.TemporaryDirectory() as temporary:
                    records, selected = self.collect(Path(temporary), profile, mode, mutation)
                    p4 = next(record for record in records if record["case_id"] == "phase4_deny_after_commit_log_only_safe")
                    self.assertEqual(p4["status"], "FAIL", p4)
                    self.assertEqual(baseline.aggregate_status(records, 0, selected_case_ids=selected)[0], "FAIL")


class TraefikSentinelProofTest(unittest.TestCase):
    mode = "native-traefik-middleware"

    def fixture(self, root):
        row = {"run_id": RUN, "source_revision": REVISION,
               "case_id": "traefik_phase4_allow_sentinel", "request_id": "native-sentinel",
               "transaction_id": "native-sentinel", "actual_status": 200,
               "integration_mode": self.mode}
        return row, sentinel_fixture(root, row)

    def test_native_allow_audit_join_preserves_distinct_native_events(self):
        from modsecurity_test_framework.traefik_sentinel_proof import verify
        with tempfile.TemporaryDirectory() as temporary:
            row, events = self.fixture(Path(temporary))
            original = json.dumps(events, sort_keys=True)
            witness = verify(row, Path(temporary), events)
            self.assertEqual(witness["event"], "native_audit_rule_match")
            self.assertEqual(witness["rule_id"], "1100399")
            self.assertEqual(witness["phase"], 4)
            self.assertEqual(json.dumps(events, sort_keys=True), original)

    def test_missing_stale_ambiguous_and_incomplete_proofs_are_rejected(self):
        from modsecurity_test_framework.traefik_sentinel_proof import verify, digest
        def audit(row, text):
            path = Path(row["native_sentinel_proof"]["files"]["audit"])
            path.write_text(text)
            row["native_sentinel_proof"]["hashes"]["audit"] = digest(path.read_bytes())
        mutations = {
            "missing_proof": lambda r, e: r.pop("native_sentinel_proof"),
            "wrong_run": lambda r, e: r["native_sentinel_proof"].update(run_id="old"),
            "wrong_revision": lambda r, e: r["native_sentinel_proof"].update(source_revision="b" * 40),
            "wrong_transaction": lambda r, e: audit(r, '[id "1100399"] [unique_id "foreign"]'),
            "duplicate_match": lambda r, e: audit(r, '[id "1100399"] [unique_id "native-sentinel"]\n' * 2),
            "malformed_field": lambda r, e: audit(r, '[id "1100399"] [unique_id "native-sentinel"] [unique_id "foreign" garbage]'),
            "duplicate_field": lambda r, e: audit(r, '[id "1100399"] [id "1100301"] [unique_id "native-sentinel"]'),
            "wrong_phase": lambda r, e: audit(r, '[id "1100399"] [phase "3"] [unique_id "native-sentinel"]'),
            "duplicate_phase": lambda r, e: audit(r, '[id "1100399"] [phase "4"] [phase "3"] [unique_id "native-sentinel"]'),
            "tampered_hash": lambda r, e: r["native_sentinel_proof"]["hashes"].update(audit="0" * 64),
            "wrong_event_run": lambda r, e: e[0].update(run_id="old"),
            "missing_completion": lambda r, e: e.pop(0),
            "duplicate_completion": lambda r, e: e.append(dict(e[0])),
            "missing_cleanup": lambda r, e: e.pop(),
            "cleanup_error": lambda r, e: e[1].update(cleanup_reason="transaction_error"),
            "native_error_status": lambda r, e: e[0].update(status="error"),
            "cleanup_before_phase": lambda r, e: e.reverse(),
            "wrong_native_action": lambda r, e: e[0].update(requested_action="deny"),
            "no_native_eos": lambda r, e: e[0].update(eos_seen=False),
            "incomplete_wire": lambda r, e: r["diagnostic_wire_observation"].update(terminal="incomplete_http_entity"),
            "mismatched_entity": lambda r, e: r["diagnostic_wire_observation"].update(upstream_body_bytes=25),
            "wrong_followup": lambda r, e: r["diagnostic_wire_observation"].update(followup_transaction_id="foreign"),
            "reconnected": lambda r, e: r["diagnostic_wire_observation"].update(followup_connection_reused=False),
        }
        for name, mutation in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                row, events = self.fixture(root)
                mutation(row, events)
                with self.assertRaises((ValueError, OSError)):
                    verify(row, root, events)

    def test_rule_phase_mapping_and_path_authority_cannot_be_substituted(self):
        from modsecurity_test_framework.traefik_sentinel_proof import verify, digest
        for artifact in ("rules", "overlay"):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                row, events = self.fixture(root)
                path = Path(row["native_sentinel_proof"]["files"][artifact])
                path.write_bytes(path.read_bytes().replace(b"phase:4", b"phase:3") + b"\n# changed\n")
                row["native_sentinel_proof"]["hashes"][artifact] = digest(path.read_bytes())
                with self.assertRaises(ValueError):
                    verify(row, root, events)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row, events = self.fixture(root)
            audit = Path(row["native_sentinel_proof"]["files"]["audit"])
            sibling = root / "elsewhere"
            sibling.write_bytes(audit.read_bytes())
            audit.unlink()
            audit.symlink_to(sibling)
            with self.assertRaises(ValueError):
                verify(row, root, events)


class MRC1SentinelProofTest(TraefikSentinelProofTest):
    mode = "forwardAuth"

    def test_controlled_upstream_digest_cannot_be_substituted(self):
        from modsecurity_test_framework.traefik_sentinel_proof import verify
        with tempfile.TemporaryDirectory() as temporary:
            row, events = self.fixture(Path(temporary))
            row["diagnostic_wire_observation"]["upstream_body_sha256"] = "b" * 64
            with self.assertRaisesRegex(ValueError, "entity digest"):
                verify(row, Path(temporary), events)


if __name__ == "__main__":
    unittest.main()
