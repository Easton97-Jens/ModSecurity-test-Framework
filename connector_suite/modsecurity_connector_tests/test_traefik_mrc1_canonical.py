import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from modsecurity_test_framework.connector_context import load_source, source_path

runner = load_source(Path(__file__).parents[1] / "adapters/traefik/scripts/runtime_smoke.py")


class MRC1CanonicalTests(unittest.TestCase):
    def test_explicit_context_and_selected_request_are_preserved(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "TRAEFIK_MRC1_PHASE4_MODE": "safe", "NO_CRS_RUN_ID": "mrc1-run", "CONNECTOR_REVISION": "a" * 40}):
                context = runner.canonical_mrc1_context(base, base / "logs/events.jsonl")
            result = {"transaction_id": "mrc1-safe-p3-deny", "http_status": 403, "body_bytes": 0, "body_sha256": "b" * 64, "terminal": "complete_http_entity", "followup_status": 200, "followup_transaction_id": "mrc1-safe-p3-deny-followup", "followup_same_connection": True, "first_byte_before_upstream_eos": False}
            runner.append_mrc1_observation(context, "p3-deny", result, 403)
            row = json.loads((base / "probe-observations.jsonl").read_text())
            self.assertEqual(row["case_id"], "deny_response_header_marker_403")
            self.assertEqual(row["transaction_id"], result["transaction_id"])
            self.assertEqual(row["integration_mode"], "forwardAuth")
            self.assertEqual(row["source_revision"], "a" * 40)
            self.assertNotIn("runtime_verified", row)
            self.assertTrue(row["response_complete"])
            self.assertTrue(row["followup_same_connection"])
            self.assertEqual(row["followup_transaction_id"], result["followup_transaction_id"])
            self.assertFalse(row["first_byte_before_response_end"])
            with self.assertRaises((KeyError, OSError, ValueError)):
                runner.append_mrc1_observation(context, "p4-allow", result, 403)
            self.assertEqual(len((base / "probe-observations.jsonl").read_text().splitlines()), 1)

    def test_missing_identity_and_reused_output_fail_closed(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1"}, clear=True):
                with self.assertRaises(ValueError):
                    runner.canonical_mrc1_context(base, base / "events")
            with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "TRAEFIK_MRC1_PHASE4_MODE": "safe", "NO_CRS_RUN_ID": "run", "CONNECTOR_REVISION": "a" * 40}, clear=True):
                runner.canonical_mrc1_context(base, base / "events")
                with self.assertRaises(FileExistsError):
                    runner.canonical_mrc1_context(base, base / "events")

    def test_default_diagnostic_emits_no_canonical_context(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(runner.canonical_mrc1_context(Path("unused"), Path("events")), {})

    def test_explicit_mrc1_profile_and_dispatch_keep_classic_identity(self):
        profiles = load_source(Path(__file__).parents[1] / "modsecurity_connector_ci/runtime/lifecycle/resolve-full-lifecycle-profile.py")
        capabilities = {name: {"state": "not_implemented"} for name in profiles.IMPLEMENTED_NOT_ASSERTED["traefik"]}
        capabilities["strict_post_commit_action"] = {"state": "not_implemented"}
        result = profiles.effective_manifest({"connector": "traefik", "capabilities": capabilities}, "classic-mrc1-response-observer")
        self.assertEqual(result["integration_mode"], "forwardAuth")
        self.assertEqual(result["capabilities"]["strict_post_commit_action"]["state"], "not_implemented")
        with self.assertRaises(ValueError):
            profiles.effective_manifest({"connector": "traefik", "capabilities": capabilities}, "unknown-mrc1")
        stage = (Path(__file__).parents[1] / "modsecurity_connector_ci/runtime/lifecycle/run-connector-stage.sh").read_text()
        self.assertIn('classic-mrc1-response-observer ]; then\n                run_remaining_connector runtime-smoke-traefik', stage)

    def test_producer_completion_does_not_promote_missing_sentinel(self):
        for status in ("PASS", "FAIL"):
            payload = {"status": status}
            runner.mark_mrc1_canonical_observation_state(payload, True)
            self.assertEqual(payload["canonical_observations_produced"], status == "PASS")
            self.assertFalse(payload["canonical_evidence"])
            self.assertEqual(payload["canonical_evidence_reason"], "collector_acceptance_pending")


class MRC1SentinelProducerTests(unittest.TestCase):
    def test_actual_mrc1_proof_is_persisted_only_after_native_lifecycle_join(self):
        from modsecurity_connector_tests.test_traefik_canonical_collection import sentinel_fixture
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            logs = root / "logs"
            logs.mkdir()
            row = {"run_id": "mrc1-run", "source_revision": "a" * 40,
                   "request_id": "mrc1-safe-p4-allow", "transaction_id": "mrc1-safe-p4-allow",
                   "case_id": "traefik_phase4_allow_sentinel", "actual_status": 200,
                   "integration_mode": "forwardAuth"}
            events = sentinel_fixture(logs, row)
            events += [dict(event, transaction_id=row["transaction_id"] + "-followup") for event in events]
            event_path = logs / "events.jsonl"
            event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
            probes = root / "probe-observations.jsonl"
            probes.touch()
            context = {"run_id": row["run_id"], "source_revision": row["source_revision"],
                       "decision_log_path": str(event_path), "probe_observations_path": str(probes),
                       "loaded_base_rules": row["native_sentinel_proof"]["loaded_base_rules"]}
            result = row["diagnostic_wire_observation"]
            result["followup_same_connection"] = True
            runner.append_mrc1_observation(context, "p4-allow", result, 200)
            observed = json.loads(probes.read_text())
            self.assertTrue(observed["promotion_allowed"])
            self.assertEqual(observed["integration_mode"], "forwardAuth")
            self.assertEqual(observed["diagnostic_wire_observation"], result)
            event_path.write_text(json.dumps(events[0]) + "\n")
            with mock.patch.object(runner.time, "monotonic", side_effect=[0, 4]):
                with self.assertRaisesRegex(ValueError, "completion and cleanup"):
                    runner.append_mrc1_observation(context, "p4-allow", result, 200)
            self.assertEqual(len(probes.read_text().splitlines()), 1)

    def test_sentinel_digest_waits_for_followup_native_cleanup(self):
        from modsecurity_connector_tests.test_traefik_canonical_collection import sentinel_fixture
        from modsecurity_test_framework.traefik_sentinel_proof import FILES, digest
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            logs = root / "logs"
            logs.mkdir()
            row = {"run_id": "mrc1-run", "source_revision": "a" * 40,
                   "request_id": "mrc1-safe-p4-allow", "transaction_id": "mrc1-safe-p4-allow",
                   "case_id": "traefik_phase4_allow_sentinel", "actual_status": 200,
                   "integration_mode": "forwardAuth"}
            events = sentinel_fixture(logs, row)
            event_path = logs / "events.jsonl"
            event_path.write_text("".join(json.dumps(event) + "\n" for event in events))
            probes = root / "probe-observations.jsonl"
            probes.touch()
            context = {"run_id": row["run_id"], "source_revision": row["source_revision"],
                       "decision_log_path": str(event_path), "probe_observations_path": str(probes),
                       "loaded_base_rules": row["native_sentinel_proof"]["loaded_base_rules"]}
            result = row["diagnostic_wire_observation"]
            result["followup_same_connection"] = True
            audit = logs / FILES["audit"]
            def finish_followup(_delay):
                with audit.open("a") as output:
                    output.write('[id "1100000"] [unique_id "mrc1-safe-p4-allow-followup"]\n')
                followup_events = [dict(event, transaction_id=result["followup_transaction_id"])
                                   for event in events]
                event_path.write_text("".join(json.dumps(event) + "\n" for event in events + followup_events))
            with mock.patch.object(runner.time, "sleep", side_effect=finish_followup) as sleep:
                runner.append_mrc1_observation(context, "p4-allow", result, 200)
            self.assertEqual(sleep.call_count, 1)
            observed = json.loads(probes.read_text())
            self.assertEqual(observed["native_sentinel_proof"]["hashes"]["audit"], digest(audit.read_bytes()))
            self.assertTrue(observed["promotion_allowed"])

    def test_final_sentinel_capture_failure_cannot_promote_producer(self):
        payload = {"status": "PASS"}
        with mock.patch.object(runner, "append_mrc1_observation", side_effect=ValueError("digest conflict")), \
                mock.patch.object(runner, "read_mrc1_live_events", return_value=[]):
            runner.finalize_mrc1_sentinel_observation({"decision_log_path": "events.jsonl"}, payload, {"p4-allow": {}})
        runner.mark_mrc1_canonical_observation_state(payload, True)
        self.assertEqual(payload["status"], "FAIL")
        self.assertEqual(payload["error"], "digest conflict")
        self.assertFalse(payload["canonical_observations_produced"])

    def test_stopped_writer_unterminated_event_tail_cannot_promote_producer(self):
        tails = ('{"event":', '{"event":"engine_timeout","status":"error"}',
                 '{"event":"transaction_cleanup","status":"ok"}')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            for tail in tails:
                with self.subTest(tail=tail):
                    path.write_text('{"event":"phase_complete"}\n' + tail)
                    payload = {"status": "PASS"}
                    with mock.patch.object(runner, "append_mrc1_observation") as append:
                        runner.finalize_mrc1_sentinel_observation(
                            {"decision_log_path": str(path)}, payload, {"p4-allow": {}})
                    self.assertEqual(payload["status"], "FAIL")
                    self.assertIn("unterminated", payload["error"])
                    append.assert_not_called()
