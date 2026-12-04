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
            with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "TRAEFIK_MRC1_PHASE4_MODE": "safe", "FULL_LIFECYCLE_HOST_PROFILE": "classic-mrc1-response-observer", "NO_CRS_RUN_ID": "mrc1-run", "CONNECTOR_REVISION": "a" * 40}):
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
            with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "TRAEFIK_MRC1_PHASE4_MODE": "safe", "FULL_LIFECYCLE_HOST_PROFILE": "classic-mrc1-response-observer", "NO_CRS_RUN_ID": "run", "CONNECTOR_REVISION": "a" * 40}, clear=True):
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


class MRC1HostruntimeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / "first-byte-evidence.json"
        self.output.write_text("{}\n")
        self.context = {"run_id": "mrc1-lifecycle", "source_revision": "a" * 40,
                        "framework_revision": "b" * 40, "integration_mode": "forwardAuth",
                        "host_profile": "classic-mrc1-response-observer",
                        "selection_profile": "traefik_mrc1_h1_v1"}
        self.observations = runner.initialize_mrc1_hostruntime_observations(self.context, "safe")
        self.observations["process"] = {"service": {"pid": 101, "observed_alive": True},
                                        "host": {"pid": 102, "observed_alive": True},
                                        "upstream_thread_alive": True}
        self.observations["config"] = {"check_exit_code": 0, "service_sha256": "c" * 64,
                                       "dynamic_sha256": "d" * 64, "rules_sha256": "e" * 64}
        self.observations["readiness"] = dict.fromkeys(
            ("route_verified", "companion_socket_verified", "provenance_socket_verified"), True)
        self.results = {case[0]: {"http_status": case[4], "terminal": "complete_http_entity",
                                  "transaction_id": f"mrc1-safe-{case[0]}"}
                        for case in runner.diagnostic_cases()}
        self.payload = {"status": "PASS", "native_rule_match_verified": True,
                        "cleanup": dict.fromkeys(("processes", "upstream", "socket", "provenance_socket"), True)}

    def finalize(self, sentinel=True):
        runner.finalize_mrc1_hostruntime_evidence(
            self.payload, self.observations, self.results, sentinel, self.output)

    def test_completed_lifecycle_preserves_observed_identity_and_cleanup(self):
        self.finalize()
        self.assertTrue(all(self.payload["hostruntime_evidence"].values()))
        observed = self.payload["hostruntime_observations"]
        for field, value in self.context.items():
            self.assertEqual(observed[field], value)
        self.assertEqual(observed["artifact_profile"], "full_lifecycle")
        self.assertTrue(observed["cleanup"]["verified"])
        self.assertEqual(observed["interaction"]["completed_case_count"], len(runner.MRC1_CANONICAL_CASES))
        self.assertEqual(observed["result"]["status"], "PASS")

    def test_real_canonical_selection_satisfies_shared_collector_contract(self):
        from modsecurity_connector_ci.runtime.lifecycle.traefik_hostruntime import validate_hostruntime_source
        self.assertEqual(len(self.results), 8)
        self.assertEqual(len(runner.MRC1_CANONICAL_CASES), 6)
        self.finalize()
        identity = {key: value for key, value in self.observations.items()
                    if key not in ("process", "config", "readiness", "interaction", "result", "cleanup")}
        projected = validate_hostruntime_source(self.payload, identity)
        interaction = projected["hostruntime_observations"]["interaction"]
        self.assertEqual(len(interaction["case_ids"]), 6)
        self.assertEqual(len(interaction["transaction_ids"]), 6)
        self.assertEqual(interaction["completed_case_count"], 6)
        self.assertEqual(interaction["expected_case_count"], 6)
        # Diagnostic-only cases remain in the full diagnostic results.
        self.assertEqual(len(self.results), 8)
        forged = json.loads(json.dumps(self.payload))
        forged["hostruntime_observations"]["interaction"]["transaction_ids"].append("diagnostic-extra")
        with self.assertRaisesRegex(ValueError, "contradicts"):
            validate_hostruntime_source(forged, identity)
        self.results.pop("p1-allow")
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["interaction_verified"])
        self.assertFalse(self.payload["hostruntime_evidence"]["result_verified"])

    def test_failed_cleanup_cannot_publish_a_verified_result(self):
        for dimension in ("processes", "upstream", "socket", "provenance_socket"):
            with self.subTest(dimension=dimension):
                self.payload["cleanup"][dimension] = False
                self.finalize()
                self.assertFalse(self.payload["hostruntime_evidence"]["cleanup_verified"])
                self.assertFalse(self.payload["hostruntime_evidence"]["result_verified"])
                self.assertFalse(self.payload["hostruntime_observations"]["cleanup"]["verified"])
                self.payload["cleanup"][dimension] = True

    def test_missing_pin_sentinel_or_first_byte_cannot_verify_result(self):
        self.observations["framework_revision"] = None
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["result_verified"])
        self.observations["framework_revision"] = "b" * 40
        self.finalize(sentinel=False)
        self.assertFalse(self.payload["hostruntime_evidence"]["result_verified"])
        self.output.unlink()
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["result_verified"])

    def test_missing_foreign_or_incomplete_case_cannot_verify_interaction(self):
        row = self.results.pop("p1-allow")
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["interaction_verified"])
        self.results["p1-allow"] = dict(row, transaction_id="foreign")
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["interaction_verified"])
        self.results["p1-allow"] = dict(row, terminal="aborted")
        self.finalize()
        self.assertFalse(self.payload["hostruntime_evidence"]["interaction_verified"])

    def test_process_config_and_readiness_require_real_observations(self):
        self.observations["process"]["host"]["observed_alive"] = False
        self.observations["config"]["check_exit_code"] = 1
        self.observations["readiness"].pop("provenance_socket_verified")
        self.finalize()
        evidence = self.payload["hostruntime_evidence"]
        for dimension in ("host_process_verified", "config_loaded", "readiness_verified", "result_verified"):
            self.assertFalse(evidence[dimension])

    def test_unselected_partial_diagnostic_emits_no_hostruntime_claim(self):
        runner.finalize_mrc1_hostruntime_evidence(self.payload, {}, {}, False, None)
        self.assertNotIn("hostruntime_evidence", self.payload)
        self.assertNotIn("hostruntime_observations", self.payload)


class MRC1CleanupFailureTests(unittest.TestCase):
    def test_each_teardown_exception_preserves_later_cleanup_and_failure(self):
        for failing in ("release", "process", "shutdown", "server_close", "join", "handle", "socket"):
            with self.subTest(failing=failing):
                release, upstream, thread = mock.Mock(), mock.Mock(), mock.Mock()
                thread.is_alive.return_value = False
                processes = [mock.Mock(), mock.Mock()]
                for process in processes:
                    process.poll.return_value = 0
                handles = [mock.Mock(), mock.Mock()]
                with mock.patch.object(runner, "stop_process") as stop, \
                        mock.patch.object(runner, "mrc1_socket_cleanup", return_value={
                            "socket": True, "provenance_socket": True}) as sockets:
                    actions = {"release": release.set, "process": stop,
                               "shutdown": upstream.shutdown, "server_close": upstream.server_close,
                               "join": thread.join, "handle": handles[0].close, "socket": sockets}
                    actions[failing].side_effect = OSError("injected teardown failure")
                    cleanup = runner.cleanup_mrc1_diagnostic(
                        release, processes, upstream, thread, handles, Path("companion"),
                        Path("provenance"), True)
                self.assertFalse(all(cleanup.values()))
                self.assertEqual(stop.call_count, 2)
                upstream.shutdown.assert_called_once_with()
                upstream.server_close.assert_called_once_with()
                thread.join.assert_called_once_with(timeout=3)
                for handle in handles:
                    handle.close.assert_called_once_with()
                sockets.assert_called_once()

    def test_post_cleanup_finalization_exception_still_writes_failed_receipt(self):
        for failing in ("finalize_mrc1_sentinel_observation", "write_mrc1_first_byte_evidence",
                        "finalize_mrc1_hostruntime_evidence", "mark_mrc1_canonical_observation_state"):
            with self.subTest(failing=failing), mock.patch.multiple(
                runner, finalize_mrc1_sentinel_observation=mock.DEFAULT,
                write_mrc1_first_byte_evidence=mock.DEFAULT,
                finalize_mrc1_hostruntime_evidence=mock.DEFAULT,
                mark_mrc1_canonical_observation_state=mock.DEFAULT,
                write_runtime_result=mock.DEFAULT,
            ) as patched:
                patched[failing].side_effect = OSError("private artifact error")
                payload = {"status": "PASS", "hostruntime_evidence": {"result_verified": True},
                           "hostruntime_observations": {"partial": True}}
                runner.write_mrc1_final_result(Path("unused"), {"run_id": "canonical"},
                                               payload, {}, {}, {}, None)
                saved = patched["write_runtime_result"].call_args.args[1]
                self.assertEqual(saved["status"], "FAIL")
                self.assertFalse(saved["canonical_observations_produced"])
                self.assertNotIn("hostruntime_evidence", saved)
                self.assertNotIn("hostruntime_observations", saved)
                self.assertNotIn("private artifact error", saved["error"])

    def test_hash_read_failure_after_upstream_start_writes_failed_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            logs, configs = root / "logs", root / "configs"
            logs.mkdir()
            configs.mkdir()
            base_rules = root / "base.conf"
            base_rules.write_text("SecRuleEngine On\n")
            service_config = configs / "service.conf"
            service_config.write_text(f"rules_file={base_rules}\nphase4_mode=safe\n")
            sock, dynamic, events = root / "companion.sock", configs / "dynamic.yml", logs / "events"
            context = {"run_id": "cleanup-run", "source_revision": "a" * 40,
                       "framework_revision": "b" * 40, "integration_mode": "forwardAuth",
                       "host_profile": "classic-mrc1-response-observer",
                       "selection_profile": "traefik_mrc1_h1_v1"}
            upstream, thread = mock.Mock(), mock.Mock()
            upstream.server_port = 12345
            thread.is_alive.return_value = False
            original_read = Path.read_bytes
            def fail_config_read(path):
                if path == service_config:
                    raise OSError("injected configuration hash failure")
                return original_read(path)
            with mock.patch.multiple(
                runner, diagnostic_mode=mock.DEFAULT, connector_root=mock.DEFAULT,
                prepare_smoke_inputs=mock.DEFAULT, prepare_smoke_workspace=mock.DEFAULT,
                canonical_mrc1_context=mock.DEFAULT, resolve_mrc1_first_byte_output=mock.DEFAULT,
                mrc1_provenance_socket=mock.DEFAULT, sentinel_audit_overlay=mock.DEFAULT,
                dynamic_config=mock.DEFAULT, free_port=mock.DEFAULT,
                finalize_mrc1_sentinel_observation=mock.DEFAULT,
                write_mrc1_first_byte_evidence=mock.DEFAULT, write_runtime_result=mock.DEFAULT,
            ) as patched, mock.patch.object(runner.http.server, "ThreadingHTTPServer", return_value=upstream), \
                    mock.patch.object(runner.threading, "Thread", return_value=thread), \
                    mock.patch.object(Path, "read_bytes", fail_config_read):
                patched["diagnostic_mode"].return_value = "safe"
                patched["connector_root"].return_value = root
                patched["prepare_smoke_inputs"].return_value = (
                    root, mock.Mock(), mock.Mock(), root, root, root, root, base_rules)
                patched["prepare_smoke_workspace"].return_value = (
                    logs, configs, sock, dynamic, events, service_config)
                patched["canonical_mrc1_context"].return_value = context
                patched["resolve_mrc1_first_byte_output"].return_value = root / "first-byte.json"
                patched["mrc1_provenance_socket"].return_value = root / "provenance.sock"
                patched["sentinel_audit_overlay"].return_value = ""
                patched["dynamic_config"].return_value = "config"
                self.assertEqual(runner.run_mrc1_diagnostic(mock.Mock()), 1)
            thread.start.assert_called_once_with()
            upstream.shutdown.assert_called_once_with()
            upstream.server_close.assert_called_once_with()
            thread.join.assert_called_once_with(timeout=3)
            payload = patched["write_runtime_result"].call_args.args[1]
            self.assertEqual(payload["status"], "FAIL")
            self.assertIn("configuration hash failure", payload["error"])
            self.assertFalse(payload["hostruntime_evidence"]["result_verified"])
            self.assertFalse(payload["canonical_observations_produced"])
