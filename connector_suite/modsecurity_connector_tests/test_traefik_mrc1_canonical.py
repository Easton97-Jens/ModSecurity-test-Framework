import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from modsecurity_test_framework.connector_context import load_source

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

    def test_off_context_binds_selector_and_observation_without_safe_relabel(self):
        environment = {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "TRAEFIK_MRC1_PHASE4_MODE": "off",
                       "NO_CRS_SELECTION_PROFILE": "traefik_mrc1_h1_off_v1",
                       "FULL_LIFECYCLE_HOST_PROFILE": "classic-mrc1-response-observer",
                       "NO_CRS_RUN_ID": "mrc1-off-run", "CONNECTOR_REVISION": "a" * 40}
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            with mock.patch.dict(os.environ, environment, clear=True):
                context = runner.canonical_mrc1_context(base, base / "logs/events.jsonl")
            result = {"transaction_id": "mrc1-off-p4-deny", "http_status": 200, "phase4_mode": "off",
                      "body_bytes": 15, "body_sha256": "b" * 64,
                      "terminal": "complete_http_entity", "followup_status": 200,
                      "followup_transaction_id": "mrc1-off-p4-deny-followup",
                      "followup_same_connection": True, "first_byte_before_upstream_eos": True}
            runner.append_mrc1_observation(context, "p4-deny", result, 200)
            row = json.loads((base / "probe-observations.jsonl").read_text())
            self.assertEqual(row["case_id"], "traefik_phase4_off_log_only")
            self.assertEqual(row["phase4_mode"], "off")
            self.assertEqual(context["selection_profile"], "traefik_mrc1_h1_off_v1")
            self.assertEqual(row["transaction_id"], "mrc1-off-p4-deny")
            for change in ({"phase4_mode": "safe"}, {"phase4_mode": "strict"}, {"phase4_mode": None}):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "selected mode"):
                    runner.append_mrc1_observation(context, "p4-deny", {**result, **change}, 200)
            with self.assertRaisesRegex(ValueError, "selected mode"):
                runner.append_mrc1_observation({**context, "selection_profile": "traefik_mrc1_h1_v1"}, "p4-deny", result, 200)
            with self.assertRaisesRegex(ValueError, "selected mode"):
                runner.append_mrc1_observation(context, "p3-deny", {**result, "transaction_id": "mrc1-safe-p3-deny"}, 403)
        for selector in ("", "traefik_mrc1_h1_v1", "unknown"):
            with self.subTest(selector=selector), tempfile.TemporaryDirectory() as root:
                with mock.patch.dict(os.environ, {**environment, "NO_CRS_SELECTION_PROFILE": selector}, clear=True):
                    with self.assertRaisesRegex(ValueError, "mode and selection"):
                        runner.canonical_mrc1_context(Path(root), Path(root) / "events")

    def test_off_sentinel_wire_requires_explicit_matching_mode(self):
        from modsecurity_test_framework.traefik_sentinel_proof import verify_wire
        row = {"transaction_id": "mrc1-off-p4-allow", "integration_mode": "forwardAuth", "phase4_mode": "off", "actual_status": 200}
        wire = {"transaction_id": row["transaction_id"], "sentinel": True,
                "http_status": 200, "terminal": "complete_http_entity",
                "body_bytes": 20, "upstream_body_bytes": 20,
                "body_sha256": "a" * 64, "upstream_body_sha256": "a" * 64,
                "first_byte_before_upstream_eos": True,
                "followup_transaction_id": row["transaction_id"] + "-followup",
                "followup_body_bytes": 10, "phase4_mode": "off", "followup_status": 200,
                "followup_connection_reused": True}
        row["diagnostic_wire_observation"] = wire
        verify_wire(row)
        for variant in ("missing_binding", "safe_wire", "strict", "other_route"):
            with self.subTest(variant=variant):
                changed = {**row, "diagnostic_wire_observation": dict(wire)}
                if variant == "missing_binding":
                    changed.pop("phase4_mode")
                elif variant == "safe_wire":
                    changed["diagnostic_wire_observation"]["phase4_mode"] = "safe"
                elif variant == "strict":
                    changed["phase4_mode"] = "strict"
                    changed["diagnostic_wire_observation"]["phase4_mode"] = "strict"
                else:
                    changed["integration_mode"] = "native-traefik-middleware"
                with self.assertRaisesRegex(ValueError, "wire entity/recovery"):
                    verify_wire(changed)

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

    def test_off_lifecycle_is_bound_to_off_selector_in_shared_contract(self):
        from modsecurity_connector_ci.runtime.lifecycle.traefik_hostruntime import validate_hostruntime_source
        self.observations["phase4_mode"] = "off"
        self.observations["selection_profile"] = "traefik_mrc1_h1_off_v1"
        self.results = {name: {**row, "transaction_id": row["transaction_id"].replace("mrc1-safe-", "mrc1-off-")}
                        for name, row in self.results.items()}
        self.finalize()
        identity = {key: value for key, value in self.observations.items()
                    if key not in ("process", "config", "readiness", "interaction", "result", "cleanup")}
        projected = validate_hostruntime_source(self.payload, identity)
        self.assertTrue(all(projected["hostruntime_evidence"].values()))
        self.assertIn("traefik_phase4_off_log_only",
                      projected["hostruntime_observations"]["interaction"]["case_ids"])
        for selector, mode in (("traefik_mrc1_h1_v1", "off"), ("traefik_mrc1_h1_off_v1", "safe")):
            with self.subTest(selector=selector, mode=mode), self.assertRaises(ValueError):
                validate_hostruntime_source(self.payload, {**identity, "selection_profile": selector, "phase4_mode": mode})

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
            service_config.write_text(f"rules_file={base_rules}\nevent_path={logs / 'events.jsonl'}\nphase4_mode=safe\n")
            sock, dynamic, events = root / "companion.sock", configs / "dynamic.yml", logs / "events.jsonl"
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


class MRC1StrictAdmissionTests(unittest.TestCase):
    environment = {"FULL_LIFECYCLE_HOST_PROFILE": "classic-mrc1-response-observer",
                   "TRAEFIK_MRC1_PHASE4_MODE": "strict", "NO_CRS_RUN_ID": "mrc1-admission",
                   "CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40}

    def test_strict_admission_context_cannot_select_host_or_safe_run(self):
        with mock.patch.dict(os.environ, self.environment, clear=True):
            context = runner.mrc1_strict_admission_context()
        self.assertEqual(context["evidence_layer"], "configuration_admission")
        self.assertEqual(context["phase4_mode"], "strict")
        for change in ({"FULL_LIFECYCLE_HOST_PROFILE": "native-middleware"},
                       {"TRAEFIK_MRC1_PHASE4_MODE": "safe"},
                       {"TRAEFIK_CANONICAL_OBSERVATIONS": "1"},
                       {"FRAMEWORK_REVISION": "branch"}):
            with self.subTest(change=change), mock.patch.dict(os.environ, {**self.environment, **change}, clear=True):
                with self.assertRaises(runner.MissingDependency):
                    runner.mrc1_strict_admission_context()

    def test_admission_checks_require_exact_profile_rejection_and_success_control(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "config"
            config.write_text("phase4_mode=strict\n")
            connector = runner.TrustedExecutable(Path(temporary) / "connector")
            expected = subprocess.CompletedProcess([], 1, b"", b"traefik transaction-profile setup failed\n")
            with mock.patch.object(runner.subprocess, "run", return_value=expected) as launch:
                row = runner.mrc1_admission_check(connector, config, "strict")
            self.assertTrue(row["expected_outcome_verified"])
            self.assertIn("--check-config", launch.call_args.args[0])
            self.assertNotIn("--serve", launch.call_args.args[0])
            for exit_code, stdout, stderr in ((1, b"", b"traefik config invalid\n"),
                                              (2, b"", b"usage error\n"),
                                              (-15, b"", expected.stderr),
                                              (0, b"", expected.stderr),
                                              (1, b"unexpected", expected.stderr)):
                with self.subTest(exit=exit_code, stderr=stderr):
                    result = subprocess.CompletedProcess([], exit_code, stdout, stderr)
                    with mock.patch.object(runner.subprocess, "run", return_value=result):
                        self.assertFalse(runner.mrc1_admission_check(connector, config, "strict")["expected_outcome_verified"])
            config.write_text("phase4_mode=safe\n")
            safe = subprocess.CompletedProcess([], 0, b"connector=traefik integration_mode=forwardAuth config_status=valid\n", b"")
            with mock.patch.object(runner.subprocess, "run", return_value=safe):
                self.assertTrue(runner.mrc1_admission_check(connector, config, "safe")["expected_outcome_verified"])

    def test_admission_config_changes_only_one_explicit_mode(self):
        base = "rules_file=/fixture\nphase4_mode=safe\ndefault_error_status=500\n"
        strict = runner.mrc1_admission_mode_config(base, "strict")
        self.assertEqual(strict.replace("phase4_mode=strict", "phase4_mode=safe"), base)
        for invalid in (base + "phase4_mode=safe\n", base.replace("=safe", "=off"), base.replace("phase4_mode=safe\n", "")):
            with self.subTest(invalid=invalid), self.assertRaises(runner.MissingDependency):
                runner.mrc1_admission_mode_config(invalid, "strict")


    def test_strict_admission_runs_differential_checks_without_starting_host(self):
        import subprocess
        from types import SimpleNamespace
        for variant in ("valid", "strict_accepted", "generic_failure", "safe_before_failure",
                        "safe_after_failure", "changed_binary", "changed_config", "timeout"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                build = root / "build"
                build.mkdir(mode=0o700)
                rules = root / "tests/rules/no-crs-baseline.conf"
                rules.parent.mkdir(parents=True)
                rules.write_text("SecRuleEngine On\n")
                template = root / "template.conf"
                template.write_text("rules_file=unused\nevent_path=unused\nphase4_mode=safe\n")
                binary = build / "connector"
                binary.write_bytes(b"checked connector")
                host = build / "host"
                host.write_bytes(b"checked host")
                args = SimpleNamespace(result_root=build / "admission", config_template=template)
                calls = []
                def check(command, **_kwargs):
                    calls.append(command)
                    self.assertNotIn("--serve", command)
                    config = Path(command[-1])
                    mode = "strict" if "phase4_mode=strict" in config.read_text() else "safe"
                    result = (subprocess.CompletedProcess(command, 1, b"", b"traefik transaction-profile setup failed\n")
                              if mode == "strict" else subprocess.CompletedProcess(
                                  command, 0, b"connector=traefik integration_mode=forwardAuth config_status=valid\n", b""))
                    if mode == "strict":
                        if variant == "strict_accepted":
                            result = subprocess.CompletedProcess(command, 0, b"accepted\n", b"")
                        elif variant == "generic_failure":
                            result = subprocess.CompletedProcess(command, 1, b"", b"traefik config invalid\n")
                        elif variant == "changed_binary":
                            binary.write_bytes(b"changed connector")
                        elif variant == "changed_config":
                            config.write_text(config.read_text() + "default_error_status=502\n")
                    if (variant == "safe_before_failure" and len(calls) == 1
                            or variant == "safe_after_failure" and len(calls) == 3):
                        result = subprocess.CompletedProcess(command, 1, b"", b"control failed\n")
                    if variant == "timeout":
                        raise subprocess.TimeoutExpired(command, 30)
                    return result
                with mock.patch.dict(os.environ, self.environment, clear=True), \
                        mock.patch.object(runner, "connector_root", return_value=root), \
                        mock.patch.object(runner, "test_root", return_value=root), \
                        mock.patch.object(runner, "resolve_runtime_paths", return_value=(
                            build, runner.TrustedExecutable(binary), runner.TrustedExecutable(host))), \
                        mock.patch.object(runner.subprocess, "run", side_effect=check), \
                        mock.patch.object(runner.subprocess, "Popen") as host_start:
                    code = runner.run_mrc1_strict_admission(args)
                payload = json.loads((args.result_root / "result.json").read_text())
                self.assertEqual(code, 0 if variant == "valid" else 1)
                self.assertEqual(payload["admission_verified"], variant == "valid")
                self.assertEqual(payload["host_cases_executed"], 0)
                self.assertEqual(payload["requests_sent"], 0)
                self.assertFalse(payload["host_started"])
                self.assertFalse(payload["canonical_evidence"])
                host_start.assert_not_called()
                if variant != "timeout":
                    self.assertEqual(len(calls), 3)
                    self.assertEqual([row["mode"] for row in payload["checks"]], ["safe", "strict", "safe"])

    def test_admission_check_rejects_mismatched_or_duplicate_mode_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "config"
            connector = runner.TrustedExecutable(Path(temporary) / "connector")
            for contents, mode in (("phase4_mode=safe\n", "strict"),
                                   ("phase4_mode=strict\nphase4_mode=safe\n", "strict"),
                                   ("phase4_mode=unknown\n", "unknown")):
                with self.subTest(contents=contents):
                    config.write_text(contents)
                    with mock.patch.object(runner.subprocess, "run") as execute:
                        with self.assertRaisesRegex(runner.MissingDependency, "mode differs|duplicate assignment"):
                            runner.mrc1_admission_check(connector, config, mode)
                    execute.assert_not_called()


class MRC1ConfigAuthorityTests(unittest.TestCase):
    base = "rules_file=/fixture\nevent_path=/events\nphase4_mode=safe\n"

    def test_product_whitespace_aliases_and_duplicate_assignments_fail_closed(self):
        for field in ("phase4_mode", "rules_file", "event_path"):
            value = {"phase4_mode": "safe", "rules_file": "/fixture", "event_path": "/events"}[field]
            for whitespace in (" ", "\t", "\r", "\v", "\f"):
                for line in (f"{whitespace}{field}={value}\n", f"{field}{whitespace}={value}\n",
                             f"{field}={whitespace}{value}\n", f"{field}={value}{whitespace}\n"):
                    with self.subTest(field=field, line=line):
                        with self.assertRaises(runner.MissingDependency):
                            runner.mrc1_config_fields(self.base + line)
                        replacement = self.base.replace(f"{field}={value}\n", line)
                        with self.assertRaises(runner.MissingDependency):
                            runner.mrc1_config_fields(replacement)
            with self.assertRaises(runner.MissingDependency):
                runner.mrc1_admission_mode_config(self.base + f"{field}={value}\n", "strict")
        for extra in ("phase4_event_log=/foreign\n", " rules_inline=SecRuleEngine Off\n",
                      "rules_remote_url=https://invalid.example/rules\n", "\0phase4_mode=off\n"):
            with self.subTest(extra=extra), self.assertRaises(runner.MissingDependency):
                runner.mrc1_config_fields(self.base + extra)

    def test_concrete_config_binds_one_rules_file_and_event_sink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            template = root / "template.conf"
            template.write_text(self.base)
            config = runner.write_concrete_service_config(template, root, root / "selected.rules", root / "selected.events")
            expected = {"rules_file": str(root / "selected.rules"), "event_path": str(root / "selected.events"),
                        "phase4_mode": "safe"}
            runner.mrc1_bound_config(config.read_text(), expected)
            for changed in ({"rules_file": "/foreign"}, {"event_path": "/foreign"}, {"phase4_mode": "off"}):
                contents = config.read_text()
                with self.subTest(changed=changed), self.assertRaises(runner.MissingDependency):
                    runner.mrc1_bound_config(contents, {**expected, **changed})
            template.write_text(self.base + " phase4_mode=safe\n")
            with self.assertRaises(runner.MissingDependency):
                runner.write_concrete_service_config(template, root, root / "selected.rules", root / "selected.events")

    def test_off_rule_overlay_refuses_rebound_or_aliased_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            logs, configs = root / "logs", root / "config"
            logs.mkdir()
            configs.mkdir()
            rules = root / "rules.conf"
            rules.write_text("SecRuleEngine On\n")
            config = configs / "service.conf"
            base = f"rules_file={rules}\nevent_path={logs / 'events.jsonl'}\nphase4_mode=safe\n"
            for changed in (base + " phase4_mode=safe\n", base + "phase4_event_log=/foreign\n",
                            base.replace(str(rules), "/foreign.rules"),
                            base.replace(str(logs / 'events.jsonl'), "/foreign.events")):
                config.write_text(changed)
                with self.subTest(changed=changed), mock.patch.object(runner, "sentinel_audit_overlay", return_value=""), \
                        self.assertRaises(runner.MissingDependency):
                    runner.prepare_mrc1_diagnostic_rules({}, logs, configs, rules, config, "off")
            config.write_text(base)
            with mock.patch.object(runner, "sentinel_audit_overlay", return_value=""):
                _audit, selected = runner.prepare_mrc1_diagnostic_rules({}, logs, configs, rules, config, "off")
            runner.mrc1_bound_config(config.read_text(), {"rules_file": str(selected),
                                    "event_path": str(logs / "events.jsonl"), "phase4_mode": "off"})

    def test_off_p4_outcome_rejects_safe_late_mode_after_serialization(self):
        event = {"transaction_id": "mrc1-off-p4-deny", "rule_id": "1100301", "actual_action": "log_only",
                 "response_committed": True, "late_intervention_mode": "off"}
        records = json.loads(json.dumps([event]))
        runner.verify_diagnostic_outcome(records, "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
        for wrong in ("safe", "strict", None, False):
            records = json.loads(json.dumps([{**event, "late_intervention_mode": wrong}]))
            with self.subTest(wrong=wrong), self.assertRaisesRegex(RuntimeError, "late mode"):
                runner.verify_diagnostic_outcome(records,
                                                "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
        with self.assertRaisesRegex(RuntimeError, "late mode"):
            runner.verify_diagnostic_outcome([event, {**event, "late_intervention_mode": "safe"}],
                                            "mrc1-off-p4-deny", "1100301", "log_only", True, "off")


    def test_off_p4_outcome_rejects_later_conflicting_and_duplicate_actions(self):
        expected = {"transaction_id": "mrc1-off-p4-deny", "rule_id": "1100301", "actual_action": "log_only",
                    "response_committed": True, "late_intervention_mode": "off"}
        variants = (
            {**expected, "actual_action": "abort_connection", "late_intervention_mode": "strict"},
            {**expected, "actual_action": "stream_reset", "late_intervention_mode": "strict"},
            {**expected, "actual_action": "deny"},
            {**expected, "response_committed": False},
            {**expected},
            {**expected, "actual_action": "", "connection_aborted": True},
        )
        for later in variants:
            records = json.loads(json.dumps([expected, later]))
            with self.subTest(later=later), self.assertRaises(RuntimeError):
                runner.verify_diagnostic_outcome(records, "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
        # The decision before host acknowledgement can carry no actual action.
        decision = {**expected, "actual_action": ""}
        runner.verify_diagnostic_outcome([decision, expected], "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
        # Foreign transactions/rules cannot invalidate or satisfy this outcome.
        foreign = {**variants[0], "transaction_id": "foreign"}
        runner.verify_diagnostic_outcome([expected, foreign], "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
        with self.assertRaises(RuntimeError):
            runner.verify_diagnostic_outcome([decision, foreign], "mrc1-off-p4-deny", "1100301", "log_only", True, "off")
