from __future__ import annotations

import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from modsecurity_test_framework.connector_context import connector_root, load_source, source_path


runner = load_source(source_path("connectors/traefik/scripts/runtime_native_smoke.py", root=connector_root()))


class TraefikNativePhase4ModesTest(unittest.TestCase):
    def test_failure_retains_first_verified_durable_request(self):
        import json
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(os.environ, {
                "TRAEFIK_CANONICAL_OBSERVATIONS": "1", "NO_CRS_RUN_ID": "native-test",
                "CONNECTOR_REVISION": "a" * 40}):
            root = Path(temporary)
            artifacts = SimpleNamespace(result_path=root / "result.json", event_path=root / "events.jsonl")
            runner.append_native_client_observation(artifacts, "allow_without_marker", "first-request", 200)
            runner.write_native_failure(artifacts.result_path, "RuntimeError", "host_runtime_failed", True)
            summary = json.loads(artifacts.result_path.read_text())
            rows = [json.loads(line) for line in Path(summary["probe_observations_path"]).read_text().splitlines()]
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["transaction_id"], "first-request")
            self.assertEqual(rows[0]["actual_status"], 200)

    def terminal_process_fixture(self):
        process = mock.Mock(pid=1234)
        process.poll.return_value = None
        process.wait.return_value = 0
        identity = {"pid": 1234, "device": 5, "inode": 9, "created_ns": 10}
        start = {"process_identity": identity, "observed_alive": True,
                 "run_id": "test-run", "source_revision": "a" * 40,
                 "framework_revision": "b" * 40}
        return process, start

    def test_process_start_retains_legacy_pid_and_exact_run_identity(self) -> None:
        process, start = self.terminal_process_fixture()
        with mock.patch.object(runner, "process_directory_identity", return_value=start["process_identity"]), \
                mock.patch.dict(os.environ, {"NO_CRS_RUN_ID": "process-start-test",
                    "CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40}, clear=True):
            observed = runner.native_process_start(process)
        self.assertEqual(observed["pid"], process.pid)
        self.assertEqual(observed["process_identity"], start["process_identity"])
        self.assertEqual(observed["run_id"], "process-start-test")
        self.assertEqual(observed["source_revision"], "a" * 40)
        self.assertEqual(observed["framework_revision"], "b" * 40)
        self.assertTrue(observed["observed_alive"])
        self.assertGreater(observed["observed_start_ns"], 0)

    def test_terminal_receipt_binds_returncode_to_requested_sigterm(self) -> None:
        for returncode in (0, -runner.signal.SIGTERM):
            with self.subTest(returncode=returncode):
                process, start = self.terminal_process_fixture()
                process.wait.return_value = returncode
                with mock.patch.object(runner, "process_directory_identity", side_effect=[
                        start["process_identity"], FileNotFoundError()]):
                    receipt = runner.stop_process(process, start)
                self.assertTrue(receipt["verified"])
                self.assertEqual(receipt["returncode"], returncode)
                self.assertEqual(receipt["start"], start)
                self.assertEqual(receipt["stop_method"], "SIGTERM")
                self.assertTrue(receipt["identity_absent_after_wait"])
                process.terminate.assert_called_once()
                process.kill.assert_not_called()

    def test_terminal_contract_reaps_real_owned_python_children(self) -> None:
        import sys
        for graceful_handler in (False, True):
            with self.subTest(graceful_handler=graceful_handler):
                script = "import signal,sys,time; "
                if graceful_handler:
                    script += "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                script += "print('ready', flush=True); time.sleep(30)"
                process = runner.subprocess.Popen([sys.executable, "-I", "-c", script],
                                                  stdout=runner.subprocess.PIPE)
                try:
                    self.assertEqual(process.stdout.readline(), b"ready\n")
                    with mock.patch.dict(os.environ, {"NO_CRS_RUN_ID": "real-process-test",
                            "CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40}, clear=True):
                        start = runner.native_process_start(process)
                    receipt = runner.stop_process(process, start)
                    self.assertTrue(receipt["verified"])
                    self.assertEqual(receipt["returncode"], 0 if graceful_handler else -runner.signal.SIGTERM)
                    self.assertTrue(receipt["identity_absent_after_wait"])
                    self.assertFalse(receipt["forced_kill"])
                    self.assertFalse(receipt["timed_out"])
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    process.stdout.close()

    def test_terminal_receipt_rejects_crash_timeout_kill_and_changed_pid(self) -> None:
        for variant in ("crash", "premature_zero", "premature_sigterm", "unexpected_signal",
                        "timeout", "kill_timeout", "pid_mismatch", "reused_pid", "identity_after_wait"):
            with self.subTest(variant=variant):
                process, start = self.terminal_process_fixture()
                identity = dict(start["process_identity"])
                if variant in {"crash", "premature_zero", "premature_sigterm"}:
                    process.poll.return_value = {"crash": 3, "premature_zero": 0,
                                                 "premature_sigterm": -runner.signal.SIGTERM}[variant]
                    process.wait.return_value = process.poll.return_value
                elif variant == "unexpected_signal":
                    process.wait.return_value = -runner.signal.SIGSEGV
                elif variant == "timeout":
                    process.wait.side_effect = [runner.subprocess.TimeoutExpired("owned", 5), -9]
                elif variant == "kill_timeout":
                    process.wait.side_effect = runner.subprocess.TimeoutExpired("owned", 5)
                elif variant == "pid_mismatch":
                    process.pid = 5678
                elif variant == "reused_pid":
                    identity["inode"] += 1
                identities = [identity, FileNotFoundError()]
                if variant in {"timeout", "kill_timeout", "identity_after_wait"}:
                    identities = [identity, identity, identity]
                with mock.patch.object(runner, "process_directory_identity", side_effect=identities):
                    receipt = runner.stop_process(process, start)
                self.assertFalse(receipt["verified"])
                if variant in {"pid_mismatch", "reused_pid"}:
                    process.terminate.assert_not_called()
                    process.kill.assert_not_called()
                if variant in {"timeout", "kill_timeout"}:
                    self.assertTrue(receipt["timed_out"])
                    self.assertTrue(receipt["forced_kill"])

    def test_repeated_cleanup_cannot_promote_reaped_crash(self) -> None:
        process, start = self.terminal_process_fixture()
        process.poll.return_value = 7
        process.wait.return_value = 7
        processes = runner.NativeProcesses(traefik=process, starts={"traefik": start})
        self.assertEqual(runner.stop_native_processes(processes), (False, True))
        self.assertIsNone(processes.traefik)
        self.assertEqual(runner.stop_native_processes(processes), (False, True))
        self.assertEqual(processes.terminals["traefik"]["returncode"], 7)

    def test_terminal_identity_error_retains_failure_without_signalling(self) -> None:
        process, start = self.terminal_process_fixture()
        with mock.patch.object(runner, "process_directory_identity", side_effect=RuntimeError("unsafe identity")):
            receipt = runner.stop_process(process, start)
        self.assertFalse(receipt["verified"])
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    def test_missing_start_identity_reaps_owned_child_without_attesting(self) -> None:
        import sys
        for already_exited in (False, True):
            with self.subTest(already_exited=already_exited):
                script = "print('ready', flush=True); "
                script += "pass" if already_exited else "import time; time.sleep(30)"
                process = runner.subprocess.Popen(
                    [sys.executable, "-I", "-c", script],
                    stdout=runner.subprocess.PIPE,
                )
                try:
                    self.assertEqual(process.stdout.readline(), b"ready\n")
                    if already_exited:
                        self.assertEqual(process.wait(timeout=5), 0)
                    processes = runner.NativeProcesses(engine=process)
                    self.assertEqual(runner.stop_native_processes(processes), (True, False))
                    receipt = processes.terminals["engine"]
                    self.assertTrue(receipt["wait_completed"])
                    self.assertFalse(receipt["verified"])
                    self.assertFalse(receipt["identity_verified"])
                    self.assertIsNone(processes.engine)
                    self.assertIsNotNone(process.returncode)
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    process.stdout.close()

    def test_terminal_artifact_failure_preserves_all_other_cleanup_attempts(self) -> None:
        from types import SimpleNamespace
        upstream = mock.Mock()
        thread = mock.Mock()
        thread.is_alive.return_value = False
        setup = SimpleNamespace(upstream=upstream, upstream_thread=thread, engine_socket_dir=object())
        inputs = SimpleNamespace(engine_socket_parent=object())
        artifacts = SimpleNamespace(result_path=Path("/safe/result.json"))
        processes = runner.NativeProcesses()
        with mock.patch.object(runner, "stop_native_processes", return_value=(True, True)), \
                mock.patch.object(runner, "write_json", side_effect=OSError("artifact unavailable")), \
                mock.patch.object(runner, "remove_private_engine_socket_dir", return_value=True) as sockets, \
                mock.patch.object(runner, "cleanup_staged_runtime_workspaces", return_value=True) as workspaces:
            self.assertEqual(runner.cleanup_native_runtime(inputs, artifacts, setup, processes),
                             (False, False, True, True, True))
        upstream.shutdown.assert_called_once()
        upstream.server_close.assert_called_once()
        thread.join.assert_called_once_with(timeout=3)
        sockets.assert_called_once_with(setup.engine_socket_dir, inputs.engine_socket_parent)
        workspaces.assert_called_once_with(inputs, artifacts)

    def test_terminal_artifact_does_not_promote_a_partial_process_pair(self) -> None:
        from types import SimpleNamespace
        upstream = mock.Mock()
        thread = mock.Mock()
        thread.is_alive.return_value = False
        setup = SimpleNamespace(upstream=upstream, upstream_thread=thread, engine_socket_dir=object())
        inputs = SimpleNamespace(engine_socket_parent=object())
        artifacts = SimpleNamespace(result_path=Path("/safe/result.json"))
        processes = runner.NativeProcesses(starts={"engine": {"pid": 1}},
                                           terminals={"engine": {"verified": True}})
        with mock.patch.object(runner, "stop_native_processes", return_value=(True, True)), \
                mock.patch.object(runner, "write_json") as write, \
                mock.patch.object(runner, "remove_private_engine_socket_dir", return_value=True), \
                mock.patch.object(runner, "cleanup_staged_runtime_workspaces", return_value=True):
            runner.cleanup_native_runtime(inputs, artifacts, setup, processes)
        receipt = write.call_args.args[1]
        self.assertEqual(receipt["expected_processes"], ["engine", "traefik"])
        self.assertFalse(receipt["verified"])

    def phase4_mode_outcome_fixture(self, mode):
        strict = mode == "strict"
        wire = {"transaction_id": f"traefik-native-p4-{mode}-deny",
                "terminal": "incomplete_http_entity" if strict else "complete_http_entity",
                "framing": "chunked" if strict else "content_length",
                "followup_connection_reused": not strict}
        event = {"run_id": "bound-run", "transaction_id": wire["transaction_id"],
                 "integration_mode": "native-traefik-middleware", "phase": "response_body",
                 "late_intervention_mode": mode, "requested_action": "deny", "rule_id": "1100301",
                 "http_status": 403, "original_http_status": 200, "visible_http_status": 200,
                 "late_intervention": True, "response_started": True, "response_committed": True,
                 "headers_sent": True, "body_started": True, "connection_aborted": strict,
                 "actual_action": "abort_connection" if strict else "log_only",
                 "transport_result": "connection_aborted" if strict else "log_only"}
        if strict:
            event.update(event="MSCONN_EVENT_RESPONSE_BLOCKED", status="blocked", action="deny",
                         message_id="MSCONN_EVENT_RESPONSE_BLOCKED")
        return event, wire

    def test_phase4_outcome_requires_actual_mode_bound_action_and_wire(self) -> None:
        for mode in ("off", "safe", "strict"):
            with self.subTest(mode=mode):
                event, wire = self.phase4_mode_outcome_fixture(mode)
                result = runner.require_native_phase4_mode_outcome([event], mode, "bound-run", "1100301", wire)
                self.assertEqual(result["late_intervention_mode"], mode)
                for field, value in (("run_id", "foreign"), ("transaction_id", "foreign"),
                                     ("late_intervention_mode", "safe" if mode != "safe" else "off"),
                                     ("rule_id", "999"), ("actual_action", "allow"),
                                     ("transport_result", "http_status"), ("response_committed", 1)):
                    with self.subTest(field=field), self.assertRaises(RuntimeError):
                        runner.require_native_phase4_mode_outcome([{**event, field: value}], mode,
                                                                  "bound-run", "1100301", wire)
                with self.assertRaisesRegex(RuntimeError, "exactly one"):
                    runner.require_native_phase4_mode_outcome([], mode, "bound-run", "1100301", wire)
                with self.assertRaisesRegex(RuntimeError, "exactly one"):
                    runner.require_native_phase4_mode_outcome([event, dict(event)], mode,
                                                              "bound-run", "1100301", wire)

    def test_strict_common_response_blocked_contract_rejects_wrong_labels_and_actions(self) -> None:
        event, wire = self.phase4_mode_outcome_fixture("strict")
        runner.require_native_phase4_mode_outcome([event], "strict", "bound-run", "1100301", wire)
        wrong_fields = (("event", "phase4_hard_abort_after_200"),
                        ("message_id", "MSCONN_EVENT_PHASE4_HARD_ABORT_AFTER_200"),
                        ("action", "abort_connection"), ("action", "log_only"),
                        ("requested_action", "allow"), ("requested_action", "log_only"),
                        ("http_status", 200), ("http_status", 429), ("http_status", "403"),
                        ("actual_action", "log_only"), ("connection_aborted", False))
        for field, value in wrong_fields:
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                runner.require_native_phase4_mode_outcome([{**event, field: value}], "strict",
                                                          "bound-run", "1100301", wire)
        for field in ("event", "message_id", "action", "requested_action", "http_status",
                      "actual_action", "transport_result", "connection_aborted"):
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                without = {name: value for name, value in event.items() if name != field}
                runner.require_native_phase4_mode_outcome([without], "strict", "bound-run", "1100301", wire)

    def test_strict_wire_truncation_cannot_promote_safe_or_missing_native_action(self) -> None:
        strict, wire = self.phase4_mode_outcome_fixture("strict")
        safe, _ = self.phase4_mode_outcome_fixture("safe")
        safe["transaction_id"] = wire["transaction_id"]
        for events in ([safe], [], [{**strict, "connection_aborted": False}],
                       [{**strict, "message_id": "MSCONN_EVENT_PHASE4_LATE_INTERVENTION"}],
                       [{**strict, "status": "error"}], [{**strict, "action": "log_only"}],
                       [{**strict, "event": "phase4_late_intervention"}], [strict, safe]):
            with self.subTest(events=events), self.assertRaises(RuntimeError):
                runner.require_native_phase4_mode_outcome(events, "strict", "bound-run", "1100301", wire)
        for field, value in (("terminal", "complete_http_entity"), ("framing", "content_length"),
                             ("followup_connection_reused", True)):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                runner.require_native_phase4_mode_outcome([strict], "strict", "bound-run", "1100301",
                                                          {**wire, field: value})

    def test_host_reader_retains_actual_strict_abort_for_mode_validation(self) -> None:
        import json
        event, wire = self.phase4_mode_outcome_fixture("strict")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text(json.dumps(event) + "\n")
            outcomes = runner.read_host_outcomes(path)
            self.assertEqual(outcomes, [event])
            runner.require_native_phase4_mode_outcome(outcomes, "strict", "bound-run", "1100301", wire)

    def test_terminal_helper_failure_does_not_skip_the_second_child(self) -> None:
        host, engine = mock.Mock(pid=1234), mock.Mock(pid=5678)
        starts = {"traefik": {"pid": 1234}, "engine": {"pid": 5678}}
        processes = runner.NativeProcesses(traefik=host, engine=engine, starts=starts)
        terminal = {"verified": True, "wait_completed": True}
        with mock.patch.object(runner, "stop_process", side_effect=[OSError("sensitive failure"), terminal]) as stop:
            self.assertEqual(runner.stop_native_processes(processes), (False, True))
        self.assertEqual(stop.call_args_list, [mock.call(host, starts["traefik"]),
                                              mock.call(engine, starts["engine"])])
        self.assertIs(processes.traefik, host)
        self.assertIsNone(processes.engine)
        self.assertEqual(processes.terminals["traefik"]["error_class"], "OSError")
        self.assertNotIn("sensitive failure", str(processes.terminals))

    def test_explicit_mode_rejects_canonical_promotion_before_hoststart(self) -> None:
        with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1"}), \
                mock.patch.object(runner, "running_traefik_host") as host:
            with self.assertRaisesRegex(RuntimeError, "cannot publish canonical"):
                runner.run_explicit_phase4_probe(None, None, None, None)
            host.assert_not_called()

    def test_early_controls_execute_all_client_checks_under_each_mode(self) -> None:
        for mode in ("off", "safe", "strict"):
            with self.subTest(mode=mode), mock.patch.dict(os.environ, {
                    runner.PHASE4_MODE_ENV: mode, "TRAEFIK_CANONICAL_OBSERVATIONS": "0"}), \
                    mock.patch.object(runner, "request_through_traefik", side_effect=(
                        (200, 21), (403, 0), (429, 0), (403, 0), (403, 0))) as request:
                result = runner.run_native_early_phase_controls(None, 18080)
                self.assertEqual(result, {"p1_allow_status": 200, "p1_allow_bytes": 21,
                    "p1_deny_status": 403, "p1_alternative_status": 429,
                    "p2_deny_status": 403, "p3_deny_status": 403})
                self.assertEqual([call.args[2] for call in request.call_args_list], [
                    "traefik-native-p1-allow", "traefik-native-p1-deny",
                    "traefik-native-p1-alternative", "traefik-native-p2-deny", "traefik-native-p3-deny"])
                self.assertEqual([int(call.args[3]) for call in request.call_args_list], [200, 403, 429, 403, 403])

    def test_early_controls_stop_when_real_client_check_fails(self) -> None:
        with mock.patch.object(runner, "request_through_traefik", side_effect=RuntimeError("wrong HTTP result")):
            with self.assertRaisesRegex(RuntimeError, "wrong HTTP result"):
                runner.run_native_early_phase_controls(None, 18080)

    def test_early_outcomes_require_all_phase_rule_and_transaction_bindings(self) -> None:
        expected = (("request_headers", 403, "p1", "traefik-native-p1-deny"),
                    ("request_headers", 429, "p1_alternative", "traefik-native-p1-alternative"),
                    ("request_body", 403, "p2", "traefik-native-p2-deny"),
                    ("response_headers", 403, "p3", "traefik-native-p3-deny"))
        events = [{"phase": phase, "actual_action": "deny", "visible_http_status": status,
                   "rule_id": runner.CANONICAL_RULE_IDS[rule], "transaction_id": transaction}
                  for phase, status, rule, transaction in expected]
        self.assertEqual(len(runner.require_native_early_phase_outcomes(events, runner.CANONICAL_RULE_IDS)), 4)
        for index in range(len(events)):
            for field, wrong in (("phase", "response_body"), ("rule_id", "999"),
                                 ("visible_http_status", 200), ("transaction_id", "foreign")):
                with self.subTest(index=index, field=field):
                    changed = [dict(event) for event in events]
                    changed[index][field] = wrong
                    with self.assertRaises(RuntimeError):
                        runner.require_native_early_phase_outcomes(changed, runner.CANONICAL_RULE_IDS)
            with self.subTest(missing=index), self.assertRaises(RuntimeError):
                runner.require_native_early_phase_outcomes(events[:index] + events[index + 1:], runner.CANONICAL_RULE_IDS)

    def test_sentinel_overlay_reuses_compatible_base_rule_with_audit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "base.conf"
            rules.write_text(
                '# Existing base witness\n'
                'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" \\\n'
                '    "id:1100399,phase:4,pass,log,t:none,msg:base-witness"\n')
            overlay = runner.sentinel_audit_overlay(rules)
            self.assertEqual(overlay, 'SecRuleUpdateActionById 1100399 "log,auditlog"\n')
            self.assertNotIn("SecRule RESPONSE_BODY", overlay)

    def test_sentinel_overlay_accepts_quoted_commas_and_escapes(self) -> None:
        messages = ("base, witness", r"base\'s, witness", r"base\\, witness")
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "quoted.conf"
            for message in messages:
                with self.subTest(message=message):
                    rules.write_text(
                        'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" '
                        f'"id:1100399,phase:4,pass,log,t:none,msg:\'{message}\'"\n')
                    self.assertEqual(runner.sentinel_audit_overlay(rules),
                                     'SecRuleUpdateActionById 1100399 "log,auditlog"\n')

    def test_sentinel_overlay_preserves_bare_quotes_in_unrelated_operators(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "bare-quotes.conf"
            for operator in ("foo'bar", 'foo"bar'):
                with self.subTest(operator=operator):
                    rules.write_text(
                        f'SecRule ARGS {operator} "id:1000009,phase:1,pass"\n'
                        'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" '
                        '"id:1100399,phase:4,pass,log,t:none,msg:base-witness"\n')
                    self.assertEqual(runner.sentinel_audit_overlay(rules),
                                     'SecRuleUpdateActionById 1100399 "log,auditlog"\n')
                    rules.write_text(f'SecRule ARGS {operator} "id:1100399,phase:1,pass"\n')
                    self.assertRaisesRegex(RuntimeError, "incompatible base rule",
                                           runner.sentinel_audit_overlay, rules)

    def test_sentinel_overlay_adds_rule_when_base_has_no_id(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "base.conf"
            rules.write_text('# id:1100399 in a comment is not a rule\nSecRuleEngine On\n')
            overlay = runner.sentinel_audit_overlay(rules)
            self.assertEqual(overlay.count("id:1100399"), 1)
            self.assertIn("phase:4,pass,log,auditlog", overlay)

    def test_sentinel_overlay_rejects_incompatible_or_duplicate_ids(self) -> None:
        cases = (
            'SecRule REQUEST_BODY "@contains no-crs-phase4-exec-sentinel" "id:1100399,phase:4,pass,log"',
            'SecRule RESPONSE_BODY "@contains different-marker" "id:1100399,phase:4,pass,log"',
            'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" "id:1100399,phase:4,deny,log"',
            'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" "id:1100399,phase:3,pass,log"',
            'SecAction "id:1100399,phase:4,pass"',
        )
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "base.conf"
            for text in cases:
                with self.subTest(rule=text):
                    rules.write_text(text + "\n")
                    self.assertRaisesRegex(RuntimeError, "incompatible base rule", runner.sentinel_audit_overlay, rules)
            rule = 'SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" "id:1100399,phase:4,pass,log"\n'
            rules.write_text(rule + rule)
            self.assertRaisesRegex(RuntimeError, "incompatible base rule", runner.sentinel_audit_overlay, rules)

    def test_explicit_mode_binds_both_service_and_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for mode in ("off", "safe", "strict"):
                with self.subTest(mode=mode), mock.patch.dict(os.environ, {runner.PHASE4_MODE_ENV: mode}):
                    runner.write_engine_config(root / "engine.conf", root / "rules.conf", root / "events.jsonl")
                    runner.write_dynamic_config(root / "dynamic.yaml", 18080, root / "engine.sock")
                    self.assertIn(f"phase4_mode={mode}\n", (root / "engine.conf").read_text())
                    self.assertIn(f"phase4Mode: {mode}\n", (root / "dynamic.yaml").read_text())
            with mock.patch.dict(os.environ, {runner.PHASE4_MODE_ENV: "minimal"}):
                with self.assertRaises(runner.MissingDependency):
                    runner.selected_phase4_mode()

    def test_smoke_default_remains_explicit_safe(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(runner.selected_phase4_mode(), "safe")

    def test_native_audit_requires_rule_and_same_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.log"
            audit.write_text('[id "1100399"] [unique_id "other"]\n[id "1100301"] [unique_id "target"]\n')
            with self.assertRaises(RuntimeError):
                runner.require_native_audit_match(audit, "target", "1100399")
            audit.write_text('[id "1100399"] [unique_id "target"]\n')
            runner.require_native_audit_match(audit, "target", "1100399")

    def test_non_disruptive_probe_observes_barrier_and_same_connection_followup(self) -> None:
        for mode in ("off", "safe"):
            state = runner.UpstreamState()
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), runner.upstream_handler(state))
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                observation = runner.phase4_wire_probe(server.server_port, state, mode, sentinel=True)
                self.assertEqual(observation["terminal"], "complete_http_entity")
                self.assertTrue(observation["first_byte_before_upstream_eos"])
                self.assertTrue(observation["followup_connection_reused"])
                self.assertEqual(observation["followup_status"], 200)
                self.assertEqual(len(observation["body_sha256"]), 64)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_strict_requires_incomplete_chunked_entity_and_recovers(self) -> None:
        state = runner.UpstreamState()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            complete_entity = False

            def log_message(self, *_args) -> None:
                pass

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                if self.headers.get("X-Native-P4-Rule") == "block":
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    with state.lock:
                        state.barrier_response_bytes = 2
                    self.wfile.write(b"1\r\na\r\n")
                    self.wfile.flush()
                    state.barrier_reached.set()
                    if not state.barrier_release.wait(timeout=3):
                        return
                    with state.lock:
                        state.barrier_eos_sent = True
                    self.wfile.write(b"1\r\nb\r\n")
                    if self.complete_entity:
                        self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    self.close_connection = True
                else:
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            observation = runner.phase4_wire_probe(server.server_port, state, "strict", sentinel=False)
            self.assertEqual(observation["terminal"], "incomplete_http_entity")
            self.assertEqual(observation["body_bytes"], 2)
            self.assertEqual(observation["upstream_body_bytes"], 2)
            self.assertFalse(observation["followup_connection_reused"])
            self.assertEqual(observation["followup_status"], 200)
            Handler.complete_entity = True
            with self.assertRaisesRegex(RuntimeError, "Strict did not interrupt"):
                runner.phase4_wire_probe(server.server_port, state, "strict", sentinel=False)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
