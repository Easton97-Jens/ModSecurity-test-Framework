import hashlib
import json
import http.server
import os
import threading
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from modsecurity_test_framework.connector_context import connector_root, load_source, source_path
runner = load_source(source_path("connectors/traefik/scripts/runtime_smoke.py", root=connector_root()))

class MRC1DiagnosticTests(unittest.TestCase):
    def test_sentinel_overlay_uses_existing_base_without_duplicate_id(self):
        with tempfile.TemporaryDirectory() as temporary:
            rules = Path(temporary) / "rules.conf"
            rules.write_text('SecRule RESPONSE_BODY "@contains no-crs-phase4-exec-sentinel" '
                             '"id:1100399,phase:4,pass,log,t:none,msg:base-witness"\n')
            self.assertEqual(runner.sentinel_audit_overlay(rules),
                             'SecRuleUpdateActionById 1100399 "log,auditlog"\n')
            rules.write_text('SecRuleEngine On\n')
            self.assertIn('id:1100399,phase:4,pass,log,auditlog', runner.sentinel_audit_overlay(rules))
            rules.write_text('SecAction "id:1100399,phase:1,pass"\n')
            self.assertRaisesRegex(RuntimeError, "incompatible base rule", runner.sentinel_audit_overlay, rules)

    def test_modes_preserve_default_and_reject_unsupported_strict(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(runner.diagnostic_mode())
        for mode in ("off", "safe"):
            with mock.patch.dict(os.environ, {"TRAEFIK_MRC1_PHASE4_MODE": mode}):
                self.assertEqual(runner.diagnostic_mode(), mode)
        for mode in ("strict", "minimal", ""):
            with mock.patch.dict(os.environ, {"TRAEFIK_MRC1_PHASE4_MODE": mode}):
                with self.assertRaises(runner.MissingDependency):
                    runner.diagnostic_mode()

    def test_native_audit_rejects_wrong_transaction_or_rule(self):
        with tempfile.TemporaryDirectory() as root:
            audit = Path(root) / "audit"
            audit.write_text('[id "1100399"] [unique_id "other"]\n[id "1100301"] [unique_id "target"]\n')
            with self.assertRaises(RuntimeError):
                runner.diagnostic_audit_match(audit, "target", "1100399")
            audit.write_text('[id "1100399"] [unique_id "target"]\n')
            runner.diagnostic_audit_match(audit, "target", "1100399")

    def test_p4_case_preserves_barrier_and_same_connection_followup(self):
        for mode in ("off", "safe"):
            for name in ("p4-deny", "p4-allow"):
                with self.subTest(mode=mode, case=name):
                    self.check_p4_case(mode, name)

    def check_p4_case(self, mode, name):
        state = {}
        reached, release = threading.Event(), threading.Event()
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), runner.diagnostic_upstream(state, reached, release))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            runner.wait_for_diagnostic_route(server.server_port)
            case = next(case for case in runner.diagnostic_cases() if case[0] == name)
            barriers = {}
            result = runner.probe_diagnostic_case(
                server.server_port, mode, case, reached, release, state, barriers=barriers)
            tail = (b"no-crs-response-body-marker\n" if name == "p4-deny"
                    else b"no-crs-phase4-exec-sentinel\n")
            expected = b"mrc1-first-prefix\n" * 512 + tail
            self.assertEqual(result["http_status"], 200)
            self.assertEqual(result["body_bytes"], len(expected))
            self.assertEqual(result["body_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertTrue(result["first_byte_before_upstream_eos"])
            barrier = barriers[result["transaction_id"]]
            self.assertTrue(barrier["client_first_byte_received"])
            self.assertEqual(barrier["first_chunk_size"], len(b"mrc1-first-prefix\n" * 512))
            self.assertLess(barrier["first_chunk_size"], result["body_bytes"])
            self.assertTrue(state[result["transaction_id"]]["eos_released"])
            self.assertTrue(result["followup_same_connection"])
            self.assertEqual(result["followup_status"], 200)
            self.assertIn(result["followup_transaction_id"], state)
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())

    def test_case_failure_releases_upstream_and_closes_connection(self):
        connection = mock.Mock()
        response = mock.Mock(status=500)
        response.read.side_effect = [b"x", b"failure"]
        connection.getresponse.return_value = response
        reached, release = threading.Event(), threading.Event()
        case = ("p1-allow", runner.DIAGNOSTIC_CLEAN_PATH, b"clean", {}, 200)
        with mock.patch.object(runner.http.client, "HTTPConnection", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "expected 200, observed 500"):
                runner.probe_diagnostic_case(1234, "off", case, reached, release, {})
        self.assertTrue(release.is_set())
        connection.close.assert_called_once_with()

    def test_keepalive_failure_retains_completed_case_receipt(self):
        connection = mock.Mock()
        response = mock.Mock(status=200)
        response.read.side_effect = [b"x", b"body"]
        connection.getresponse.return_value = response
        reached = mock.Mock()
        reached.wait.return_value = True
        release = threading.Event()
        results = {}
        case = ("p4-deny", "/p4-deny", b"clean", {}, 200)
        control = {"followup_status": 200, "followup_transaction_id": "control",
                   "followup_same_connection": False}
        with mock.patch.object(runner.http.client, "HTTPConnection", return_value=connection):
            with mock.patch.object(runner, "diagnostic_followup", return_value=control):
                with self.assertRaisesRegex(RuntimeError, "P4 follow-up lost keepalive"):
                    runner.probe_diagnostic_case(1234, "off", case, reached, release, {}, results)
        self.assertEqual(results["p4-deny"]["body_bytes"], 5)
        self.assertFalse(results["p4-deny"]["followup_same_connection"])
        self.assertTrue(release.is_set())
        connection.close.assert_called_once_with()

    @staticmethod
    def allow_events(identity):
        common = {"run_id": "mrc1-run", "connector": "traefik", "integration_mode": "forwardAuth",
                  "transaction_id": identity, "status": "ok", "eos_seen": True}
        return [{**common, "event": "phase_complete", "phase": 4, "requested_action": "allow"},
                {**common, "event": "transaction_cleanup", "phase": "logging", "cleanup_reason": "normal"}]

    def test_readiness_keeps_client_open_until_native_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            events = self.allow_events("ready-0")
            path.write_text(json.dumps(events[0]) + "\n")
            connection = mock.Mock()
            connection.getresponse.return_value.status = 200
            def finish(_delay):
                connection.close.assert_not_called()
                path.write_text("".join(json.dumps(event) + "\n" for event in events))
            with mock.patch.object(runner.http.client, "HTTPConnection", return_value=connection), \
                    mock.patch.object(runner.time, "sleep", side_effect=finish) as sleep:
                runner.wait_for_diagnostic_route(1234, path, "mrc1-run")
            self.assertEqual(sleep.call_count, 1)
            connection.close.assert_called_once_with()

    def test_followup_waits_for_exact_normal_cleanup_and_preserves_socket(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            events = self.allow_events("case-followup")
            path.write_text(json.dumps(events[0]) + "\n")
            connection = mock.Mock()
            connection.getresponse.return_value.status = 200
            connection.getresponse.return_value.read.return_value = b"control"
            def finish(_delay):
                connection.close.assert_not_called()
                path.write_text("".join(json.dumps(event) + "\n" for event in events))
            with mock.patch.object(runner.time, "sleep", side_effect=finish):
                result = runner.diagnostic_followup(connection, "case", path, "mrc1-run")
            self.assertTrue(result["followup_same_connection"])
            connection.close.assert_not_called()

    def test_readiness_rejects_technical_cleanup_before_closing(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            events = self.allow_events("ready-0")
            events[-1].update(status="error", cleanup_reason="transaction_error")
            path.write_text("".join(json.dumps(event) + "\n" for event in events))
            connection = mock.Mock()
            connection.getresponse.return_value.status = 200
            with mock.patch.object(runner.http.client, "HTTPConnection", return_value=connection), \
                    mock.patch.object(runner.time, "sleep") as sleep:
                with self.assertRaisesRegex(ValueError, "technical or disruptive"):
                    runner.wait_for_diagnostic_route(1234, path, "mrc1-run")
            sleep.assert_not_called()
            connection.close.assert_called_once_with()

    def test_live_events_waits_only_for_unterminated_final_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text('{"event":"phase_complete"}\n{"event":')
            self.assertEqual(runner.read_mrc1_live_events(path), [{"event": "phase_complete"}])
            with self.assertRaisesRegex(ValueError, "unterminated"):
                runner.read_mrc1_live_events(path, final=True)
            path.write_text('{"event":"phase_complete"}\n{"event":"transaction_cleanup"}\n')
            self.assertEqual(runner.read_mrc1_live_events(path, final=True),
                             [{"event": "phase_complete"}, {"event": "transaction_cleanup"}])
            path.write_text('{invalid}\n')
            with self.assertRaises(json.JSONDecodeError):
                runner.read_mrc1_live_events(path)
