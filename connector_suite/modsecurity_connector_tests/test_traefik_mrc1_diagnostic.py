import hashlib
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
            result = runner.probe_diagnostic_case(
                server.server_port, mode, case, reached, release, state)
            tail = (b"no-crs-response-body-marker\n" if name == "p4-deny"
                    else b"no-crs-phase4-exec-sentinel\n")
            expected = b"mrc1-first-prefix\n" * 512 + tail
            self.assertEqual(result["http_status"], 200)
            self.assertEqual(result["body_bytes"], len(expected))
            self.assertEqual(result["body_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertTrue(result["first_byte_before_upstream_eos"])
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
