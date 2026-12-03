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
