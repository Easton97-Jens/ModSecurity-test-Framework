"""MRC1 CRS request controls preserve identity and fail closed."""
import http.server
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import connector_root, load_source, source_path

runner = load_source(source_path("connectors/traefik/scripts/runtime_smoke.py", root=connector_root()))


class Mrc1CrsTests(unittest.TestCase):
    def test_exact_context_and_exclusive_safe_selection(self):
        env = {"CRS_RUNTIME_RUN_ID": "t07crs", "CONNECTOR_REVISION": "a" * 40,
               "FRAMEWORK_REVISION": "b" * 40}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(runner.mrc1_crs_context()["run_id"], "t07crs")
        for extra in ({"TRAEFIK_MRC1_PHASE4_MODE": "strict"},
                      {"MSCONNECTOR_NO_CRS_BASELINE": "1"},
                      {"TRAEFIK_CANONICAL_OBSERVATIONS": "1"},
                      {"CONNECTOR_REVISION": "master"},
                      {"CRS_RUNTIME_RUN_ID": "bad\nidentity"}):
            with (self.subTest(extra=extra),
                  mock.patch.dict(os.environ, {**env, **extra}, clear=True),
                  self.assertRaises(runner.MissingDependency)):
                runner.mrc1_crs_context()

    def test_prepared_identity_requires_explicit_roots(self):
        with (mock.patch.dict(os.environ, {}, clear=True),
              self.assertRaises(runner.MissingDependency)):
            runner.mrc1_prepared_crs_identity(Path("/rules.conf"))

    def test_actual_loopback_allow_probe_and_block_leak_rejection(self):
        state = {}
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), runner.mrc1_crs_upstream(state))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            result = runner.mrc1_crs_probe(server.server_port, "run", runner.MRC1_CRS_CASES[0], state)
            self.assertEqual(result["status"], 200)
            self.assertGreater(result["response_bytes"], 0)
            self.assertTrue(result["upstream_request"])
            with self.assertRaisesRegex(RuntimeError, "expected 403"):
                runner.mrc1_crs_probe(server.server_port, "run", runner.MRC1_CRS_CASES[1], state)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
        self.assertFalse(thread.is_alive())

    def fixture(self, root):
        results = {name: {"request_id": "run-" + name} for name in ("allow", "block", "bypass")}
        rows = [{"transaction_id": "run-allow", "actual_action": "allow"}]
        for name in ("block", "bypass"):
            rows.append({"transaction_id": "run-" + name, "actual_action": "deny", "rule_id": "949110",
                         "visible_http_status": 403, "phase": "request_body"})
        events, stderr = root / "events", root / "stderr"
        events.write_text("".join(json.dumps(row) + "\n" for row in rows))
        stderr.write_text("".join(f'[id "942270"] [unique_id "run-{name}"]\n' for name in ("block", "bypass")))
        return results, rows, events, stderr

    def test_correlated_trigger_and_intervention_are_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            results, _rows, events, stderr = self.fixture(Path(temporary))
            runner.verify_mrc1_crs_events(events, stderr, results)
            for name in ("block", "bypass"):
                self.assertEqual(results[name]["trigger_rule_id"], "942270")
                self.assertEqual(results[name]["intervention_rule_id"], "949110")

    def test_missing_foreign_duplicate_or_wrong_interventions_fail(self):
        for mutation in ("missing", "foreign", "duplicate", "status", "phase", "allow-deny"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                results, rows, events, stderr = self.fixture(Path(temporary))
                if mutation == "missing":
                    rows.pop()
                elif mutation == "foreign":
                    rows[1]["transaction_id"] = "foreign"
                elif mutation == "duplicate":
                    rows.append(rows[1])
                elif mutation == "status":
                    rows[1]["visible_http_status"] = 200
                elif mutation == "phase":
                    rows[1]["phase"] = "response_body"
                else:
                    rows[0]["actual_action"] = "deny"
                events.write_text("".join(json.dumps(row) + "\n" for row in rows))
                with self.assertRaises(RuntimeError):
                    runner.verify_mrc1_crs_events(events, stderr, results)

    def test_wrong_trigger_or_unterminated_event_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            results, _rows, events, stderr = self.fixture(Path(temporary))
            stderr.write_text('[id "942270"] [unique_id "foreign"]\n')
            with self.assertRaisesRegex(RuntimeError, "not correlated"):
                runner.verify_mrc1_crs_events(events, stderr, results)
            events.write_text(events.read_text().rstrip("\n"))
            with self.assertRaisesRegex(ValueError, "unterminated"):
                runner.verify_mrc1_crs_events(events, stderr, results)


if __name__ == "__main__":
    unittest.main()
