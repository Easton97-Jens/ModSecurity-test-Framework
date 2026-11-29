"""Selection and failure checks for the genuine Stock P4 Strict catalog case."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import connector_root, source_path


def load_harness():
    path = source_path("connectors/lighttpd/harness/run_stock_sidecar_real_backend.py", root=connector_root())
    name = "stock_strict_real_backend_catalog_test"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load real Stock backend harness")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


class StockStrictRealBackendCatalogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = load_harness()
        self.strict = next(case for case in self.harness.REAL_BACKEND_CASES
                           if case.name == "p4_strict_abort")

    def test_strict_case_records_stock_full_entity_boundary(self) -> None:
        self.assertEqual(self.strict.phase4_mode, "strict")
        self.assertEqual(self.strict.expected_status, 200)
        self.assertEqual(self.strict.expected_body, b"stock-p4-marker")
        self.assertEqual(self.strict.expected_phase_sequence, ("P1", "P2", "P3", "P4"))
        self.assertEqual(self.strict.expected_engine_decision, "block")
        self.assertEqual(self.strict.expected_contract_action, "deny")
        self.assertTrue(self.strict.expected_response_committed)
        self.assertEqual(self.strict.expected_actual_action, "abort_connection")
        self.assertEqual(self.strict.expected_transport_result, "connection_aborted")
        self.assertEqual(self.strict.expected_backend_requests, 1)
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nstock-p4-marker"
        self.assertTrue(self.harness.client_framing(raw, 0)[-1])
        self.assertFalse(self.harness.client_framing(raw[:-1], 0)[-1])

    def test_safe_and_strict_p4_interventions_require_followup(self) -> None:
        for case in self.harness.REAL_BACKEND_CASES:
            with self.subTest(case=case.name), mock.patch.object(
                self.harness, "exchange", return_value=(200, b"stock-backend-health")
            ) as exchange, mock.patch.object(self.harness, "wait_for_backend_requests") as wait:
                result = self.harness.follow_up_health(case, 1234, Path("case"), Path("access.log"), 7)
                needed = case.expected_phase_sequence[-1] == "P4" and case.expected_engine_event is not None
                self.assertEqual(result, "passed" if needed else "not_run")
                self.assertEqual(exchange.call_count, int(needed))
                if needed:
                    wait.assert_called_once_with(Path("access.log"), 7 + case.expected_backend_requests + 1)

    def test_strict_followup_failure_is_not_success(self) -> None:
        for observed in ((500, b"stock-backend-health"), (200, b"wrong-body")):
            with self.subTest(observed=observed), mock.patch.object(
                self.harness, "exchange", return_value=observed
            ), mock.patch.object(self.harness, "wait_for_backend_requests") as wait:
                with self.assertRaisesRegex(RuntimeError, "remain healthy"):
                    self.harness.follow_up_health(self.strict, 1234, Path("case"), Path("access.log"), 0)
                wait.assert_not_called()

    def test_strict_event_requires_actual_abort_metadata(self) -> None:
        engine = {"rule_id": self.strict.expected_rule_id}
        host = {"requested_action": "deny", "late_intervention": True,
                "late_intervention_mode": "strict", "connection_aborted": True}
        self.harness._validate_event_action_metadata(engine, host, self.strict)
        for value in (False, None, "true", 1):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "connection abort"):
                self.harness._validate_event_action_metadata(
                    engine, {**host, "connection_aborted": value}, self.strict)
        with self.assertRaisesRegex(RuntimeError, "late-intervention"):
            self.harness._validate_event_action_metadata(
                engine, {**host, "late_intervention_mode": "safe"}, self.strict)


if __name__ == "__main__":
    unittest.main()
