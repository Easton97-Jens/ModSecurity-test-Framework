"""Failure receipts retain signed Python subprocess exits without granting PASS."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from tests.no_crs import test_configtest_receipt as receipt_tests


ROOT = Path(__file__).resolve().parents[2]


class ConfigtestExitSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads((ROOT / "tests/schemas/no-crs-baseline/configtest-receipt.schema.json")
                                .read_text(encoding="utf-8"))

    def schema_errors(self, receipt: dict[str, object]) -> list[str]:
        return receipt_tests.no_crs.json_schema_errors(receipt, self.schema)

    def test_exec_error_and_timeout_are_structurally_valid_failure_receipts(self) -> None:
        for exit_code, error_class in ((-1, "execution_error"), (-9, "timeout")):
            with self.subTest(exit_code=exit_code):
                receipt = receipt_tests.ConfigtestReceiptTest.receipt()
                receipt.update(observed_exit_code=exit_code, observed_outcome="unexpected_outcome",
                               error_class=error_class, diagnostic_fragments=[])
                self.assertEqual(self.schema_errors(receipt), [])

    def test_signed_failure_exit_never_satisfies_required_config_rejection(self) -> None:
        no_crs = receipt_tests.no_crs
        fixture = receipt_tests.ConfigtestReceiptTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        baseline = no_crs.normalize_case_record(
            fixture.valid_raw(), "nginx", fixture.cases, [], "native-nginx-http-module",
            configtest_artifact_root=fixture.artifact_root,
        )
        self.assertEqual(baseline["status"], "PASS", baseline["reason"])
        for exit_code in (-1, -9):
            with self.subTest(exit_code=exit_code):
                raw = fixture.valid_raw()
                # Even a claimed rejection and matching diagnostic cannot turn a
                # failed host launch or signal termination into expected exit 1.
                receipt = raw["configtest_receipt"]
                receipt["observed_exit_code"] = exit_code
                raw["configtest_receipt"] = receipt
                record = no_crs.normalize_case_record(
                    raw, "nginx", fixture.cases, [], "native-nginx-http-module",
                    configtest_artifact_root=fixture.artifact_root,
                )
                self.assertEqual(record["status"], "FAIL", record)
                self.assertIn("configuration receipt observed exit", record["reason"])
                self.assertNotIn("artifact", record["reason"])

    def test_expected_exit_and_bounded_integer_constraints_remain_strict(self) -> None:
        for field, value in (("expected_exit_code", -1), ("expected_exit_code", -9),
                             ("expected_exit_code", 0), ("observed_exit_code", -256),
                             ("observed_exit_code", 256), ("observed_exit_code", True),
                             ("observed_exit_code", "-9")):
            with self.subTest(field=field, value=value):
                receipt = receipt_tests.ConfigtestReceiptTest.receipt()
                receipt[field] = value
                self.assertTrue(self.schema_errors(receipt))


class EnvoyConfigtestExitTests(unittest.TestCase):
    def test_explicit_envoy_configuration_case_leaves_nginx_exit_one(self) -> None:
        no_crs = receipt_tests.no_crs
        case = next(case for case in no_crs.catalog_cases(no_crs.load_catalog())
                    if case["case_id"] == "unsafe_event_path")
        self.assertEqual(no_crs.config_invocation_contract_errors(case), [])
        self.assertEqual(no_crs.config_invocation_for_case(case, "nginx")["expected_exit_code"], 1)
        self.assertEqual(no_crs.config_invocation_for_case(case, "envoy")["expected_exit_code"], 2)

    def test_rejection_proof_requires_safe_control_process_exit_and_closed_listener(self) -> None:
        evidence = receipt_tests.no_crs.envoy_configtest_evidence
        origin = Path("/unit/envoy-configtest")
        port = 31001
        safe, unsafe = evidence.commands(origin, port)
        control = {"argv": safe, "exit": 0}
        rejection = {"argv": unsafe, "exit": 2, "pid": 42, "probes": 3,
                     "listening": False, "listener_released": True}
        before = [1, 2, 0o40700]
        process = {"control": control, "rejection": rejection,
                   "directory_before": before, "directory_after": before}
        evidence.validate_process(process, origin, port)
        for override in ({"exit": 1}, {"exit": -9}, {"listening": True}, {"probes": 0},
                         {"listener_released": False}, {"argv": safe}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                evidence.validate_process(process | {"rejection": rejection | override}, origin, port)
        with self.assertRaises(ValueError):
            evidence.validate_process(process | {"control": control | {"exit": 2}}, origin, port)


if __name__ == "__main__":
    unittest.main()
