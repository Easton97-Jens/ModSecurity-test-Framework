"""Guards for unchanged legacy cases, fail-closed admission and assertions."""
from copy import deepcopy
from contextlib import redirect_stderr
import io
import json
import hashlib
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from connector_native_tests import catalog_cases, envoy_catalog
from connector_native_tests.native_common import NativeLaneError
from modsecurity_test_framework.runners import runner_core as core
from modsecurity_test_framework.connector_context import ConnectorContext

FRAMEWORK = Path(__file__).resolve().parents[2]
HEADER = Path("tests/cases/request/headers/phase1_header_block.yaml")
PASS = Path("tests/cases/phases/phase2/phase2_args_pass.yaml")


class CatalogCaseTests(unittest.TestCase):
    def test_response_headers_require_explicit_materializer_and_bind_full_original(self):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        original = core.load_case(FRAMEWORK / path)
        with self.assertRaisesRegex(NativeLaneError, "unsupported origin"):
            catalog_cases.load_cases([path], FRAMEWORK)
        with self.assertRaisesRegex(NativeLaneError, "unsupported origin"):
            catalog_cases.validate_supported(original)
        selected = catalog_cases.load_cases([path], FRAMEWORK, origin_response_headers=True)[0]
        self.assertEqual(selected.document, original)
        self.assertEqual(selected.expect, original["expect"])
        self.assertEqual(selected.phase, "phase3")
        binding = selected.binding()
        self.assertTrue(binding["origin_response_headers"])
        self.assertEqual(binding["response_sha256"], hashlib.sha256(json.dumps(
            original["response"], sort_keys=True, ensure_ascii=False).encode()).hexdigest())
        self.assertEqual(binding["request_sha256"], hashlib.sha256(json.dumps(
            original["request"], sort_keys=True, ensure_ascii=False).encode()).hexdigest())
        self.assertEqual(binding["rules_sha256"], hashlib.sha256(original["rules"].encode()).hexdigest())
        self.assertEqual(binding["yaml"]["sha256"], hashlib.sha256((FRAMEWORK / path).read_bytes()).hexdigest())
        selected.verify_unchanged()
        self.assertEqual(set(self.selected().binding()), {
            "case_id", "yaml", "expect", "expect_sha256", "rules_sha256", "request_sha256", "variant"})

    def test_explicit_origin_headers_reject_shapes_framing_and_bounds(self):
        original = core.load_case(FRAMEWORK /
            "tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        bad = [[("X-Test", "value")], {"X-Test": ["one", "two"]}, {3: "value"},
               {"Bad Name": "value"}, {"X-Test": "bad\r\nvalue"}, {"X-Test": "bad\x00value"},
               {"X-Test": "snowman \u2603"}, {"X-Test": " leading"},
               {"X-Test": "one", "x-test": "two"}, {"Content-Length": "0"},
               {"Transfer-Encoding": "chunked"}, {"Connection": "close"},
               {"Content-Type": "text/plain"}, {"Server": "other"}, {"Date": "other"},
               {f"X-{i}": "x" for i in range(65)}, {"X-Test": "x" * 8192}]
        for headers in bad:
            with self.subTest(headers=headers):
                document = deepcopy(original)
                document["response"]["headers"] = headers
                with self.assertRaises(NativeLaneError):
                    catalog_cases.validate_supported(document, origin_response_headers=True)
        with self.assertRaises(NativeLaneError):
            catalog_cases.validate_supported(original, origin_response_headers="yes")

    def test_origin_header_opt_in_preserves_other_response_and_expectation_refusals(self):
        path = FRAMEWORK / "tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml"
        for field in ("content_type", "status"):
            document = deepcopy(core.load_case(path))
            document["response"][field] = "unsupported"
            with self.subTest(field=field), self.assertRaisesRegex(NativeLaneError, "unsupported origin"):
                catalog_cases.validate_supported(document, origin_response_headers=True)
        document = deepcopy(core.load_case(path))
        document["expect"]["future_assertion"] = True
        with self.assertRaisesRegex(NativeLaneError, "unsupported evidence"):
            catalog_cases.validate_supported(document, origin_response_headers=True)

    def test_header_case_response_mutation_still_fails_unchanged_binding(self):
        path = Path("tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml")
        selected = catalog_cases.load_cases([path], FRAMEWORK, origin_response_headers=True)[0]
        original = deepcopy(selected.document)
        try:
            selected.document["response"]["headers"]["X-Modsec-Upstream"] = "allow"
            with self.assertRaisesRegex(NativeLaneError, "changed"):
                selected.verify_unchanged()
        finally:
            selected.document.clear()
            selected.document.update(original)
        selected.verify_unchanged()

    def selected(self, path=HEADER):
        return catalog_cases.load_cases([path], FRAMEWORK)[0]

    def test_existing_case_identity_rules_request_and_expectations_are_preserved(self):
        selected = self.selected()
        original = core.load_case(FRAMEWORK / HEADER)
        self.assertEqual(selected.case_id, original["name"])
        self.assertEqual(selected.document, original)
        self.assertEqual(selected.expect, core.effective_expect(original))
        self.assertEqual(selected.binding()["expect"], original["expect"])

    def test_status_failure_cannot_be_replaced_by_expected_native_decision(self):
        selected = self.selected()
        with tempfile.TemporaryDirectory() as root:
            body, audit = Path(root) / "body", Path(root) / "audit"
            body.write_text("ordinary response")
            errors = catalog_cases.assert_observation(
                selected, {"status": 200}, body_file=body, audit_file=audit,
                rows=[{"event": "engine_decision", "phase": "request_headers",
                       "rule_id": "1101", "http_status": 403}])
        self.assertTrue(any("expected HTTP 403" in error for error in errors))

    def test_original_response_contains_assertion_is_used(self):
        selected = self.selected(PASS)
        with tempfile.TemporaryDirectory() as root:
            body, audit = Path(root) / "body", Path(root) / "audit"
            body.write_text("wrong origin body")
            errors = catalog_cases.assert_observation(
                selected, {"status": 200}, body_file=body, audit_file=audit, rows=[])
        self.assertTrue(any("expected response body to contain" in error for error in errors))

    def test_correct_http_status_does_not_replace_original_native_rule(self):
        selected = self.selected()
        with tempfile.TemporaryDirectory() as root:
            body, audit = Path(root) / "body", Path(root) / "audit"
            body.write_text("")
            errors = catalog_cases.assert_observation(
                selected, {"status": 403}, body_file=body, audit_file=audit,
                rows=[{"event": "engine_decision", "phase": "request_headers",
                       "rule_id": "9999", "http_status": 403}])
        self.assertIn("catalogue original native rule/phase/status differs", errors)

    def test_unsupported_expectation_is_rejected_before_execution(self):
        case = deepcopy(self.selected().document)
        case["expect"]["future_assertion"] = True
        with self.assertRaisesRegex(NativeLaneError, "unsupported evidence"):
            catalog_cases.validate_supported(case)

    def test_named_non_disruptive_rule_cannot_be_claimed_from_missing_telemetry(self):
        path = Path("tests/cases/phases/phase1/action_allow_phase1_pass.yaml")
        with self.assertRaisesRegex(NativeLaneError, "not observable"):
            catalog_cases.load_cases([path], FRAMEWORK)

    def test_correlation_header_is_not_silently_overwritten(self):
        case = deepcopy(self.selected().document)
        case["request"]["headers"]["X-Request-ID"] = "case-owned"
        with self.assertRaisesRegex(NativeLaneError, "correlation"):
            catalog_cases.validate_supported(case)

    def test_duplicate_case_ids_are_rejected(self):
        with self.assertRaisesRegex(NativeLaneError, "duplicated"):
            catalog_cases.load_cases([HEADER, HEADER], FRAMEWORK)

    def test_case_count_is_bounded_before_loading_or_building(self):
        with self.assertRaisesRegex(NativeLaneError, "1..32"):
            catalog_cases.load_cases([HEADER] * 33, FRAMEWORK)

    def test_catalogue_path_cannot_escape_through_parent_components(self):
        with self.assertRaisesRegex(NativeLaneError, "in-Framework"):
            catalog_cases.load_cases([Path("tests/cases/../cases") / HEADER.name], FRAMEWORK)

    def test_source_change_after_selection_is_rejected_even_with_same_expectation(self):
        with tempfile.TemporaryDirectory() as root:
            framework = Path(root)
            directory = framework / "tests/cases"
            directory.mkdir(parents=True)
            path = directory / "case.yaml"
            path.write_text((FRAMEWORK / HEADER).read_text())
            selected = catalog_cases.load_cases([path], framework)[0]
            path.write_text(path.read_text() + "\n# source changed\n")
            with self.assertRaisesRegex(NativeLaneError, "changed"):
                selected.verify_unchanged()

    def test_symlink_case_is_not_followed(self):
        with tempfile.TemporaryDirectory() as root:
            framework = Path(root)
            directory = framework / "tests/cases"
            directory.mkdir(parents=True)
            path = directory / "case.yaml"
            path.symlink_to(FRAMEWORK / HEADER)
            with self.assertRaisesRegex(NativeLaneError, "in-Framework"):
                catalog_cases.load_cases([path], framework)


    def test_post_exit_body_substitution_cannot_reuse_a_passing_contains_check(self):
        selected = self.selected(PASS)
        with tempfile.TemporaryDirectory() as root:
            body, audit = Path(root) / "body", Path(root) / "audit"
            body.write_text("TEST-OK-IF-YOU-SEE-THIS")
            errors = catalog_cases.assert_observation(
                selected, {"status": 200, "body_length": 9,
                           "body_sha256": hashlib.sha256(b"different").hexdigest()},
                body_file=body, audit_file=audit, rows=[])
        self.assertIn("catalogue response body file differs from actual client bytes", errors)

    def cli_arguments(self, case):
        return ["--envoy-binary", "/fixture/envoy", "--envoy-sha256", "0" * 64,
                "--envoy-version", "1.40.2", "--modsecurity-version", "3.0.19",
                "--case", str(case)]

    def test_cli_reports_unsupported_expectation_before_lane_or_build(self):
        output = io.StringIO()
        case = FRAMEWORK / "tests/cases/phases/phase1/action_allow_phase1_pass.yaml"
        with patch.dict("os.environ", {"ON_DEMAND_TESTS": "1"}), \
                patch.object(ConnectorContext, "from_environment",
                             return_value=SimpleNamespace(tests=FRAMEWORK)), \
                patch.object(envoy_catalog.envoy_native, "run_lane") as run, \
                redirect_stderr(output), self.assertRaises(SystemExit) as error:
            envoy_catalog.main(self.cli_arguments(case))
        self.assertEqual(error.exception.code, 2)
        self.assertIn("not observable", output.getvalue())
        run.assert_not_called()

    def test_cli_rejects_missing_parent_context_before_lane_or_build(self):
        output = io.StringIO()
        with patch.dict("os.environ", {"ON_DEMAND_TESTS": "1", "CONNECTOR_ROOT": "",
                                       "CONNECTOR_REVISION": ""}), \
                patch.object(envoy_catalog.envoy_native, "run_lane") as run, \
                redirect_stderr(output), self.assertRaises(SystemExit) as error:
            envoy_catalog.main(self.cli_arguments(FRAMEWORK / HEADER))
        self.assertEqual(error.exception.code, 2)
        self.assertIn("invalid selected Framework catalogue case", output.getvalue())
        run.assert_not_called()

    def test_cli_requires_explicit_on_demand_before_lane_or_build(self):
        output = io.StringIO()
        with patch.dict("os.environ", {"ON_DEMAND_TESTS": "0"}), \
                patch.object(envoy_catalog.envoy_native, "run_lane") as run, \
                redirect_stderr(output), self.assertRaises(SystemExit) as error:
            envoy_catalog.main(self.cli_arguments(FRAMEWORK / HEADER))
        self.assertEqual(error.exception.code, 2)
        self.assertIn("ON_DEMAND_TESTS=1", output.getvalue())
        run.assert_not_called()

    def test_cli_rejects_http_for_the_request_processor_before_lane_or_build(self):
        output = io.StringIO()
        with patch.dict("os.environ", {"ON_DEMAND_TESTS": "1"}), \
                patch.object(envoy_catalog.envoy_native, "run_lane") as run, \
                redirect_stderr(output), self.assertRaises(SystemExit) as error:
            envoy_catalog.main(self.cli_arguments(FRAMEWORK / HEADER) + ["--authz-transport", "http"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("requires the composite ext_authz adapter", output.getvalue())
        run.assert_not_called()

    def test_post_exit_http_origin_recheck_preserves_private_context_boundary(self):
        selected = self.selected(PASS)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body = b"TEST-OK-IF-YOU-SEE-THIS"
            (root / "response.body").write_bytes(body)
            (root / "events.jsonl").write_text("")
            native_case = selected.native_case("envoy-fixture-1")
            row = {"transaction_id": "envoy-fixture-1",
                   "request_bytes": len(core.request_body_bytes(selected.document)),
                   "internal_lease_header_present": False, "internal_context_header_present": False}
            lane = object.__new__(envoy_catalog.Lane)
            lane.authz_transport = "http"
            lane.selected = [selected]
            lane.fixture = {"completed": [row], "errors": []}
            lane.receipt = {"checks": [{"name": selected.case_id, "catalogue": selected.binding(),
                "status": "PASS", "errors": [], "observed": {
                    "status": 200, "body_length": len(body),
                    "body_sha256": hashlib.sha256(body).hexdigest()}}]}
            lane.scenarios = [{"event_path": str(root / "events.jsonl"), "cases": [native_case],
                "upstream_evidence": envoy_catalog.envoy_native.verify_composite_upstream(
                    [row], [native_case], private_http=True)}]
            # Isolate the catalogue's post-exit layer; the native parent layer
            # separately verifies artifacts, event hashes, host causes and cleanup.
            with patch.object(envoy_catalog.envoy_native.Lane, "verify_final"):
                lane.verify_final()
                row["internal_context_header_present"] = True
                with self.assertRaises(NativeLaneError):
                    lane.verify_final()


if __name__ == "__main__":
    unittest.main()
