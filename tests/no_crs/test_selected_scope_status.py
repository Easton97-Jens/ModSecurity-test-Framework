from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "no_crs_baseline", ROOT / "ci/checks/catalog/no_crs_baseline.py"
)
assert SPEC is not None
assert SPEC.loader is not None
no_crs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(no_crs)


class SelectedScopeStatusTest(unittest.TestCase):
    @staticmethod
    def capability_manifest() -> dict[str, object]:
        return {
            "schema_version": 1,
            "connector": "envoy",
            "host_name": "envoy",
            "integration_mode": "unit-test-host-model",
            "host_model_constraints": [],
            "capabilities": {
                name: {"state": "verified", "reason": "unit capability"}
                for name in no_crs.CAPABILITIES
            },
            "evidence_stages": {
                stage: {"status": "not_executed", "reason": "unit stage"}
                for stage in no_crs.EVIDENCE_STAGES
            },
        }

    @staticmethod
    def record(case_id: str, status: str) -> dict[str, object]:
        return {"case_id": case_id, "status": status, "live_executed": status == "PASS"}

    def test_published_output_schemas_admit_exact_named_traefik_profiles(self) -> None:
        for name in ("result", "manifest", "inventory"):
            schema = no_crs.load_json(
                ROOT / f"tests/schemas/no-crs-baseline/{name}.schema.json"
            )
            selection = schema["properties"]["selection_profile"]
            for profile in ("full_catalog", "apache_h1_v1",
                            "traefik_native_h1_v1", "traefik_mrc1_h1_v1"):
                with self.subTest(schema=name, profile=profile):
                    self.assertEqual(no_crs.json_schema_errors(profile, selection), [])
            for profile in ("traefik_native_h1_v2", "traefik_mrc1_h1", "", None):
                with self.subTest(schema=name, invalid_profile=profile):
                    self.assertTrue(no_crs.json_schema_errors(profile, selection))

    def test_named_traefik_blocked_finalize_preserves_output_schema_validity(self) -> None:
        for profile, host_profile in (
            ("traefik_native_h1_v1", "native-middleware"),
            ("traefik_mrc1_h1_v1", "classic-mrc1-response-observer"),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory(
                prefix="traefik-selection-schema-"
            ) as temporary:
                root = Path(temporary)
                capabilities = self.capability_manifest()
                capabilities.update(connector="traefik", host_name="traefik",
                                    integration_mode="native-traefik-middleware")
                capability_path = root / "capabilities.json"
                no_crs.write_json(capability_path, capabilities)
                run_dir = root / "evidence" / "traefik" / profile
                self.assertEqual(no_crs.main([
                    "init", "--connector", "traefik", "--capabilities", str(capability_path),
                    "--run-dir", str(run_dir), "--run-id", profile,
                    "--artifact-profile", "full_lifecycle", "--host-profile", host_profile,
                    "--downstream-protocol", "http1",
                    "--selection-profile", profile,
                ]), 0)
                # Failed runs still require explicit host artifact inputs; empty
                # fixture files carry no runtime assertion.
                empty_log = root / "empty.log"
                empty_log.write_text("", encoding="utf-8")
                first_byte = root / "first-byte.json"
                no_crs.write_json(first_byte, {
                    "schema_version": 1, "evidence_type": "synchronized_first_byte",
                    "evidence_origin": "synthetic_harness", "transport_protocol": "http1",
                    "body_payload_persisted": False, "outcome": "FAIL",
                    "promotion_eligible": False, "client_first_byte_received": False,
                    "first_byte_before_response_end": False, "first_chunk_size": 0,
                    "response_committed": False, "upstream_paused": False,
                    "upstream_eos_sent_at_first_byte": False,
                    "upstream_response_finished_at_first_byte": False,
                    "body_bytes_inspected": None, "body_bytes_seen": None,
                    "connector_owned_full_response_buffer": None,
                    "no_full_response_buffering": None,
                })
                self.assertEqual(no_crs.main([
                    "finalize", "--run-dir", str(run_dir),
                    "--capabilities", str(capability_path), "--stage-rc", "77",
                    "--source-events", str(empty_log), "--stdout-log", str(empty_log),
                    "--stderr-log", str(empty_log), "--host-log", str(empty_log),
                    "--first-byte-evidence", str(first_byte),
                ]), 0)
                for name, relative in (("result", "result.json"),
                                       ("manifest", "manifest.json"),
                                       ("inventory", "inventory/run.json")):
                    payload = no_crs.load_json(run_dir / relative)
                    schema = no_crs.load_json(
                        ROOT / f"tests/schemas/no-crs-baseline/{name}.schema.json"
                    )
                    self.assertEqual(payload["selection_profile"], profile)
                    self.assertEqual(no_crs.json_schema_errors(payload, schema), [])
                self.assertEqual(no_crs.load_json(run_dir / "result.json")["status"], "BLOCKED")

    def test_envoy_full_lifecycle_requires_an_exact_live_pass_matrix(self) -> None:
        required = no_crs.load_json(
            ROOT / "tests/cases/no-crs-baseline/envoy-full-lifecycle-v1.json"
        )
        self.assertEqual(len(set(required)), 80)
        with tempfile.TemporaryDirectory(prefix="envoy-selected-") as directory:
            run = Path(directory)
            plan = {"cases": [
                {"case_id": case_id, "selection_status": "SELECTED"} for case_id in required
            ]}
            result = {
                "connector": "envoy", "artifact_profile": "full_lifecycle",
                "host_profile": "ext_proc", "status": "PASS",
            }
            records = [self.record(case_id, "PASS") for case_id in required]
            no_crs.write_json(run / no_crs.PLAN_FILE_NAME, plan)
            no_crs.write_json(run / no_crs.RESULT_FILE_NAME, result)
            evidence = run / no_crs.CASE_RESULTS_FILE_NAME
            for rows in (
                records[:-1], records + records[:1],
                [self.record(required[0], "NOT_EXECUTED"), *records[1:]],
                [{**records[0], "live_executed": False}, *records[1:]],
            ):
                with self.subTest(count=len(rows), first=rows[0]):
                    no_crs.write_jsonl(evidence, rows)
                    self.assertTrue(no_crs.envoy_full_lifecycle_acceptance_errors(run))
            no_crs.write_jsonl(evidence, records)
            self.assertEqual(no_crs.envoy_full_lifecycle_acceptance_errors(run), [])
            plan["cases"][0]["selection_status"] = "NOT_EXECUTED"
            no_crs.write_json(run / no_crs.PLAN_FILE_NAME, plan)
            self.assertTrue(no_crs.envoy_full_lifecycle_acceptance_errors(run))

    def test_out_of_scope_not_executed_does_not_block_selected_pass(self) -> None:
        records = [
            self.record("selected", "PASS"),
            self.record("not_selected", "NOT_EXECUTED"),
        ]
        self.assertEqual(
            no_crs.aggregate_status(records, 0, selected_case_ids={"selected"}),
            ("PASS", False),
        )

    def test_selected_missing_evidence_still_blocks_pass(self) -> None:
        records = [
            self.record("selected", "NOT_EXECUTED"),
            self.record("not_selected", "PASS"),
        ]
        self.assertEqual(
            no_crs.aggregate_status(records, 0, selected_case_ids={"selected"}),
            ("NOT_EXECUTED", False),
        )

    def test_legacy_unscoped_aggregation_keeps_pass_precedence(self) -> None:
        self.assertEqual(
            no_crs.aggregate_status(
                [self.record("pass", "PASS"), self.record("unsupported", "UNSUPPORTED")],
                0,
            ),
            ("PASS", False),
        )
        for status in ("UNSUPPORTED", "NOT_APPLICABLE"):
            with self.subTest(status=status):
                self.assertNotEqual(
                    no_crs.aggregate_status(
                        [self.record("selected", status), self.record("also_selected", "PASS")],
                        0,
                        selected_case_ids={"selected", "also_selected"},
                    )[0],
                    "PASS",
                )
        self.assertEqual(
            no_crs.aggregate_status(
                [self.record("not_selected", "PASS")],
                0,
                selected_case_ids={"selected"},
            ),
            ("NOT_EXECUTED", False),
        )

    def test_fail_blocked_and_exit_77_keep_their_precedence(self) -> None:
        selected = self.record("selected", "PASS")
        for status, expected in (("FAIL", "FAIL"), ("BLOCKED", "BLOCKED")):
            with self.subTest(status=status):
                records = [selected, self.record("not_selected", status)]
                self.assertEqual(
                    no_crs.aggregate_status(records, 0, selected_case_ids={"selected"})[0],
                    expected,
                )
        self.assertEqual(
            no_crs.aggregate_status(
                [self.record("selected", "NOT_EXECUTED")],
                77,
                selected_case_ids={"selected"},
            ),
            ("BLOCKED", True),
        )

    def test_pass_completeness_uses_selected_scope_without_rewriting_counts(self) -> None:
        result = {
            "status": "PASS",
            "started": True,
            "requests_sent": True,
            "host_version": "nginx:1.27.0",
            "libmodsecurity_version": "libmodsecurity:3.0.13",
            "cases_passed": 1,
            "cases_failed": 0,
            "cases_blocked": 0,
            "cases_not_executed": 1,
            "evidence_stage": "no_crs_baseline",
        }
        records = [
            self.record("selected", "PASS"),
            self.record("not_selected", "NOT_EXECUTED"),
        ]
        self.assertEqual(
            no_crs.result_pass_completeness_errors(
                result, records, True, True, selected_case_ids={"selected"}
            ),
            [],
        )
        records[0] = self.record("selected", "NOT_EXECUTED")
        self.assertTrue(
            no_crs.result_pass_completeness_errors(
                result, records, True, True, selected_case_ids={"selected"}
            )
        )
        records[0] = self.record("selected", "UNSUPPORTED")
        self.assertTrue(
            no_crs.result_pass_completeness_errors(
                result, records, True, True, selected_case_ids={"selected"}
            )
        )

    def test_validator_recomputes_status_from_the_same_selected_scope(self) -> None:
        result = {
            "status": "PASS",
            "connector": "nginx",
            "evidence_stage": "no_crs_baseline",
            "artifact_profile": "generic",
            "host_version": "nginx:1.27.0",
            "libmodsecurity_version": "libmodsecurity:3.0.13",
            "connector_worktree_clean": True,
            "framework_worktree_clean": True,
            "provenance_required": False,
            "event_metadata_verified": False,
            "body_payload_absent_from_events": False,
            "pass_gate_failures": [],
            "blocked_before_execution": False,
            "exit_code": 0,
            "source_failure": False,
        }
        records = [
            self.record("selected", "PASS"),
            self.record("not_selected", "NOT_EXECUTED"),
        ]
        plan = {"cases": [
            {"case_id": "selected", "selection_status": "SELECTED"},
            {"case_id": "not_selected", "selection_status": "NOT_EXECUTED"},
        ]}
        with tempfile.TemporaryDirectory(
            prefix="no-crs-selected-status-"
        ) as temporary:
            self.assertEqual(
                no_crs.status_event_and_gate_errors(
                    Path(temporary), result, records, {"selected"}, plan
                ),
                [],
            )
            records[0] = self.record("selected", "NOT_EXECUTED")
            errors = no_crs.status_event_and_gate_errors(
                Path(temporary), result, records, set(), plan
            )
            self.assertTrue(any("aggregate status mismatch" in item for item in errors), errors)

    def test_selection_scope_cannot_be_narrowed_by_tampering_with_plan(self) -> None:
        catalog = no_crs.load_catalog()
        capabilities = {
            "capabilities": {
                name: {"state": "verified", "reason": "unit selection capability"}
                for name in no_crs.CAPABILITIES
            }
        }
        plan = no_crs.select_cases(
            "nginx", capabilities, catalog,
            artifact_profile="full_lifecycle", downstream_protocol="http1",
        )
        self.assertEqual(
            no_crs.plan_capability_errors(
                plan, "nginx", capabilities, catalog, "no_crs_baseline", "full_lifecycle"
            ),
            [],
        )
        target = next(case for case in plan["cases"] if case["case_id"] == "multiple_headers")
        self.assertEqual(target["selection_status"], "SELECTED")
        target["selection_status"] = "NOT_APPLICABLE"
        errors = no_crs.plan_capability_errors(
            plan, "nginx", capabilities, catalog, "no_crs_baseline", "full_lifecycle"
        )
        self.assertTrue(any("plan" in error for error in errors), errors)

    def test_malformed_capability_inventory_rejects_plan_without_crashing(self) -> None:
        catalog = no_crs.load_catalog()
        capabilities = {
            "capabilities": {
                name: {"state": "verified", "reason": "unit capability"}
                for name in no_crs.CAPABILITIES
            }
        }
        plan = no_crs.select_cases(
            "nginx", capabilities, catalog,
            artifact_profile="full_lifecycle", downstream_protocol="http1",
        )
        del capabilities["capabilities"]["request_headers"]
        errors = no_crs.plan_capability_errors(
            plan, "nginx", capabilities, catalog, "no_crs_baseline", "full_lifecycle"
        )
        self.assertTrue(any("plan selection" in error for error in errors), errors)

    def test_post_init_plan_tamper_is_rejected_by_finalize_and_status_validator(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="no-crs-plan-tamper-"
        ) as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            no_crs.write_json(capability_path, self.capability_manifest())
            for run_id, finalize_first in (("before-finalize", False), ("after-finalize", True)):
                with self.subTest(run_id=run_id):
                    run_dir = root / "evidence" / "envoy" / run_id
                    self.assertEqual(no_crs.main([
                        "init", "--connector", "envoy", "--capabilities", str(capability_path),
                        "--run-dir", str(run_dir), "--run-id", run_id,
                    ]), 0)
                    if finalize_first:
                        self.assertEqual(no_crs.main([
                            "finalize", "--run-dir", str(run_dir),
                            "--capabilities", str(capability_path), "--stage-rc", "0",
                        ]), 0)
                    plan_path = run_dir / "plan.json"
                    plan = no_crs.load_json(plan_path)
                    selected = next(
                        case for case in plan["cases"] if case["selection_status"] == "SELECTED"
                    )
                    selected["selection_status"] = "NOT_APPLICABLE"
                    no_crs.write_json(plan_path, plan)
                    manifest_path = run_dir / "manifest.json"
                    manifest = no_crs.load_json(manifest_path)
                    manifest["artifacts"]["plan"]["sha256"] = no_crs.sha256_file(plan_path)
                    no_crs.write_json(manifest_path, manifest)
                    if finalize_first:
                        errors = no_crs.status_errors(run_dir)
                        self.assertTrue(
                            any("plan selection" in error for error in errors), errors
                        )
                    else:
                        self.assertEqual(no_crs.main([
                            "finalize", "--run-dir", str(run_dir),
                            "--capabilities", str(capability_path), "--stage-rc", "0",
                        ]), 1)
                        self.assertFalse((run_dir / "result.json").exists())


if __name__ == "__main__":
    unittest.main()
