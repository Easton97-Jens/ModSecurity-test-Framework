from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from tests.no_crs.test_no_crs_baseline import ROOT, manifest, no_crs


class ApacheH1SelectionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = no_crs.load_catalog()
        self.capabilities = manifest("apache", set(no_crs.CAPABILITIES))

    def select(self, **overrides: str) -> dict[str, object]:
        options = dict(evidence_stage="no_crs_baseline", artifact_profile="full_lifecycle",
                       downstream_protocol="http1", selection_profile_name="apache_h1_v1")
        options.update(overrides)
        return no_crs.select_cases("apache", self.capabilities, self.catalog, **options)

    def test_fixed_profile_preserves_host_cases_and_requires_first_byte(self) -> None:
        plan = self.select()
        self.assertEqual(len(plan["cases"]), 21)
        self.assertEqual({row["case_id"] for row in plan["cases"]}, no_crs.APACHE_H1_CASE_IDS)
        self.assertTrue(all(row["selection_status"] == "SELECTED" for row in plan["cases"]))
        self.assertEqual(plan["selection_profile"], "apache_h1_v1")
        self.assertEqual(plan["downstream_protocol"], "http1")
        self.assertIn("phase4_first_byte_before_response_end", no_crs.APACHE_H1_CASE_IDS)
        self.assertIn("phase4_deny_after_commit_abort_strict", no_crs.APACHE_H1_CASE_IDS)

    def test_generic_default_retains_full_catalog(self) -> None:
        plan = no_crs.select_cases("apache", self.capabilities, self.catalog)
        self.assertEqual(len(plan["cases"]), len(no_crs.catalog_cases(self.catalog)))
        self.assertEqual(plan["selection_profile"], "full_catalog")

    def test_real_native_apache_capabilities_select_every_profile_obligation(self) -> None:
        from modsecurity_test_framework.connector_context import connector_root, load_source, source_path
        parent = connector_root()
        profiles = load_source(source_path("ci/runtime/lifecycle/resolve-full-lifecycle-profile.py", root=parent))
        native = profiles.effective_manifest(
            json.loads((parent / "connectors/apache/capabilities.json").read_text()), "native-httpd-module")
        self.assertEqual(native["capabilities"]["response_body_buffered"]["state"], "not_implemented")
        plan = no_crs.select_cases("apache", native, self.catalog, "no_crs_baseline",
                                   "full_lifecycle", "http1", "apache_h1_v1")
        self.assertEqual(plan["counts"]["SELECTED"], 21)
        self.assertEqual(plan["counts"]["NOT_EXECUTED"], 0)
        self.assertTrue(all("response_body_buffered" not in row["required_capabilities"]
                            for row in plan["cases"]))

    def test_successful_buffered_diagnostics_do_not_promote_named_profile(self) -> None:
        raw = [{"case_id": case_id, "status": "PASS", "required_capabilities": ["response_body_buffered"]}
               for case_id in no_crs.APACHE_H1_DIAGNOSTIC_CASE_IDS]
        safe = {"case_id": "phase4_deny_after_commit_log_only_safe", "status": "PASS",
                "required_capabilities": ["response_body_incremental_ingest", "late_intervention"]}
        records = no_crs.selected_profile_records(self.select(), raw + [safe])
        self.assertEqual(records, [safe])
        verified, _, _ = no_crs.finalize_capability_sets(records, self.capabilities)
        self.assertNotIn("response_body_buffered", verified)
        self.assertEqual(len(raw), 3)
        self.assertEqual(no_crs.selected_profile_records({"selection_profile": "full_catalog"}, raw), raw)

    def test_failed_or_blocked_diagnostics_and_source_failures_remain(self) -> None:
        plan = self.select()
        selected = [{"case_id": row["case_id"], "status": "PASS"} for row in plan["cases"]]
        for status in ("FAIL", "BLOCKED"):
            diagnostic = {"case_id": "phase4_deny_after_commit_abort", "status": status}
            records = no_crs.selected_profile_records(plan, selected + [diagnostic])
            self.assertIn(diagnostic, records)
            self.assertEqual(no_crs.aggregate_status(records, 0, selected_case_ids=no_crs.APACHE_H1_CASE_IDS)[0], status)
        self.assertEqual(no_crs.aggregate_status(selected, 0, source_failure=True,
                                               selected_case_ids=no_crs.APACHE_H1_CASE_IDS)[0], "FAIL")
        missing = [row for row in selected if row["case_id"] != "phase4_deny_after_commit_abort_strict"]
        self.assertEqual(no_crs.aggregate_status(missing, 0, selected_case_ids=no_crs.APACHE_H1_CASE_IDS)[0], "NOT_EXECUTED")

    def test_named_summary_flags_require_valid_progressive_aliases(self) -> None:
        safe = {"phase4_deny_after_commit_log_only_safe"}
        strict = {"phase4_deny_after_commit_abort_strict"}
        self.assertFalse(no_crs.response_body_enforcement_verified(safe, "apache_h1_v1"))
        self.assertTrue(no_crs.response_body_enforcement_verified(strict, "apache_h1_v1"))
        self.assertFalse(no_crs.response_body_enforcement_verified(strict))
        self.assertTrue(no_crs.late_intervention_verified(safe, ["late_intervention"], "apache_h1_v1"))
        self.assertFalse(no_crs.late_intervention_verified(safe, [], "apache_h1_v1"))
        self.assertFalse(no_crs.late_intervention_verified(safe, ["late_intervention"], "full_catalog"))

    def test_profile_rejects_wrong_protocol_stage_artifacts_or_connector(self) -> None:
        for options in ({"downstream_protocol": "any"}, {"downstream_protocol": "h2"},
                        {"evidence_stage": "minimal_runtime_smoke"}, {"artifact_profile": "generic"}):
            with self.subTest(options=options), self.assertRaises(no_crs.ContractError):
                self.select(**options)
        with self.assertRaises(no_crs.ContractError):
            no_crs.select_cases("envoy", self.capabilities, self.catalog, "no_crs_baseline",
                                "full_lifecycle", "http1", "apache_h1_v1")

    def test_missing_obligation_rejected(self) -> None:
        catalog = copy.deepcopy(self.catalog)
        catalog["cases"] = [row for row in catalog["cases"]
                            if row["case_id"] != "phase4_deny_after_commit_abort_strict"]
        with self.assertRaises(no_crs.ContractError):
            no_crs.select_cases("apache", self.capabilities, catalog, "no_crs_baseline",
                                "full_lifecycle", "http1", "apache_h1_v1")

    def test_fresh_selection_rejects_dropped_case_or_changed_identity(self) -> None:
        plan = self.select()
        for field, value in (("selection_profile", "full_catalog"), ("downstream_protocol", "h2"),
                             ("cases", plan["cases"][:-1])):
            changed = dict(plan, **{field: value})
            with self.subTest(field=field), self.assertRaises(no_crs.ContractError):
                no_crs.validate_plan_against_capabilities(
                    changed, "apache", self.capabilities, self.catalog, "no_crs_baseline",
                    "full_lifecycle", "http1")

    def test_cross_document_profile_mismatch_rejected(self) -> None:
        documents = {name: {"artifact_profile": "full_lifecycle", "host_profile": "native-httpd-module",
                            "selection_profile": "apache_h1_v1"}
                     for name in ("plan", "manifest", "inventory", "result")}
        self.assertEqual(no_crs.status_profile_errors(documents), [])
        documents["result"]["selection_profile"] = "full_catalog"
        self.assertIn("selection profiles differ", ";".join(no_crs.status_profile_errors(documents)))
        for document in documents.values():
            document.update(selection_profile="apache_h1_v1", host_profile="default")
        self.assertIn("native-httpd-module", ";".join(no_crs.status_profile_errors(documents)))

    def test_init_requires_matching_explicit_profile(self) -> None:
        args = SimpleNamespace(connector="apache", plan="input-plan.json",
                               evidence_stage="no_crs_baseline", downstream_protocol="http1",
                               selection_profile="apache_h1_v1")
        with mock.patch.object(no_crs, "load_json", return_value=self.select()):
            plan = no_crs.init_plan(args, self.capabilities, self.catalog,
                                    "full_lifecycle", "native-httpd-module")
        self.assertEqual(plan["selection_profile"], "apache_h1_v1")
        with self.assertRaises(no_crs.ContractError):
            no_crs.init_plan(args, self.capabilities, self.catalog, "full_lifecycle", "default")
        args.selection_profile = "full_catalog"
        with mock.patch.object(no_crs, "load_json", return_value=self.select()):
            with self.assertRaises(no_crs.ContractError):
                no_crs.init_plan(args, self.capabilities, self.catalog,
                                 "full_lifecycle", "native-httpd-module")

    def test_finalize_rejects_changed_manifest_or_inventory_profile(self) -> None:
        plan = dict(self.select(), host_profile="native-httpd-module")
        for altered in ("manifest", "inventory"):
            manifest_doc, inventory = dict(plan), dict(plan)
            (manifest_doc if altered == "manifest" else inventory)["selection_profile"] = "full_catalog"
            with self.subTest(altered=altered):
                with mock.patch.object(no_crs, "load_json", return_value=inventory):
                    with self.assertRaises(no_crs.ContractError):
                        no_crs.validate_finalize_profiles(Path("unused"), manifest_doc, plan)

    def test_missing_first_byte_proof_remains_not_executed(self) -> None:
        plan = self.select()
        context = SimpleNamespace(plan=plan, connector="apache", case_by_id={
            row["case_id"]: row for row in no_crs.catalog_cases(self.catalog)})
        records = [{"case_id": row["case_id"], "status": "PASS", "live_executed": True}
                   for row in plan["cases"] if row["case_id"] != "phase4_first_byte_before_response_end"]
        deduplicated = {row["case_id"]: row for row in records}
        no_crs.append_missing_selected_records(context, records, deduplicated, 0, "")
        self.assertEqual(deduplicated["phase4_first_byte_before_response_end"]["status"], "NOT_EXECUTED")

    def test_native_apache_entrypoint_binds_profile_in_select_and_init(self) -> None:
        makefile = (ROOT / "connector_suite/connector.mk").read_text()
        recipe = makefile.split("full-lifecycle-apache: check-framework", 1)[1].split("\n\n", 1)[0]
        self.assertIn("NO_CRS_SELECTION_PROFILE=apache_h1_v1", recipe)
        runner = (ROOT / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh").read_text()
        self.assertEqual(runner.count('--selection-profile "$selection_profile"'), 2)
        self.assertIn("selection_downstream_protocol=http1", runner)
        harness = (ROOT / "connector_suite/adapters/apache/harness/run_apache_smoke.sh").read_text()
        self.assertIn("phase4_deny_after_commit_abort|phase4_deny_after_commit_abort_strict)", harness)
        self.assertIn("phase4_deny_after_commit_log_only|phase4_deny_after_commit_log_only_safe", harness)


class TraefikMRC1OffSelectionTest(unittest.TestCase):
    profile = "traefik_mrc1_h1_off_v1"

    def test_off_selection_has_own_p4_obligation_and_preserves_safe(self):
        catalog = no_crs.load_catalog()
        selected = no_crs.selected_catalog_cases(catalog, "no_crs_baseline", self.profile)
        ids = {row["case_id"] for row in selected}
        self.assertEqual(len(selected), 6)
        self.assertIn("traefik_phase4_off_log_only", ids)
        self.assertNotIn("phase4_deny_after_commit_log_only_safe", ids)
        safe = no_crs.selected_catalog_cases(catalog, "no_crs_baseline", "traefik_mrc1_h1_v1")
        self.assertIn("phase4_deny_after_commit_log_only_safe", {row["case_id"] for row in safe})
        self.assertNotIn("traefik_phase4_off_log_only", {row["case_id"] for row in safe})
        self.assertFalse(no_crs.late_intervention_verified(ids, ["late_intervention"], self.profile))

    def test_off_selection_requires_exact_host_and_h1_contract(self):
        no_crs.validate_named_selection(self.profile, "traefik", "no_crs_baseline", "full_lifecycle", "http1")
        no_crs.validate_selection_host_profile(self.profile, "classic-mrc1-response-observer")
        for connector, stage, artifacts, protocol in (
            ("nginx", "no_crs_baseline", "full_lifecycle", "http1"),
            ("traefik", "minimal_runtime_smoke", "full_lifecycle", "http1"),
            ("traefik", "no_crs_baseline", "generic", "http1"),
            ("traefik", "no_crs_baseline", "full_lifecycle", "h2"),
        ):
            with self.subTest(connector=connector, stage=stage, artifacts=artifacts, protocol=protocol):
                with self.assertRaises(no_crs.ContractError):
                    no_crs.validate_named_selection(self.profile, connector, stage, artifacts, protocol)
        with self.assertRaises(no_crs.ContractError):
            no_crs.validate_selection_host_profile(self.profile, "native-middleware")

    def test_off_catalog_event_cannot_be_substituted_by_safe(self):
        event = {"requested_action": "deny", "actual_action": "log_only",
                 "late_intervention": True, "late_intervention_mode": "off"}
        self.assertTrue(no_crs.phase4_action_outcome_matches(event, "traefik_late_intervention_log_only_off"))
        for mode in ("safe", "strict", None):
            with self.subTest(mode=mode):
                self.assertFalse(no_crs.phase4_action_outcome_matches(
                    {**event, "late_intervention_mode": mode}, "traefik_late_intervention_log_only_off"))


class TraefikH1LateInterventionTest(unittest.TestCase):
    def test_named_profiles_require_safe_pass_and_verified_capability(self) -> None:
        safe = {"phase4_deny_after_commit_log_only_safe"}
        for profile in ("traefik_native_h1_v1", "traefik_mrc1_h1_v1"):
            with self.subTest(profile=profile):
                self.assertTrue(no_crs.late_intervention_verified(safe, ["late_intervention"], profile))
                self.assertFalse(no_crs.late_intervention_verified(safe, [], profile))
                self.assertFalse(no_crs.late_intervention_verified(set(), ["late_intervention"], profile))
                for unrelated in ({"phase4_deny_after_commit_abort_strict"},
                                  {"phase4_deny_after_commit_log_only"},
                                  {"phase4_deny_after_commit_abort"}):
                    self.assertFalse(no_crs.late_intervention_verified(
                        unrelated, ["late_intervention"], profile))

    def test_default_and_apache_keep_their_existing_case_contracts(self) -> None:
        for case in ("phase4_deny_after_commit_log_only", "phase4_deny_after_commit_abort"):
            self.assertTrue(no_crs.late_intervention_verified({case}, ["late_intervention"], "full_catalog"))
            self.assertFalse(no_crs.late_intervention_verified({case}, [], "full_catalog"))
        for case in ("phase4_deny_after_commit_log_only_safe", "phase4_deny_after_commit_abort_strict"):
            self.assertTrue(no_crs.late_intervention_verified({case}, ["late_intervention"], "apache_h1_v1"))
            self.assertFalse(no_crs.late_intervention_verified({case}, [], "apache_h1_v1"))


if __name__ == "__main__":
    unittest.main()
