from __future__ import annotations

import copy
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
        self.assertEqual(len(plan["cases"]), 24)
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


if __name__ == "__main__":
    unittest.main()
