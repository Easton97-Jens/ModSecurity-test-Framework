from __future__ import annotations
import importlib.util
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

import json
import tempfile
import unittest
from pathlib import Path


ROOT = connector_root()
profiles = load_source(source_path('ci/runtime/lifecycle/resolve-full-lifecycle-profile.py', root=ROOT))


class FullLifecycleProfilesTest(unittest.TestCase):
    def test_scoped_traefik_h1_selection_is_closed_and_profile_bound(self):
        catalog_module = load_source(test_root() / "ci/checks/catalog/no_crs_baseline.py")
        catalog = json.loads((test_root() / "tests/cases/no-crs-baseline/catalog.json").read_text())
        shared_ids = {
            "allow_without_marker", "deny_header_marker_403", "deny_request_body_marker_403",
            "deny_response_header_marker_403", "phase4_deny_after_commit_log_only_safe",
            "traefik_phase4_allow_sentinel",
        }
        for profile, host, expected_ids in (
            ("traefik_native_h1_v1", "native-middleware", shared_ids | {"deny_with_alternative_status"}),
            ("traefik_mrc1_h1_v1", "classic-mrc1-response-observer", shared_ids),
        ):
            with self.subTest(profile=profile):
                catalog_module.validate_named_selection(profile, "traefik", "no_crs_baseline", "full_lifecycle", "http1")
                catalog_module.validate_selection_host_profile(profile, host)
                selected = catalog_module.selected_catalog_cases(catalog, "no_crs_baseline", profile)
                self.assertEqual({row["case_id"] for row in selected}, expected_ids)
                self.assertEqual(len(selected), len(expected_ids))
                sentinel = next(row for row in selected if row["case_id"] == "traefik_phase4_allow_sentinel")
                self.assertEqual((sentinel["phase"], sentinel["expected_result"],
                                  sentinel["expected_status"], sentinel["expected_rule_id"]),
                                 (4, "allow", 200, 1100399))
                for context in (
                    ("traefik", "no_crs_baseline", "full_lifecycle", "h2"),
                    ("apache", "no_crs_baseline", "full_lifecycle", "http1"),
                    ("traefik", "minimal_runtime_smoke", "full_lifecycle", "http1"),
                    ("traefik", "no_crs_baseline", "generic", "http1"),
                ):
                    with self.assertRaises(catalog_module.ContractError):
                        catalog_module.validate_named_selection(profile, *context)
                for wrong_host in {"native-middleware", "classic-mrc1-response-observer", "other"} - {host}:
                    with self.assertRaises(catalog_module.ContractError):
                        catalog_module.validate_selection_host_profile(profile, wrong_host)
                incomplete = {**catalog, "cases": [row for row in catalog["cases"]
                                                   if row["case_id"] != "traefik_phase4_allow_sentinel"]}
                with self.assertRaises(catalog_module.ContractError):
                    catalog_module.selected_catalog_cases(incomplete, "no_crs_baseline", profile)
        self.assertEqual(len(catalog_module.selected_catalog_cases(catalog, "no_crs_baseline", "apache_h1_v1")),
                         len(catalog_module.APACHE_H1_CASE_IDS))

    def capability_manifest(self, connector: str) -> dict[str, object]:
        return {
            "schema_version": 1,
            "connector": connector,
            "host_name": "compatibility-host",
            "integration_mode": "compatibility-mode",
            "host_model_constraints": [],
            "capabilities": {
                name: {"state": "verified", "reason": "compatibility fixture"}
                for name in (
                    "phase1",
                    "phase2",
                    "phase3",
                    "phase4",
                    "deny",
                    "request_headers",
                    "request_body_buffered",
                    "request_body_incremental_ingest",
                    "response_headers",
                    "response_body_buffered",
                    "response_body_incremental_ingest",
                    "no_full_response_buffering",
                    "first_byte_before_response_end",
                    "transaction_id",
                    "event_jsonl",
                    "transport_metadata",
                    "connection_metadata",
                    "phase4_rule_evaluation",
                    "phase4_end_of_stream_evaluation",
                    "redirect",
                    "log_only",
                    "late_intervention",
                    "late_intervention_log_only",
                    "late_intervention_status_metadata",
                    "late_intervention_abort",
                    "http2_downstream",
                    "http2_tls_alpn",
                    "http2_multiplexing",
                    "http2_stream_reset",
                    "http3_downstream",
                    "http2_cleartext_h2c",
                )
            },
            "evidence_stages": {},
        }

    def test_every_connector_has_one_explicit_native_profile(self) -> None:
        self.assertEqual(
            set(profiles.PROFILE_BY_CONNECTOR),
            {"apache", "nginx", "haproxy", "envoy", "traefik", "lighttpd"},
        )
        for connector, profile in profiles.PROFILE_BY_CONNECTOR.items():
            payload = self.capability_manifest(connector)
            result = profiles.effective_manifest(payload, profile)
            self.assertEqual(profile, result["full_lifecycle_profile"])
            self.assertNotEqual(result["integration_mode"], "compatibility-mode")

    def test_patched_profile_metadata_reads_the_connector_version_contracts(self) -> None:
        self.assertIn(profiles.HAPROXY_VERSION, profiles.PROFILE_METADATA["haproxy"]["host_name"])
        self.assertIn(profiles.HAPROXY_VERSION, profiles.PROFILE_METADATA["haproxy"]["reason"])
        self.assertIn(profiles.LIGHTTPD_VERSION, profiles.PROFILE_METADATA["lighttpd"]["host_name"])
        self.assertIn(profiles.LIGHTTPD_VERSION, profiles.PROFILE_METADATA["lighttpd"]["reason"])

    def test_non_native_profiles_are_conservatively_downgraded(self) -> None:
        expected_phase4 = {
            "haproxy": "implemented_not_asserted",
            "envoy": "implemented_not_asserted",
            "traefik": "implemented_not_asserted",
            "lighttpd": "implemented_not_asserted",
        }
        for connector, phase4_state in expected_phase4.items():
            result = profiles.effective_manifest(
                self.capability_manifest(connector), profiles.PROFILE_BY_CONNECTOR[connector]
            )
            self.assertEqual(
                phase4_state,
                result["capabilities"]["phase4"]["state"],
            )
            self.assertNotEqual(result["capabilities"]["phase1"]["state"], "verified")

    def test_common_bridge_profiles_select_only_unpromoted_native_capabilities(self) -> None:
        for connector in ("envoy", "traefik"):
            result = profiles.effective_manifest(
                self.capability_manifest(connector), profiles.PROFILE_BY_CONNECTOR[connector]
            )
            for capability in (
                "request_headers", "request_body_incremental_ingest",
                "response_headers", "response_body_incremental_ingest",
                "phase1", "phase2", "phase3", "phase4",
                "late_intervention_log_only", "event_jsonl",
            ):
                self.assertEqual(
                    result["capabilities"][capability]["state"],
                    "implemented_not_asserted",
                    f"{connector}/{capability}",
                )
            self.assertNotEqual(
                result["capabilities"]["phase4"]["state"], "verified"
            )

    def test_patched_lighttpd_keeps_entity_body_lifecycle_selectable(self) -> None:
        result = profiles.effective_manifest(
            self.capability_manifest("lighttpd"), profiles.PROFILE_BY_CONNECTOR["lighttpd"]
        )
        for capability in (
            "deny", "response_body_buffered", "response_body_incremental_ingest",
            "phase4", "phase4_rule_evaluation", "phase4_end_of_stream_evaluation",
            "late_intervention_log_only", "first_byte_before_response_end",
            "late_intervention_abort",
        ):
            with self.subTest(capability=capability):
                self.assertEqual(result["capabilities"][capability]["state"], "implemented_not_asserted")

    def test_h2_profile_availability_cannot_promote_or_leak_to_other_profiles(self) -> None:
        for connector in ("haproxy", "envoy", "traefik", "lighttpd"):
            result = profiles.effective_manifest(
                self.capability_manifest(connector), profiles.PROFILE_BY_CONNECTOR[connector]
            )["capabilities"]
            for capability in ("late_intervention_abort", "http2_downstream",
                               "http2_tls_alpn", "http2_multiplexing", "http2_stream_reset"):
                expected = (
                    "implemented_not_asserted"
                    if connector in {"haproxy", "envoy"}
                    or (connector == "lighttpd" and capability == "late_intervention_abort")
                    else "not_implemented"
                )
                self.assertEqual(result[capability]["state"], expected, (connector, capability))
            for capability in ("http3_downstream", "http2_cleartext_h2c"):
                self.assertEqual(result[capability]["state"], "not_implemented")

    def test_patched_lighttpd_strict_catalog_case_is_selectable_without_promotion(self) -> None:
        catalog = json.loads(
            (test_root() / "tests/cases/no-crs-baseline/catalog.json").read_text(encoding="utf-8")
        )
        strict_case = next(
            case for case in catalog["cases"]
            if case["case_id"] == "phase4_deny_after_commit_abort_strict"
        )
        capabilities = profiles.effective_manifest(
            self.capability_manifest("lighttpd"), "patched-native"
        )["capabilities"]
        for capability in strict_case["required_capabilities"]:
            with self.subTest(capability=capability):
                self.assertEqual(capabilities[capability]["state"], "implemented_not_asserted")
        self.assertEqual(capabilities["http2_stream_reset"]["state"], "not_implemented")

    def test_wrong_connector_profile_is_rejected_and_write_is_atomic(self) -> None:
        payload = self.capability_manifest("envoy")
        with self.assertRaisesRegex(ValueError, "invalid full-lifecycle profile"):
            profiles.effective_manifest(payload, "native-htx-filter")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "nested" / "effective.json"
            profiles.write_json_atomically(
                root,
                output,
                profiles.effective_manifest(payload, "ext_proc"),
            )
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["full_lifecycle_profile"], "ext_proc")



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
