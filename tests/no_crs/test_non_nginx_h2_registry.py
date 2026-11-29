"""Closed result counts stay independent from each host's evidence validator."""
from copy import deepcopy
from pathlib import Path
import unittest

from tests.runners import non_nginx_h2_acceptance as registry
from tests.runners import protocol_acceptance_contract as nginx


class NativeH2RegistryTests(unittest.TestCase):
    def test_registered_adapters_exist_without_default_or_nginx_collision(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual(len(registry.CASES), 67)
        self.assertEqual(len(nginx.CASES), 25)
        self.assertFalse(set(registry.CASES) & set(nginx.CASES))
        for adapter in {case["adapter"] for case in registry.CASES.values()}:
            self.assertTrue((root / adapter).is_file(), adapter)
        self.assertTrue(all(case["selection"] == "opt_in" for case in registry.CASES.values()))
        # Preserve the original four qualified profile selections and distinguish
        # the two integration modes sharing a companion executor.
        self.assertEqual(sum(case.startswith("apache_h2_") for case in registry.CASES), 15)
        self.assertEqual(registry.CASES["apache_h2_phase4_off"]["scenario"], "phase4_off")
        for prefix in ("haproxy_htx_h2", "haproxy_spop_htx_h2", "traefik_forwardauth_h2", "traefik_native_h2"):
            self.assertEqual(sum(case.startswith(prefix + "_") for case in registry.CASES), 8)
        for prefix in ("envoy_h2", "envoy_ext_authz_h2"):
            self.assertEqual(sum(case.startswith(prefix + "_") for case in registry.CASES), 10)
        for prefix in ("envoy_ext_authz_h2", "traefik_forwardauth_h2"):
            self.assertEqual(registry.CASES[prefix + "_allow"]["adapter_arguments"], ["--adapter", prefix])
        self.assertEqual(registry.CASES["envoy_h2_phase4_off"]["adapter_arguments"],
                         ["--late-action-policy", "off"])
        self.assertEqual(registry.CASES["apache_h2_phase4_off"]["adapter_arguments"], [])

    def test_missing_duplicate_foreign_zero_and_failed_results_rejected(self):
        rows = [{"case_id": case, "status": "PASS"} for case in registry.CASES]
        self.assertEqual(registry.validate_results(rows)["evaluated"], 67)
        corruptions = [[], rows[:-1], rows + [rows[0]], None, [{"status": "PASS"}]]
        for key, value in (("case_id", "foreign"), ("status", "FAIL"), ("status", "BLOCKED")):
            changed = deepcopy(rows)
            changed[0][key] = value
            corruptions.append(changed)
        for changed in corruptions:
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    registry.validate_results(changed)


if __name__ == "__main__":
    unittest.main()
