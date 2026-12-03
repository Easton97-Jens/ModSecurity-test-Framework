"""Framework-owned Phase-4 gates and their Parent Make delegation."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root

import re
import unittest


ROOT = connector_root()
MAKEFILE = test_root() / "connector_suite/connector.mk"


class FullLifecycleGateWiringTest(unittest.TestCase):
    def target_body(self, name: str) -> str:
        makefile = MAKEFILE.read_text(encoding="utf-8")
        match = re.search(
            rf"^{re.escape(name)}:.*?(?=^\S|\Z)",
            makefile,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, f"missing Makefile target: {name}")
        return match.group(0)

    def test_strict_phase4_targets_invoke_parent_identity_checks(self) -> None:
        parent_makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn('-f "$(TEST_ROOT)/connector_suite/connector.mk"', parent_makefile)
        makefile = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("define RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK", makefile)
        macro = makefile.split(
            "define RUN_STRICT_FULL_LIFECYCLE_EVIDENCE_CHECK\n", 1
        )[1].split("\nendef", 1)[0]
        self.assertIn(
            "$(call RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK,profile)", macro
        )
        expected = {
            "check-first-byte-before-response-end": "first-byte",
            "check-no-full-response-buffering": "no-full-buffer",
            "check-full-lifecycle-promotion": "promotion",
        }
        for target, parent_check in expected.items():
            with self.subTest(target=target):
                body = self.target_body(target)
                self.assertIn(
                    f"$(call RUN_PARENT_FULL_LIFECYCLE_EVIDENCE_CHECK,{parent_check})",
                    body,
                )



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
