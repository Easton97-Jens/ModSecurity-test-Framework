"""Tests for the source-backed logical connector example matrix."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path, load_source

import unittest


ROOT = connector_root()
CHECKER_PATH = source_path('ci/checks/documentation/check-logical-connector-example-matrix.py', root=ROOT)
CHECKER = load_source(CHECKER_PATH)


class LogicalConnectorExampleMatrixTests(unittest.TestCase):
    def test_repository_has_all_profiles_and_variants(self) -> None:
        self.assertEqual(CHECKER.logical_connector_example_errors(ROOT), [])




# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
