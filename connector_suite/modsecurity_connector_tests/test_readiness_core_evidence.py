"""Readiness reports with and without a selected-core completion report."""
from __future__ import annotations
from modsecurity_test_framework.connector_context import load_tool

import tempfile
import unittest
from pathlib import Path


CONSISTENCY = load_tool("ci/checks/documentation/check-no-crs-doc-consistency.py")
DISPLAY_NAMES = ("Apache", "NGINX", "HAProxy", "Envoy", "Traefik", "lighttpd")


def readiness_table(core_status: str) -> str:
    rows = "\n".join(
        f"| {name} | `native` | {core_status} | NOT EXECUTED | Selected core only |" for name in DISPLAY_NAMES
    )
    return "| Connector | Integration | Selected core | Extended | Scope |\n| --- | --- | --- | --- | --- |\n" + rows + "\n"


def core_table() -> str:
    rows = "\n".join(f"| {name} |" + " PASS |" * 8 for name in DISPLAY_NAMES)
    return "| Connector |" + " Check |" * 8 + "\n| --- |" + " --- |" * 8 + "\n" + rows + "\n"


class ReadinessCoreEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        (self.root / "reports/current").mkdir(parents=True)
        self._original_root = CONSISTENCY.ROOT
        CONSISTENCY.ROOT = self.root

    def tearDown(self) -> None:
        CONSISTENCY.ROOT = self._original_root
        self._directory.cleanup()

    def write(self, relative: str, text: str) -> None:
        (self.root / relative).write_text(text, encoding="utf-8")

    def test_absent_core_completion_pair_means_no_run_on_record(self) -> None:
        errors: list[str] = []
        self.assertEqual(CONSISTENCY.core_completion_documents(errors), ({}, ""))
        self.assertEqual(errors, [])

    def test_one_core_completion_file_without_its_language_pair_is_rejected(self) -> None:
        self.write("reports/current/core-completion.md", "**Language:**\n")
        errors: list[str] = []
        CONSISTENCY.core_completion_documents(errors)
        self.assertIn("missing required document: reports/current/core-completion.de.md", errors)

    def test_rows_without_core_evidence_must_be_not_executed(self) -> None:
        errors: list[str] = []
        readiness = {"reports/current/readiness.md": readiness_table("NOT EXECUTED")}
        CONSISTENCY.check_connector_rows(errors, readiness, {})
        self.assertEqual(errors, [])

    def test_pass_without_core_evidence_is_rejected_for_every_connector(self) -> None:
        errors: list[str] = []
        readiness = {"reports/current/readiness.md": readiness_table("PASS")}
        CONSISTENCY.check_connector_rows(errors, readiness, {})
        self.assertEqual(len(errors), len(CONSISTENCY.CONNECTORS))
        self.assertTrue(all("without a core completion report" in error for error in errors))

    def test_rows_with_core_evidence_keep_the_pass_contract(self) -> None:
        core = {"reports/current/core-completion.md": core_table()}
        errors: list[str] = []
        CONSISTENCY.check_connector_rows(errors, {"reports/current/readiness.md": readiness_table("PASS")}, core)
        self.assertEqual(errors, [])
        errors = []
        CONSISTENCY.check_connector_rows(
            errors, {"reports/current/readiness.md": readiness_table("NOT EXECUTED")}, core)
        self.assertEqual(len(errors), len(CONSISTENCY.CONNECTORS))


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
