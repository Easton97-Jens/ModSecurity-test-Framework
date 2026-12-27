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


def compact_readiness_pair(status: str = "PASS") -> dict[str, str]:
    pair = {}
    for relative, headers in CONSISTENCY.CORE_READINESS_HEADERS.items():
        rows = "\n".join(f"| {name} | `native` | {status} | Selected core only |" for name in DISPLAY_NAMES)
        pair[relative] = ("| " + " | ".join(headers) + " |\n| --- | --- | --- | --- |\n" + rows
                          + "\n\n" + CONSISTENCY.CORE_SCOPE_STATEMENTS[relative] + "\n")
    return pair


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

    def core_pair(self) -> dict[str, str]:
        return {relative: core_table() for relative, _ in CONSISTENCY.CORE_COMPLETION_REPORTS}

    def test_compact_core_pair_accepts_only_observed_core_results(self) -> None:
        errors: list[str] = []
        pair = compact_readiness_pair()
        self.assertTrue(all("NOT EXECUTED" not in text for text in pair.values()))
        CONSISTENCY.check_connector_rows(errors, pair, self.core_pair())
        self.assertEqual(errors, [])

    def test_missing_scope_statement_in_either_language_is_rejected(self) -> None:
        for relative, statement in CONSISTENCY.CORE_SCOPE_STATEMENTS.items():
            with self.subTest(relative=relative):
                pair = compact_readiness_pair()
                pair[relative] = pair[relative].replace(statement, "")
                errors: list[str] = []
                CONSISTENCY.check_connector_rows(errors, pair, self.core_pair())
                self.assertIn(f"{relative}: missing extended-catalog claim boundary", errors)

    def test_scope_pass_text_cannot_mask_failed_or_blocked_selected_core(self) -> None:
        for status in ("FAIL", "BLOCKED", "NOT EXECUTED"):
            with self.subTest(status=status):
                pair = {relative: text.replace("Selected core only", "Other PASS text")
                        for relative, text in compact_readiness_pair(status).items()}
                errors: list[str] = []
                CONSISTENCY.check_connector_rows(errors, pair, self.core_pair())
                self.assertEqual(sum("selected core must be exactly PASS" in error for error in errors), 12)

    def test_extended_result_column_is_rejected_even_with_core_pass(self) -> None:
        for extended_status in ("PASS", "NOT EXECUTED"):
            with self.subTest(extended_status=extended_status):
                pair = compact_readiness_pair()
                for relative, text in pair.items():
                    rows = []
                    for line in text.splitlines():
                        if line.startswith("|"):
                            line += f" {extended_status} |"
                        rows.append(line)
                    pair[relative] = "\n".join(rows)
                errors: list[str] = []
                CONSISTENCY.check_connector_rows(errors, pair, self.core_pair())
                self.assertTrue(any("must use exactly" in error for error in errors))

    def test_each_language_requires_eight_passing_core_checks(self) -> None:
        for relative, _ in CONSISTENCY.CORE_COMPLETION_REPORTS:
            for bad_row in (" FAIL |" + " PASS |" * 7, " PASS |" * 7):
                with self.subTest(relative=relative, bad_row=bad_row):
                    core = self.core_pair()
                    core[relative] = core[relative].replace("| Apache |" + " PASS |" * 8,
                                                            "| Apache |" + bad_row)
                    errors: list[str] = []
                    CONSISTENCY.check_connector_rows(errors, compact_readiness_pair(), core)
                    self.assertTrue(any(relative in error and "eight PASS" in error for error in errors))

    def test_duplicate_connector_row_is_rejected(self) -> None:
        pair = compact_readiness_pair()
        relative = "reports/current/readiness.md"
        pair[relative] = pair[relative].replace("| Apache | `native` | PASS | Selected core only |",
            "| Apache | `native` | PASS | Selected core only |\n" * 2)
        errors: list[str] = []
        CONSISTENCY.check_connector_rows(errors, pair, self.core_pair())
        self.assertTrue(any("duplicate selected-core row" in error for error in errors))

    def write_core_pair(self, run_id: str = "shared-run", aggregate: str = "exit `0`") -> None:
        for relative, switch in CONSISTENCY.CORE_COMPLETION_REPORTS:
            self.write(relative, f"{switch}\nShared run ID: `{run_id}`\n"
                       f"full-lifecycle-all-connectors {aggregate}\n"
                       "make check-six-connector-core-completion\n" + core_table())

    def test_successful_core_pair_keeps_shared_run_and_aggregate_boundary(self) -> None:
        self.write_core_pair()
        errors: list[str] = []
        pair, run_id = CONSISTENCY.core_completion_documents(errors)
        self.assertEqual(run_id, "shared-run")
        self.assertEqual(len(pair), 2)
        self.assertEqual(errors, [])

    def test_aggregate_failure_or_missing_shared_run_is_rejected(self) -> None:
        for aggregate, remove_run in (("exit `1`", False), ("exit `0`", True)):
            with self.subTest(aggregate=aggregate, remove_run=remove_run):
                self.write_core_pair(aggregate=aggregate)
                if remove_run:
                    relative = "reports/current/core-completion.md"
                    path = self.root / relative
                    path.write_text(path.read_text().replace("Shared run ID: `shared-run`", ""))
                errors: list[str] = []
                CONSISTENCY.core_completion_documents(errors)
                self.assertTrue(errors)

    def test_mismatched_run_identifiers_and_unbound_readiness_are_rejected(self) -> None:
        self.write_core_pair()
        relative = "reports/current/core-completion.de.md"
        path = self.root / relative
        path.write_text(path.read_text().replace("shared-run", "foreign-run"))
        errors: list[str] = []
        CONSISTENCY.core_completion_documents(errors)
        self.assertTrue(any("inconsistent run identifiers" in error for error in errors))
        errors = []
        CONSISTENCY.check_readiness_core_binding(errors, compact_readiness_pair(), "shared-run")
        self.assertEqual(len(errors), 2)


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
