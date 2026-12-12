"""Unit coverage of source identity and honest upstream-suite aggregation.

No NGINX process or Framework HTTP case is started by these tests.
"""

from __future__ import annotations

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework import upstream_nginx as cli_module
from modsecurity_test_framework.upstream_nginx import (
    exit_code,
    prepare_output_root,
    summarize_results,
    validate_connector,
)


def inventory_entry(identifier: str, *, kind: str = "http", status: str = "ready", required: bool = True) -> dict:
    return {
        "id": identifier,
        "name": identifier.split(":")[-1],
        "kind": kind,
        "status": status,
        "required": required,
        "reason_code": "unit_fixture",
        "reason": "A harmless unit-test entry.",
        "source": "tests/cases/unit-fixture.yaml" if kind == "http" else None,
        "sources": [],
        "capabilities": [],
        "expectation_kinds": ["http_status"],
        "requires_crs": False,
    }


def inventory(*entries: dict) -> dict:
    return {
        "schema_version": 1,
        "profile": "nginx-upstream",
        "cases": list(entries),
        "corpus": {"canonical_cases": len(entries), "yaml_sources": sum(entry["source"] is not None for entry in entries)},
        "selected_count": sum(entry["status"] == "ready" for entry in entries),
        "status_counts": {status: sum(entry["status"] == status for entry in entries)
                          for status in ("ready", "not_applicable", "not_executable")},
    }


def observed_result(identifier: str, status: str = "pass") -> dict:
    return {
        "id": identifier,
        "status": status,
        "errors": [] if status == "pass" else ["unit-test failure"],
        "observations": {"http_status": 200},
        "artifact_directory": "unit-case",
    }


class SuiteAggregationTests(unittest.TestCase):
    def test_all_required_ready_cases_must_have_a_passing_result(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(inventory_entry(identifier))
        summary = summarize_results(case_inventory, [observed_result(identifier)], "all")
        self.assertEqual(exit_code(summary), 0)
        incomplete = summarize_results(case_inventory, [], "all")
        self.assertNotEqual(exit_code(incomplete), 0)

    def test_missing_executor_blocks_complete_suite_even_if_http_passes(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(
            inventory_entry(identifier),
            inventory_entry("no-crs-baseline:native", kind="native_operation", status="not_executable"),
        )
        summary = summarize_results(case_inventory, [observed_result(identifier)], "all")
        self.assertNotEqual(exit_code(summary), 0)

    def test_explicit_http_scope_can_report_its_own_success(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(
            inventory_entry(identifier),
            inventory_entry("no-crs-baseline:native", kind="native_operation", status="not_executable"),
        )
        summary = summarize_results(case_inventory, [observed_result(identifier)], "http")
        self.assertEqual(exit_code(summary), 0)

    def test_a_failed_or_blocked_required_case_is_never_success(self) -> None:
        identifier = "framework-yaml:one"
        for status in ("fail", "blocked", "not_executable", "skipped"):
            with self.subTest(status=status):
                summary = summarize_results(
                    inventory(inventory_entry(identifier)), [observed_result(identifier, status)], "all"
                )
                self.assertNotEqual(exit_code(summary), 0)

    def test_an_empty_suite_is_not_a_successful_runtime_run(self) -> None:
        summary = summarize_results(inventory(), [], "all")
        self.assertNotEqual(exit_code(summary), 0)

    def test_explicitly_inapplicable_other_connector_does_not_block_upstream(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(
            inventory_entry(identifier),
            inventory_entry("framework-yaml:other-connector", status="not_applicable", required=False),
        )
        summary = summarize_results(case_inventory, [observed_result(identifier)], "all")
        self.assertEqual(exit_code(summary), 0)

    def test_unknown_explicit_case_is_not_an_empty_success(self) -> None:
        identifier = "framework-yaml:one"
        try:
            summary = summarize_results(
                inventory(inventory_entry(identifier)), [], "all", ["framework-yaml:missing"]
            )
        except ValueError:
            return
        self.assertNotEqual(exit_code(summary), 0)

    def test_duplicate_or_foreign_results_cannot_make_suite_green(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(inventory_entry(identifier))
        for results in (
            [observed_result(identifier), observed_result(identifier)],
            [observed_result(identifier), observed_result("framework-yaml:foreign")],
        ):
            with self.subTest(results=results):
                try:
                    summary = summarize_results(case_inventory, results, "all")
                except ValueError:
                    continue
                self.assertNotEqual(exit_code(summary), 0)

    def test_aggregation_does_not_mutate_case_inventory_or_observations(self) -> None:
        identifier = "framework-yaml:one"
        case_inventory = inventory(inventory_entry(identifier))
        results = [observed_result(identifier)]
        originals = deepcopy((case_inventory, results))
        summarize_results(case_inventory, results, "all")
        self.assertEqual((case_inventory, results), originals)


class CheckoutAndOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="nginx-upstream-cli-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.connector = self.root / "connector"
        (self.connector / "src").mkdir(parents=True)
        (self.connector / "tests").mkdir()
        for name in (
            "ngx_http_modsecurity_module.c",
            "ngx_http_modsecurity_access.c",
            "ngx_http_modsecurity_header_filter.c",
            "ngx_http_modsecurity_body_filter.c",
            "ngx_http_modsecurity_log.c",
            "ngx_http_modsecurity_common.h",
        ):
            (self.connector / "src" / name).write_text("/* Unit-test source fixture. */\n", encoding="utf-8")
        (self.connector / "config").write_text("# Unit-test build fixture.\n", encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Framework Unit Tests", "-c", "user.email=unit@example.invalid", "commit", "-q", "-m", "Unit fixture")
        self.revision = self.git("rev-parse", "HEAD").strip()

    def git(self, *arguments: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.connector), *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        ).stdout

    def test_standalone_checkout_accepts_its_exact_commit(self) -> None:
        result = validate_connector(self.connector, self.revision)
        self.assertIsInstance(result, dict)

    def test_different_commit_is_rejected(self) -> None:
        wrong_revision = "0" * 40 if self.revision != "0" * 40 else "1" * 40
        with self.assertRaises((ValueError, RuntimeError)):
            validate_connector(self.connector, wrong_revision)

    def test_modified_tracked_sources_cannot_claim_clean_commit_identity(self) -> None:
        (self.connector / "config").write_text("# Modified unit fixture.\n", encoding="utf-8")
        with self.assertRaises((ValueError, RuntimeError)):
            validate_connector(self.connector, self.revision)

    def test_new_output_is_created_outside_sources_and_never_reused(self) -> None:
        parent = self.root / "results"
        parent.mkdir(mode=0o700)
        first = prepare_output_root(parent, (self.connector,))
        second = prepare_output_root(parent, (self.connector,))
        self.assertNotEqual(first, second)
        for path in (first, second):
            self.assertTrue(path.is_dir())
            self.assertTrue(path.is_relative_to(parent))
            self.assertNotEqual(path, parent)

    def test_output_inside_connector_is_rejected(self) -> None:
        parent = self.connector / "results"
        parent.mkdir(mode=0o700)
        with self.assertRaises((ValueError, RuntimeError)):
            prepare_output_root(parent, (self.connector,))

    def test_symlink_output_is_rejected(self) -> None:
        target = self.root / "results"
        target.mkdir(mode=0o700)
        alias = self.root / "results-link"
        alias.symlink_to(target, target_is_directory=True)
        with self.assertRaises((ValueError, RuntimeError)):
            prepare_output_root(alias, (self.connector,))

    def test_publicly_writable_output_parent_is_rejected(self) -> None:
        parent = self.root / "results"
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
        with self.assertRaises((ValueError, RuntimeError)):
            prepare_output_root(parent, (self.connector,))

    def http_cli_fixture(self):
        framework = self.root / "framework"
        case_source = framework / "tests/cases/unit-fixture.yaml"
        case_source.parent.mkdir(parents=True)
        case_source.write_text(
            "name: ordinary_unit_fixture\nrules: |\n  SecRuleEngine On\n"
            "request:\n  method: GET\n  path: /\nexpect:\n  status: 200\n",
            encoding="utf-8",
        )
        output_parent = self.root / "reports"
        output_parent.mkdir(mode=0o700)
        identifier = "yaml:tests:cases:unit-fixture"
        case_inventory = inventory(inventory_entry(identifier))
        arguments = [
            "run", "--connector-root", str(self.connector),
            "--connector-revision", self.revision,
            "--nginx-binary", str(self.root / "missing-nginx"),
            "--output-root", str(output_parent), "--suite", "http",
        ]
        return framework, case_source, identifier, case_inventory, arguments

    def test_missing_binary_still_writes_an_incomplete_run_report(self) -> None:
        framework, _, identifier, case_inventory, arguments = self.http_cli_fixture()
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli_module, "FRAMEWORK_ROOT", framework), \
                patch.object(cli_module, "build_inventory", return_value=case_inventory), \
                patch.object(cli_module, "_yaml_version", return_value="6.0.3"), \
                redirect_stdout(output), redirect_stderr(errors):
            code = cli_module.main(arguments)
        self.assertNotEqual(code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["status"], "blocked")
        self.assertFalse(summary["execution_complete"])
        report_directory = Path(summary["report_directory"])
        self.assertTrue((report_directory / "inventory.json").is_file())
        self.assertTrue((report_directory / "summary.md").is_file())
        self.assertEqual(json.loads((report_directory / "summary.json").read_text()), summary)
        self.assertEqual(summary["results"][0]["id"], identifier)
        self.assertIn("nginx_binary_missing_or_not_executable", summary["results"][0]["errors"])

    def test_missing_pyyaml_blocks_http_before_loading_case_or_starting_host(self) -> None:
        framework, _, identifier, case_inventory, arguments = self.http_cli_fixture()
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli_module, "FRAMEWORK_ROOT", framework), \
                patch.object(cli_module, "build_inventory", return_value=case_inventory), \
                patch.object(cli_module, "_yaml_version", return_value=None), \
                patch.object(cli_module.runner_core, "load_case") as load_case, \
                patch.object(cli_module, "NginxRuntime") as runtime, \
                redirect_stdout(output), redirect_stderr(errors):
            code = cli_module.main(arguments)
        self.assertNotEqual(code, 0)
        load_case.assert_not_called()
        runtime.return_value.run_case.assert_not_called()
        runtime.return_value.run_configuration.assert_not_called()
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["status"], "blocked")
        self.assertFalse(summary["execution_complete"])
        self.assertIsNone(summary["provenance"]["yaml_parser_version"])
        self.assertEqual(summary["results"][0]["id"], identifier)
        self.assertIn("pyyaml_required_for_http_execution", summary["results"][0]["errors"])
        report_directory = Path(summary["report_directory"])
        self.assertEqual(json.loads((report_directory / "summary.json").read_text()), summary)

    def test_available_pyyaml_executes_parsed_case_and_records_parser_version(self) -> None:
        framework, case_source, identifier, case_inventory, arguments = self.http_cli_fixture()
        parsed_case = {
            "name": "ordinary_unit_fixture", "rules": "SecRuleEngine On\n",
            "request": {"method": "GET", "path": "/"}, "expect": {"status": 200},
        }
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli_module, "FRAMEWORK_ROOT", framework), \
                patch.object(cli_module, "build_inventory", return_value=case_inventory), \
                patch.object(cli_module, "_yaml_version", return_value="6.0.3"), \
                patch.object(cli_module.runner_core, "load_case", return_value=parsed_case) as load_case, \
                patch.object(cli_module, "NginxRuntime") as runtime, \
                redirect_stdout(output), redirect_stderr(errors):
            runtime.return_value.run_case.return_value = observed_result(identifier)
            code = cli_module.main(arguments)
        self.assertEqual(code, 0)
        load_case.assert_called_once_with(case_source)
        runtime.return_value.run_case.assert_called_once_with(parsed_case, identifier)
        runtime.return_value.run_configuration.assert_not_called()
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["status"], "pass")
        self.assertTrue(summary["execution_complete"])
        self.assertTrue(summary["scoped_success"])
        self.assertFalse(summary["full_profile_complete"])
        self.assertEqual(summary["provenance"]["yaml_parser_version"], "6.0.3")
        self.assertEqual(summary["results"][0]["id"], identifier)


if __name__ == "__main__":
    unittest.main()
