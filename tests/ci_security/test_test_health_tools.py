"""Contracts for the on-demand triage, the coverage stamp and the storage root."""

from __future__ import annotations

import importlib.util
import json
import os
from collections import Counter
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from modsecurity_test_framework import storage  # noqa: E402


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {relative}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TRIAGE_SCRIPT = ROOT / "ci/tools/run-on-demand-triage.py"
TRIAGE = load("on_demand_triage", "ci/tools/run-on-demand-triage.py")
STAMP = load("coverage_summary_stamp", "ci/reporting/coverage_summary_stamp.py")
UNUSED = load("check_unused_imports", "ci/checks/analysis/check-unused-imports.py")

STORE_MISSING = "configured external evidence storage is required"
OUTSIDE_ROOTS = "evidence path outside approved storage/evidence roots"
GIT_IDENTITY = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

STUB_PYTHON = """#!/bin/sh
printf 'TEST_STORAGE_ROOT=%s\\nTMPDIR=%s\\n' "$TEST_STORAGE_ROOT" "$TMPDIR"
case "$STUB_MODE" in
  valid) printf '{"records": []}' > "$ON_DEMAND_TRIAGE_RESULT" ;;
  malformed) printf '{' > "$ON_DEMAND_TRIAGE_RESULT" ;;
esac
"""

FAKE_RUFF = """#!/bin/sh
cat "$FAKE_RUFF_OUTPUT"
"""

GATED_MODULE = """import unittest


class Sample(unittest.TestCase):
    def test_pass(self):
        pass

    def test_skip(self):
        self.skipTest("BLOCKED: tool missing")

    def test_stale_name(self):
        return undefined_helper()  # noqa: F821

    def test_stale_source(self):
        "source".index("needle")

    def test_failure(self):
        self.assertEqual(1, 2)


if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        return unittest.TestSuite()
"""


def git(root: Path, *arguments: str) -> str:
    environment = {**os.environ, **GIT_IDENTITY}
    command = ["git", "-C", str(root), *arguments]
    completed = subprocess.run(
        command, check=True, capture_output=True, text=True, env=environment
    )
    return completed.stdout.strip()


class OnDemandTriageTest(unittest.TestCase):
    def test_module_names_follow_the_documented_python_path(self) -> None:
        cases = [
            ("connector_suite/modsecurity_connector_tests/test_x.py", "test_x"),
            ("connector_suite/adapters/lighttpd/tests/test_y.py", "test_y"),
            ("tests/ci_security/test_z.py", "test_z"),
        ]
        expected = [
            "modsecurity_connector_tests.test_x",
            "connector_suite.adapters.lighttpd.tests.test_y",
            "tests.ci_security.test_z",
        ]
        names = [TRIAGE.module_name(path) for path, _ in cases]
        self.assertEqual(expected, names)

    def test_only_gated_modules_are_on_demand(self) -> None:
        self.assertTrue(TRIAGE.is_on_demand_module(GATED_MODULE))
        self.assertFalse(TRIAGE.is_on_demand_module("import unittest\n"))

    def test_classification_separates_environment_stale_and_failure(self) -> None:
        cases = [
            ("passed", "success", "", "", None),
            ("environment_missing", "skip", "", "", None),
            ("environment_missing", "error", "RuntimeError", "BLOCKED: no nginx", None),
            ("environment_missing", "error", "FileNotFoundError", "no tool", None),
            ("stale", "error", "FileNotFoundError", "gone", "connector:a.py"),
            ("stale", "error", "UnboundLocalError", "x", None),
            ("stale", "error", "ValueError", "substring not found", None),
            ("failed", "failure", "AssertionError", "1 != 2", None),
            ("environment_missing", "error", "RuntimeError", STORE_MISSING, None),
            ("environment_missing", "error", "ValueError", OUTSIDE_ROOTS, None),
        ]
        for expected, *arguments in cases:
            with self.subTest(arguments=arguments):
                self.assertEqual(expected, TRIAGE.classify(*arguments))

    def test_run_sorts_every_test_of_a_gated_module(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-root-") as temporary:
            root = Path(temporary) / "framework"
            (root / "tests").mkdir(parents=True)
            (root / "tests/__init__.py").write_text("")
            (root / "tests/test_sample.py").write_text(GATED_MODULE)
            git(root.parent, "init", "-q", str(root))
            git(root, "add", ".")
            output = Path(temporary) / "out"
            paths = {
                "TEST_ROOT": str(root),
                "PYTHONPATH": str(root),
                "TEST_STORAGE_ROOT": str(Path(temporary).resolve()),
            }
            environment = {**os.environ, **paths}
            environment.pop("CONNECTOR_ROOT", None)
            command = [sys.executable, "-P", str(TRIAGE_SCRIPT)]
            command += ["--output", str(output), "--jobs", "1", "--timeout", "120"]
            completed = subprocess.run(
                command, env=environment, capture_output=True, text=True, check=False
            )
            details = completed.stdout + completed.stderr
            self.assertEqual(1, completed.returncode, details)
            summary = json.loads((output / "summary.json").read_text())
            expected = {"passed": 1, "environment_missing": 1, "stale": 2, "failed": 1}
            self.assertEqual(expected, summary["totals"]["test_categories"])
            self.assertEqual("failed", summary["modules"][0]["category"])
            self.assertIn("## stale (2)", (output / "summary.md").read_text())

    def test_output_inside_a_checkout_is_rejected(self) -> None:
        with mock.patch.dict(os.environ, {"TEST_ROOT": str(ROOT)}):
            with self.assertRaises(SystemExit):
                TRIAGE.checked_output(str(ROOT / "triage-output"))

    def test_output_must_lie_inside_the_shared_storage_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-storage-") as temporary:
            selected = Path(temporary).resolve() / "root"
            selected.mkdir()
            with mock.patch.dict(os.environ, {"TEST_STORAGE_ROOT": str(selected)}):
                inside = selected / "triage"
                self.assertEqual(selected, TRIAGE.shared_storage_root(inside))
                with self.assertRaises(SystemExit):
                    TRIAGE.shared_storage_root(selected.parent / "elsewhere")

    def test_child_records_must_be_a_valid_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-records-") as temporary:
            result = Path(temporary) / "result.json"
            self.assertIsNone(TRIAGE.read_child_records(result))
            invalid = [
                "{",
                "[]",
                '{"records": {}}',
                '{"records": [{"category": "odd"}]}',
            ]
            for text in invalid:
                with self.subTest(text=text):
                    result.write_text(text)
                    self.assertIsNone(TRIAGE.read_child_records(result))
            result.write_text('{"records": [{"category": "passed"}]}')
            records = TRIAGE.read_child_records(result)
            self.assertEqual([{"category": "passed"}], records)

    def run_stub(self, mode: str, stale_result: bool = False) -> tuple[dict, str, Path]:
        temporary = tempfile.TemporaryDirectory(prefix="triage-stub-")
        self.addCleanup(temporary.cleanup)
        storage_root = Path(temporary.name).resolve()
        output = storage_root / "out"
        stub = Path(temporary.name) / "python"
        stub.write_text(STUB_PYTHON)
        stub.chmod(0o700)
        module = "tests/test_sample.py"
        if stale_result:
            leaf = TRIAGE.safe_leaf(TRIAGE.module_name(module))
            work = output / "modules" / leaf
            work.mkdir(parents=True)
            (work / "result.json").write_text('{"records": [{"category": "passed"}]}')
        with mock.patch.dict(os.environ, {"STUB_MODE": mode}):
            result = TRIAGE.run_module(0, module, output, 60, str(stub), storage_root)
        return result, (output / result["log"]).read_text(), storage_root

    def test_children_share_the_storage_root_and_keep_tmpdir_inside(self) -> None:
        # A per-child root would lengthen Unix socket paths that tests bind
        # below it; only TMPDIR is private to each child.
        result, log, storage_root = self.run_stub("valid")
        self.assertEqual("completed", result["status"])
        values = dict(line.split("=", 1) for line in log.splitlines())
        self.assertEqual(storage_root, Path(values["TEST_STORAGE_ROOT"]))
        self.assertIn(storage_root, Path(values["TMPDIR"]).parents)

    def test_malformed_or_stale_child_result_counts_as_a_crash(self) -> None:
        for mode, stale in (("malformed", False), ("none", True)):
            with self.subTest(mode=mode):
                result, _, _ = self.run_stub(mode, stale_result=stale)
                self.assertEqual("crashed", result["status"])
                self.assertEqual("failed", result["category"])


class UnusedImportRatchetTest(unittest.TestCase):
    def run_check(self, findings: list, baseline: dict | None, *extra: str):
        temporary = tempfile.TemporaryDirectory(prefix="unused-imports-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        ruff = root / "ruff"
        ruff.write_text(FAKE_RUFF)
        ruff.chmod(0o700)
        output = root / "ruff.json"
        for finding in findings:
            finding["filename"] = str(root / finding["filename"])
        output.write_text(json.dumps(findings))
        baseline_path = root / "baseline.json"
        if baseline is not None:
            baseline_path.write_text(json.dumps(baseline))
        environment = {"FAKE_RUFF_OUTPUT": str(output), "RUFF": str(ruff)}
        with (
            mock.patch.dict(os.environ, environment),
            mock.patch.object(UNUSED, "ROOT", root),
            mock.patch.object(UNUSED, "BASELINE", baseline_path),
        ):
            code = UNUSED.main(list(extra))
        return code, baseline_path

    @staticmethod
    def finding(path: str, name: str) -> dict:
        message = f"`{name}` imported but unused"
        return {"code": "F401", "filename": path, "message": message}

    @staticmethod
    def baseline(files: dict) -> dict:
        return {"schema_version": 1, "rule": "F401", "files": files}

    def test_recorded_findings_pass_and_new_ones_fail(self) -> None:
        recorded = self.baseline({"a.py": {"os": 1}})
        known = [self.finding("a.py", "os")]
        self.assertEqual(0, self.run_check(known, recorded)[0])
        other_name = [self.finding("a.py", "os"), self.finding("a.py", "sys")]
        self.assertEqual(1, self.run_check(other_name, recorded)[0])
        repeated = [self.finding("a.py", "os"), self.finding("a.py", "os")]
        self.assertEqual(1, self.run_check(repeated, recorded)[0])

    def test_fixed_findings_leave_the_baseline_and_update_only_shrinks(self) -> None:
        recorded = self.baseline({"a.py": {"os": 1}, "b.py": {"re": 1}})
        self.assertEqual(1, self.run_check([self.finding("a.py", "os")], recorded)[0])
        findings = [self.finding("a.py", "os"), self.finding("c.py", "json")]
        code, path = self.run_check(findings, recorded, "--update")
        self.assertEqual(1, code)
        self.assertEqual({"a.py": {"os": 1}}, json.loads(path.read_text())["files"])

    def test_untrusted_ruff_output_or_baseline_fails_closed(self) -> None:
        empty = self.baseline({})
        foreign = [{"code": "E501", "filename": "a.py", "message": "x"}]
        self.assertEqual(2, self.run_check(foreign, empty)[0])
        outside = [self.finding("../outside.py", "os")]
        self.assertEqual(2, self.run_check(outside, empty)[0])
        self.assertEqual(2, self.run_check([], None)[0])
        zero = self.baseline({"a.py": {"os": 0}})
        self.assertEqual(2, self.run_check([], zero)[0])

    def test_ruff_must_be_named_by_an_absolute_path(self) -> None:
        for value in ("", "ruff"):
            with self.subTest(value=value):
                with mock.patch.dict(os.environ, {"RUFF": value}):
                    self.assertEqual(2, UNUSED.main([]))

    def test_undecodable_baseline_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="unused-baseline-") as temporary:
            path = Path(temporary) / "baseline.json"
            path.write_bytes(b"\xff\xfe")
            with self.assertRaises(UNUSED.CheckError):
                UNUSED.load_baseline(path)

    def test_repository_baseline_is_well_formed(self) -> None:
        # The ratchet's end state is an empty baseline once every recorded
        # unused import is fixed; well-formedness means the file parses,
        # matches the schema, and carries only positive counts (enforced by
        # load_baseline), not that entries remain.
        recorded = UNUSED.load_baseline(UNUSED.BASELINE)
        self.assertEqual(Counter, type(recorded))
        for count in recorded.values():
            self.assertGreater(count, 0)


class CoverageSummaryStampTest(unittest.TestCase):
    def make_repository(self, temporary: str) -> Path:
        root = Path(temporary) / "repo"
        (root / "tests/cases").mkdir(parents=True)
        (root / "tests/cases/a.yaml").write_text("id: a\n")
        english = "Generated file - do not edit manually.\n\n# Summary\n"
        german = "Generierte Datei – nicht manuell bearbeiten.\n\n# Übersicht\n"
        (root / STAMP.SUMMARIES[0]).write_text(english)
        (root / STAMP.SUMMARIES[1]).write_text(german)
        git(root.parent, "init", "-q", str(root))
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "initial")
        return root

    def test_generated_summary_is_current_until_cases_change(self) -> None:
        with tempfile.TemporaryDirectory(prefix="coverage-stamp-") as temporary:
            root = self.make_repository(temporary)
            STAMP.stamp_generated(root)
            self.assertEqual([], STAMP.check(root))
            english = (root / STAMP.SUMMARIES[0]).read_text()
            self.assertIn("status=current", english)
            self.assertIn("**current**", english)
            german = (root / STAMP.SUMMARIES[1]).read_text()
            self.assertIn("status=stale", german)
            STAMP.stamp_generated(root)
            self.assertEqual(english, (root / STAMP.SUMMARIES[0]).read_text())

            (root / "tests/cases/b.yaml").write_text("id: b\n")
            git(root, "add", ".")
            git(root, "commit", "-q", "-m", "new case")
            errors = STAMP.check(root)
            self.assertEqual(1, len(errors))
            self.assertIn("status=current but tests/cases/ changed", errors[0])

            STAMP.mark_stale(root)
            self.assertEqual([], STAMP.check(root))
            self.assertIn("**stale**", (root / STAMP.SUMMARIES[0]).read_text())
            self.assertIn("**veraltet**", (root / STAMP.SUMMARIES[1]).read_text())

    def test_missing_or_hidden_stale_marker_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="coverage-stamp-") as temporary:
            root = self.make_repository(temporary)
            self.assertEqual(2, len(STAMP.check(root)))
            STAMP.mark_stale(root)
            path = root / STAMP.SUMMARIES[0]
            path.write_text(path.read_text().replace("**stale**", "stale"))
            self.assertIn("without the visible **stale**", STAMP.check(root)[0])

    def test_repository_summaries_carry_a_valid_stamp(self) -> None:
        self.assertEqual([], STAMP.check(ROOT))


class StorageRootTest(unittest.TestCase):
    def test_explicit_root_wins_over_runner_temp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            explicit = Path(temporary) / "explicit"
            runner = Path(temporary) / "runner"
            values = {"TEST_STORAGE_ROOT": str(explicit), "RUNNER_TEMP": str(runner)}
            with mock.patch.dict(os.environ, values):
                self.assertEqual(explicit / "tmp", storage.storage_root("tmp"))
                self.assertTrue((explicit / "tmp").is_dir())

    def test_runner_temp_is_the_default_and_home_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            values = {"RUNNER_TEMP": temporary, "HOME": "/root"}
            with mock.patch.dict(os.environ, values, clear=True):
                selected = storage.storage_root(create=False)
            self.assertEqual(Path(temporary), selected)

    def test_private_fallback_lives_below_tmpdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            values = {"TMPDIR": temporary, "HOME": "/root"}
            with mock.patch.dict(os.environ, values, clear=True):
                with mock.patch.object(storage.tempfile, "tempdir", None):
                    root = storage.storage_root()
            leaf = f"ModSecurity-conector-tests-{os.geteuid()}"
            self.assertEqual(Path(temporary) / leaf, root)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)

    def test_unsafe_roots_and_components_are_rejected(self) -> None:
        for value in ("relative/path", "/tmp", "/", "/root", "/var/tmp/../etc"):
            values = {"TEST_STORAGE_ROOT": value}
            with self.subTest(value=value), mock.patch.dict(os.environ, values):
                with self.assertRaises(storage.StorageError):
                    storage.storage_root(create=False)
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            values = {"TEST_STORAGE_ROOT": temporary}
            with mock.patch.dict(os.environ, values):
                for parts in (("..", "escape"), ("/etc",)):
                    with self.subTest(parts=parts):
                        with self.assertRaises(storage.StorageError):
                            storage.storage_root(*parts, create=False)

    def test_directory_every_user_can_write_is_rejected_as_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            shared = Path(temporary) / "shared"
            shared.mkdir()
            shared.chmod(0o1777)
            values = {"TEST_STORAGE_ROOT": str(shared)}
            with mock.patch.dict(os.environ, values):
                with self.assertRaises(storage.StorageError):
                    storage.storage_root(create=False)
            shared.chmod(0o700)
            with mock.patch.dict(os.environ, values):
                self.assertEqual(shared, storage.storage_root(create=False))

    def test_writable_private_fallback_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            leaf = Path(temporary) / f"ModSecurity-conector-tests-{os.geteuid()}"
            leaf.mkdir()
            leaf.chmod(0o777)
            values = {"TMPDIR": temporary}
            with mock.patch.dict(os.environ, values, clear=True):
                with mock.patch.object(storage.tempfile, "tempdir", None):
                    with self.assertRaises(storage.StorageError):
                        storage.storage_root()


if __name__ == "__main__":
    unittest.main()
