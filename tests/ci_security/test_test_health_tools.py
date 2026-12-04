"""Contracts for the on-demand triage, the coverage stamp and the storage root."""
from __future__ import annotations

import importlib.util
import json
import os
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


TRIAGE = load("on_demand_triage", "ci/tools/run-on-demand-triage.py")
STAMP = load("coverage_summary_stamp", "ci/reporting/coverage_summary_stamp.py")

GATED_MODULE = '''import unittest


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
'''


def git(root: Path, *arguments: str) -> str:
    environment = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    return subprocess.run(["git", "-C", str(root), *arguments], check=True, capture_output=True,
                          text=True, env=environment).stdout.strip()


class OnDemandTriageTest(unittest.TestCase):
    def test_module_names_follow_the_documented_python_path(self) -> None:
        self.assertEqual(
            "modsecurity_connector_tests.test_x",
            TRIAGE.module_name("connector_suite/modsecurity_connector_tests/test_x.py"))
        self.assertEqual(
            "connector_suite.adapters.lighttpd.tests.test_y",
            TRIAGE.module_name("connector_suite/adapters/lighttpd/tests/test_y.py"))
        self.assertEqual("tests.ci_security.test_z", TRIAGE.module_name("tests/ci_security/test_z.py"))

    def test_only_gated_modules_are_on_demand(self) -> None:
        self.assertTrue(TRIAGE.is_on_demand_module(GATED_MODULE))
        self.assertFalse(TRIAGE.is_on_demand_module("import unittest\n"))

    def test_classification_separates_environment_stale_and_failure(self) -> None:
        classify = TRIAGE.classify
        self.assertEqual("passed", classify("success", "", "", None))
        self.assertEqual("environment_missing", classify("skip", "", "", None))
        self.assertEqual("environment_missing", classify("error", "RuntimeError", "BLOCKED: no nginx", None))
        self.assertEqual("environment_missing", classify("error", "FileNotFoundError", "no tool", None))
        self.assertEqual("stale", classify("error", "FileNotFoundError", "gone", "connector:a.py"))
        self.assertEqual("stale", classify("error", "UnboundLocalError", "x", None))
        self.assertEqual("stale", classify("error", "ValueError", "substring not found", None))
        self.assertEqual("failed", classify("failure", "AssertionError", "1 != 2", None))
        self.assertEqual("environment_missing", classify(
            "error", "RuntimeError", "configured external evidence storage is required", None))
        self.assertEqual("environment_missing", classify(
            "error", "ValueError", "evidence path outside approved storage/evidence roots", None))

    def test_run_sorts_every_test_of_a_gated_module(self) -> None:
        with tempfile.TemporaryDirectory(prefix="triage-root-") as temporary:
            root = Path(temporary) / "framework"
            (root / "tests").mkdir(parents=True)
            (root / "tests/__init__.py").write_text("")
            (root / "tests/test_sample.py").write_text(GATED_MODULE)
            git(root.parent, "init", "-q", str(root))
            git(root, "add", ".")
            output = Path(temporary) / "out"
            environment = {**os.environ, "TEST_ROOT": str(root), "PYTHONPATH": str(root)}
            environment.pop("CONNECTOR_ROOT", None)
            completed = subprocess.run(
                [sys.executable, "-P", str(ROOT / "ci/tools/run-on-demand-triage.py"),
                 "--output", str(output), "--jobs", "1", "--timeout", "120"],
                env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual({"passed": 1, "environment_missing": 1, "stale": 2, "failed": 1},
                             summary["totals"]["test_categories"])
            self.assertEqual("failed", summary["modules"][0]["category"])
            self.assertIn("## stale (2)", (output / "summary.md").read_text())

    def test_output_inside_a_checkout_is_rejected(self) -> None:
        with mock.patch.dict(os.environ, {"TEST_ROOT": str(ROOT)}):
            with self.assertRaises(SystemExit):
                TRIAGE.checked_output(str(ROOT / "triage-output"))


class CoverageSummaryStampTest(unittest.TestCase):
    def make_repository(self, temporary: str) -> Path:
        root = Path(temporary) / "repo"
        (root / "tests/cases").mkdir(parents=True)
        (root / "tests/cases/a.yaml").write_text("id: a\n")
        (root / STAMP.SUMMARIES[0]).write_text("Generated file - do not edit manually.\n\n# Summary\n")
        (root / STAMP.SUMMARIES[1]).write_text("Generierte Datei – nicht manuell bearbeiten.\n\n# Übersicht\n")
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
            self.assertIn("status=stale", (root / STAMP.SUMMARIES[1]).read_text())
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
            with mock.patch.dict(os.environ, {"TEST_STORAGE_ROOT": str(explicit),
                                              "RUNNER_TEMP": str(Path(temporary) / "runner")}):
                self.assertEqual(explicit / "tmp", storage.storage_root("tmp"))
                self.assertTrue((explicit / "tmp").is_dir())

    def test_runner_temp_is_the_default_and_home_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            environment = {"RUNNER_TEMP": temporary, "HOME": "/root"}
            with mock.patch.dict(os.environ, environment, clear=True):
                self.assertEqual(Path(temporary), storage.storage_root(create=False))

    def test_private_fallback_lives_below_tmpdir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            with mock.patch.dict(os.environ, {"TMPDIR": temporary, "HOME": "/root"}, clear=True), \
                    mock.patch.object(storage.tempfile, "tempdir", None):
                root = storage.storage_root()
            self.assertEqual(Path(temporary) / f"ModSecurity-conector-tests-{os.geteuid()}", root)
            self.assertEqual(0o700, root.stat().st_mode & 0o777)

    def test_unsafe_roots_and_components_are_rejected(self) -> None:
        for value in ("relative/path", "/tmp", "/", "/root", "/var/tmp/../etc"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"TEST_STORAGE_ROOT": value}):
                with self.assertRaises(storage.StorageError):
                    storage.storage_root(create=False)
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            with mock.patch.dict(os.environ, {"TEST_STORAGE_ROOT": temporary}):
                for parts in (("..", "escape"), ("/etc",)):
                    with self.subTest(parts=parts), self.assertRaises(storage.StorageError):
                        storage.storage_root(*parts, create=False)

    def test_writable_private_fallback_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="storage-root-") as temporary:
            leaf = Path(temporary) / f"ModSecurity-conector-tests-{os.geteuid()}"
            leaf.mkdir()
            leaf.chmod(0o777)
            with mock.patch.dict(os.environ, {"TMPDIR": temporary}, clear=True), \
                    mock.patch.object(storage.tempfile, "tempdir", None):
                with self.assertRaises(storage.StorageError):
                    storage.storage_root()


if __name__ == "__main__":
    unittest.main()
