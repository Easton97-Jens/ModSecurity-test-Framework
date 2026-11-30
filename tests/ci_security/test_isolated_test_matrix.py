"""Matrix CI must exercise its generators without changing source checkouts."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


FRAMEWORK = Path(__file__).resolve().parents[2]
HELPER = FRAMEWORK / "ci/tools/check-connector-test-matrix.py"
ACTION = (
    FRAMEWORK
    / ".github/actions/connector-ci/quick-framework-check/quick-check/action.yml"
)

RENDERER = """from pathlib import Path
import os
import sys

root = Path.cwd()
assert root == Path(os.environ["CONNECTOR_ROOT"])
assert Path(os.environ["FRAMEWORK_ROOT"]) == Path(os.environ["TEST_ROOT"])
mode = Path("fixture-mode").read_text().strip()
if len(sys.argv) > 1:
    print("fixture: matrix check executed", flush=True)
    raise SystemExit(23 if mode == "check-failure" else 0)
if mode == "generation-failure":
    raise SystemExit(19)
counter = Path("generation-count")
count = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(count))
print(f"fixture: generation {count}", flush=True)
run_id = os.environ.get("VERIFIED_RUN_ID", f"unbound-generation-{count}")
if mode == "missing-output":
    raise SystemExit(0)
reports = root / "reports/testing"
for category, names in {
    "coverage": ("case-matrix", "connector-gap-summary", "coverage-summary", "phase-coverage", "xfail-summary"),
    "runtime": ("apache-runtime-results", "haproxy-runtime-results", "nginx-runtime-results", "runtime-matrix"),
}.items():
    directory = reports / "generated" / category
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        content = f"{count}\\n" if mode == "unstable-output" else f"stable matrix {run_id}\\n"
        (directory / f"{name}.generated.md").write_text(content)
(reports / "test-coverage-overview.md").write_text("generated overview\\n")
if mode == "input-mutation":
    Path(os.environ["FIXTURE_ORIGINAL_FRAMEWORK"]).joinpath("TEST-COVERAGE-SUMMARY.md").write_text("changed\\n")
"""


class IsolatedTestMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.connector = self.root / "connector"
        self.framework = self.root / "framework"
        self.temporary_root = self.root / "runs"
        self.temporary_root.mkdir()
        for root in (self.connector, self.framework):
            root.mkdir()
            self.git(root, "init", "--quiet")
        self.framework.joinpath("TEST-COVERAGE-SUMMARY.md").write_text(
            "original framework summary\n"
        )
        self.commit(self.framework)
        self.connector.joinpath("Makefile").write_text(
            "generate-test-matrix:\n\t$(PYTHON) render.py\n\n"
            "check-test-matrix:\n\t$(MAKE) --no-print-directory generate-test-matrix\n"
            "\t$(PYTHON) render.py check\n"
        )
        self.connector.joinpath("render.py").write_text(RENDERER)
        self.connector.joinpath("fixture-mode").write_text("success\n")
        reports = self.connector / "reports/testing"
        reports.mkdir(parents=True)
        for name in ("ARCHIVE.md", "ARCHIVE.de.md"):
            reports.joinpath(name).write_text("Historical reports\n")
        reports.joinpath("test-coverage-overview.md").write_text("original overview\n")
        self.revision = self.commit(self.connector)

    @staticmethod
    def git(root: Path, *arguments: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(root), *arguments],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    def commit(self, root: Path) -> str:
        self.git(root, "add", "--all")
        self.git(
            root,
            "-c",
            "user.name=Matrix fixture",
            "-c",
            "user.email=matrix@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "Matrix fixture",
        )
        return self.git(root, "rev-parse", "HEAD")

    def select_mode(self, mode: str) -> None:
        self.connector.joinpath("fixture-mode").write_text(mode + "\n")
        self.revision = self.commit(self.connector)

    def run_helper(
        self,
        *,
        revision: str | None = None,
        temporary_root: Path | None = None,
        environment: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-P",
                str(HELPER),
                "--connector-root",
                str(self.connector),
                "--connector-revision",
                revision or self.revision,
                "--framework-root",
                str(self.framework),
                "--temp-root",
                str(temporary_root or self.temporary_root),
            ],
            env={
                **os.environ,
                "FIXTURE_ORIGINAL_FRAMEWORK": str(self.framework),
                **(environment or {}),
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_originals_unchanged(self) -> None:
        self.assertEqual("", self.git(self.connector, "status", "--porcelain"))
        self.assertEqual("", self.git(self.framework, "status", "--porcelain"))
        self.assertFalse((self.connector / "reports/testing/generated").exists())
        self.assertEqual(
            "original overview\n",
            self.connector.joinpath(
                "reports/testing/test-coverage-overview.md"
            ).read_text(),
        )
        self.assertEqual(
            "original framework summary\n",
            self.framework.joinpath("TEST-COVERAGE-SUMMARY.md").read_text(),
        )
        self.assertEqual([], list(self.temporary_root.iterdir()))

    def test_generates_and_checks_untracked_reports_without_changing_inputs(
        self,
    ) -> None:
        result = self.run_helper()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("fixture: generation 1", result.stdout)
        self.assertIn("fixture: generation 2", result.stdout)
        self.assertIn("fixture: matrix check executed", result.stdout)
        self.assertIn("isolated-test-matrix: PASS", result.stdout)
        self.assert_originals_unchanged()

    def test_generation_failure_is_not_reported_as_success(self) -> None:
        self.select_mode("generation-failure")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertNotIn("isolated-test-matrix: PASS", result.stdout)
        self.assertNotIn("fixture: matrix check executed", result.stdout)
        self.assert_originals_unchanged()

    def test_matrix_check_failure_is_preserved(self) -> None:
        self.select_mode("check-failure")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("fixture: matrix check executed", result.stdout)
        self.assertNotIn("isolated-test-matrix: PASS", result.stdout)
        self.assert_originals_unchanged()

    def test_untracked_report_drift_fails_even_when_make_checks_succeed(self) -> None:
        self.select_mode("unstable-output")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("generated matrix output changed", result.stderr)
        self.assert_originals_unchanged()

    def test_a_successful_no_output_generator_is_rejected(self) -> None:
        self.select_mode("missing-output")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("missing generated matrix output", result.stderr)
        self.assert_originals_unchanged()

    def test_wrong_source_revision_is_rejected_before_generation(self) -> None:
        result = self.run_helper(revision="0" * 40)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("connector revision does not match", result.stderr)
        self.assertNotIn("fixture: generation", result.stdout)
        self.assert_originals_unchanged()

    def test_dirty_product_sources_are_not_silently_omitted(self) -> None:
        self.connector.joinpath("fixture-mode").write_text("uncommitted\n")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("connector checkout has local changes", result.stderr)
        self.assertNotIn("fixture: generation", result.stdout)
        self.assertEqual(
            "uncommitted\n", self.connector.joinpath("fixture-mode").read_text()
        )
        self.assertEqual([], list(self.temporary_root.iterdir()))

    def test_input_checkout_mutation_is_reported(self) -> None:
        self.select_mode("input-mutation")
        result = self.run_helper()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("input checkout changed", result.stderr)
        self.assertEqual([], list(self.temporary_root.iterdir()))

    def test_temporary_output_inside_a_source_checkout_is_rejected(self) -> None:
        result = self.run_helper(temporary_root=self.framework)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("temp root must be outside", result.stderr)
        self.assertNotIn("fixture: generation", result.stdout)
        self.assert_originals_unchanged()

    def test_inherited_make_overrides_cannot_skip_generation(self) -> None:
        result = self.run_helper(
            environment={
                "MAKEFLAGS": "--just-print",
                "GNUMAKEFLAGS": "--touch",
                "MAKEFILES": str(self.root / "does-not-exist.mk"),
                "MAKEOVERRIDES": "PYTHON=/bin/true",
            }
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("fixture: generation 2", result.stdout)
        self.assert_originals_unchanged()

    def test_quick_action_runs_matrix_isolation_before_unchanged_quick_checks(
        self,
    ) -> None:
        text = ACTION.read_text()
        self.assertIn("check-connector-test-matrix.py", text)
        self.assertLess(
            text.index("check-connector-test-matrix.py"), text.index("make quick-check")
        )
        self.assertNotIn("make generate-test-matrix", text)
        self.assertNotIn("make check-test-matrix", text)
        self.assertIn("git diff --check", text)


if __name__ == "__main__":
    unittest.main()
