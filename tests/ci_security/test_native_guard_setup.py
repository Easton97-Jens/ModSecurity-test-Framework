"""Replay owned CI setup and Git failure handling, without cloning or running hosts."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/test-common.yml"


class NativeGuardSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runner = self.root / "runner"
        self.runner.mkdir(mode=0o700)
        self.environment_file = self.root / "github-env"
        self.environment_file.touch(mode=0o600)
        self.environment = {
            "PATH": "/usr/bin:/bin",
            "RUNNER_TEMP": str(self.runner),
            "GITHUB_ENV": str(self.environment_file),
            "TEST_ROOT": str(ROOT),
            "TMPDIR": str(self.runner),
        }
        document = yaml.safe_load(WORKFLOW.read_text())
        self.steps = document["jobs"]["common-structure"]["steps"]

    def run_step(self, name):
        step = next(step for step in self.steps if step["name"] == name)
        return subprocess.run(
            [
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-e",
                "-o",
                "pipefail",
                "-c",
                step["run"],
            ],
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_initialized_admission_roots_exist_and_are_private(self):
        for name in (
            "Initialize explicit Framework paths",
            "Initialize runner temp paths",
        ):
            completed = self.run_step(name)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            for line in self.environment_file.read_text().splitlines():
                key, value = line.split("=", 1)
                self.environment[key] = value
        for name in ("VERIFIED_RUN_ROOT", "BUILD_ROOT", "TMP_ROOT", "OUTPUT_ROOT"):
            with self.subTest(root=name):
                path = Path(self.environment[name])
                self.assertTrue(path.is_dir(), name)
                self.assertFalse(path.is_symlink())
                self.assertEqual(path.stat().st_uid, os.geteuid())
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_failed_parent_or_framework_revision_stops_before_tests(self):
        binary_root = self.root / "bin"
        binary_root.mkdir(mode=0o700)
        python = binary_root / "python3"
        python.write_text("#!/bin/sh\nexit 99\n")
        python.chmod(0o700)
        self.environment["PATH"] = str(binary_root) + ":/usr/bin:/bin"
        for failed, expected in (("parent", 7), ("framework", 8)):
            with self.subTest(failed_revision=failed):
                git = binary_root / "git"
                # Controlled command failure only: no checkout is manufactured.
                git.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "-C" ]; then\n'
                    '  if [ "$2" = "$RUNNER_TEMP/direct-command-parent" ]; then\n'
                    + (
                        "    exit 7\n"
                        if failed == "parent"
                        else '    printf "%s\\n" aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    exit 0\n'
                    )
                    + "  fi\n  exit 8\nfi\nexit 0\n"
                )
                git.chmod(0o700)
                completed = self.run_step(
                    "Test direct commands and authenticated fixture staging"
                )
                self.assertEqual(completed.returncode, expected, completed.stderr)

    def run_rust_product_guard(self, mode):
        step = next(
            step
            for step in self.steps
            if step["name"] == "Test exact Rust product and Common admission guards"
        )
        revision = step["env"]["RUST_GUARD_PARENT_SHA"]
        self.assertEqual(revision, "e6f4591cbc28f33e765e6fbab0dd3561a9724955")
        runner = self.root / ("rust-" + mode)
        runner.mkdir(mode=0o700)
        binary_root = self.root / "rust-bin"
        binary_root.mkdir(mode=0o700, exist_ok=True)
        git = binary_root / "git"
        git.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$PROBE_GIT_ARGS"\n'
            'case " $* " in\n'
            '  *" init "*) for item do last="$item"; done; mkdir -p "$last/.git"; '
            'printf "init %s %s %s\\n" "$(umask)" "$(stat -c %a "$last")" '
            '"$(stat -c %a "$last/.git")" >> "$PROBE_GIT_CONTEXT"; exit 0;;\n'
            '  *" fetch "*) [ "$GIT_TEST_MODE" = fetch-fail ] && exit 41; exit 0;;\n'
            "esac\n"
            'if [ "$1" = "-C" ] && [ "$3" = "checkout" ]; then\n'
            '  printf "fixture source\\n" > "$2/source.rs"\n'
            '  mkdir "$2/source-directory"\n'
            '  printf "checkout %s %s %s %s\\n" "$(umask)" '
            '"$(stat -c %a "$2/source.rs")" "$(stat -c %a "$2/source-directory")" '
            '"$(stat -c %a "$2")" >> "$PROBE_GIT_CONTEXT"\n'
            "fi\n"
            'if [ "$GIT_TEST_MODE" = object-fail ] && [ "$3" = "cat-file" ]; then exit 42; fi\n'
            'if [ "$GIT_TEST_MODE" = fsck-fail ] && [ "$3" = "fsck" ]; then exit 43; fi\n'
            'if [ "$1" = "-C" ] && [ "$3" = "rev-parse" ]; then\n'
            '  if [ "$2" = "$RUNNER_TEMP/rust-product-guard-parent" ]; then\n'
            '    [ "$GIT_TEST_MODE" = wrong-parent ] && printf "%040d\\n" 0 && exit 0\n'
            '    printf "%s\\n" "$RUST_GUARD_PARENT_SHA"; exit 0\n'
            "  fi\n"
            '  [ "$GIT_TEST_MODE" = wrong-framework ] && printf "%040d\\n" 0 && exit 0\n'
            '  printf "%s\\n" "$GITHUB_SHA"; exit 0\n'
            "fi\n"
            'if [ "$1" = "-C" ] && [ "$3" = "status" ]; then\n'
            '  [ "$GIT_TEST_MODE" = dirty-parent ] && '
            '    [ "$2" = "$RUNNER_TEMP/rust-product-guard-parent" ] && '
            '    printf " M altered\\n"\n'
            '  [ "$GIT_TEST_MODE" = dirty-framework ] && '
            '    [ "$2" = "$TEST_ROOT" ] && '
            '    printf "?? unexpected\\n"\n'
            "fi\n"
            "exit 0\n"
        )
        git.chmod(0o700)
        python = binary_root / "python3"
        python.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$*" > "$PROBE_ARGS"\n'
            'umask > "$PROBE_PYTHON_UMASK"\n'
        )
        python.chmod(0o700)
        capture = self.root / ("python-" + mode)
        git_capture = self.root / ("git-" + mode)
        self.environment.update(
            PATH=str(binary_root) + ":/usr/bin:/bin",
            RUNNER_TEMP=str(runner),
            RUST_GUARD_PARENT_SHA=revision,
            GITHUB_SHA="b" * 40,
            GIT_TEST_MODE=mode,
            PROBE_ARGS=str(capture),
            PROBE_GIT_ARGS=str(git_capture),
            PROBE_GIT_CONTEXT=str(self.root / ("git-context-" + mode)),
            PROBE_PYTHON_UMASK=str(self.root / ("python-umask-" + mode)),
        )
        completed = self.run_step(step["name"])
        return completed, capture, git_capture

    def test_exact_rust_checkout_runs_all_guards_only_after_identity_checks(self):
        completed, capture, git_capture = self.run_rust_product_guard("pass")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        fetches = [
            line
            for line in git_capture.read_text().splitlines()
            if " fetch " in " " + line + " "
        ]
        self.assertEqual(len(fetches), 1)
        self.assertIn("-c credential.helper=", fetches[0])
        self.assertIn("--depth=1 --no-tags --no-recurse-submodules", fetches[0])
        self.assertIn(
            "https://github.com/Easton97-Jens/ModSecurity-conector.git", fetches[0]
        )
        self.assertTrue(
            fetches[0].endswith(" e6f4591cbc28f33e765e6fbab0dd3561a9724955")
        )
        self.assertEqual(
            capture.read_text().split(),
            [
                "-P",
                "-m",
                "unittest",
                "tests.connector_adapter.test_product_contract_admission",
                "tests.connector_adapter.test_common_rust_lane",
                "tests.connector_adapter.test_rust_common_integration",
                "tests.connector_adapter.test_common_source_binding",
                "tests.connector_adapter.test_parent_rust_workflows",
                "tests.connector_adapter.test_product_make_selection",
                "tests.connector_adapter.test_rust_infrastructure_catalogue",
                "tests.connector_adapter.test_rust_runtime_policy_contract",
            ],
        )

    def test_rust_guards_never_run_after_fetch_identity_or_cleanliness_failure(self):
        for mode, status in (
            ("fetch-fail", 41),
            ("object-fail", 42),
            ("fsck-fail", 43),
            ("wrong-parent", 1),
            ("dirty-parent", 1),
            ("wrong-framework", 1),
            ("dirty-framework", 1),
        ):
            with self.subTest(mode=mode):
                completed, capture, _ = self.run_rust_product_guard(mode)
                self.assertEqual(completed.returncode, status, completed.stderr)
                self.assertFalse(capture.exists())

    def test_rust_git_materialization_preserves_private_roots_and_source_modes(self):
        completed, capture, _ = self.run_rust_product_guard("pass")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue(capture.is_file())
        contexts = {
            fields[0]: [int(value, 8) for value in fields[1:]]
            for line in (self.root / "git-context-pass").read_text().splitlines()
            if (fields := line.split())
        }
        self.assertEqual(contexts["init"], [0o077, 0o700, 0o700])
        self.assertEqual(contexts["checkout"], [0o022, 0o644, 0o755, 0o700])
        self.assertEqual(int((self.root / "python-umask-pass").read_text(), 8), 0o022)
        parent = Path(self.environment["RUNNER_TEMP"]) / "rust-product-guard-parent"
        self.assertEqual(parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual((parent / ".git").stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
