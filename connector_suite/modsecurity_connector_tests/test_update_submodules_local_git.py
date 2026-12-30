"""Exercise the Update-submodules resolver and checkout shell against local Git.

The workflow remains the source of the shell under test.  Only ``git
ls-remote`` is replaced so the resolver never contacts the network; all tree,
gitlink, fetch, and merge-base operations use temporary local repositories.
Publisher identity checks use a read-only GitHub CLI stub and never publish.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = connector_root()
WORKFLOW = source_path('.github/workflows/update-submodules.yml', root=ROOT)
VALIDATOR = source_path('ci/tools/validate-submodule-candidate-state.py', root=ROOT)


class UpdateSubmodulesLocalGitTests(unittest.TestCase):
    def git(self, directory: Path, *arguments: str, input_text: str | None = None) -> str:
        completed = subprocess.run(
            ["git", "-C", str(directory), *arguments],
            input=input_text,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return completed.stdout.strip()

    def commit_file(self, repository: Path, name: str, content: str, message: str) -> str:
        (repository / name).write_text(content, encoding="utf-8")
        self.git(repository, "add", name)
        self.git(repository, "commit", "-m", message)
        return self.git(repository, "rev-parse", "HEAD")

    def make_layout(self, temporary: Path) -> tuple[Path, Path, Path, str, str]:
        framework_source = temporary / "framework-source"
        framework_source.mkdir()
        self.git(framework_source, "init")
        self.git(framework_source, "config", "user.email", "test@example.invalid")
        self.git(framework_source, "config", "user.name", "Update-submodules Test")
        self.commit_file(framework_source, "framework.txt", "A\n", "framework A")

        mrts_source = temporary / "mrts-source"
        mrts_source.mkdir()
        self.git(mrts_source, "init")
        self.git(mrts_source, "config", "user.email", "test@example.invalid")
        self.git(mrts_source, "config", "user.name", "Update-submodules Test")
        self.commit_file(mrts_source, "mrts.txt", "MRTS A\n", "MRTS A")
        self.git(
            framework_source,
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            str(mrts_source),
            "tools/MRTS",
        )
        self.git(framework_source, "commit", "-m", "add MRTS")
        current = self.git(framework_source, "rev-parse", "HEAD")

        parent = temporary / "parent"
        parent.mkdir()
        self.git(parent, "init")
        self.git(parent, "config", "user.email", "test@example.invalid")
        self.git(parent, "config", "user.name", "Update-submodules Test")
        self.commit_file(parent, "README", "parent\n", "parent")
        self.git(
            parent,
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            str(framework_source),
            "framework",
        )
        self.git(parent, "commit", "-m", "add framework")
        candidate = self.commit_file(framework_source, "framework.txt", "B\n", "framework B")
        return parent, parent / "framework", framework_source, current, candidate

    def setUp(self) -> None:
        self.workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))

    def workflow_step(self, job_name: str, step_name: str) -> str:
        steps = self.workflow["jobs"][job_name]["steps"]
        return next(step["run"] for step in steps if step["name"] == step_name)

    @staticmethod
    def outputs(path: Path) -> dict[str, str]:
        return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())

    def run_resolver(
        self,
        parent: Path,
        temporary: Path,
        remote_refs: str,
        *,
        remote_status: int = 0,
    ) -> tuple[subprocess.CompletedProcess[str], Path]:
        mock_bin = temporary / "mock-bin"
        mock_bin.mkdir(exist_ok=True)
        mock_git = mock_bin / "git"
        mock_git.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "if [ \"$1\" = ls-remote ]; then\n"
            "  printf '%s\\n' \"${MOCK_REMOTE_REFS:-}\"\n"
            "  exit \"${MOCK_REMOTE_STATUS:-0}\"\n"
            "fi\n"
            "exec /usr/bin/git \"$@\"\n",
            encoding="utf-8",
        )
        mock_git.chmod(0o700)
        output = temporary / "github-output"
        script = self.workflow_step("resolve-submodule-update", "Resolve exactly one official submodule commit")
        # GitHub evaluates this one workflow expression before starting Bash.
        # The local default models a manual publishing/non-validation-only invocation.
        script = re.sub(r"\$\{\{.*?\}\}", "false", script, flags=re.DOTALL)
        environment = {
            **os.environ,
            **self.workflow["env"],
            "PATH": f"{mock_bin}:/usr/bin:/bin",
            "MOCK_REMOTE_REFS": remote_refs,
            "MOCK_REMOTE_STATUS": str(remote_status),
            "GITHUB_OUTPUT": str(output),
            "SUBMODULE_URL": "https://example.invalid/framework.git",
            "SUBMODULE_REF": "refs/heads/master",
            "SUBMODULE_PATH": "framework",
        }
        result = subprocess.run(
            ["/bin/bash", "-ceu", script],
            cwd=parent,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return result, output

    def run_checkout(self, parent: Path, framework_source: Path, current: str, candidate: str) -> subprocess.CompletedProcess[str]:
        script = self.workflow_step("validate-submodule-update", "Check out the resolved descendant revision")
        return subprocess.run(
            ["/bin/bash", "-ceu", script],
            cwd=parent,
            env={
                **os.environ,
                **self.workflow["env"],
                "PATH": "/usr/bin:/bin",
                "SUBMODULE_PATH": "framework",
                "SUBMODULE_URL": str(framework_source),
                "ALLOWED_NESTED_GITLINK_PATH": "tools/MRTS",
                "ALLOWED_NESTED_SUBMODULE_URL": str(framework_source.parent / "mrts-source"),
                "CURRENT_GITLINK_SHA": current,
                "CANDIDATE_SHA": candidate,
            },
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def capture_baseline(self, parent: Path, environment_file: Path) -> dict[str, str]:
        environment_file.touch()
        result = subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "capture-parent-baseline",
                "--parent-root",
                str(parent),
                "--github-env",
                str(environment_file),
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env={**os.environ, "RUNNER_TEMP": str(environment_file.parent)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.outputs(environment_file)

    def validate_candidate(
        self, parent: Path, baseline: dict[str, str], current: str, candidate: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "validate",
                "--parent-root",
                str(parent),
                "--submodule-path",
                "framework",
                "--current-gitlink-sha",
                current,
                "--candidate-sha",
                candidate,
                "--expected-parent-head",
                baseline["EXPECTED_PARENT_HEAD"],
                "--expected-parent-hooks-sha256",
                baseline["EXPECTED_PARENT_HOOKS_SHA256"],
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_noop_resolver_emits_a_successful_unchanged_result(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            parent, _framework, _source, current, _candidate = self.make_layout(Path(raw))
            result, output = self.run_resolver(parent, Path(raw), f"{current}\trefs/heads/master")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                self.outputs(output),
                {
                    "candidate_sha": current,
                    "current_sha": current,
                    "resolver_status": "resolved",
                    "changed": "false",
                    "validation_only": "false",
                },
            )
            workflow = WORKFLOW.read_text(encoding="utf-8")
            self.assertIn("outputs.changed == 'true'", workflow)
            self.assertIn("outputs.validation_only == 'false'", workflow)

    def test_forward_candidate_matches_the_real_gitlink_worktree_shape(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            temporary = Path(raw)
            parent, framework, source, current, candidate = self.make_layout(temporary)
            resolver, output = self.run_resolver(parent, temporary, f"{candidate}\trefs/heads/master")
            self.assertEqual(resolver.returncode, 0, resolver.stderr)
            self.assertEqual(self.outputs(output)["changed"], "true")

            baseline = self.capture_baseline(parent, temporary / "github-env")
            checkout = self.run_checkout(parent, source, current, candidate)
            self.assertEqual(checkout.returncode, 0, checkout.stderr)
            self.assertEqual(self.git(framework, "rev-parse", "HEAD"), candidate)
            self.assertEqual(self.git(parent, "diff", "--cached", "--quiet"), "")
            validated = self.validate_candidate(parent, baseline, current, candidate)
            self.assertEqual(validated.returncode, 0, validated.stderr)

    def test_bad_resolver_output_and_non_descendant_candidate_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            temporary = Path(raw)
            parent, _framework, source, current, candidate = self.make_layout(temporary)
            for label, remote_refs, expected in (
                ("wrong ref", f"{candidate}\trefs/heads/other", "Resolved unexpected submodule ref"),
                ("short SHA", "deadbeef\trefs/heads/master", "Resolved submodule revision is not a full SHA-1"),
                (
                    "ambiguous ref",
                    f"{candidate}\trefs/heads/master\n{current}\trefs/heads/master",
                    "Official submodule ref resolution is ambiguous",
                ),
            ):
                with self.subTest(resolver_failure=label):
                    result, _output = self.run_resolver(parent, temporary, remote_refs)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected, result.stderr)

            empty_tree = self.git(source, "mktree", input_text="")
            unrelated = self.git(source, "commit-tree", empty_tree, input_text="unrelated\n")
            self.git(source, "update-ref", "refs/heads/unrelated", unrelated)
            checkout = self.run_checkout(parent, source, current, unrelated)
            self.assertNotEqual(checkout.returncode, 0)
            self.assertIn("Candidate is not a descendant", checkout.stderr)


class UpdaterRouteAndBaselineTests(unittest.TestCase):
    """Execute the selected workflow's route, baseline and final push shell."""

    git = UpdateSubmodulesLocalGitTests.git
    commit_file = UpdateSubmodulesLocalGitTests.commit_file
    make_layout = UpdateSubmodulesLocalGitTests.make_layout
    outputs = staticmethod(UpdateSubmodulesLocalGitTests.outputs)

    def setUp(self) -> None:
        self.workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.temporary = Path(temporary.name)
        self.repository = self.temporary / "baseline"
        self.repository.mkdir()
        self.git(self.repository, "init", "--initial-branch=master")
        self.git(self.repository, "config", "user.name", "Updater route fixture")
        self.git(self.repository, "config", "user.email", "route@example.invalid")
        self.baseline = self.commit_file(
            self.repository, "README", "baseline\n", "baseline"
        )
        self.environment = {
            **os.environ,
            **self.workflow["env"],
            "PATH": "/usr/bin:/bin",
            "BASH_ENV": "/dev/null",
            "GITHUB_REPOSITORY": "Easton97-Jens/ModSecurity-conector",
            "GITHUB_REF": "refs/heads/master",
            "GITHUB_SHA": self.baseline,
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_RUN_ID": "81",
            "GITHUB_RUN_ATTEMPT": "2",
            "REPOSITORY_IS_FORK": "false",
            "REPOSITORY_DEFAULT_BRANCH": "master",
            "REF_PROTECTED": "true",
            "REQUESTED_VALIDATION_ONLY": "false",
        }

    def step(self, job: str, name: str) -> dict:
        return next(
            step
            for step in self.workflow["jobs"][job]["steps"]
            if step.get("name") == name
        )

    def run_inline(
        self, script: str, *, repository: Path | None = None, **overrides: str
    ):
        with tempfile.TemporaryDirectory(dir=self.temporary) as raw:
            output, exported = Path(raw) / "output", Path(raw) / "environment"
            output.touch()
            exported.touch()
            result = subprocess.run(
                ["/bin/bash", "-ceu", script],
                cwd=repository or self.repository,
                env={
                    **self.environment,
                    "GITHUB_OUTPUT": str(output),
                    "GITHUB_ENV": str(exported),
                    **overrides,
                },
                text=True,
                capture_output=True,
                check=False,
                timeout=10,
            )
            return result, self.outputs(output), self.outputs(exported)

    def route(self, branch: str = "master", **overrides: str):
        script = self.step(
            "resolve-submodule-update", "Select the official updater route"
        )["run"]
        return self.run_inline(
            script, **{"GITHUB_REF": f"refs/heads/{branch}", **overrides}
        )

    def test_master_and_rust_resolve_their_actual_official_local_refs(self) -> None:
        layout = self.temporary / "layout"
        layout.mkdir()
        parent, _checkout, source, master, rust = self.make_layout(layout)
        self.git(source, "update-ref", "refs/heads/master", master)
        self.git(source, "update-ref", "refs/heads/rust", rust)
        event_sha = self.git(parent, "rev-parse", "HEAD")
        for branch, candidate in (("master", master), ("rust", rust)):
            with self.subTest(branch=branch):
                route, selected, exported = self.route(branch, GITHUB_SHA=event_sha)
                self.assertEqual(route.returncode, 0, route.stderr)
                self.assertEqual(selected["base_branch"], branch)
                self.assertEqual(selected["submodule_ref"], f"refs/heads/{branch}")
                self.assertEqual(
                    selected["checkout_ref"],
                    "master" if branch == "master" else event_sha,
                )
                self.assertEqual(
                    selected["update_branch"],
                    "chore/update-submodules"
                    if branch == "master"
                    else "chore/update-submodules-rust-81-2",
                )
                self.assertEqual(
                    selected["pr_title"],
                    "chore: update submodules"
                    if branch == "master"
                    else "chore: update rust submodules",
                )
                self.assertEqual(
                    selected["pr_marker"],
                    "<!-- connector-submodule-updater -->"
                    if branch == "master"
                    else "<!-- connector-rust-submodule-updater -->",
                )
                for output, name in (
                    ("base_branch", "DEFAULT_BRANCH"),
                    ("submodule_ref", "SUBMODULE_REF"),
                    ("update_branch", "UPDATE_BRANCH"),
                    ("pr_title", "PR_TITLE"),
                    ("pr_marker", "PR_MARKER"),
                ):
                    self.assertEqual(exported[name], selected[output])
                script = self.step(
                    "resolve-submodule-update",
                    "Resolve exactly one official submodule commit",
                )["run"]
                script = script.replace(
                    "${{ steps.route.outputs.validation_only }}",
                    selected["validation_only"],
                )
                result, resolved, _ = self.run_inline(
                    script,
                    repository=parent,
                    **{
                        **exported,
                        "SUBMODULE_PATH": "framework",
                        "SUBMODULE_URL": str(source),
                    },
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(resolved["candidate_sha"], candidate)
                self.assertEqual(resolved["current_sha"], master)

    def test_route_rejects_unofficial_context_and_invalid_route_inputs(self) -> None:
        changes = (
            {"GITHUB_REPOSITORY": "fork/ModSecurity-conector"},
            {"REPOSITORY_IS_FORK": "true"},
            {"REPOSITORY_IS_FORK": ""},
            {"REPOSITORY_DEFAULT_BRANCH": "other"},
            {"GITHUB_EVENT_NAME": "pull_request"},
            {"GITHUB_EVENT_NAME": "schedule"},
            {"GITHUB_REF": "refs/heads/feature/rust"},
            {"GITHUB_REF": "refs/tags/rust"},
            {"GITHUB_REF": "refs/heads/agent/framework-apr-util-submodule-validation"},
            {"GITHUB_SHA": "deadbeef"},
            {"REQUESTED_VALIDATION_ONLY": "yes"},
            {"GITHUB_REF": "refs/heads/rust", "GITHUB_RUN_ID": "0"},
            {"GITHUB_REF": "refs/heads/rust", "GITHUB_RUN_ATTEMPT": "1\n2"},
        )
        for values in changes:
            with self.subTest(values=values):
                result, selected, exported = self.route(**values)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(selected, {})
                self.assertEqual(exported, {})

    def test_validation_only_requires_protected_routes_and_keeps_repair_nonpublishing(
        self,
    ) -> None:
        for branch in ("master", "rust"):
            for protected in ("true", "false"):
                with self.subTest(branch=branch, protected=protected):
                    result, selected, _ = self.route(
                        branch,
                        REQUESTED_VALIDATION_ONLY="true",
                        REF_PROTECTED=protected,
                    )
                    self.assertEqual(
                        result.returncode == 0, protected == "true", result.stderr
                    )
                    if protected == "true":
                        self.assertEqual(selected["validation_only"], "true")
                        self.assertEqual(selected["checkout_ref"], self.baseline)
        repair = "fix/ci-enforce-readonly-submodule-validation"
        result, selected, _ = self.route(
            repair, REQUESTED_VALIDATION_ONLY="true", REF_PROTECTED="false"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(selected["base_branch"], "master")
        self.assertEqual(selected["submodule_ref"], "refs/heads/master")
        self.assertEqual(selected["validation_only"], "true")
        self.assertEqual(selected["checkout_ref"], self.baseline)
        result, _, _ = self.route(repair)
        self.assertNotEqual(result.returncode, 0)

    def test_capture_and_both_followers_reject_a_different_actual_parent_checkout(
        self,
    ) -> None:
        capture = self.step(
            "resolve-submodule-update", "Capture the selected Parent baseline"
        )["run"]
        result, captured, _ = self.run_inline(capture, DEFAULT_BRANCH="rust")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(captured["parent_sha"], self.baseline)
        self.git(self.repository, "remote", "add", "origin", str(self.repository))
        self.git(self.repository, "update-ref", "refs/heads/rust", self.baseline)
        jobs = ("validate-submodule-update", "create-submodule-update-pr")
        for job in jobs:
            script = self.step(job, "Verify the resolved Parent baseline")["run"]
            result, _, _ = self.run_inline(
                script, DEFAULT_BRANCH="rust", RESOLVED_PARENT_SHA=self.baseline
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        drift = self.commit_file(self.repository, "README", "drift\n", "drift")
        self.assertNotEqual(drift, self.baseline)
        result, _, _ = self.run_inline(capture, DEFAULT_BRANCH="rust")
        self.assertNotEqual(result.returncode, 0)
        for job in jobs:
            script = self.step(job, "Verify the resolved Parent baseline")["run"]
            result, _, _ = self.run_inline(
                script, DEFAULT_BRANCH="rust", RESOLVED_PARENT_SHA=self.baseline
            )
            self.assertNotEqual(result.returncode, 0)

    def test_publisher_rejects_official_rust_drift_before_app_configuration(
        self,
    ) -> None:
        self.git(self.repository, "remote", "add", "origin", str(self.repository))
        drift = self.commit_file(
            self.repository, "README", "remote drift\n", "remote drift"
        )
        self.git(self.repository, "update-ref", "refs/heads/rust", drift)
        self.git(self.repository, "checkout", "--detach", self.baseline)
        script = self.step(
            "create-submodule-update-pr", "Verify the resolved Parent baseline"
        )["run"]
        result, _, _ = self.run_inline(
            script, DEFAULT_BRANCH="rust", RESOLVED_PARENT_SHA=self.baseline
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Official Parent rust changed after resolution", result.stderr)

    def test_final_push_case_creates_fresh_rust_branch_and_rejects_injected_reuse_states(
        self,
    ) -> None:
        publisher = next(
            step["run"]
            for step in self.workflow["jobs"]["create-submodule-update-pr"]["steps"]
            if step.get("id") == "publish"
        )
        selected = re.search(
            r'(?ms)^case "\$DEFAULT_BRANCH:\$BRANCH_STATE" in\n.*?^esac', publisher
        )
        self.assertIsNotNone(selected)
        assert selected is not None
        remote = self.temporary / "official-origin.git"
        self.git(self.temporary, "init", "--bare", str(remote))
        self.git(self.repository, "remote", "add", "origin", str(remote))
        calls = self.temporary / "push-calls"
        calls.touch()
        # Only auth setup is replaced; a normal push changes the actual local
        # bare repository. Any force argument fails before Git is invoked.
        guard = r"""
gh() { test "$*" = "auth setup-git"; }
git() {
  for argument in "$@"; do
    case "$argument" in --force*) return 96 ;; esac
  done
  printf '%s\n' "$*" >> "$TEST_CALLS"
  /usr/bin/git "$@"
}
"""
        branch = "chore/update-submodules-rust-81-2"
        environment = {
            "DEFAULT_BRANCH": "rust",
            "UPDATE_BRANCH": branch,
            "NEW_COMMIT": self.baseline,
            "OPEN_PR_COUNT": "0",
            "UPDATE_BRANCH_PRESENT": "false",
            "TEST_CALLS": str(calls),
        }
        result, _, _ = self.run_inline(
            guard + selected.group(0), **environment, BRANCH_STATE="A"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.git(remote, "rev-parse", f"refs/heads/{branch}"), self.baseline
        )
        self.assertEqual(
            calls.read_text().splitlines(),
            [f"push origin {self.baseline}:refs/heads/{branch}"],
        )
        for state in ("B", "C"):
            with self.subTest(state=state):
                calls.write_text("")
                result, _, _ = self.run_inline(
                    guard + selected.group(0), **environment, BRANCH_STATE=state
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Unrecognized maintenance branch state", result.stderr)
                self.assertEqual(calls.read_text(), "")


class SubmodulePublisherIdentityTests(unittest.TestCase):
    """Run the actual workflow guards with fixed, read-only API responses."""

    def setUp(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        self.workflow_env = workflow["env"]
        self.publisher = next(
            step
            for step in workflow["jobs"]["create-submodule-update-pr"]["steps"]
            if step.get("id") == "publish"
        )
        self.script = self.publisher["run"]
        self.prelude, separator, _rest = self.script.partition(
            "\nrequire_only_allowed_update_paths() {"
        )
        self.assertTrue(separator, "publisher prelude boundary is missing")
        self.functions = []
        for name in (
            "verify_open_pr_identity",
            "verify_open_draft_pr",
            "verify_merged_pr",
            "require_only_allowed_update_paths",
            "require_expected_update_raw",
            "require_single_updater_commit",
            "verify_open_branch_history",
            "read_matching_merged_pr",
        ):
            matches = re.findall(rf"(?ms)^{name}\(\) \{{\n.*?^\}}", self.script)
            self.assertEqual(len(matches), 1, name)
            self.functions.append(matches[0])

    git = UpdateSubmodulesLocalGitTests.git
    commit_file = UpdateSubmodulesLocalGitTests.commit_file

    def make_publisher_history(
        self, temporary: Path, *, merged: bool = True, human_only: bool = False
    ) -> tuple[Path, str, str]:
        repository = temporary / "publisher"
        repository.mkdir()
        self.git(repository, "init", "--initial-branch=master")
        self.git(repository, "config", "user.name", "Reviewed Maintainer")
        self.git(repository, "config", "user.email", "maintainer@example.invalid")
        base = self.commit_file(repository, "README", "parent\n", "Parent base")
        self.git(repository, "checkout", "-b", self.workflow_env["UPDATE_BRANCH"])
        if not human_only:
            self.git(repository, "config", "user.name", self.workflow_env["UPDATER_NAME"])
            self.git(repository, "config", "user.email", self.workflow_env["UPDATER_EMAIL"])
            self.git(
                repository, "update-index", "--add", "--cacheinfo",
                f"160000,{'a' * 40},{self.workflow_env['SUBMODULE_PATH']}",
            )
            self.git(repository, "commit", "-m", self.workflow_env["PR_TITLE"])
        self.git(repository, "config", "user.name", "Reviewed Maintainer")
        self.git(repository, "config", "user.email", "maintainer@example.invalid")
        head = self.commit_file(
            repository, "test-fixture.py", "# reviewed regression repair\n", "repair candidate fixtures"
        )
        self.git(repository, "checkout", "master")
        if merged:
            self.git(repository, "merge", "--no-ff", self.workflow_env["UPDATE_BRANCH"], "-m", "Merge reviewed updater PR")
        merge_sha = self.git(repository, "rev-parse", "HEAD")
        self.git(repository, "remote", "add", "origin", str(repository))
        self.git(repository, "update-ref", "refs/remotes/origin/master", merge_sha if merged else base)
        return repository, head, merge_sha

    def run_identity_check(
        self, function: str, *, repository: Path | None = None, **overrides: str
    ) -> subprocess.CompletedProcess[str]:
        if repository is None:
            with tempfile.TemporaryDirectory() as raw:
                repository, _head, merge_sha = self.make_publisher_history(Path(raw))
                return self.run_identity_check(
                    function,
                    repository=repository,
                    **{"TEST_MERGE_SHA": merge_sha, **overrides},
                )
        self.assertIn(
            function,
            ("verify_open_draft_pr", "verify_merged_pr", "merged_branch_state", "verify_open_branch_history"),
        )
        environment = {
            **os.environ,
            **self.workflow_env,
            "PATH": "/usr/bin:/bin",
            "GITHUB_REPOSITORY": "owner/project",
            "GITHUB_REPOSITORY_OWNER": "owner",
            "BASH_ENV": "/dev/null",
            "EXPECTED_PR_AUTHOR": "easton97-jens-framework[bot]",
            "EXPECTED_HEAD": "a" * 40,
            "TEST_AUTHOR": "easton97-jens-framework[bot]",
            "TEST_STATE": "closed" if function == "verify_merged_pr" else "open",
            "TEST_BASE": "master",
            "TEST_HEAD_BRANCH": "chore/update-submodules",
            "TEST_HEAD_SHA": "a" * 40,
            "TEST_DRAFT": "true",
            "TEST_TITLE": self.workflow_env["PR_TITLE"],
            "TEST_BODY": self.workflow_env["PR_MARKER"],
            "TEST_AUTO_MERGE": "null",
            "TEST_BASE_REPO": "owner/project",
            "TEST_HEAD_REPO": "owner/project",
            "TEST_MERGED_AT": "2026-09-20T00:00:00Z",
            "TEST_MERGE_SHA": "",
            "TEST_MATCHING_PR_NUMBERS": "374",
            **overrides,
        }
        # No network, token, Git push, or PR mutation is available to these guards.
        gh_stub = r'''
gh() {
  if [ "$4" = "repos/$GITHUB_REPOSITORY/pulls" ]; then
    if [ "$1" != api ] || [ "$2" != --method ] || [ "$3" != GET ] || [ "$6" != state=closed ]; then
      echo "unexpected GitHub CLI list invocation" >&2
      return 96
    fi
    printf '%s\n' "$TEST_MATCHING_PR_NUMBERS"
    return 0
  fi
  if [ "$#" -ne 6 ] || [ "$1" != api ] || [ "$2" != --method ] || [ "$3" != GET ] || [ "$4" != "repos/$GITHUB_REPOSITORY/pulls/374" ] || [ "$5" != --jq ]; then
    echo "unexpected GitHub CLI invocation" >&2
    return 97
  fi
  case "$6" in
    .state) printf '%s\n' "$TEST_STATE" ;;
    .base.ref) printf '%s\n' "$TEST_BASE" ;;
    .head.ref) printf '%s\n' "$TEST_HEAD_BRANCH" ;;
    .head.sha) printf '%s\n' "$TEST_HEAD_SHA" ;;
    .draft) printf '%s\n' "$TEST_DRAFT" ;;
    .title) printf '%s\n' "$TEST_TITLE" ;;
    .user.login) printf '%s\n' "$TEST_AUTHOR" ;;
    .base.repo.full_name) printf '%s\n' "$TEST_BASE_REPO" ;;
    .head.repo.full_name) printf '%s\n' "$TEST_HEAD_REPO" ;;
    .merged_at) printf '%s\n' "$TEST_MERGED_AT" ;;
    .merge_commit_sha) printf '%s\n' "$TEST_MERGE_SHA" ;;
    '.body // ""') printf '%s\n' "$TEST_BODY" ;;
    *auto_merge*) printf '%s\n' "$TEST_AUTO_MERGE" ;;
    *) echo "unexpected GitHub CLI query" >&2; return 98 ;;
  esac
}
'''
        if function == "merged_branch_state":
            # Execute the workflow's actual state-C guard, stopping before any
            # candidate preparation, credential setup, or publication.
            match = re.search(r"(?ms)^\s*master:0:true\)\n(.*?)^\s*;;", self.script)
            self.assertIsNotNone(match, "publisher merged branch state is missing")
            assert match is not None
            suffix = match.group(1)
            suffix = 'EXPECTED_REMOTE_HEAD="$EXPECTED_HEAD"\n' + suffix
        elif function == "verify_open_branch_history":
            suffix = function
        else:
            suffix = f'{function} 374 "$EXPECTED_HEAD"'
        script = "\n".join([self.prelude, gh_stub, *self.functions, suffix])
        return subprocess.run(
            ["/bin/bash", "-ceu", script],
            cwd=repository,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )

    def test_document_projection_paths_remain_bounded_regular_modifications(self) -> None:
        gitlink = self.workflow_env["SUBMODULE_PATH"]
        documents = (
            "examples/apache/configuration-reference.md",
            "examples/apache/configuration-reference.de.md",
            "reports/connector-configuration-inventory.json",
        )
        old, new = "a" * 40, "b" * 40
        base_raw = f":160000 160000 {old} {new} M {gitlink}"
        document_raw = [f":100644 100644 {old} {new} M {name}" for name in documents]

        def run(paths: tuple[str, ...], raw: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            environment = {
                **os.environ,
                **self.workflow_env,
                "EXPECTED_PR_AUTHOR": "easton97-jens-framework[bot]",
                "TEST_PATHS": "\n".join(paths),
                "TEST_RAW": "\n".join(raw),
                "BASH_ENV": "/dev/null",
            }
            script = "\n".join((
                self.prelude, *self.functions,
                'require_only_allowed_update_paths "$TEST_PATHS"',
                'require_expected_update_raw "$TEST_RAW"',
            ))
            return subprocess.run(
                ["/bin/bash", "-ceu", script], env=environment,
                text=True, capture_output=True, check=False, timeout=10,
            )

        self.assertEqual(run((gitlink, *documents), (base_raw, *document_raw)).returncode, 0)
        self.assertNotEqual(run((gitlink, *documents, "unregistered.txt"), (base_raw, *document_raw)).returncode, 0)
        self.assertNotEqual(run((gitlink, *documents), (base_raw, *document_raw[:-1],
                               document_raw[-1].replace(":100644 100644", ":100755 100755"))).returncode, 0)
        self.assertNotEqual(run((gitlink, *documents), (base_raw, *document_raw[:-1],
                               document_raw[-1].replace(" M ", " A "))).returncode, 0)

    def test_pr_identity_is_derived_from_the_app_and_not_commit_metadata(self) -> None:
        self.assertEqual(
            self.publisher["env"]["EXPECTED_PR_AUTHOR"],
            "${{ steps.publisher_app_token.outputs.app-slug }}[bot]",
        )
        self.assertEqual(self.workflow_env["UPDATER_NAME"], "github-actions[bot]")
        self.assertIn('git config user.name "$UPDATER_NAME"', self.script)
        self.assertIn('git config user.email "$UPDATER_EMAIL"', self.script)
        self.assertNotIn('[ "$pr_author" != "$UPDATER_NAME" ]', self.script)

    def test_open_and_merged_prs_accept_only_the_configured_app(self) -> None:
        for function in ("verify_open_draft_pr", "verify_merged_pr"):
            for author in ("easton97-jens-framework[bot]", "another-updater[bot]"):
                with self.subTest(function=function, author=author):
                    result = self.run_identity_check(
                        function, EXPECTED_PR_AUTHOR=author, TEST_AUTHOR=author
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_open_and_merged_prs_reject_other_authors(self) -> None:
        for function in ("verify_open_draft_pr", "verify_merged_pr"):
            for author in ("github-actions[bot]", "another-updater[bot]", "human", ""):
                with self.subTest(function=function, author=author):
                    result = self.run_identity_check(function, TEST_AUTHOR=author)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("unexpected GitHub CLI", result.stderr)

    def test_missing_or_malformed_app_identity_fails_closed(self) -> None:
        for author in ("", "[bot]", "plain-slug", "bad slug[bot]"):
            with self.subTest(author=author):
                result = self.run_identity_check(
                    "verify_open_draft_pr", EXPECTED_PR_AUTHOR=author
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Publisher App PR author is missing or malformed", result.stderr)

    def test_app_identity_does_not_bypass_other_open_pr_guards(self) -> None:
        cases = (
            {"TEST_STATE": "closed"},
            {"TEST_BASE": "other"},
            {"TEST_HEAD_BRANCH": "other"},
            {"TEST_HEAD_SHA": "b" * 40},
            {"TEST_DRAFT": "false"},
            {"TEST_TITLE": "unrelated"},
            {"TEST_BODY": ""},
            {"TEST_BODY": self.workflow_env["PR_MARKER"] + "\n" + self.workflow_env["PR_MARKER"]},
            {"TEST_AUTO_MERGE": "auto-merge-present"},
            {"TEST_HEAD_REPO": "other/project"},
            {"TEST_BASE_REPO": "other/project"},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                result = self.run_identity_check("verify_open_draft_pr", **changes)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("unexpected GitHub CLI", result.stderr)

    def test_merged_branch_reuses_reviewed_human_remediation_history(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repository, head, merge_sha = self.make_publisher_history(Path(raw))
            result = self.run_identity_check(
                "merged_branch_state", repository=repository,
                EXPECTED_HEAD=head, TEST_HEAD_SHA=head, TEST_STATE="closed", TEST_MERGE_SHA=merge_sha,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.git(repository, "show", "-s", "--format=%an", head), "Reviewed Maintainer")
            self.assertEqual(self.git(repository, "rev-parse", "origin/master"), merge_sha)
            self.assertEqual(self.git(repository, "rev-parse", self.workflow_env["UPDATE_BRANCH"]), head)

    def test_merged_branch_rejects_forged_pr_identity(self) -> None:
        cases = (
            {"TEST_AUTHOR": "human"},
            {"TEST_STATE": "open"},
            {"TEST_BASE": "other"},
            {"TEST_HEAD_BRANCH": "other"},
            {"TEST_HEAD_SHA": "b" * 40},
            {"TEST_TITLE": "unrelated"},
            {"TEST_BODY": ""},
            {"TEST_BODY": self.workflow_env["PR_MARKER"] + "\n" + self.workflow_env["PR_MARKER"]},
            {"TEST_HEAD_REPO": "foreign/project"},
            {"TEST_BASE_REPO": "foreign/project"},
            {"TEST_MERGED_AT": ""},
            {"TEST_MERGED_AT": "null"},
            {"TEST_MATCHING_PR_NUMBERS": ""},
            {"TEST_MATCHING_PR_NUMBERS": "374\n375"},
        )
        with tempfile.TemporaryDirectory() as raw:
            repository, head, merge_sha = self.make_publisher_history(Path(raw))
            for changes in cases:
                with self.subTest(changes=changes):
                    result = self.run_identity_check(
                        "merged_branch_state", repository=repository,
                        **{
                            "EXPECTED_HEAD": head, "TEST_HEAD_SHA": head,
                            "TEST_STATE": "closed", "TEST_MERGE_SHA": merge_sha, **changes,
                        },
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("unexpected GitHub CLI", result.stderr)

    def test_merged_branch_requires_merge_commit_in_current_master_history(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            repository, head, merge_sha = self.make_publisher_history(Path(raw))
            tree = self.git(repository, "rev-parse", "HEAD^{tree}")
            unrelated = self.git(repository, "commit-tree", tree, input_text="unrelated merge\n")
            for invalid_sha in ("", "null", "deadbeef", "f" * 40, unrelated):
                with self.subTest(merge_sha=invalid_sha):
                    result = self.run_identity_check(
                        "merged_branch_state", repository=repository,
                        EXPECTED_HEAD=head, TEST_HEAD_SHA=head, TEST_STATE="closed", TEST_MERGE_SHA=invalid_sha,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("not reachable", result.stderr)
            # A previously merged PR cannot authorize reuse after master has
            # moved to a history that excludes its recorded merge commit.
            self.git(repository, "update-ref", "refs/remotes/origin/master", unrelated)
            result = self.run_identity_check(
                "merged_branch_state", repository=repository,
                EXPECTED_HEAD=head, TEST_HEAD_SHA=head, TEST_STATE="closed", TEST_MERGE_SHA=merge_sha,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not reachable", result.stderr)

    def test_open_branch_still_rejects_human_commits(self) -> None:
        for human_only in (False, True):
            with self.subTest(human_only=human_only), tempfile.TemporaryDirectory() as raw:
                repository, _head, _merge_sha = self.make_publisher_history(
                    Path(raw), merged=False, human_only=human_only,
                )
                result = self.run_identity_check("verify_open_branch_history", repository=repository)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "not updater-conformant" if human_only else "unexpected commit history", result.stderr,
                )

    def test_app_identity_does_not_accept_an_unmerged_pr(self) -> None:
        for merged_at in ("", "null"):
            with self.subTest(merged_at=merged_at):
                result = self.run_identity_check(
                    "verify_merged_pr", TEST_MERGED_AT=merged_at
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not updater-conformant", result.stderr)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
