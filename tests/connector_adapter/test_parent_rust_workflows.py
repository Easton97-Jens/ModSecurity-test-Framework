"""Parent workflow contracts; checks source configuration, never scanner execution."""

from __future__ import annotations

import contextlib
import copy
import fnmatch
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml


SCAN_ACTION = (
    "SonarSource/sonarqube-scan-action@70bad232163b09d998ea0707ee80c0ec80798c16"
)
ROOT_KEY = "Easton97-Jens_ModSecurity-conector"
CLOUD = "https://sonarcloud.io"


def document(root, name):
    path = root / ".github/workflows" / name
    if not path.is_file():
        return {}
    value = yaml.safe_load(path.read_text())
    return value if isinstance(value, dict) else {}


def properties(root):
    path = root / "sonar-project.properties"
    if not path.is_file():
        return {}
    result = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            if name in result:
                raise AssertionError("duplicate Sonar property")
            result[name] = value
    return result


def events(value):
    return value.get("on", value.get(True, {}))


def assert_sonar_contract(case, workflow, config):
    case.assertEqual(workflow.get("permissions"), {})
    case.assertEqual(config.get("sonar.projectKey"), ROOT_KEY)
    case.assertEqual(config.get("sonar.organization"), "easton97-jens")
    case.assertEqual(config.get("sonar.host.url"), CLOUD)
    case.assertEqual(
        set(config),
        {
            "sonar.projectKey",
            "sonar.organization",
            "sonar.host.url",
            "sonar.sources",
            "sonar.tests",
            "sonar.inclusions",
            "sonar.test.inclusions",
        },
    )
    case.assertNotIn("sonar.coverage.exclusions", config)
    jobs = workflow.get("jobs", {})
    case.assertTrue(jobs, "Root Sonar workflow is required")
    scanners = []
    for job in jobs.values():
        case.assertEqual(job.get("permissions"), {"contents": "read"})
        case.assertNotIn("SONAR_TOKEN", job.get("env", {}))
        case.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            job.get("if", ""),
        )
        for step in job.get("steps", []):
            token = step.get("env", {}).get("SONAR_TOKEN")
            if token is not None:
                case.assertEqual(step.get("uses"), SCAN_ACTION)
                case.assertNotIn("run", step)
                case.assertEqual(token, "${{ secrets.SONAR_TOKEN }}")
            if step.get("uses") == SCAN_ACTION:
                scanners.append(step)
                options = step.get("with", {})
                case.assertEqual(str(options.get("scannerVersion")), "8.5.0.16571")
                case.assertEqual(
                    set(options),
                    {"args", "scannerVersion", "skipSignatureVerification"},
                )
                signature_skip = options["skipSignatureVerification"]
                case.assertTrue(signature_skip is False or signature_skip == "false")
                args = options.get("args", "")
                case.assertIn("-Dsonar.projectKey=" + ROOT_KEY, args)
                case.assertIn("-Dsonar.organization=easton97-jens", args)
                case.assertIn("-Dsonar.host.url=" + CLOUD, args)
                case.assertIn("-Dsonar.qualitygate.wait=true", args)
                case.assertIn("-Dsonar.qualitygate.timeout=600", args)
    case.assertEqual(len(scanners), 1)


class ParentRustWorkflowTests(unittest.TestCase):
    def setUp(self):
        selected = os.environ.get("PARENT_WORKFLOW_TEST_ROOT") or os.environ.get(
            "CONNECTOR_ROOT"
        )
        if not selected:
            raise AssertionError("an explicit Parent source root is required")
        self.root = Path(selected)
        self.assertTrue(self.root.is_absolute())
        self.sonar = document(self.root, "sonarqube.yml")
        self.config = properties(self.root)

    @contextlib.contextmanager
    def sonar_scope_checkout(self, *, missing_scope=None, extra_path=None):
        scopes = ("modsecurity-core", "modsecurity-rs", "modsecurity-connectors")
        paths = (
            "modsecurity-core/src/lib.rs",
            "modsecurity-core/tests/parity.rs",
            "modsecurity-rs/src/lib.rs",
            "modsecurity-connectors/apache/src/lib.rs",
            "modsecurity-connectors/apache/src/lib_tests.rs",
        )
        with tempfile.TemporaryDirectory(prefix="parent-sonar-scope-") as temporary:
            root = Path(temporary)
            selected = [
                path for path in paths
                if missing_scope is None or not path.startswith(missing_scope + "/")
            ]
            for scope in scopes:
                if scope != missing_scope:
                    (root / scope).mkdir()
            if extra_path is not None:
                selected.append(extra_path)
            for relative in selected:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("// actual Rust fixture source\n")
            (root / "sonar-project.properties").write_bytes(
                (self.root / "sonar-project.properties").read_bytes()
            )
            yield root, selected

    def run_sonar_scope_verifier(self, root, paths):
        runs = [
            step.get("run", "")
            for job in self.sonar.get("jobs", {}).values()
            for step in job.get("steps", [])
            if step.get("name") == "Verify the Parent binding and complete Rust source scope"
        ]
        self.assertEqual(len(runs), 1)
        opening = "python3 -I - <<'PY'\n"
        self.assertEqual(runs[0].count(opening), 1)
        body, separator, _ = runs[0].split(opening, 1)[1].partition("\nPY\n")
        self.assertTrue(separator, "workflow-owned scope verifier must be terminated")
        # Only the read-only Git index is projected; the exact workflow program
        # reads real properties/directories and checks every declared Rust path.
        entries = b"".join(
            b"100644 " + b"0" * 40 + b" 0\t" + name.encode("utf-8") + b"\0"
            for name in paths
        )
        output = io.StringIO()
        result = subprocess.CompletedProcess(
            ["git", "ls-files", "--stage", "-z"], 0, stdout=entries
        )
        with (
            contextlib.chdir(root),
            mock.patch.object(subprocess, "run", return_value=result) as git,
            contextlib.redirect_stdout(output),
        ):
            exec(compile(body, "sonarqube.yml:Parent Rust scope", "exec"), {"__name__": "__main__"})
        git.assert_called_once_with(
            ["git", "ls-files", "--stage", "-z"],
            check=True,
            stdout=subprocess.PIPE,
        )
        return output.getvalue()

    def test_sonar_scope_without_root_tests_keeps_crate_local_rust_tests(self):
        with self.sonar_scope_checkout() as (root, paths):
            self.assertFalse((root / "tests").exists())
            output = self.run_sonar_scope_verifier(root, paths)
            self.assertIn(f"all {len(paths)} tracked Rust files", output)
            configured = properties(root)
            for key in ("sonar.sources", "sonar.tests"):
                for scope in filter(None, configured.get(key, "").split(",")):
                    with self.subTest(property=key, scope=scope):
                        self.assertTrue(
                            (root / scope).is_dir(),
                            f"{key} refers to the absent directory {scope}",
                        )
            self.assertTrue((root / "modsecurity-core/tests/parity.rs").is_file())

    def test_sonar_scope_verifier_rejects_missing_configured_source_directory(self):
        with self.sonar_scope_checkout(missing_scope="modsecurity-rs") as (root, paths):
            self.assertFalse((root / "modsecurity-rs").exists())
            with self.assertRaisesRegex(SystemExit, "source directory"):
                self.run_sonar_scope_verifier(root, paths)

    def test_sonar_scope_verifier_rejects_rust_outside_three_retained_scopes(self):
        with self.sonar_scope_checkout(extra_path="tests/orphan.rs") as (root, paths):
            with self.assertRaisesRegex(SystemExit, "outside the Sonar scope"):
                self.run_sonar_scope_verifier(root, paths)

    def test_sonar_uses_root_identity_official_signed_scanner_and_real_gate(self):
        assert_sonar_contract(self, self.sonar, self.config)

    def test_sonar_contract_rejects_wrong_project_host_secret_scope_and_signature(self):
        if not self.sonar or not self.config:
            self.fail("Root Sonar source contract is absent")
        for key, value in (
            ("sonar.projectKey", "foreign-project"),
            ("sonar.host.url", "https://invalid.example"),
            ("sonar.qualitygate.wait", "false"),
        ):
            with self.subTest(property=key), self.assertRaises(AssertionError):
                assert_sonar_contract(self, self.sonar, {**self.config, key: value})
        altered = copy.deepcopy(self.sonar)
        next(iter(altered["jobs"].values())).setdefault("env", {})["SONAR_TOKEN"] = (
            "${{ secrets.SONAR_TOKEN }}"
        )
        with self.assertRaises(AssertionError):
            assert_sonar_contract(self, altered, self.config)
        altered = copy.deepcopy(self.sonar)
        for key, value in (
            ("skipSignatureVerification", True),
            ("skipSignatureVerification", "true"),
            ("scannerBinariesUrl", "https://attacker.invalid/scanner"),
            ("skip-signature-verification", "false"),
        ):
            with self.subTest(scanner_input=key, value=value):
                candidate = copy.deepcopy(altered)
                candidate_scan = next(
                    step
                    for job in candidate["jobs"].values()
                    for step in job["steps"]
                    if step.get("uses") == SCAN_ACTION
                )
                candidate_scan.setdefault("with", {})[key] = value
                with self.assertRaises(AssertionError):
                    assert_sonar_contract(self, candidate, self.config)

    def test_all_current_parent_rust_sources_remain_in_sonar_scope(self):
        scopes = (
            self.config.get("sonar.sources", "")
            + ","
            + self.config.get("sonar.tests", "")
        ).split(",")
        self.assertTrue(any(scopes), "explicit maintained source scope is required")
        exclusions = self.config.get("sonar.exclusions", "").split(",")
        roots = [
            self.root / name
            for name in (
                "modsecurity-rs",
                "modsecurity-core",
                "modsecurity-connectors",
                "tests",
            )
        ]
        files = [path for root in roots for path in root.rglob("*.rs")]
        self.assertTrue(files, "actual Rust source files are required")
        for path in files:
            relative = path.relative_to(self.root).as_posix()
            self.assertTrue(
                any(
                    scope == "."
                    or relative == scope
                    or relative.startswith(scope.rstrip("/") + "/")
                    for scope in scopes
                ),
                relative,
            )
            self.assertFalse(
                any(
                    fnmatch.fnmatchcase(relative, pattern)
                    for pattern in exclusions
                    if pattern
                ),
                relative,
            )

    def test_dependency_codeql_and_secret_pr_checks_include_rust(self):
        for name in (
            "ci-security-osv.yml",
            "ci-security-codeql.yml",
            "ci-security-secrets.yml",
        ):
            with self.subTest(workflow=name):
                branches = (
                    events(document(self.root, name))
                    .get("pull_request", {})
                    .get("branches", [])
                )
                self.assertIn("master", branches)
                self.assertIn("rust", branches)

    def test_recorded_framework_contract_job_has_no_runtime_or_secret_authority(self):
        workflow = document(self.root, "test-rust-framework-contract.yml")
        self.assertEqual(workflow.get("permissions"), {})
        self.assertIn(
            "rust", events(workflow).get("pull_request", {}).get("branches", [])
        )
        self.assertNotIn("pull_request_target", events(workflow))
        for job in workflow.get("jobs", {}).values():
            self.assertEqual(job.get("permissions"), {"contents": "read"})
            self.assertLessEqual(job.get("timeout-minutes", 100), 15)
            for step in job.get("steps", []):
                self.assertNotIn("SONAR_TOKEN", step.get("env", {}))
                code = step.get("run", "")
                self.assertNotIn("--development-framework-revision", code)
                self.assertNotIn("execute_selected(", code)
                self.assertNotIn("cargo ", code)
                self.assertNotIn("git push", code)
        code = "\n".join(
            step.get("run", "")
            for job in workflow.get("jobs", {}).values()
            for step in job.get("steps", [])
        )
        self.assertIn("HEAD:modules/ModSecurity-test-Framework", code)
        self.assertIn(
            "https://github.com/Easton97-Jens/ModSecurity-test-Framework.git", code
        )
        self.assertIn("fsck --strict", code)
        self.assertIn("load_product_inventory", code)
        self.assertIn('expected_product_contract_id="rust-product-v1"', code)
        self.assertIn('binding["standard_combination"] is True', code)
        self.assertIn('"evidence_layer": "source-and-catalog"', code)


if __name__ == "__main__":
    unittest.main()
