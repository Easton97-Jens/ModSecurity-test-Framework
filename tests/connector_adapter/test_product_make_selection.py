"""Exercise real Make argument boundaries; recorders never attest product execution."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

from modsecurity_test_framework.connector_context import connector_root, test_root


PARENT = connector_root()
FRAMEWORK = test_root()
PRODUCT = "rust-product-v1"
PRODUCT_VARIABLE = "CONNECTOR_TEST_PRODUCT_CONTRACT"
EXPECTED_VARIABLE = "CONNECTOR_TEST_EXPECTED_PRODUCT_CONTRACT"
DEVELOPMENT_VARIABLE = "CONNECTOR_TEST_DEVELOPMENT_FRAMEWORK_REVISION"


class ProductMakeSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("TEST_STORAGE_ROOT"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.product = self.root / "product"
        self.product.mkdir(mode=0o700)
        self.capture = self.root / "arguments.jsonl"
        self.recorder = self.root / "argument-recorder"
        interpreter = Path(sys.executable).resolve(strict=True)
        self.recorder.write_text(
            "#!" + str(interpreter) + "\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "if sys.argv[1:2] != ['-c']:\n"
            "    with Path(os.environ['MAKE_ARGUMENT_CAPTURE']).open('a') as out:\n"
            "        out.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        )
        self.recorder.chmod(0o700)
        self.environment = dict(os.environ)
        self.environment.update(
            MAKE_ARGUMENT_CAPTURE=str(self.capture),
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONSAFEPATH="1",
            PYTHONNOUSERSITE="1",
        )
        for name in (
            "MAKEFLAGS",
            "MFLAGS",
            "MAKEOVERRIDES",
            PRODUCT_VARIABLE,
            EXPECTED_VARIABLE,
            DEVELOPMENT_VARIABLE,
        ):
            self.environment.pop(name, None)

    def recorded(self):
        if not self.capture.exists():
            return []
        return [json.loads(line) for line in self.capture.read_text().splitlines()]

    def invoke_framework(
        self, target="test-active", variables=(), extra_environment=None
    ):
        environment = dict(self.environment)
        environment.update(extra_environment or {})
        return subprocess.run(
            [
                "make",
                "--no-print-directory",
                "-f",
                str(FRAMEWORK / "connector_suite/connector.mk"),
                "-C",
                str(self.product),
                target,
                "PYTHON=" + str(self.recorder),
                "FRAMEWORK_ROOT=" + str(FRAMEWORK),
                "TEST_ROOT=" + str(FRAMEWORK),
                "CONNECTOR_REVISION=" + "a" * 40,
                "FRAMEWORK_REVISION=" + "b" * 40,
                "CONNECTOR_TEST_OUTPUT_ROOT=" + str(self.root),
                "RUNNER_TEMP=" + str(self.root),
                *variables,
            ],
            env=environment,
            capture_output=True,
            text=True,
            timeout=20,
        )

    def runner_arguments(self):
        calls = self.recorded()
        self.assertTrue(calls, "the Make target must reach its selected CLI")
        for call in calls:
            self.assertEqual(
                call[:3], ["-P", "-m", "modsecurity_test_framework.connector"]
            )
        return calls

    def assert_contract(self, call, product, expected):
        self.assertEqual(call.count("--product-contract"), 1)
        self.assertEqual(call[call.index("--product-contract") + 1], product)
        self.assertEqual(call.count("--expected-product-contract"), 1)
        self.assertEqual(call[call.index("--expected-product-contract") + 1], expected)

    def test_generic_framework_default_explicitly_preserves_legacy_contract(self):
        completed = self.invoke_framework()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        calls = self.runner_arguments()
        self.assertEqual(len(calls), 1)
        self.assert_contract(calls[0], "legacy-c", "legacy-c")
        self.assertNotIn("--development-framework-revision", calls[0])

    def test_explicit_rust_and_exact_development_revision_reach_the_cli(self):
        revision = "d" * 40
        completed = self.invoke_framework(
            variables=(
                PRODUCT_VARIABLE + "=" + PRODUCT,
                EXPECTED_VARIABLE + "=" + PRODUCT,
                DEVELOPMENT_VARIABLE + "=" + revision,
            )
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        (call,) = self.runner_arguments()
        self.assert_contract(call, PRODUCT, PRODUCT)
        self.assertEqual(call.count("--development-framework-revision"), 1)
        self.assertEqual(
            call[call.index("--development-framework-revision") + 1], revision
        )

    def test_fixed_common_probe_binds_rust_independently_of_generic_legacy_default(
        self,
    ):
        completed = self.invoke_framework(target="test-rust-common-framework-probe")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        calls = self.runner_arguments()
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assert_contract(call, PRODUCT, PRODUCT)
        self.assertIn("--check", calls[0])
        self.assertEqual(
            [
                calls[1][index + 1]
                for index, value in enumerate(calls[1])
                if value == "--execution"
            ],
            [
                "common.header-valid-length",
                "common.header-duplicate-length",
                "rust.common.header-overflow-length",
            ],
        )

    def test_unknown_mismatched_and_make_executable_product_values_start_no_runner(
        self,
    ):
        marker = self.root / "must-not-be-created"
        for value in (
            "",
            "legacy-c",
            "legacy-c rust-product-v1",
            "unknown",
            "$(shell touch " + str(marker) + ")",
        ):
            with self.subTest(product=value):
                self.capture.unlink(missing_ok=True)
                completed = self.invoke_framework(
                    variables=(
                        PRODUCT_VARIABLE + "=" + value,
                        EXPECTED_VARIABLE + "=" + PRODUCT,
                    )
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(self.recorded(), [])
                self.assertFalse(marker.exists())

    def test_short_uppercase_or_legacy_development_revision_starts_no_runner(self):
        marker = self.root / "development-must-not-execute"
        for product, revision in (
            (PRODUCT, "abc"),
            (PRODUCT, "D" * 40),
            # GNU Make consumes assignment-leading space; inner space is data.
            (PRODUCT, "d" * 20 + " " + "d" * 20),
            (PRODUCT, "d" * 40 + " "),
            (PRODUCT, "$(shell touch " + str(marker) + ")"),
            ("legacy-c", "d" * 40),
        ):
            with self.subTest(product=product, revision=revision):
                self.capture.unlink(missing_ok=True)
                completed = self.invoke_framework(
                    variables=(
                        PRODUCT_VARIABLE + "=" + product,
                        EXPECTED_VARIABLE + "=" + product,
                        DEVELOPMENT_VARIABLE + "=" + revision,
                    )
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(self.recorded(), [])
                self.assertFalse(marker.exists())

    def test_environment_cannot_silently_select_a_development_product(self):
        completed = self.invoke_framework(
            extra_environment={
                PRODUCT_VARIABLE: PRODUCT,
                EXPECTED_VARIABLE: PRODUCT,
                DEVELOPMENT_VARIABLE: "d" * 40,
            }
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(self.recorded(), [])

    def test_make_e_cannot_replace_internal_product_validation_helpers(self):
        completed = self.invoke_framework(
            extra_environment={
                "MAKEFLAGS": "-e",
                "FRAMEWORK_PRODUCT_INPUTS": "",
                "FRAMEWORK_DEVELOPMENT_NONHEX": "",
                PRODUCT_VARIABLE: PRODUCT,
                EXPECTED_VARIABLE: PRODUCT,
                DEVELOPMENT_VARIABLE: "d" * 40,
            }
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(self.recorded(), [])

    def test_make_e_cannot_replace_computed_product_or_development_arguments(self):
        revision = "d" * 40
        for key, value in (
            (
                "FRAMEWORK_PRODUCT_ARGS",
                "--product-contract legacy-c --expected-product-contract legacy-c",
            ),
            (
                "FRAMEWORK_DEVELOPMENT_ARG",
                "--development-framework-revision " + "e" * 40,
            ),
        ):
            with self.subTest(carrier=key):
                self.capture.unlink(missing_ok=True)
                completed = self.invoke_framework(
                    variables=(
                        PRODUCT_VARIABLE + "=" + PRODUCT,
                        EXPECTED_VARIABLE + "=" + PRODUCT,
                        DEVELOPMENT_VARIABLE + "=" + revision,
                    ),
                    extra_environment={"MAKEFLAGS": "-e", key: value},
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                (call,) = self.runner_arguments()
                self.assert_contract(call, PRODUCT, PRODUCT)
                self.assertEqual(call.count("--development-framework-revision"), 1)
                self.assertEqual(
                    call[call.index("--development-framework-revision") + 1], revision
                )

    def direct_workflow_calls(self, filename, step_names):
        workflow = yaml.safe_load((PARENT / ".github/workflows" / filename).read_text())
        steps = [step for job in workflow["jobs"].values() for step in job["steps"]]
        selected = [step for step in steps if step.get("name") in step_names]
        self.assertEqual(len(selected), len(step_names))
        binary_root = self.root / "workflow-bin"
        binary_root.mkdir(mode=0o700)
        for name in ("python3", "make"):
            (binary_root / name).symlink_to(self.recorder)
        environment = dict(self.environment)
        environment["PATH"] = str(binary_root) + os.pathsep + os.environ["PATH"]
        environment["PYTHONPYCACHEPREFIX"] = str(self.root / "pycache")
        for step in selected:
            completed = subprocess.run(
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
                cwd=PARENT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
        calls = [
            call
            for call in self.recorded()
            if any(value.endswith("/run-active-tests.py") for value in call)
        ]
        self.assertEqual(len(calls), len(step_names))
        for call in calls:
            self.assert_contract(call, PRODUCT, PRODUCT)
            self.assertNotIn("--development-framework-revision", call)
        return calls

    def test_security_workflow_direct_calls_bind_the_rust_consumer(self):
        self.direct_workflow_calls(
            "ci-security-workflow-lint.yml",
            (
                "Validate CI-security workflow contracts",
                "Execute all four inventoried scanner fixture controls",
            ),
        )

    def test_python_workflow_direct_call_binds_the_rust_consumer(self):
        self.direct_workflow_calls(
            "update-python-version.yml", ("Run focused Python version contracts",)
        )

    def test_parent_thin_dispatcher_passes_both_literal_rust_values(self):
        completed = subprocess.run(
            [
                "make",
                "--no-print-directory",
                "-C",
                str(PARENT),
                "check-runtime-path-policy",
                "MAKE=" + str(self.recorder),
                "PYTHON=" + str(Path(sys.executable).resolve(strict=True)),
                "PYTHON_ENV_AUTO=0",
                "SECURITY_TOOLS_AUTO=0",
                "FRAMEWORK_ROOT=" + str(FRAMEWORK),
                "CONNECTOR_TEST_OUTPUT_ROOT=" + str(self.root),
            ],
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        (call,) = self.recorded()
        self.assertIn(PRODUCT_VARIABLE + "=" + PRODUCT, call)
        self.assertIn(EXPECTED_VARIABLE + "=" + PRODUCT, call)
        self.assertIn("check-runtime-path-policy", call)


if __name__ == "__main__":
    unittest.main()
