"""Runtime product dispatch units and real shell argv replay; no host/WAF proof."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.connector_context import ConnectorContext, load_source


FRAMEWORK = Path(__file__).resolve().parents[2]
CHECKER = (
    FRAMEWORK
    / "connector_suite/modsecurity_connector_ci/checks/security/check-runtime-path-policy.py"
)
WRAPPER = (
    FRAMEWORK
    / "connector_suite/modsecurity_connector_ci/checks/security/run-active-runtime-path-policy.sh"
)
RUST = "rust-product-v1"
LEGACY = "legacy-c"
DEVELOPMENT = "a" * 40


def policy_execution(name):
    return {
        "id": "runtime-path." + name,
        "groups": ["runtime-path-policy"],
        "selector": {
            "kind": "native",
            "script": "ci/checks/security/run-active-runtime-path-policy.sh",
            "args": [name],
        },
        "cases": [{"id": "runtime-path." + name + ".case"}],
    }


class RuntimePolicyProductCliTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.checker = load_source(CHECKER)
        self.context = ConnectorContext(
            Path(os.environ["CONNECTOR_ROOT"]),
            FRAMEWORK,
            os.environ["CONNECTOR_REVISION"],
            "h1",
            self.base,
        )
        self.inventory = SimpleNamespace(
            executions=tuple(
                policy_execution(name) for name in self.checker.ACTIVE_POLICY_CASES
            )
        )
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        recheck = mock.patch.object(active, "_recheck_bindings")
        self.recheck = recheck.start()
        self.addCleanup(recheck.stop)

    def invoke(self, arguments):
        with (
            mock.patch.object(sys, "argv", [str(CHECKER), *arguments]),
            redirect_stdout(self.stdout),
            redirect_stderr(self.stderr),
        ):
            return self.checker.main()

    def rust_arguments(self, name="python-allowed", development=None):
        arguments = [
            "--case",
            name,
            "--product-contract",
            RUST,
            "--expected-product-contract",
            RUST,
        ]
        if development is not None:
            arguments.extend(("--development-framework-revision", development))
        return arguments

    def assert_rust_case(self, name, development=None):
        order = []
        self.recheck.side_effect = lambda value: order.append("recheck")

        def admitted(*args, **kwargs):
            order.append("admission")
            return self.inventory

        with (
            mock.patch.object(
                ConnectorContext, "from_environment", return_value=self.context
            ),
            mock.patch.object(
                active, "load_product_inventory", side_effect=admitted
            ) as product,
            mock.patch.object(active, "load_inventory") as legacy,
            mock.patch.object(
                self.checker,
                "selected_policy_case",
                side_effect=lambda value: order.append(value),
            ) as body,
        ):
            self.assertEqual(self.invoke(self.rust_arguments(name, development)), 0)
        product.assert_called_once_with(
            self.context,
            expected_product_contract_id=RUST,
            development_framework_revision=development,
        )
        legacy.assert_not_called()
        body.assert_called_once_with(name)
        self.recheck.assert_called_once_with(self.inventory)
        self.assertEqual(order, ["admission", "recheck", name])
        self.assertEqual(
            self.stdout.getvalue(), f"check-runtime-path-policy: {name} PASS\n"
        )

    def test_explicit_rust_python_allowed_uses_canonical_admission_before_body(self):
        self.assert_rust_case("python-allowed")

    def test_explicit_rust_python_blocked_keeps_its_original_body(self):
        self.assert_rust_case("python-blocked")

    def test_explicit_rust_shell_allowed_keeps_its_original_body(self):
        self.assert_rust_case("shell-allowed")

    def test_explicit_rust_shell_blocked_keeps_its_original_body(self):
        self.assert_rust_case("shell-blocked")

    def test_exact_development_revision_reaches_independent_admission(self):
        self.assert_rust_case("python-allowed", DEVELOPMENT)

    def test_canonical_admission_failure_never_reaches_a_policy_body(self):
        with (
            mock.patch.object(
                ConnectorContext, "from_environment", return_value=self.context
            ),
            mock.patch.object(
                active,
                "load_product_inventory",
                side_effect=active.InventoryError("unselected source changed"),
            ) as product,
            mock.patch.object(active, "load_inventory") as legacy,
            mock.patch.object(self.checker, "selected_policy_case") as body,
            self.assertRaises(SystemExit) as stopped,
        ):
            self.invoke(self.rust_arguments())
        self.assertEqual(stopped.exception.code, 1)
        product.assert_called_once()
        legacy.assert_not_called()
        body.assert_not_called()
        self.assertIn("unselected source changed", self.stdout.getvalue())

    def test_absent_or_duplicated_runtime_selector_never_reaches_body(self):
        for rows in ((), (policy_execution("python-allowed"),) * 2):
            with (
                self.subTest(rows=len(rows)),
                mock.patch.object(
                    ConnectorContext, "from_environment", return_value=self.context
                ),
                mock.patch.object(
                    active,
                    "load_product_inventory",
                    return_value=SimpleNamespace(executions=rows),
                ) as product,
                mock.patch.object(self.checker, "selected_policy_case") as body,
                self.assertRaises(SystemExit) as stopped,
            ):
                self.invoke(self.rust_arguments())
            self.assertEqual(stopped.exception.code, 1)
            product.assert_called_once()
            body.assert_not_called()

    def test_zero_or_multiple_expanded_cases_never_reach_body(self):
        for cases in ([], [{"id": "one"}, {"id": "two"}]):
            row = {**policy_execution("python-allowed"), "cases": cases}
            with (
                self.subTest(cases=len(cases)),
                mock.patch.object(
                    ConnectorContext, "from_environment", return_value=self.context
                ),
                mock.patch.object(
                    active,
                    "load_product_inventory",
                    return_value=SimpleNamespace(executions=(row,)),
                ) as product,
                mock.patch.object(self.checker, "selected_policy_case") as body,
                self.assertRaises(SystemExit) as stopped,
            ):
                self.invoke(self.rust_arguments())
            self.assertEqual(stopped.exception.code, 1)
            product.assert_called_once()
            body.assert_not_called()

    def test_omitted_product_remains_legacy_despite_ambient_rust_inputs(self):
        with (
            mock.patch.dict(
                os.environ,
                {
                    "CONNECTOR_TEST_PRODUCT_CONTRACT": RUST,
                    "PRODUCT_CONTRACT_ID": RUST,
                    "RUST_COMMON_DEVELOPMENT_FRAMEWORK_REVISION": DEVELOPMENT,
                },
            ),
            mock.patch.object(active, "load_product_inventory") as product,
            mock.patch.object(
                active, "load_inventory", return_value=self.inventory
            ) as legacy,
            mock.patch.object(self.checker, "selected_policy_case") as body,
        ):
            self.assertEqual(self.invoke(["--case", "python-allowed"]), 0)
        legacy.assert_called_once_with(self.context.connector)
        product.assert_not_called()
        body.assert_called_once_with("python-allowed")

    def test_legacy_dispatch_without_case_keeps_its_original_argv(self):
        with mock.patch.object(
            self.checker.os, "execv", side_effect=RuntimeError("recorded exec")
        ) as execute:
            with self.assertRaisesRegex(RuntimeError, "recorded exec"):
                self.invoke([])
        self.assertEqual(execute.call_args.args[0], sys.executable)
        self.assertEqual(
            execute.call_args.args[1][-2:], ["--group", "runtime-path-policy"]
        )
        self.assertNotIn("--product-contract", execute.call_args.args[1])

    def test_rust_dispatch_admits_before_exec_and_keeps_captured_revision(self):
        order = []
        self.recheck.side_effect = lambda value: order.append("recheck")

        def admitted(*args, **kwargs):
            order.append("admission")
            return self.inventory

        def dispatched(*args):
            order.append("exec")
            raise RuntimeError("recorded exec")

        arguments = self.rust_arguments(development=DEVELOPMENT)[2:]
        with (
            mock.patch.object(
                ConnectorContext, "from_environment", return_value=self.context
            ),
            mock.patch.object(
                active, "load_product_inventory", side_effect=admitted
            ) as product,
            mock.patch.object(active, "load_inventory") as legacy,
            mock.patch.object(
                self.checker.os, "execv", side_effect=dispatched
            ) as execute,
            self.assertRaisesRegex(RuntimeError, "recorded exec"),
        ):
            self.invoke(arguments)
        product.assert_called_once_with(
            self.context,
            expected_product_contract_id=RUST,
            development_framework_revision=DEVELOPMENT,
        )
        legacy.assert_not_called()
        self.recheck.assert_called_once_with(self.inventory)
        self.assertEqual(order, ["admission", "recheck", "exec"])
        argv = execute.call_args.args[1]
        self.assertEqual(
            argv[-8:],
            [
                "--group",
                "runtime-path-policy",
                "--product-contract",
                RUST,
                "--expected-product-contract",
                RUST,
                "--development-framework-revision",
                DEVELOPMENT,
            ],
        )

    def test_rust_dispatch_admission_failure_never_executes(self):
        with (
            mock.patch.object(
                ConnectorContext, "from_environment", return_value=self.context
            ),
            mock.patch.object(
                active,
                "load_product_inventory",
                side_effect=active.InventoryError("wrong Framework identity"),
            ) as product,
            mock.patch.object(self.checker.os, "execv") as execute,
            self.assertRaises(SystemExit) as stopped,
        ):
            self.invoke(self.rust_arguments()[2:])
        self.assertEqual(stopped.exception.code, 1)
        product.assert_called_once()
        execute.assert_not_called()

    def test_explicit_legacy_full_mode_keeps_its_on_demand_control(self):
        order = []
        with (
            mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}),
            mock.patch.object(active, "load_product_inventory") as product,
            mock.patch.object(active, "load_inventory") as legacy,
            mock.patch.object(
                self.checker,
                "check_python_policy",
                side_effect=lambda: order.append("python"),
            ) as python,
            mock.patch.object(
                self.checker,
                "check_shell_policy",
                side_effect=lambda: order.append("shell"),
            ) as shell,
        ):
            self.assertEqual(self.invoke(["--on-demand-full"]), 0)
        product.assert_not_called()
        legacy.assert_not_called()
        python.assert_called_once_with()
        shell.assert_called_once_with()
        self.assertEqual(order, ["python", "shell"])
        self.assertEqual(
            self.stdout.getvalue(),
            "check-runtime-path-policy: full on-demand catalog PASS\n",
        )

    def test_missing_consumer_mismatch_unknown_duplicate_and_bad_revision_fail_before_admission(
        self,
    ):
        invalid = (
            [*self.rust_arguments(), "--case", "shell-allowed"],
            [
                "--on-demand-full",
                "--product-contract",
                RUST,
                "--expected-product-contract",
                RUST,
            ],
            ["--case", "python-allowed", "--product-contract", RUST],
            [*self.rust_arguments(), "--expected-product-contract", LEGACY],
            [*self.rust_arguments(), "--product-contract", RUST],
            [*self.rust_arguments(), "--development-framework-revision", "a" * 39],
            [*self.rust_arguments(), "--development-framework-revision", "A" * 40],
            [
                *self.rust_arguments(),
                "--development-framework-revision",
                " " + DEVELOPMENT,
            ],
            [
                *self.rust_arguments(),
                "--development-framework-revision",
                DEVELOPMENT + " ",
            ],
            [
                *self.rust_arguments(),
                "--development-framework-revision",
                DEVELOPMENT,
                "--development-framework-revision",
                DEVELOPMENT,
            ],
            [
                "--case",
                "python-allowed",
                "--product-contract",
                LEGACY,
                "--expected-product-contract",
                LEGACY,
                "--development-framework-revision",
                DEVELOPMENT,
            ],
            [
                "--case",
                "python-allowed",
                "--product-contract",
                "unknown",
                "--expected-product-contract",
                RUST,
            ],
            [
                "--case",
                "python-allowed",
                "--product",
                RUST,
                "--expected-product-contract",
                RUST,
            ],
        )
        for arguments in invalid:
            with (
                self.subTest(arguments=arguments),
                mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}),
                mock.patch.object(self.checker, "check_python_policy") as python,
                mock.patch.object(self.checker, "check_shell_policy") as shell,
                mock.patch.object(active, "load_product_inventory") as product,
                mock.patch.object(active, "load_inventory") as legacy,
                mock.patch.object(self.checker, "selected_policy_case") as body,
                mock.patch.object(self.checker.os, "execv") as execute,
                self.assertRaises(SystemExit) as stopped,
            ):
                self.invoke(arguments)
            self.assertEqual(stopped.exception.code, 2)
            python.assert_not_called()
            shell.assert_not_called()
            product.assert_not_called()
            legacy.assert_not_called()
            body.assert_not_called()
            execute.assert_not_called()

    def test_full_source_recheck_failure_never_reaches_a_case_or_dispatch(self):
        for arguments in (self.rust_arguments(), self.rust_arguments()[2:]):
            with (
                self.subTest(arguments=arguments),
                mock.patch.object(
                    ConnectorContext, "from_environment", return_value=self.context
                ),
                mock.patch.object(
                    active, "load_product_inventory", return_value=self.inventory
                ),
                mock.patch.object(active, "load_inventory") as legacy,
                mock.patch.object(self.checker, "selected_policy_case") as body,
                mock.patch.object(self.checker.os, "execv") as child,
                self.assertRaises(SystemExit) as stopped,
            ):
                self.recheck.side_effect = active.InventoryError(
                    "unselected source metadata drift"
                )
                self.invoke(arguments)
            self.assertEqual(stopped.exception.code, 1)
            legacy.assert_not_called()
            body.assert_not_called()
            child.assert_not_called()

    def test_legacy_full_mode_still_requires_explicit_opt_in(self):
        with (
            mock.patch.dict(os.environ),
            mock.patch.object(self.checker, "check_python_policy") as python,
            mock.patch.object(self.checker, "check_shell_policy") as shell,
            self.assertRaises(SystemExit) as stopped,
        ):
            os.environ.pop("ON_DEMAND_TESTS", None)
            self.invoke(["--on-demand-full"])
        self.assertEqual(stopped.exception.code, 2)
        python.assert_not_called()
        shell.assert_not_called()

    def test_context_root_drift_is_rejected_before_product_admission_or_body(self):
        for connector, tests in (
            (Path("/different-product"), FRAMEWORK),
            (self.context.connector, Path("/different-framework")),
        ):
            context = ConnectorContext(
                connector, tests, self.context.revision, "h1", self.base
            )
            with (
                self.subTest(connector=connector, tests=tests),
                mock.patch.object(
                    ConnectorContext, "from_environment", return_value=context
                ),
                mock.patch.object(active, "load_product_inventory") as product,
                mock.patch.object(active, "load_inventory") as legacy,
                mock.patch.object(self.checker, "selected_policy_case") as body,
                self.assertRaises(SystemExit) as stopped,
            ):
                self.invoke(self.rust_arguments())
            self.assertEqual(stopped.exception.code, 1)
            product.assert_not_called()
            legacy.assert_not_called()
            body.assert_not_called()

    def test_duplicated_legacy_full_flag_is_rejected_before_any_body(self):
        with (
            mock.patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}),
            mock.patch.object(self.checker, "check_python_policy") as python,
            mock.patch.object(self.checker, "check_shell_policy") as shell,
            self.assertRaises(SystemExit) as stopped,
        ):
            self.invoke(["--on-demand-full", "--on-demand-full"])
        self.assertEqual(stopped.exception.code, 2)
        python.assert_not_called()
        shell.assert_not_called()


class NativeRuntimeCapturedIdentityTests(unittest.TestCase):
    """Mocked process witnesses test argv/context propagation, not host execution."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name)
        self.context = ConnectorContext(
            Path(os.environ["CONNECTOR_ROOT"]),
            FRAMEWORK,
            os.environ["CONNECTOR_REVISION"],
            "h1",
            self.output,
        )

    def replay(self, selector, development, *, product=True):
        execution = {**policy_execution("shell-blocked"), "selector": selector}
        contract = SimpleNamespace(
            context=self.context,
            id=RUST,
            framework_revision=development or "b" * 40,
            development_framework_revision=development,
        )
        admission = SimpleNamespace(contract=contract) if product else None
        inventory = active.Inventory(
            self.context.connector,
            "a" * 64,
            (execution,),
            (execution["cases"][0]["id"],),
            product_admission=admission,
        )
        calls = []

        def process(command, working_directory, environment, stream, **kwargs):
            calls.append((command, working_directory, environment))
            stream.write("mock process witness\n")
            return 0

        with (
            mock.patch.object(active, "_recheck_bindings") as recheck,
            mock.patch.object(
                active.products,
                "owned_source_path",
                return_value=(
                    "framework",
                    FRAMEWORK
                    / "connector_suite/modsecurity_connector_ci"
                    / selector["script"].removeprefix("ci/"),
                ),
            ),
            mock.patch.object(active, "_run_child", side_effect=process),
            mock.patch.dict(
                os.environ,
                {
                    "CONNECTOR_TEST_PRODUCT_CONTRACT": LEGACY,
                    "RUST_COMMON_DEVELOPMENT_FRAMEWORK_REVISION": "c" * 40,
                    "PYTHON": "/late-ambient-python",
                    "CONNECTOR_ROOT": "/late-ambient-root",
                    "CONNECTOR_REVISION": "d" * 40,
                },
            ),
            redirect_stdout(io.StringIO()),
        ):
            if not product:
                # The Legacy branch still resolves its original command at the
                # explicitly supplied product root; the child is only witnessed.
                with mock.patch.object(
                    active,
                    "execution_command",
                    return_value=(
                        ["sh", str(WRAPPER), *selector["args"]],
                        self.context.connector,
                    ),
                ):
                    active.run_execution(inventory, execution, self.output, False, True)
            else:
                active.run_execution(inventory, execution, self.output, False, True)
        self.assertEqual(recheck.call_count, 2)
        self.assertEqual(len(calls), 1)
        return calls[0]

    def test_native_runtime_forwards_captured_development_context_without_tool_flags(
        self,
    ):
        command, directory, environment = self.replay(
            policy_execution("shell-blocked")["selector"], DEVELOPMENT
        )
        self.assertEqual(
            command,
            [
                "sh",
                str(WRAPPER),
                "shell-blocked",
                "--product-contract",
                RUST,
                "--expected-product-contract",
                RUST,
                "--development-framework-revision",
                DEVELOPMENT,
            ],
        )
        self.assertEqual(directory, self.context.connector)
        self.assertEqual(environment["CONNECTOR_ROOT"], str(self.context.connector))
        self.assertEqual(environment["CONNECTOR_REVISION"], self.context.revision)
        self.assertEqual(environment["FRAMEWORK_REVISION"], DEVELOPMENT)
        self.assertEqual(environment["CONNECTOR_TEST_PROFILE"], "h1")
        self.assertEqual(environment["PYTHON"], sys.executable)
        self.assertEqual(
            environment["CONNECTOR_TEST_OUTPUT_ROOT"], str(self.context.output)
        )

    def test_standard_native_runtime_never_inherits_a_development_override(self):
        command, _, _ = self.replay(policy_execution("shell-blocked")["selector"], None)
        self.assertEqual(
            command,
            [
                "sh",
                str(WRAPPER),
                "shell-blocked",
                "--product-contract",
                RUST,
                "--expected-product-contract",
                RUST,
            ],
        )
        self.assertNotIn("--development-framework-revision", command)

    def test_other_rust_native_command_keeps_its_original_argv(self):
        selector = {
            "kind": "native",
            "script": "ci/checks/security/check-workflow-fixture.sh",
            "args": ["safe"],
        }
        command, _, _ = self.replay(selector, DEVELOPMENT)
        self.assertEqual(
            command,
            [
                "sh",
                str(
                    FRAMEWORK
                    / "connector_suite/modsecurity_connector_ci/checks/security/check-workflow-fixture.sh"
                ),
                "safe",
            ],
        )

    def test_legacy_native_command_keeps_its_original_argv(self):
        command, _, _ = self.replay(
            policy_execution("shell-blocked")["selector"], None, product=False
        )
        self.assertEqual(command, ["sh", str(WRAPPER), "shell-blocked"])


class RuntimePolicyWrapperArgvTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP"))
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.capture = self.base / "argv"
        recorder = self.base / "python-recorder"
        recorder.write_text('#!/bin/sh\nprintf "%s\\0" "$@" > "$CAPTURE_PATH"\n')
        recorder.chmod(0o700)
        self.environment = {
            "PATH": "/usr/bin:/bin",
            "TEST_ROOT": str(FRAMEWORK),
            "CONNECTOR_ROOT": os.environ["CONNECTOR_ROOT"],
            "CONNECTOR_REVISION": os.environ["CONNECTOR_REVISION"],
            "PYTHON": str(recorder),
            "CAPTURE_PATH": str(self.capture),
        }

    def run_wrapper(self, arguments):
        return subprocess.run(
            ["/bin/sh", str(WRAPPER), *arguments],
            env=self.environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )

    def test_real_wrapper_preserves_explicit_product_consumer_and_development_argv(
        self,
    ):
        flags = [
            "--product-contract",
            RUST,
            "--expected-product-contract",
            RUST,
            "--development-framework-revision",
            DEVELOPMENT,
        ]
        completed = self.run_wrapper(["shell-blocked", *flags])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        argv = self.capture.read_bytes().decode().rstrip("\0").split("\0")
        self.assertEqual(argv, ["-P", str(CHECKER), "--case", "shell-blocked", *flags])

    def test_real_wrapper_keeps_legacy_default_argv(self):
        completed = self.run_wrapper(["python-allowed"])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        argv = self.capture.read_bytes().decode().rstrip("\0").split("\0")
        self.assertEqual(argv, ["-P", str(CHECKER), "--case", "python-allowed"])

    def test_real_wrapper_rejects_invalid_flags_before_python(self):
        flags = ["--product-contract", RUST, "--expected-product-contract", RUST]
        variants = (
            [*flags, "--case", "shell-allowed"],
            [*flags, "--product-contract", RUST],
            [*flags, "--expected-product-contract", RUST],
            ["--product-contract", RUST],
            ["--product", RUST, "--expected-product-contract", RUST],
            ["--product-contract", LEGACY, "--expected-product-contract", RUST],
            [*flags, "--development-framework-revision", "a" * 39],
            [*flags, "--development-framework-revision", "A" * 40],
            [*flags, "--development-framework-revision", " " + "a" * 39],
            [*flags, "--development-framework-revision", " " + DEVELOPMENT],
            [*flags, "--development-framework-revision", DEVELOPMENT + " "],
            [
                *flags,
                "--development-framework-revision",
                DEVELOPMENT,
                "--development-framework-revision",
                DEVELOPMENT,
            ],
            ["--development-framework-revision", DEVELOPMENT],
            [*flags, "--on-demand-full"],
            ["unexpected-positional"],
            ["--product-contract"],
        )
        for arguments in variants:
            with self.subTest(arguments=arguments):
                self.capture.unlink(missing_ok=True)
                completed = self.run_wrapper(["python-allowed", *arguments])
                self.assertEqual(completed.returncode, 2)
                self.assertFalse(self.capture.exists())

    def test_real_wrapper_rejects_an_unknown_scenario_before_python(self):
        completed = self.run_wrapper(["unknown", "--product-contract", RUST])
        self.assertEqual(completed.returncode, 2)
        self.assertFalse(self.capture.exists())
        self.assertIn(b"unknown active runtime-path case", completed.stderr)


if __name__ == "__main__":
    unittest.main()
