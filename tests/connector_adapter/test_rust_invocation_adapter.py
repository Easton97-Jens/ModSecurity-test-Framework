"""Contract tests for the real Rust workspace runner and persisted receipts."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework.connector_context import ConnectorContext
from connector_native_tests import rust_invoke, rust_receipts
from tests.connector_adapter.test_rust_receipts import (
    case, inventory_document, output, passing_events, suite,
)


class RustInvocationAdapterTests(unittest.TestCase):
    def test_cargo_events_require_matching_terminals_and_report_ignored_tests(self):
        inventory = rust_receipts.nextest_inventory(json.dumps(
            inventory_document(("passes", "ignored"), ("ignored",))))
        events = [output({"reason": "build-finished", "success": True}, suite("started", 2),
                         case("passes", "started"), case("ignored", "started"),
                         case("ignored", "ignored"), case("passes", "ok"), suite("ok", passed=1, ignored=1))]
        observed = rust_receipts.nextest_result(events[0], inventory)
        self.assertEqual(observed["counts"]["passed"], 1)
        self.assertEqual(observed["counts"]["ignored"], 1)
        self.assertEqual(len(observed["tests"]), 2)

    def test_cargo_receipt_rejects_malformed_or_incomplete_events(self):
        inventory = rust_receipts.nextest_inventory(json.dumps(inventory_document()))
        for text in ("{invalid json\n", output({"reason": "build-finished", "success": True}),
                     output(*passing_events()[:-1])):
            with self.subTest(text=text), self.assertRaises(rust_invoke.RustReceiptError):
                rust_receipts.nextest_result(text, inventory)

    def test_compile_failure_is_recorded_as_setup_failure(self):
        observed = rust_receipts.nextest_result(
            output({"reason": "build-finished", "success": False}),
            rust_receipts.nextest_inventory(json.dumps(inventory_document())))
        self.assertFalse(observed["build_success"])
        self.assertEqual(observed["counts"]["event_starts"], 0)
        self.assertEqual(observed["tests"], [])

    def invoke(self, *, failure=None, source_changed=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        connector, framework, output_root, build = (root / name for name in
                                                    ("connector", "framework", "output", "build"))
        for directory in (connector, framework, output_root, build):
            directory.mkdir()
        (connector / "Cargo.toml").write_text("[workspace]\nmembers=[]\n")
        (connector / "Cargo.lock").write_text("version=4\n")
        context = ConnectorContext(connector, framework, "a" * 40, "rust-workspace", output_root)
        clock, timeouts, commands = [100.0], [], []
        build_event = output({"reason": "build-finished", "success": True})
        metadata = {"version": 1, "workspace_root": str(connector), "workspace_members": ["id"],
                    "packages": [{"id": "id", "name": "receipt-fixture", "targets": [{"doctest": True}]}]}
        chunks = [
            "cargo-nextest 0.9.154\n",
            json.dumps(metadata),
            json.dumps(inventory_document()),
            output(*passing_events()),
            build_event + "0 tests, 0 benchmarks\n",
            build_event + "running 0 tests\n"
            + "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n",
        ]

        def child(command, cwd, environment, stream, *, timeout, stderr):
            self.assertEqual(cwd, connector)
            self.assertEqual(environment["CARGO_TARGET_DIR"], str(build / "cargo-target"))
            self.assertEqual(environment["NEXTEST_EXPERIMENTAL_LIBTEST_JSON"], "1")
            self.assertIsNotNone(stderr)
            index = len(commands)
            commands.append(command)
            timeouts.append(timeout)
            clock[0] += 1
            if failure == "timeout":
                stream.write("partial diagnostic\n")
                raise subprocess.TimeoutExpired(command, timeout)
            if failure == "version":
                stream.write("cargo-nextest 0.9.153\n")
                return 0
            if failure == "compile" and index == 3:
                stream.write(output({"reason": "build-finished", "success": False}))
                return 100
            stderr.write("human diagnostic\n")
            stream.write(chunks[index])
            return 0

        stdout, stderr = io.StringIO(), io.StringIO()
        source_calls = [0]

        def fingerprint(_root):
            source_calls[0] += 1
            return "e" * 64 if source_changed and source_calls[0] > 1 else "c" * 64

        with (patch.dict(os.environ, {"CARGO_TARGET_DIR": str(build / "cargo-target")}),
              patch.object(rust_invoke.ConnectorContext, "from_environment", return_value=context),
              patch.object(rust_invoke, "framework_revision", return_value="b" * 40),
              patch.object(rust_invoke, "validate_checkout", return_value=connector),
              patch.object(rust_invoke, "_dirty", return_value=True),
              patch.object(rust_invoke, "_rust_sources", side_effect=fingerprint),
              patch.object(rust_invoke, "_framework_sources", return_value={"runner.py": "d" * 64}),
              patch.object(rust_invoke.time, "monotonic", side_effect=lambda: clock[0]),
              patch.object(rust_invoke.active, "validate_output_root", side_effect=lambda _root, path: path),
              patch.object(rust_invoke.active, "_run_child", side_effect=child),
              redirect_stdout(stdout), redirect_stderr(stderr)):
            status = rust_invoke.main()
        receipt = json.loads(stdout.getvalue())
        run_directory = Path(receipt["output_directory"])
        persisted = json.loads((run_directory / "summary.json").read_text())
        self.assertEqual(persisted, receipt)
        self.assertEqual(stat.S_IMODE((run_directory / "summary.json").stat().st_mode), 0o600)
        self.assertTrue(run_directory.is_relative_to(output_root))
        return status, receipt, commands, timeouts, run_directory

    def test_runner_writes_revision_bound_receipt_outside_checkouts(self):
        status, receipt, commands, timeouts, directory = self.invoke()
        self.assertEqual(status, 0)
        self.assertEqual(receipt["schema_version"], 2)
        self.assertEqual(receipt["status"], "passed")
        self.assertEqual(receipt["connector_revision"], "a" * 40)
        self.assertEqual(receipt["framework_revision"], "b" * 40)
        self.assertTrue(receipt["connector_worktree_dirty"])
        self.assertTrue(receipt["framework_worktree_dirty"])
        self.assertEqual(receipt["manifest"], "Cargo.toml")
        self.assertEqual(receipt["observed"]["counts"]["passed"], 1)
        self.assertEqual(receipt["observed"]["doctest_packages"], ["receipt-fixture"])
        self.assertEqual(timeouts, [600, 599, 598, 597, 596, 595])
        self.assertIn("--no-fail-fast", commands[3])
        self.assertIn("--locked", commands[3])
        self.assertIn("--message-format-version", commands[3])
        self.assertEqual(commands[3][commands[3].index("--retries") + 1], "0")
        for stage in receipt["stages"]:
            self.assertEqual(stage["exit_code"], 0)
            self.assertEqual((directory / stage["stderr"]).read_text(), "human diagnostic\n")
            self.assertNotIn("human diagnostic", (directory / stage["stdout"]).read_text())
            self.assertEqual(stat.S_IMODE((directory / stage["stdout"]).stat().st_mode), 0o600)

    def test_runtime_build_failure_is_a_persisted_setup_failure(self):
        status, receipt, commands, _, _ = self.invoke(failure="compile")
        self.assertEqual(status, 100)
        self.assertEqual(receipt["status"], "setup_failed")
        self.assertFalse(receipt["observed"]["nextest"]["build_success"])
        self.assertEqual(len(commands), 4)

    def test_timeout_keeps_partial_log_and_never_starts_another_stage(self):
        status, receipt, commands, _, directory = self.invoke(failure="timeout")
        self.assertEqual(status, 124)
        self.assertEqual(receipt["status"], "timed_out")
        self.assertEqual(len(commands), 1)
        self.assertEqual((directory / receipt["stages"][0]["stdout"]).read_text(), "partial diagnostic\n")

    def test_wrong_tool_version_is_rejected_before_metadata_or_tests(self):
        status, receipt, commands, _, _ = self.invoke(failure="version")
        self.assertEqual(status, 2)
        self.assertEqual(receipt["status"], "setup_failed")
        self.assertEqual(len(commands), 1)

    def test_source_change_rejects_before_any_child(self):
        status, receipt, commands, _, _ = self.invoke(source_changed=True)
        self.assertEqual(status, 2)
        self.assertEqual(receipt["status"], "setup_failed")
        self.assertEqual(commands, [])
        self.assertIn("sources changed", receipt["reason"])


if __name__ == "__main__":
    unittest.main()
