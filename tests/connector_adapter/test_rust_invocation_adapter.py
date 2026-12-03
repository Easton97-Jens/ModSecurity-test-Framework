"""Contract tests for the Rust workspace runner and Cargo receipts."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework.connector_context import ConnectorContext
from connector_native_tests import rust_invoke


class RustInvocationAdapterTests(unittest.TestCase):
    @staticmethod
    def output(*events):
        return "\n".join(json.dumps(event) for event in events) + "\n"

    def test_cargo_events_require_matching_terminals_and_report_ignored_tests(self):
        observed = rust_invoke._cargo_result(self.output(
            {"reason": "test", "name": "core::passes", "event": "started"},
            {"reason": "test", "name": "core::passes", "event": "ok"},
            {"reason": "test", "name": "core::ignored", "event": "ignored"},
            {"reason": "build-finished", "success": True},
        ))
        self.assertTrue(observed["build_success"])
        self.assertEqual(observed["counts"], {"started": 1, "passed": 1, "failed": 0, "ignored": 1})
        self.assertEqual([row["status"] for row in observed["tests"]], ["ok", "ignored"])

    def test_cargo_receipt_rejects_malformed_or_incomplete_events(self):
        fixtures = (
            ("{invalid json\n", "invalid JSON"),
            (self.output({"reason": "test", "name": "core::missing", "event": "ok"},
                         {"reason": "build-finished", "success": False}), "no matching start"),
            (self.output({"reason": "test", "name": "core::unfinished", "event": "started"},
                         {"reason": "build-finished", "success": True}), "no terminal event"),
            (self.output({"reason": "build-finished", "success": True}), "no test events"),
        )
        for text, message in fixtures:
            with self.subTest(message=message), self.assertRaisesRegex(rust_invoke.RustReceiptError, message):
                rust_invoke._cargo_result(text)

    def test_runner_writes_revision_bound_receipt_outside_checkouts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            connector = root / "connector"
            framework = root / "framework"
            output = root / "output"
            build = root / "build"
            for directory in (connector, framework, output, build):
                directory.mkdir()
            manifest = connector / "rust/Cargo.toml"
            manifest.parent.mkdir()
            manifest.write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            lockfile = connector / "rust/Cargo.lock"
            lockfile.write_text("version = 4\n", encoding="utf-8")
            context = ConnectorContext(connector, framework, "a" * 40, "rust-workspace", output)
            cargo_output = self.output(
                {"reason": "test", "name": "core::passes", "event": "started"},
                {"reason": "test", "name": "core::passes", "event": "ok"},
                {"reason": "build-finished", "success": True},
            )

            def child(command, _cwd, environment, stream, *, timeout):
                self.assertIn("--workspace", command)
                self.assertIn("--locked", command)
                self.assertIn("--message-format=json", command)
                self.assertEqual(environment["CARGO_TARGET_DIR"], str(build / "cargo-target"))
                self.assertEqual(timeout, rust_invoke.TIMEOUT_SECONDS)
                stream.write(cargo_output)
                return 0

            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.dict(os.environ, {"CARGO_TARGET_DIR": str(build / "cargo-target")}),
                  patch.object(rust_invoke.ConnectorContext, "from_environment", return_value=context),
                  patch.object(rust_invoke, "framework_revision", return_value="b" * 40),
                  patch.object(rust_invoke.active, "validate_output_root", side_effect=lambda _root, path: path),
                  patch.object(rust_invoke, "_connector_dirty", return_value=True),
                  patch.object(rust_invoke.active, "_run_child", side_effect=child),
                  redirect_stdout(stdout), redirect_stderr(stderr)):
                status = rust_invoke.main()

            self.assertEqual(status, 0, stderr.getvalue())
            receipt = json.loads(stdout.getvalue())
            self.assertEqual(receipt["status"], "passed")
            self.assertEqual(receipt["connector_revision"], "a" * 40)
            self.assertEqual(receipt["framework_revision"], "b" * 40)
            self.assertTrue(receipt["connector_worktree_dirty"])
            self.assertTrue(receipt["output_directory"].startswith(str(output)))
            self.assertEqual(receipt["observed"]["counts"]["passed"], 1)
            self.assertTrue((build / "cargo-target").is_dir())
            run_directories = list(output.glob("rust-test-*"))
            self.assertEqual(len(run_directories), 1)
            persisted = json.loads((run_directories[0] / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted, receipt)
            self.assertEqual((run_directories[0] / "cargo.log").read_text(encoding="utf-8"), cargo_output)

    def test_compile_failure_is_recorded_as_setup_failure(self):
        observed = rust_invoke._cargo_result(self.output(
            {"reason": "build-finished", "success": False},
        ))
        self.assertFalse(observed["build_success"])
        self.assertEqual(observed["counts"]["started"], 0)
        self.assertEqual(observed["tests"], [])


if __name__ == "__main__":
    unittest.main()
