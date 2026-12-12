from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest import mock

from connector_suite.modsecurity_connector_tests.test_traefik_native_loaded_process import (
    actual_loaded_child,
    runner,
)


def require_exec_child_message(child, expected):
    if not select.select([child.stdout], [], [], 10)[0] or child.stdout.readline() != expected:
        raise RuntimeError("controlled executable-change child did not reach its checkpoint")


@contextlib.contextmanager
def actual_same_pid_exec_child():
    """Use a distinct real executable while preserving the original argv vector."""
    with tempfile.TemporaryDirectory(prefix="native-exec-observation-") as temporary:
        replacement = Path(temporary) / "replacement-python"
        shutil.copyfile(Path(sys.executable).resolve(strict=True), replacement)
        replacement.chmod(0o700)
        program = (
            "import os,sys,time\n"
            "if os.environ.get('NATIVE_EXEC_DONE') == '1':\n"
            " print('exec-ready',flush=True)\n"
            " time.sleep(60)\n"
            "else:\n"
            " print('ready',flush=True)\n"
            " sys.stdin.readline()\n"
            " env=dict(os.environ,NATIVE_EXEC_DONE='1')\n"
            " os.execve(os.environ['NATIVE_EXEC_TARGET'],sys.orig_argv,env)\n"
        )
        environment = dict(os.environ, NATIVE_EXEC_TARGET=str(replacement),
                           PYTHONHOME=sys.base_prefix)
        library_dir = sysconfig.get_config_var("LIBDIR")
        if library_dir:
            environment["LD_LIBRARY_PATH"] = str(library_dir)
        child = subprocess.Popen([sys.executable, "-c", program], env=environment,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            require_exec_child_message(child, b"ready\n")
            yield child, replacement
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=5)
            child.stdin.close()
            child.stdout.close()
            child.stderr.close()


class NativeCommandLineObservationTest(unittest.TestCase):
    def test_actual_child_arguments_are_observed_with_nul_bound_digest(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            observed = runner.observe_native_loaded_child(
                child, start, executable, library, list(child.args))
            command = observed["command_line"]
            raw = b"\x00".join(value.encode("utf-8") for value in child.args) + b"\x00"
            self.assertEqual(command["argv"], child.args)
            self.assertEqual(command["sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(command["source"], "linux-proc-cmdline")
            self.assertIs(command["argv_observed"], True)
            self.assertIs(command["configuration_bytes_loaded_attested"], False)
            self.assertNotIn("environment", command)

    def test_wrong_expected_argument_fails_without_exposing_actual_arguments(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            expected = [*child.args[:-1], "/unrelated/configuration"]
            with self.assertRaisesRegex(RuntimeError, "differs from the selected invocation"):
                runner.observe_native_loaded_child(child, start, executable, library, expected)

    def test_changed_process_identity_fails_before_reading_command_line(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            changed = {**start, "process_identity": {**start["process_identity"], "inode": 0}}
            with mock.patch.object(runner, "read_native_process_command_line") as read, self.assertRaises(RuntimeError):
                runner.observe_native_loaded_child(child, changed, executable, library, list(child.args))
            read.assert_not_called()

    def test_child_identity_is_rechecked_after_command_line_observation(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            original = runner.read_native_process_command_line
            def changed_identity(pid, expected):
                result = original(pid, expected)
                start["process_identity"]["inode"] = 0
                return result
            with mock.patch.object(runner, "read_native_process_command_line", side_effect=changed_identity), \
                    self.assertRaisesRegex(RuntimeError, "no longer matches"):
                runner.observe_native_loaded_child(child, start, executable, library, list(child.args))

    def test_same_pid_exec_with_unchanged_argv_cannot_pass_observation(self):
        with actual_same_pid_exec_child() as (child, replacement):
            start = runner.native_process_start(child)
            executable = runner.native_loaded_file_binding(Path(sys.executable))
            expected = list(child.args)
            read_command = runner.read_native_process_command_line
            first_executable = os.readlink(f"/proc/{child.pid}/exe")
            def exec_after_command_read(pid, selected):
                before = read_command(pid, selected)
                child.stdin.write(b"exec\n")
                child.stdin.flush()
                require_exec_child_message(child, b"exec-ready\n")
                self.assertEqual(runner.process_directory_identity(pid), start["process_identity"])
                self.assertEqual(os.readlink(f"/proc/{pid}/exe"), str(replacement))
                self.assertNotEqual(first_executable, str(replacement))
                after = read_command(pid, selected)
                self.assertEqual(before, after)
                return after
            with mock.patch.object(runner, "read_native_process_command_line", side_effect=exec_after_command_read), \
                    self.assertRaisesRegex(RuntimeError, "Native loaded executable"):
                runner.observe_native_loaded_child(child, start, executable, expected_argv=expected)

    def test_invalid_expected_vectors_and_pids_fail_before_opening_proc(self):
        candidates = [None, [], (), [""], ["a\x00b"], ["a" * 4097], ["a"] * 33, [4]]
        with mock.patch.object(runner.os, "open") as opened:
            for value in candidates:
                with self.subTest(expected=value), self.assertRaises(RuntimeError):
                    runner.read_native_process_command_line(42, value)
            for pid in (0, -1, True, "42"):
                with self.subTest(pid=pid), self.assertRaises(RuntimeError):
                    runner.read_native_process_command_line(pid, ["fixture"])
        opened.assert_not_called()

    def test_empty_truncated_oversized_and_foreign_proc_vectors_fail(self):
        candidates = [b"", b"fixture", b"fixture\x00\x00", b"foreign\x00", b"x" * (64 * 1024 + 1)]
        for raw in candidates:
            with self.subTest(size=len(raw)), mock.patch.object(runner.os, "open", return_value=42), \
                    mock.patch.object(runner.os, "fdopen", return_value=io.BytesIO(raw)), self.assertRaises(RuntimeError):
                runner.read_native_process_command_line(42, ["fixture"])

    def test_pair_receipt_binds_actual_arguments_at_both_live_checkpoints(self):
        with actual_loaded_child() as (root, child, start, executable, library):
            processes = runner.NativeProcesses(engine=child, traefik=child,
                starts={"engine": start, "traefik": start})
            expected = {"engine": executable, "traefik": executable, "library": library,
                        "command_lines": {"engine": list(child.args), "traefik": list(child.args)}}
            inputs = type("Inputs", (), {"run_id": "observed-argv"})()
            artifacts = type("Artifacts", (), {"result_path": root / "result.json"})()
            with mock.patch.dict(os.environ, {"CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40}):
                for checkpoint in ("ready", "before_shutdown"):
                    runner.record_native_loaded_processes(inputs, artifacts, processes, expected, checkpoint)
            receipt = json.loads((root / runner.LOADED_PROCESS_NAME).read_text())
            for checkpoint in receipt["checkpoints"]:
                self.assertEqual(checkpoint["status"], "PASS")
                for role in ("engine", "traefik"):
                    self.assertEqual(checkpoint["roles"][role]["command_line"]["argv"], child.args)
            self.assertFalse(receipt["config_loaded_attested"])
            self.assertFalse(receipt["canonical_evidence"])

    def test_pair_failure_does_not_promote_config_or_retain_foreign_proc_arguments(self):
        with actual_loaded_child() as (root, child, start, executable, library):
            processes = runner.NativeProcesses(engine=child, traefik=child,
                starts={"engine": start, "traefik": start})
            expected = {"engine": executable, "traefik": executable, "library": library,
                        "command_lines": {"engine": ["wrong-invocation"], "traefik": list(child.args)}}
            inputs = type("Inputs", (), {"run_id": "foreign-argv"})()
            artifacts = type("Artifacts", (), {"result_path": root / "result.json"})()
            with self.assertRaises(RuntimeError):
                runner.record_native_loaded_processes(inputs, artifacts, processes, expected, "ready")
            receipt = json.loads((root / runner.LOADED_PROCESS_NAME).read_text())
            self.assertEqual(receipt["checkpoints"][0]["status"], "FAIL")
            self.assertEqual(receipt["checkpoints"][0]["roles"], {})
            self.assertFalse(receipt["config_loaded_attested"])
            self.assertFalse(receipt["canonical_evidence"])


if __name__ == "__main__":
    unittest.main()
