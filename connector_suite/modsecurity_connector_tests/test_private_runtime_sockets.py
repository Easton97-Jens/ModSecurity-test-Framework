from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path, load_source

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = connector_root()
WRAPPER = source_path('ci/runtime/lifecycle/with-private-sockets.py', root=ROOT)
ISOLATED_DRIVER = """
import importlib.util
from pathlib import Path
import sys
spec = importlib.util.spec_from_file_location('private_socket_test_driver', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
sys.exit(module.run(sys.argv[3:], Path(sys.argv[2])))
"""


def load_wrapper():
    wrapper = load_source(WRAPPER)
    return wrapper


def driver_command(parent: Path, command: list[str]) -> list[str]:
    """Exercise the internal supervisor in an isolated test-owned process."""
    return [sys.executable, "-c", ISOLATED_DRIVER, str(WRAPPER), str(parent), *command]


class PrivateRuntimeSocketsTest(unittest.TestCase):
    def environment(self, parent: Path) -> dict[str, str]:
        return dict(os.environ, RUNNER_TEMP=str(parent), TMPDIR=str(parent))

    def test_long_evidence_paths_use_bindable_private_sockets_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uds-") as temporary:
            parent = Path(temporary)
            evidence = parent / ("a" * 40) / ("b" * 40) / "evidence"
            code = """
import os, pathlib, socket, stat, sys
root = pathlib.Path(os.environ['MSCONNECTOR_PRIVATE_SOCKET_ROOT'])
assert stat.S_IMODE(root.stat().st_mode) == 0o700
assert root.stat().st_uid == os.geteuid()
for name in ('s' * 34, 'request.sock', 'response.sock'):
    path = root / name
    assert len(os.fsencode(path)) < 108
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
print(root)
pathlib.Path(sys.argv[1]).mkdir(parents=True)
"""
            result = subprocess.run(
                driver_command(parent, [sys.executable, "-c", code, str(evidence)]),
                env=self.environment(parent), capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(Path(result.stdout.strip()).exists())
            self.assertTrue(evidence.is_dir())

    def test_unsafe_or_overlong_parents_are_rejected_before_child_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uds-") as temporary:
            parent = Path(temporary)
            target = parent / "target"
            target.mkdir(mode=0o700)
            alias = parent / "alias"
            alias.symlink_to(target, target_is_directory=True)
            writable = parent / "writable"
            writable.mkdir()
            writable.chmod(0o777)
            long_parent = parent / ("x" * 90)
            long_parent.mkdir(mode=0o700)
            for invalid in (alias, writable, long_parent, Path("relative")):
                result = subprocess.run(
                    driver_command(invalid, [sys.executable, "-c", "print('CHILD EXECUTED')"]),
                    env=self.environment(invalid), capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("CHILD EXECUTED", result.stdout)
            self.assertEqual(list(target.iterdir()), [])

    def test_sigterm_reaches_child_and_socket_root_is_cleaned(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uds-") as temporary:
            process = subprocess.Popen(
                driver_command(Path(temporary), [sys.executable, "-u", "-c",
                 "import os,time; print(os.environ['MSCONNECTOR_PRIVATE_SOCKET_ROOT'], flush=True); time.sleep(60)"]),
                env=self.environment(Path(temporary)), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert process.stdout is not None
                socket_root = Path(process.stdout.readline().strip())
                self.assertTrue(socket_root.is_dir())
                process.send_signal(signal.SIGTERM)
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 128 + signal.SIGTERM, stderr)
                self.assertFalse(socket_root.exists())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()



    def test_successful_stage_with_live_grandchild_fails_and_cleans_processes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uds-") as temporary:
            code = """
import os, subprocess, sys
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
print(os.environ['MSCONNECTOR_PRIVATE_SOCKET_ROOT'], flush=True)
print(child.pid, flush=True)
"""
            result = subprocess.run(
                driver_command(Path(temporary), [sys.executable, "-c", code]),
                env=self.environment(Path(temporary)), capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("left live processes", result.stderr)
            root, grandchild = result.stdout.splitlines()
            self.assertFalse(Path(root).exists())
            stat_path = Path("/proc") / grandchild / "stat"
            if stat_path.exists():
                record = stat_path.read_text()
                state = record[record.rfind(")") + 2:].split()[0]
                self.assertIn(state, {"Z", "X"})

    def test_process_readback_failure_retains_socket_root(self) -> None:
        wrapper = load_wrapper()
        for failure in (OSError("process readback failed"), ValueError("invalid process record")):
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory(prefix="uds-") as temporary:
                parent = Path(temporary)
                command = [sys.executable, "-c", "pass"]
                with mock.patch.dict(os.environ, self.environment(parent)), mock.patch.object(
                    wrapper, "stop_group", side_effect=failure
                ), self.assertRaises(type(failure)):
                    wrapper.run(command, parent)
                retained = list(parent.glob("mcs.*"))
                self.assertEqual(len(retained), 1)
                self.assertTrue(retained[0].is_dir())
                self.assertEqual(retained[0].stat().st_mode & 0o777, 0o700)






# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
