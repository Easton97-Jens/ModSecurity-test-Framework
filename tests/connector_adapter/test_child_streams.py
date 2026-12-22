"""Real child processes keep machine output separate without changing supervision."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from modsecurity_connector_ci.lib import active_test_inventory as active


class ChildStreamTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_machine_stdout_and_human_stderr_stay_separate_on_failure(self):
        code = ("import json,sys; "
                "[print(json.dumps({'index':i})) for i in range(100)]; "
                "[print('diagnostic',file=sys.stderr) for _ in range(100)]; sys.exit(7)")
        out, err = self.root / "out", self.root / "err"
        with out.open("w") as stdout, err.open("w") as stderr:
            result = active._run_child([sys.executable, "-I", "-c", code], self.root,
                                       dict(os.environ), stdout, timeout=10, stderr=stderr)
        self.assertEqual(result, 7)
        self.assertEqual([json.loads(line)["index"] for line in out.read_text().splitlines()], list(range(100)))
        self.assertEqual(err.read_text().splitlines(), ["diagnostic"] * 100)

    def test_existing_callers_still_receive_merged_output(self):
        out = self.root / "out"
        with out.open("w") as stdout:
            result = active._run_child([sys.executable, "-I", "-c",
                "import sys; print('stdout'); print('stderr',file=sys.stderr)"],
                self.root, dict(os.environ), stdout, timeout=10)
        self.assertEqual(result, 0)
        self.assertEqual(set(out.read_text().splitlines()), {"stdout", "stderr"})

    def test_timeout_reaps_the_child_and_retains_both_partial_logs(self):
        out, err = self.root / "out", self.root / "err"
        code = ("import os,sys,time; print(os.getpid(),flush=True); "
                "print('partial stderr',file=sys.stderr,flush=True); time.sleep(60)")
        with out.open("w") as stdout, err.open("w") as stderr:
            with self.assertRaises(subprocess.TimeoutExpired):
                active._run_child([sys.executable, "-I", "-c", code], self.root,
                                  dict(os.environ), stdout, timeout=0.5, stderr=stderr)
        pid = int(out.read_text().strip())
        self.assertEqual(err.read_text(), "partial stderr\n")
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)


if __name__ == "__main__":
    unittest.main()
