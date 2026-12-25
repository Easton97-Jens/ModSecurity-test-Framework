"""Apache shell-to-upstream control-root regression, without a native host."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, source_path


HARNESS = source_path("connectors/apache/harness/run_apache_smoke.sh", root=connector_root())


class ApacheSynchronizedControlRootTests(unittest.TestCase):
    def test_missing_approved_root_stops_before_upstream_invocation(self):
        source = HARNESS.read_text(encoding="utf-8")
        start = source.index("start_synchronized_upstream() {")
        end = source.index("\nsend_synchronized_first_byte_request() {", start)
        with tempfile.TemporaryDirectory(prefix="apache-control-missing-") as temporary:
            root = Path(temporary)
            marker = root / "unexpected-child"
            upstream = root / "upstream.py"
            upstream.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
            environment = dict(
                os.environ, PYTHON_BIN=sys.executable,
                SYNCHRONIZED_UPSTREAM=str(upstream), RUNTIME_ROOT=str(root / "runtime"),
                LOG_DIR=str(root), SYNCHRONIZED_UPSTREAM_CONTROL_ROOT="",
                APACHE_PHASE4_SYNCHRONIZED_UPSTREAM_CONTROL_ROOT="0",
                MSCONNECTOR_FULL_LIFECYCLE_SYNC="1", PHASE4_FIRST_CHUNK_FILL_BYTES="0",
            )
            script = (
                "set -eu\n"
                'prepare_runtime_directory() { mkdir -p "$1"; chmod 700 "$1"; }\n'
                'blocked() { echo "$*" >&2; exit 77; }\n'
                'fail() { echo "$*" >&2; exit 1; }\n'
                + source[start:end]
                + "\nstart_synchronized_upstream\n"
            )
            result = subprocess.run(
                ["sh", "-c", script], env=environment, capture_output=True, text=True, timeout=10
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("SYNCHRONIZED_UPSTREAM_CONTROL_ROOT is required", result.stderr)
            self.assertFalse(marker.exists())

    def test_approved_root_reaches_both_upstream_operations(self):
        source = HARNESS.read_text(encoding="utf-8")
        start = source.index("start_synchronized_upstream() {")
        end = source.index("\nstop_stale_runtime_pid() {", start)
        functions = source[start:end]
        with tempfile.TemporaryDirectory(prefix="apache-control-root-") as temporary:
            root = Path(temporary)
            runtime = root / "runtime"
            logs = root / "logs"
            logs.mkdir()
            framework = root / "framework"
            metadata = framework / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/write-first-byte-host-metadata.py"
            metadata.parent.mkdir(parents=True)
            metadata.write_text(
                "import pathlib, sys\n"
                "pathlib.Path(sys.argv[sys.argv.index('--output') + 1]).write_text('{}')\n"
            )
            upstream = root / "upstream.py"
            upstream.write_text(
                "import json, pathlib, sys, time\n"
                "args = sys.argv[1:]\n"
                "if '--control-root' not in args: raise SystemExit(2)\n"
                "root = pathlib.Path(args[args.index('--control-root') + 1])\n"
                "mode = 'serve' if '--serve' in args else 'merge'\n"
                "(root / (mode + '-argv.json')).write_text(json.dumps(args))\n"
                "if mode == 'serve':\n"
                "    ready = pathlib.Path(args[args.index('--ready-file') + 1])\n"
                "    ready.write_text(json.dumps({'upstream_port': 12345}))\n"
                "    pathlib.Path(args[args.index('--paused-file') + 1]).write_text('{}')\n"
                "    release = pathlib.Path(args[args.index('--release-file') + 1])\n"
                "    deadline = time.monotonic() + 5\n"
                "    while not release.exists() and time.monotonic() < deadline: time.sleep(.01)\n"
                "    if not release.exists(): raise SystemExit(3)\n"
                "else:\n"
                "    pathlib.Path(args[args.index('--output') + 1]).write_text('{}')\n"
            )
            curl = root / "curl.py"
            curl.write_text(
                "#!" + sys.executable + "\n"
                "import pathlib, sys\n"
                "pathlib.Path(sys.argv[sys.argv.index('-o') + 1]).write_text('first byte')\n"
                "print('200')\n"
            )
            curl.chmod(0o700)
            case_cli = root / "case-cli.py"
            case_cli.write_text(
                "import pathlib, sys\n"
                "receipt = pathlib.Path(sys.argv[sys.argv.index('--receipt') + 1])\n"
                "with receipt.open('a') as stream: stream.write(sys.argv[sys.argv.index('--phase') + 1] + '\\n')\n"
            )
            phase4_log = logs / "phase4.log"
            phase4_log.write_text("synthetic phase4 metadata\n")
            environment = dict(
                os.environ, PYTHON_BIN=sys.executable,
                SYNCHRONIZED_UPSTREAM=str(upstream), RUNTIME_ROOT=str(runtime),
                LOG_DIR=str(logs), TEST_ROOT=str(framework),
                SYNCHRONIZED_UPSTREAM_CONTROL_ROOT=str(root),
                APACHE_PHASE4_SYNCHRONIZED_UPSTREAM_CONTROL_ROOT="0",
                MSCONNECTOR_FULL_LIFECYCLE_SYNC="1",
                MSCONNECTOR_PHASE4_SYNC_EXPECTATION="first_byte",
                PHASE4_RESPONSE_BODY_MARKER="no-crs-response-body-marker",
                PHASE4_FIRST_CHUNK_FILL_BYTES="0",
                FULL_LIFECYCLE_EVIDENCE_OUTPUT=str(root / "result.json"),
                RESPONSE_BODY=str(logs / "body.txt"), RESPONSE_HEADERS=str(logs / "headers.txt"),
                APACHE_PHASE4_LOG_FILE=str(phase4_log), CURL_BIN=str(curl),
                CURL_HTTP_STATUS_FORMAT="%{http_code}", PORT="12345",
                REQUEST_PATH="/control", OBSERVED_TRANSPORT_HTTP_STATUS="http_status",
                CASE_CLI=str(case_cli), TEST_CASE=str(root / "case.yaml"),
                APACHE_CASE_OUTPUT_ROOT=str(root), RESULT_RUN_ID="control-run",
                CONNECTOR_REVISION="a" * 40,
            )
            script = (
                "set -eu\n"
                'prepare_runtime_directory() { mkdir -p "$1"; chmod 700 "$1"; }\n'
                'blocked() { echo "$*" >&2; exit 77; }\n'
                'fail() { echo "$*" >&2; exit 1; }\n'
                'quote_request_path() { printf "%s" "$1"; }\n'
                + functions
                + "\nstart_synchronized_upstream\n"
                + 'trap \'kill "$SYNCHRONIZED_UPSTREAM_PID" 2>/dev/null || true\' EXIT\n'
                + "send_synchronized_first_byte_request\n"
                + 'wait "$SYNCHRONIZED_UPSTREAM_PID"\n'
            )
            result = subprocess.run(
                ["sh", "-c", script], env=environment, capture_output=True, text=True, timeout=10
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for mode in ("serve", "merge"):
                args = json.loads((root / (mode + "-argv.json")).read_text())
                self.assertEqual(args[args.index("--control-root") + 1], str(root))
            self.assertTrue((root / "result.json").exists())
            self.assertEqual((logs / "request-window.json").read_text(), "begin\nend\n")


# Parent discovery admits only cases in the active inventory.
if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
