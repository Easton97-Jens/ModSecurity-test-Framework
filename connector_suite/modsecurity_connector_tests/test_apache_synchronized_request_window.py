"""Exercise target request receipts across the synchronized Apache path."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

from modsecurity_test_framework.connector_context import test_root


FRAMEWORK = test_root()
HARNESS = FRAMEWORK / "connector_suite/adapters/apache/harness/run_apache_smoke.sh"
CASE = FRAMEWORK / "tests/cases/no-crs-baseline/connector-specific/apache/apache_phase4_off_sentinel.yaml"


class ApacheSynchronizedRequestWindowTest(unittest.TestCase):
    def test_target_window_excludes_prior_and_followup_events(self):
        for mutation in ("complete", "empty-target"):
            with self.subTest(mutation=mutation):
                self.run_synchronized_case(mutation)

    def test_missing_begin_or_end_cannot_publish_completed_window(self):
        for mutation in ("missing-begin", "missing-end", "wrong-run"):
            with self.subTest(mutation=mutation):
                self.run_synchronized_case(mutation)

    def run_synchronized_case(self, mutation):
        source = HARNESS.read_text()
        functions = source[source.index("record_case_request_window() {"):
                           source.index("stop_stale_runtime_pid() {")]
        if mutation == "missing-begin":
            functions = functions.replace('record_case_request_window begin || fail "could not begin synchronized target request window"', ":")
        elif mutation == "missing-end":
            functions = functions.replace('record_case_request_window end || fail "could not complete synchronized target request window"', ":")
        elif mutation == "wrong-run":
            functions = functions.replace('record_case_request_window end || fail', 'RESULT_RUN_ID=wrong-run; record_case_request_window end || fail')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            event_log = root / "phase4.log"
            prior = b'{"request":"prior"}\n'
            target = b"" if mutation == "empty-target" else b'{"request":"target"}\n'
            followup = b'{"request":"followup"}\n'
            event_log.write_bytes(prior)
            (root / "__modsec_smoke_ready").write_bytes(b"ready\n")
            python_wrapper = root / "python-wrapper"
            python_wrapper.write_text("#!/bin/sh\ncase \"$1\" in */apache_sync_proof.py) exit 0 ;; esac\nexec \"$REAL_PYTHON\" \"$@\"\n")
            python_wrapper.chmod(0o755)
            fake_curl = root / "curl"
            fake_curl.write_text('''#!/bin/sh
body=; headers=
while [ "$#" -gt 0 ]; do
    case "$1" in -o) body=$2; shift ;; -D) headers=$2; shift ;; esac
    shift
done
printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
case "$body" in
    */off-followup-body.txt)
        printf 'ready\n' > "$body"
        printf '{"request":"followup"}\n' >> "$LOG_DIR/phase4.log"
        ;;
    *)
        printf 'first-byte-prefix' > "$body"
        : > "$SYNCHRONIZED_PAUSED_FILE"
        remaining=500
        while [ ! -f "$SYNCHRONIZED_RELEASE_FILE" ]; do
            remaining=$((remaining - 1))
            [ "$remaining" -gt 0 ] || exit 9
            sleep 0.01
        done
        printf 'no-crs-phase4-exec-sentinel' >> "$body"
        if [ "$EMIT_TARGET" = 1 ]; then
            printf '{"request":"target"}\n' >> "$LOG_DIR/phase4.log"
        fi
        ;;
esac
printf 200
''')
            fake_curl.chmod(0o755)
            env = os.environ.copy()
            env.update({
                "REAL_PYTHON": sys.executable, "PYTHON_BIN": str(python_wrapper),
                "CASE_CLI": str(FRAMEWORK / "tests/runners/case_cli.py"),
                "TEST_CASE": str(CASE), "LOG_DIR": str(root),
                "case_name": "apache_phase4_off_sentinel",
                "APACHE_CASE_OUTPUT_ROOT": str(root), "RESULT_RUN_ID": "window-test",
                "CONNECTOR_REVISION": "73d5a01376a5053f070dbe307ca91611fdbe2e03",
                "FRAMEWORK_ROOT": str(FRAMEWORK), "TEST_ROOT": str(FRAMEWORK),
                "CURL_BIN": str(fake_curl), "MSCONNECTOR_FULL_LIFECYCLE_SYNC": "1",
                "MSCONNECTOR_PHASE4_SYNC_EXPECTATION": "off_sentinel",
                "REQUEST_PATH": "/apache-phase4/off-sentinel", "PORT": "1",
                "RESPONSE_BODY": str(root / "response-body.txt"),
                "RESPONSE_HEADERS": str(root / "response-headers.txt"),
                "SYNCHRONIZED_PAUSED_FILE": str(root / "paused"),
                "SYNCHRONIZED_RELEASE_FILE": str(root / "release"),
                "PHASE4_FIRST_BYTE_PREFIX": "first-byte-prefix",
                "PHASE4_FIRST_CHUNK_FILL_BYTES": "0",
                "PHASE4_EXEC_SENTINEL_MARKER": "no-crs-phase4-exec-sentinel",
                "PHASE4_RESPONSE_BODY_MARKER": "no-crs-response-body-marker",
                "DOCROOT": str(root), "CURL_HTTP_STATUS_FORMAT": "%{http_code}",
                "OBSERVED_TRANSPORT_HTTP_STATUS": "http_status",
                "EMIT_TARGET": "0" if mutation == "empty-target" else "1",
            })
            stubs = 'fail() { echo "$*" >&2; exit 1; }; quote_request_path() { printf "%s" "$1"; }; require_audit_rule() { :; }; persist_synchronized_case_proof() { :; };\n'
            completed = subprocess.run(["sh", "-c", "set -eu\n" + stubs + functions + "\nsend_synchronized_first_byte_request\n"],
                                       env=env, capture_output=True, text=True, timeout=15)
            receipt = root / "request-window.json"
            if mutation in ("complete", "empty-target"):
                self.assertEqual(completed.returncode, 0, completed.stderr)
                window = json.loads(receipt.read_text())
                self.assertEqual(window["state"], "completed")
                self.assertEqual(window["run_id"], "window-test")
                self.assertEqual(window["case_id"], "apache_phase4_off_sentinel")
                self.assertEqual(window["source_revision"], env["CONNECTOR_REVISION"])
                self.assertEqual(window["case_sha256"], hashlib.sha256(CASE.read_bytes()).hexdigest())
                self.assertEqual(window["event_log"], str(event_log))
                self.assertEqual(window["start_offset"], len(prior))
                self.assertEqual(window["end_offset"], len(prior + target))
                self.assertEqual(window["interval_sha256"], hashlib.sha256(target).hexdigest())
                self.assertEqual(event_log.read_bytes(), prior + target + followup)
            elif mutation == "missing-end":
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(json.loads(receipt.read_text())["state"], "begun")
            else:
                self.assertNotEqual(completed.returncode, 0)
                if receipt.exists():
                    self.assertNotEqual(json.loads(receipt.read_text())["state"], "completed")


if __name__ == "__main__":
    unittest.main()
