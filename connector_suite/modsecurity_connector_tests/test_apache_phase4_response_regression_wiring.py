#!/usr/bin/env python3
"""Guard the Parent-owned Apache Phase-4 response regression seam."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path
from modsecurity_connector_tests.c_source_contract import holds_responses

from pathlib import Path
import json
import os
import sys
import tempfile
import subprocess
import unittest


ROOT = connector_root()
HARNESS = source_path('connectors/apache/harness/run_apache_smoke.sh', root=ROOT)
RUNNER = source_path('ci/runtime/lifecycle/run-apache-phase4-response-regression.sh', root=ROOT)
CASE_ROOT = source_path('ci/runtime/lifecycle/cases/apache-phase4-response', root=ROOT)
FILTERS = source_path('connectors/apache/src/msc_filters.c', root=ROOT)
UTILS = source_path('connectors/apache/src/msc_utils.c', root=ROOT)
ROGUE_HANDLER = source_path('connectors/apache/harness/mod_phase4_terminal_rogue.c', root=ROOT)
PHASE4_RESPONSE_BODY_MARKER = "no-crs-response-body-marker"
APACHE_EXAMPLE_README = source_path('examples/apache/README.md', root=ROOT)
APACHE_EXAMPLE_README_DE = source_path('examples/apache/README.de.md', root=ROOT)
APACHE_SAFE_CONFIGURATION = source_path('examples/apache/safe/httpd.conf', root=ROOT)
APACHE_CONFIGURATION_REFERENCE = source_path('examples/apache/configuration-reference.md', root=ROOT)
APACHE_CONFIGURATION_REFERENCE_DE = source_path('examples/apache/configuration-reference.de.md', root=ROOT)


class ApachePhase4ResponseRegressionWiringTest(unittest.TestCase):
    def test_selected_phase4_aliases_execute_native_fixtures_once(self) -> None:
        source = HARNESS.read_text()
        functions = source[source.index("append_smoke_case() {"):source.index("write_case_result() {")]
        cases = (
            ("phase4_deny_after_commit_log_only_safe phase4_deny_after_commit_log_only_minimal", "apache_phase4_deny_after_commit_log_only apache_phase4_off_sentinel apache_phase4_off_deny"),
            ("phase4_deny_after_commit_abort_strict", "apache_phase4_deny_after_commit_abort apache_phase4_off_sentinel apache_phase4_off_deny"),
            ("unrelated_case", ""),
        )
        for selected, expected in cases:
            script = functions + '\nSMOKE_CASES=; RUN_ONE_CASE=0; NO_CRS_BASELINE=1; NO_CRS_SELECTED_CASE_IDS="$1"; append_selected_phase4_fixtures; printf "%s" "$SMOKE_CASES"'
            result = subprocess.run(["sh", "-c", script, "selection-test", selected], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)

    def test_catalog_path_does_not_duplicate_off_fixture(self) -> None:
        source = HARNESS.read_text()
        functions = source[source.index("append_smoke_case() {"):source.index("write_case_result() {")]
        initial = "connector-specific/apache/apache_phase4_off_sentinel.yaml connector-specific/apache/apache_phase4_off_deny.yaml"
        script = functions + '\nRUN_ONE_CASE=0; NO_CRS_BASELINE=1; SMOKE_CASES="$1"; NO_CRS_SELECTED_CASE_IDS=phase4_deny_after_commit_log_only_safe; append_selected_phase4_fixtures; printf "%s" "$SMOKE_CASES"'
        result = subprocess.run(["sh", "-c", script, "selection-test", initial], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, initial + " apache_phase4_deny_after_commit_log_only")

    def test_off_oracle_rejects_missing_prefix_successful_deny_and_changed_body(self) -> None:
        source = HARNESS.read_text()
        start = source.index("        late_safe|late_strict|off_sentinel|off_deny)\n")
        branch = source[start:source.index("        bypass)\n", start)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body = root / "body"
            (root / "phase4.log").write_text(json.dumps({"reason": "native_phase4_mode_off", "uri": "/target", "rule_id": "1100301", "transaction_id": "test-tx", "requested_action": "deny", "actual_action": "deny", "late_intervention_mode": "off", "response_committed": True, "eos_seen": True}) + "\n")
            (root / "__modsec_smoke_ready").write_text("ready")
            (root / "off-followup-body.txt").write_text("ready")
            for mode, payload, rc, prefix, expected in (
                ("off_sentinel", "first-byte-prefixno-crs-phase4-exec-sentinel", "0", "1", 0),
                ("off_sentinel", "first-byte-prefix", "0", "1", 1),
                ("off_sentinel", "first-byte-prefixno-crs-phase4-exec-sentinel", "0", "0", 1),
                ("off_deny", "first-byte-prefix", "18", "1", 0),
                ("off_deny", "first-byte-prefix", "0", "1", 1),
                ("off_deny", "first-byte-prefixno-crs-response-body-marker", "18", "1", 0),
                ("off_deny", "first-byte-prefixno-crs-response", "18", "1", 0),
                ("off_deny", "first-byte-prefixno-crs-response-body-markerEXTRA", "18", "1", 1),
                ("off_deny", "first-byte-prefixno-crs-response-body-marker", "0", "1", 1),
                ("off_deny", "first-byte-prefixno-crs-response-body-marker", "7", "1", 1),
                ("off_deny", "wrong-byte-prefix", "18", "1", 1),
            ):
                body.write_text(payload)
                env = dict(os.environ, MSCONNECTOR_PHASE4_SYNC_EXPECTATION=mode,
                           RESPONSE_BODY=str(body), LOG_DIR=str(root),
                           APACHE_PHASE4_LOG_FILE=str(root / "phase4.log"),
                           client_rc=rc, observed_first_byte=prefix, http_status="200",
                           PHASE4_FIRST_BYTE_PREFIX="first-byte-prefix",
                           PHASE4_RESPONSE_BODY_MARKER="no-crs-response-body-marker", PHASE4_EXEC_SENTINEL_MARKER="no-crs-phase4-exec-sentinel",
                           CURL_BIN="test_curl", CURL_HTTP_STATUS_FORMAT="%{http_code}", PORT="1",
                           PYTHON_BIN=sys.executable, DOCROOT=str(root), REQUEST_PATH="/target")
                script = 'fail() { exit 1; }; require_audit_rule() { :; }; persist_synchronized_case_proof() { :; }; test_curl() { printf 200; }; case "$MSCONNECTOR_PHASE4_SYNC_EXPECTATION" in\n' + branch + '\nesac'
                result = subprocess.run(["sh", "-c", script], env=env, capture_output=True)
                self.assertEqual(result.returncode, expected, (mode, payload, rc, prefix, result.stderr))

    def test_late_mode_oracle_rejects_action_mode_and_followup_corruption(self) -> None:
        source = HARNESS.read_text()
        start = source.index("        late_safe|late_strict|off_sentinel|off_deny)\n")
        branch = source[start:source.index("        bypass)\n", start)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "__modsec_smoke_ready").write_text("ready")
            for mode in ("late_safe", "late_strict"):
                safe = mode == "late_safe"
                row = {"reason": "response_committed_safe" if safe else "response_committed_strict",
                       "uri": "/target", "rule_id": "1100301", "transaction_id": "test-tx",
                       "requested_action": "deny", "actual_action": "log_only" if safe else "abort_connection",
                       "late_intervention_mode": "safe" if safe else "strict",
                       "response_committed": True, "eos_seen": True}
                for mutation in (None, "full_entity", "actual_action", "late_intervention_mode", "uri", "followup"):
                    event = dict(row)
                    if mutation in event:
                        event[mutation] = "incorrect"
                    (root / "phase4.log").write_text(json.dumps(event) + "\n")
                    (root / "off-followup-body.txt").write_text("corrupt" if mutation == "followup" else "ready")
                    (root / "body").write_text("first-byte-prefix" + ("no-crs-response-body-marker" if safe or mutation == "full_entity" else ""))
                    env = dict(os.environ, MSCONNECTOR_PHASE4_SYNC_EXPECTATION=mode,
                               RESPONSE_BODY=str(root / "body"), LOG_DIR=str(root),
                               APACHE_PHASE4_LOG_FILE=str(root / "phase4.log"),
                               client_rc="0" if safe else "18", observed_first_byte="1", http_status="200",
                               PHASE4_FIRST_BYTE_PREFIX="first-byte-prefix", PHASE4_RESPONSE_BODY_MARKER="no-crs-response-body-marker", PHASE4_EXEC_SENTINEL_MARKER="no-crs-phase4-exec-sentinel",
                               CURL_BIN="test_curl", CURL_HTTP_STATUS_FORMAT="%{http_code}", PORT="1",
                               PYTHON_BIN=sys.executable, DOCROOT=str(root), REQUEST_PATH="/target")
                    script = 'fail() { exit 1; }; require_audit_rule() { :; }; persist_synchronized_case_proof() { :; }; test_curl() { printf 200; }; case "$MSCONNECTOR_PHASE4_SYNC_EXPECTATION" in\n' + branch + '\nesac'
                    result = subprocess.run(["sh", "-c", script], env=env, capture_output=True)
                    self.assertEqual(result.returncode, 0 if mutation in (None, "full_entity") else 1, (mode, mutation, result.stderr))

    def test_audit_rule_requires_exact_token_and_same_request_block(self) -> None:
        source = HARNESS.read_text()
        helper = source[source.index("require_audit_rule() {"):source.index("\nnot_executable() {")]
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary) / "audit.log"
            for content, expected in (
                ('---abc---A--\nGET /target HTTP/1.1\n[id "1100301"]\n', 0),
                ('---abc---A--\nGET /other HTTP/1.1\n[id "1100301"]\n', 1),
                ('---abc---A--\nGET /target HTTP/1.1\n[id "21100301"]\n', 1),
                ('---abc---A--\nGET /target HTTP/1.1\n---def---A--\nGET /other HTTP/1.1\n[id "1100301"]\n', 1),
            ):
                audit.write_text(content)
                env = dict(os.environ, AUDIT_LOG_FILE=str(audit), PYTHON_BIN=sys.executable, REQUEST_PATH="/target")
                result = subprocess.run(["sh", "-c", 'fail() { exit 1; }; ' + helper + '\nrequire_audit_rule 1100301 missing'], env=env, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_off_fixture_metadata_keeps_mode_as_a_string(self) -> None:
        from modsecurity_test_framework.runners.runner_core import load_case
        root = test_root() / "tests/cases/no-crs-baseline/connector-specific/apache"
        for kind, rule in (("sentinel", 1100399), ("deny", 1100301)):
            case = load_case(root / f"apache_phase4_off_{kind}.yaml")
            self.assertEqual(case["apache"]["phase4_mode"], "off")
            self.assertEqual(case["expect"]["rule_id"], rule)
            self.assertTrue(case["no_crs_baseline"])
            if kind == "sentinel":
                self.assertNotIn("id:1100399,", case["rules"])
                self.assertEqual(case["response"]["body"], "first-byte-prefixno-crs-phase4-exec-sentinel")

    def test_harness_has_explicit_secure_and_vulnerable_barrier_expectations(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        self.assertIn("MSCONNECTOR_PHASE4_SYNC_EXPECTATION", source)
        self.assertIn("bypass|precommit_deny|custom_mime_deny|allow|log_only|client_abort|engine_append_failure", source)
        self.assertIn("pre-commit deny released original response bytes before EOS", source)
        self.assertIn("custom-MIME safe response did not expose its prefix before EOS", source)
        self.assertIn("engine ProcessPartial failure", source)
        self.assertIn("bypass reproduction did not take the Safe log_only fallback", source)
        self.assertNotIn("APACHE_PHASE4_BODY_LIMIT", source)
        self.assertIn("assert_single_h1_status", source)
        self.assertIn("assert_text_response_headers", source)
        self.assertIn("--http1.1", source)

    def test_harness_extracts_repeated_phase4_grep_literals_without_relaxing_controls(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")

        self.assertEqual(
            harness.count(
                "PHASE4_FIRST_BYTE_PREFIX=first-byte-prefix"
                "$(printf '%*s' \"$PHASE4_FIRST_CHUNK_FILL_BYTES\" '' | tr ' ' 'x')"
            ),
            1,
        )
        self.assertEqual(harness.count("first-byte-prefix"), 1)
        self.assertNotIn("grep -F 'first-byte-prefix'", harness)
        self.assertNotIn("grep -F $PHASE4_FIRST_BYTE_PREFIX", harness)
        self.assertEqual(harness.count('grep -F "$PHASE4_FIRST_BYTE_PREFIX"'), 3)
        self.assertEqual(
            harness.count(
                "readonly PHASE4_RESPONSE_BODY_MARKER="
                f"'{PHASE4_RESPONSE_BODY_MARKER}'"
            ),
            1,
        )
        self.assertEqual(harness.count(PHASE4_RESPONSE_BODY_MARKER), 1)
        self.assertEqual(
            harness.count('expected_body="$PHASE4_FIRST_BYTE_PREFIX$PHASE4_RESPONSE_BODY_MARKER"'),
            2,
        )
        self.assertNotIn(f"grep -F '{PHASE4_RESPONSE_BODY_MARKER}'", harness)
        self.assertGreaterEqual(
            harness.count('grep -F "$PHASE4_RESPONSE_BODY_MARKER"'),
            7,
        )
        self.assertIn("pre-commit deny leaked original response bytes", harness)
        self.assertIn("custom-MIME safe response body was lost, reordered, or emitted more than once", harness)
        self.assertIn(
            "engine ProcessPartial failure released an uninspected original response byte",
            harness,
        )

        self.assertEqual(
            harness.count(
                "readonly PHASE4_TRANSACTION_REBIND_REFUSAL="
                "'request transaction cannot be safely rebound to the target URI'"
            ),
            1,
        )
        self.assertEqual(
            harness.count("request transaction cannot be safely rebound to the target URI"),
            1,
        )
        self.assertNotIn(
            "grep -F 'request transaction cannot be safely rebound to the target URI'",
            harness,
        )
        self.assertNotIn("grep -F $PHASE4_TRANSACTION_REBIND_REFUSAL", harness)
        self.assertEqual(
            harness.count('grep -F "$PHASE4_TRANSACTION_REBIND_REFUSAL"'),
            6,
        )
        self.assertIn(
            "Phase-4 internal redirect abort lacks the transaction-rebind refusal",
            harness,
        )
        self.assertIn(
            "nested ErrorDocument redirect lacks the transaction-rebind refusal",
            harness,
        )
        self.assertIn(
            "pre-output ErrorDocument redirect lacks the transaction-rebind refusal",
            harness,
        )

    def test_synchronized_upstream_cli_contract_selects_only_supported_arguments(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn("APACHE_PHASE4_SYNCHRONIZED_UPSTREAM_CONTROL_ROOT", source)
        self.assertIn("APACHE_PHASE4_SYNCHRONIZED_UPSTREAM_CONTROL_ROOT", runner)
        self.assertIn('[ -z "$SYNCHRONIZED_UPSTREAM_CONTROL_ROOT" ]', source)
        self.assertIn('[ "$APACHE_PHASE4_SYNCHRONIZED_UPSTREAM_CONTROL_ROOT" = "1" ]; then', source)
        self.assertIn('SYNCHRONIZED_UPSTREAM_CONTROL_ROOT="$SYNCHRONIZED_DIR"', source)
        self.assertIn('fail "SYNCHRONIZED_UPSTREAM_CONTROL_ROOT is required', source)
        self.assertIn('"$PYTHON_BIN" "$SYNCHRONIZED_UPSTREAM" --serve', source)
        self.assertIn('--control-root "$SYNCHRONIZED_UPSTREAM_CONTROL_ROOT"', source)
        self.assertIn("synchronized_upstream_control_root=1", runner)
        for argument in (
            "--ready-file",
            "--paused-file",
            "--release-file",
            "--server-evidence-file",
        ):
            self.assertIn(argument, source)

    def test_client_abort_forgets_the_reaped_synchronized_upstream_pid(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        self.assertIn(
            'wait "$SYNCHRONIZED_UPSTREAM_PID"\n'
            "        upstream_rc=$?\n"
            "        SYNCHRONIZED_UPSTREAM_PID=\n",
            source,
        )
        cleanup = source.split("apache_profile_stop_tracked_process() {\n", 1)[1].split(
            "apache_profile_publish_cleanup_receipt() {\n", 1
        )[0]
        self.assertIn("process_pid=$2 SYNCHRONIZED_UPSTREAM_PID=", cleanup)
        self.assertIn("process_pid=$2 RESPONSE_HEADER_BACKEND_PID=", cleanup)

    def test_auxiliary_process_cleanup_consumes_each_pid_before_reentry(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        cleanup = "apache_profile_stop_tracked_process() {\n" + source.split(
            "apache_profile_stop_tracked_process() {\n", 1
        )[1].split("apache_profile_publish_cleanup_receipt() {\n", 1)[0]
        script = "\n".join(
            (
                "set -eu",
                "alive_sync=1 kill_sync=0 wait_sync=0",
                "alive_backend=1 kill_backend=0 wait_backend=0",
                "kill() {",
                '  if [ "$1" = "-0" ]; then',
                '    case "$2" in 4242) [ "$alive_sync" -eq 1 ] ;; 5252) [ "$alive_backend" -eq 1 ] ;; esac',
                "    return",
                "  fi",
                '  case "$1" in',
                "    4242) alive_sync=0; kill_sync=$((kill_sync + 1)) ;;",
                "    5252) alive_backend=0; kill_backend=$((kill_backend + 1)) ;;",
                "  esac",
                "}",
                "wait() {",
                '  case "$1" in',
                "    4242) wait_sync=$((wait_sync + 1)) ;;",
                "    5252) wait_backend=$((wait_backend + 1)) ;;",
                "  esac",
                "}",
                cleanup,
                "SYNCHRONIZED_UPSTREAM_PID=4242",
                'apache_profile_stop_tracked_process synchronized-upstream "$SYNCHRONIZED_UPSTREAM_PID"',
                'apache_profile_stop_tracked_process synchronized-upstream "$SYNCHRONIZED_UPSTREAM_PID"',
                "RESPONSE_HEADER_BACKEND_PID=5252",
                'apache_profile_stop_tracked_process response-header-backend "$RESPONSE_HEADER_BACKEND_PID"',
                'apache_profile_stop_tracked_process response-header-backend "$RESPONSE_HEADER_BACKEND_PID"',
                'printf "%s %s %s %s %s %s\\n" "$SYNCHRONIZED_UPSTREAM_PID" "$RESPONSE_HEADER_BACKEND_PID" "$kill_sync" "$wait_sync" "$kill_backend" "$wait_backend"',
            )
        )
        completed = subprocess.run(
            ["sh", "-c", script],
            cwd=ROOT,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(completed.stdout, "  1 1 1 1\n")

    def test_parent_runner_keeps_framework_catalog_unchanged(self) -> None:
        source = RUNNER.read_text(encoding="utf-8")
        self.assertIn("EXTRA_CASE_ROOTS", source)
        self.assertIn("MODSECURITY_RULE_PREAMBLE_FILE=", source)
        self.assertIn("FORCE_ALL_CASES=1", source)
        for mode in (
            "bypass|deny|allow|log-only|client-abort|empty|empty-deny|limit|custom-mime-deny|engine-limit",
            "fragmented-buckets",
            "redirect-bypass-h1|redirect-abort-h1|redirect-bypass-h2|redirect-abort-h2",
            "redirect-target-config-bypass-h1|redirect-target-config-abort-h1",
            "redirect-uri-bypass-h1|redirect-uri-abort-h1",
            "redirect-target-handler-abort-h1|redirect-target-handler-abort-h2",
            "downstream-error-document-h1|downstream-error-document-h2|upstream-error-document-h1|upstream-error-document-h2",
            "nested-error-document-redirect-h1|preoutput-error-document-h1|preoutput-error-document-h2",
            "rogue-h1|rogue-allow-h1|rogue-p3-h1|rogue-p3-header-freeze-h1|rogue-p3-header-freeze-h2|rogue-error-document-h1|rogue-h2|rogue-error-document-h2",
        ):
            self.assertIn(mode, source)
        self.assertIn("apache_phase4_content_type_synchronized_upstream.py", source)
        self.assertIn("APACHE_PHASE4_ROGUE_TEST", source)
        self.assertNotIn("modules/ModSecurity-test-Framework/tests/cases", source)

    def test_custom_mime_safe_oracle_requires_complete_bytes_and_one_late_decision(self) -> None:
        source = HARNESS.read_text(encoding="utf-8")
        start = source.index("        custom_mime_deny)\n", source.index('    http_status=$(cat'))
        end = source.index("        engine_append_failure)\n", start)
        script = (
            "set -eu\n"
            "fail() { exit 1; }\n"
            "assert_single_h1_status() { test \"$1\" = 200; }\n"
            "require_audit_rule() { test \"$1\" = 2190404; }\n"
            "case custom_mime_deny in\n" + source[start:end] + "esac\n"
        )
        decision = {
            "uri": "/apache-phase4/custom-mime-deny", "transaction_id": "mime-current-transaction",
            "rule_id": "2190404", "requested_action": "deny", "actual_action": "log_only",
            "reason": "response_committed_safe", "response_committed": True, "eos_seen": True,
        }
        with tempfile.TemporaryDirectory(prefix="apache-custom-mime-oracle-") as directory:
            root = Path(directory)
            headers, body, events = (root / name for name in ("headers", "body", "events"))
            headers.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.apache-phase4+json\r\n\r\n")
            expected_body = b"first-byte-prefixno-crs-response-body-marker"
            environment = dict(
                os.environ, observed_first_byte="1", client_rc="0", http_status="200",
                RESPONSE_HEADERS=str(headers), RESPONSE_BODY=str(body), APACHE_PHASE4_LOG_FILE=str(events),
                PHASE4_FIRST_BYTE_PREFIX="first-byte-prefix", REQUEST_PATH="/apache-phase4/custom-mime-deny",
                PHASE4_RESPONSE_BODY_MARKER=PHASE4_RESPONSE_BODY_MARKER, PYTHON_BIN=sys.executable,
            )
            for mutation in (
                "valid", "no prefix", "truncated", "duplicated", "foreign URI", "missing transaction",
                "empty transaction", "blank transaction", "foreign rule", "deny action", "precommit", "no EOS",
            ):
                with self.subTest(mutation=mutation):
                    row = dict(decision)
                    captured = expected_body
                    selected = dict(environment)
                    if mutation == "no prefix":
                        selected["observed_first_byte"] = "0"
                    elif mutation == "truncated":
                        captured = expected_body[:-1]
                    elif mutation == "duplicated":
                        captured += expected_body
                    elif mutation == "foreign URI":
                        row["uri"] = "/apache-phase4/foreign"
                    elif mutation == "missing transaction":
                        row.pop("transaction_id")
                    elif mutation == "empty transaction":
                        row["transaction_id"] = ""
                    elif mutation == "blank transaction":
                        row["transaction_id"] = "   "
                    elif mutation == "foreign rule":
                        row["rule_id"] = "2190401"
                    elif mutation == "deny action":
                        row["actual_action"] = "deny"
                    elif mutation == "precommit":
                        row["response_committed"] = False
                    elif mutation == "no EOS":
                        row["eos_seen"] = False
                    body.write_bytes(captured)
                    events.write_text(json.dumps(row) + "\n", encoding="utf-8")
                    result = subprocess.run(["sh", "-c", script], env=selected, capture_output=True)
                    self.assertEqual(result.returncode == 0, mutation == "valid")

    def test_regression_cases_cover_deny_allow_log_only_empty_and_limit(self) -> None:
        expected = {
            "precommit-deny.yaml": ("2190401", "deny,status:403", "SecAuditLog"),
            "allow.yaml": ("SecResponseBodyAccess On",),
            "log-only.yaml": ("2190402", "pass,log", "SecAuditLog"),
            "empty-allow.yaml": ('body: ""',),
            "empty-deny.yaml": ("2190403", "@rx ^$", "text/html", "deny,status:403", 'body: ""'),
            "limit-reject.yaml": ("body-exceeds-eight-byte-phase4-limit",),
            "custom-mime-deny.yaml": ("2190404", "application/vnd.apache-phase4+json", "deny,status:403"),
            "engine-limit-process-partial.yaml": ("2190405", "SecResponseBodyLimit 8", "SecResponseBodyLimitAction ProcessPartial"),
            "precommit-phase3-deny.yaml": ("2190406", "RESPONSE_HEADERS:Content-Type", "phase:3", "deny,status:403"),
            "precommit-phase3-header-freeze.yaml": ("2190407", "2190408", "RESPONSE_HEADERS:ETag", "phase:3", "deny,status:403"),
            "redirect-uri-policy.yaml": ("2190411", "REQUEST_URI", "RESPONSE_BODY", "deny,status:403"),
        }
        for name, markers in expected.items():
            with self.subTest(case=name):
                source = (CASE_ROOT / name).read_text(encoding="utf-8")
                for marker in markers:
                    self.assertIn(marker, source)

    def _assert_response_is_held_until_eos(self, output: str) -> None:
        """Up to 64 KiB wait for EOS; data that comes with EOS never leaves early."""
        steps = (
            "if (eos_bucket == NULL && apache_phase4_holds_response(msr, r))",
            "rc = apache_phase4_hold_brigade(msr, r, bb_in);",
            "apache_phase4_take_held_brigade(msr, bb_in);",
            "if (eos_bucket == NULL)\n",
            "rc = apache_phase4_decide(msr, conf, f, bb_in);",
            "return apache_phase4_release_response_brigade(msr, f, bb_in, 0);",
            "return apache_output_filter_finish_response(msr, conf, f, bb_in, bb_in);",
        )
        positions = [output.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("apr_brigade_split_ex(", output)

    def _assert_uncommitted_brigade_is_decided_before_the_split(self, filters: str, output: str) -> None:
        self.assertIn("apr_brigade_split_ex(bb_in, eos_bucket, NULL)", filters)
        self.assertIn("Forward nonterminal brigades at once", filters)
        self.assertIn("No body data", filters)
        self.assertIn("is retained across output-filter calls", filters)
        self.assertIn("if (!apache_phase4_response_committed(msr, r))", filters)
        self.assertIn("return apache_output_filter_finish_response(msr, conf, f,\n            bb_in, bb_in);", filters)
        self.assertLess(
            output.index("if (eos_bucket == NULL)"),
            output.index("if (!apache_phase4_response_committed(msr, r))"),
        )
        self.assertLess(
            output.index("if (!apache_phase4_response_committed(msr, r))"),
            output.index("apr_brigade_split_ex(bb_in, eos_bucket, NULL)"),
        )

    def test_all_mime_phase4_path_decides_uncommitted_terminal_brigade_before_forwarding(self) -> None:
        filters = FILTERS.read_text(encoding="utf-8")
        utils = UTILS.read_text(encoding="utf-8")
        self.assertIn("apache_output_filter_prepare_response_brigade(msr, conf, f, &bb_in,", filters)
        self.assertIn("apache_phase4_release_response_brigade", filters)
        self.assertIn("apache_phase4_normalize_response_brigade", filters)
        self.assertIn("APR_BUCKET_IS_FLUSH(bucket)", filters)
        self.assertNotIn("ap_save_brigade(", filters)
        self.assertNotIn("MSCONNECTOR_PHASE4_MAX_HELD_BUCKETS", filters)
        self.assertNotIn("response_brigade_bucket_count", filters)
        self.assertIn("if (APR_BRIGADE_EMPTY(bb_in))", filters)
        output = filters[filters.index("apr_status_t output_filter("):]
        if "apache_phase4_holds_response(" in filters:
            self._assert_response_is_held_until_eos(output)
        else:
            self._assert_uncommitted_brigade_is_decided_before_the_split(filters, output)
        self.assertIn("next-filter invocation is the Apache commitment boundary", filters)
        self.assertIn("(starts_response || terminal) && !msr->response.committed", filters)
        self.assertIn("A progressive downstream failure may already have exposed a body", filters)
        self.assertIn("apache_phase4_release_response_brigade(msr, f, bb_in, 0)", filters)
        self.assertIn("terminal_brigade,\n        1)", filters)
        self.assertIn("msr->response_body_bytes_inspected > msr->response_body_bytes_seen", filters)
        self.assertIn("msr->response_body_bytes_seen = msconnector_transaction_counter_add(", filters)
        self.assertIn("!msc_apache_contract_record_body(msr, 1, len)", filters)
        self.assertIn("response_brigade_bucket_count = 0U;", utils)
        self.assertIn("APACHE_PHASE4_FRAGMENTED_BUCKETS_TEST", HARNESS.read_text(encoding="utf-8"))
        self.assertIn("APACHE_PHASE4_FRAGMENTED_BUCKET_BOUNDARY_TEST", HARNESS.read_text(encoding="utf-8"))
        self.assertIn("fragmented-buckets", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("fragmented-buckets-boundary", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("phase4-fragmented-bucket", ROGUE_HANDLER.read_text(encoding="utf-8"))
        self.assertIn("PHASE4_FRAGMENTED_BUCKET_COUNT 4097U", ROGUE_HANDLER.read_text(encoding="utf-8"))
        self.assertIn("PHASE4_FRAGMENTED_BUCKET_BOUNDARY_COUNT 4095U", ROGUE_HANDLER.read_text(encoding="utf-8"))
        self.assertIn("PHASE4_FRAGMENTED_BUCKET_SPLIT_COUNT 2048U", ROGUE_HANDLER.read_text(encoding="utf-8"))
        self.assertNotIn("apache_phase4_in_scope", filters)
        self.assertNotIn("response_body_scope_decided", filters)
        self.assertIn("SecResponseBodyMimeType selection", filters)
        self.assertIn("msc_append_response_body(msr->t,", filters)
        self.assertIn("!msconnector_native_body_append_can_continue(msc_append_response_body(msr->t,", filters)
        self.assertIn("(const unsigned char *)data, len)))", filters)
        self.assertIn("!msconnector_native_phase_succeeded(msc_process_response_body(msr->t))", filters)
        self.assertIn("r->bytes_sent > 0", filters)
        self.assertIn("response_phase4_eos_released", filters)
        self.assertNotIn("|| r->eos_sent", filters)
        self.assertIn("missing progressive response brigade", filters)
        self.assertIn("response_phase4_gate_failed", filters)
        self.assertIn("if (msr->response_phase4_eos_released)", filters)
        self.assertIn("r->connection->aborted = 1", filters)
        self.assertIn("phase4_terminal_guard_filter", filters)
        self.assertIn("MSC_PHASE4_TERMINAL_OUTPUT_EMITTING", filters)
        self.assertIn("MSC_PHASE4_TERMINAL_OUTPUT_SEALED", filters)
        self.assertIn("ap_register_output_filter(\"MODSECURITY_PHASE4_GUARD\"", (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8"))
        self.assertIn("ap_add_output_filter(\"MODSECURITY_PHASE4_GUARD\"", (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8"))
        self.assertIn("mandatory Phase 4 content filter; aborting request", (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8"))
        self.assertNotIn("ap_bucket_eoc_create", filters)
        self.assertNotIn("ap_flush_conn(r->connection)", filters)
        self.assertIn("msc_discard_response_brigade(msr);", utils)

    def test_phase3_derives_negotiated_response_protocol_and_fails_closed_when_unknown(self) -> None:
        source = FILTERS.read_text(encoding="utf-8")
        start = source.index("static apr_status_t apache_output_filter_process_headers")
        end = source.index(
            "static apr_status_t apache_output_filter_prepare_response_brigade", start
        )
        phase3 = source[start:end]

        self.assertIn("apache_response_protocol(r)", phase3)
        self.assertRegex(
            phase3,
            r"!msconnector_native_phase_succeeded\(\s*"
            r"msc_process_response_headers\(msr->t, original_status,\s*"
            r"response_protocol\)\)",
        )
        self.assertIn("response_protocol == NULL", phase3)
        self.assertIn("apache_send_precommit_terminal_error(msr, filter, brigade,", phase3)
        self.assertLess(
            phase3.index("response_protocol == NULL"),
            phase3.index("msc_process_response_headers(msr->t, original_status,"),
        )

        helper_start = source.index("static const char *apache_response_protocol")
        helper_end = source.index("static apr_status_t apache_output_filter_process_headers", helper_start)
        helper = source[helper_start:helper_end]
        self.assertIn("ap_get_protocol(r->connection)", helper)
        self.assertIn('strcmp(connection_protocol, "h2")', helper)
        self.assertIn('strcmp(connection_protocol, "h2c")', helper)
        self.assertIn('strncmp(connection_protocol, "h3", 2)', helper)
        self.assertIn('strcmp(connection_protocol, AP_PROTOCOL_HTTP1)', helper)
        self.assertIn("HTTP_VERSION(1, 0)", helper)
        self.assertIn("HTTP_VERSION(1, 1)", helper)
        # RESPONSE_PROTOCOL has the form of the status line, "HTTP/2.0". The
        # Parent before the response hold wrote "HTTP 2.0".
        separator = "/" if holds_responses(ROOT) else " "
        self.assertIn(f'return "HTTP{separator}2.0"', helper)
        self.assertIn(f'return "HTTP{separator}3.0"', helper)
        self.assertNotIn("r->protocol", helper)

    def _assert_hold_guidance(self, english: str, german: str, safe: str,
                              reference: str, reference_de: str) -> None:
        self.assertIn("It holds a response of up to 64 KiB until P4 has decided, so a denial "
                      "replaces it completely.", english)
        self.assertIn("Eine Response bis 64 KiB hält Apache zurück, bis P4 entschieden hat; "
                      "eine Ablehnung ersetzt sie dann vollständig.", german)
        self.assertIn("Safe records it as `log_only` and continues.", english)
        self.assertIn("Safe zeichnet es als `log_only` auf und setzt fort.", german)
        self.assertIn("It holds a response of\n# up to 64 KiB until Phase 4 has decided", safe)
        self.assertIn("Apache holds a response of up to 64 KiB until P4 has decided", reference)
        self.assertIn("Apache hält eine Response von bis zu 64 KiB zurück, bis P4 entschieden hat", reference_de)
        for text in (english, safe, reference):
            self.assertNotIn("without waiting for EOS", text)
            self.assertNotIn("retains no response brigades", text)
        for text in (german, reference_de):
            self.assertNotIn("ohne Warten auf EOS", text)

    def test_example_guidance_matches_the_progressive_phase4_contract(self) -> None:
        english = APACHE_EXAMPLE_README.read_text(encoding="utf-8")
        german = APACHE_EXAMPLE_README_DE.read_text(encoding="utf-8")
        safe = APACHE_SAFE_CONFIGURATION.read_text(encoding="utf-8")
        reference = APACHE_CONFIGURATION_REFERENCE.read_text(encoding="utf-8")
        reference_de = APACHE_CONFIGURATION_REFERENCE_DE.read_text(encoding="utf-8")

        self.assertIn("[all/httpd.conf](all/httpd.conf)", english)
        self.assertIn("[all/httpd.conf](all/httpd.conf)", german)
        self.assertIn("[configuration reference](configuration-reference.md)", english)
        self.assertIn("[Konfigurationsreferenz](configuration-reference.de.md)", german)
        english_text = " ".join(english.split())
        german_text = " ".join(german.split())
        if holds_responses(ROOT):
            self._assert_hold_guidance(english_text, german_text, safe, reference, reference_de)
            return
        self.assertIn("Apache appends each data bucket to the engine and forwards "
                      "nonterminal brigades immediately.", english_text)
        self.assertIn("If the current brigade contains EOS before commitment, "
                      "Apache finishes P4 before forwarding any of its data.", english_text)
        self.assertIn("The connector retains no response brigades across filter calls.", english_text)
        self.assertIn("Apache hängt jeden Daten-Bucket an die Engine an und leitet "
                      "nichtterminale Brigaden sofort weiter.", german_text)
        self.assertIn("Enthält die aktuelle Brigade vor dem Commit bereits EOS, "
                      "beendet Apache P4 vor der Weitergabe ihrer Daten.", german_text)
        self.assertIn("Der Connector hält keine Response-Brigaden über Filteraufrufe hinweg "
                      "zurück.", german_text)
        self.assertIn("Safe records a disruptive result as `log_only` and continues.", english_text)
        self.assertIn("Safe ein disruptives Ergebnis als `log_only` auf und setzt fort.", german_text)
        self.assertNotIn("retains every normalized response brigade through first EOS", english_text)
        self.assertNotIn("Apache saves all normalized output brigades through first EOS", english_text)
        self.assertNotIn("hält aber jede normalisierte Response-Brigade bis zum ersten EOS zurück", german_text)
        self.assertNotIn("Apache speichert alle normalisierten Output-Brigades bis zum ersten EOS", german_text)
        self.assertIn("forwards\n# non-terminal output without waiting for EOS", safe)
        self.assertNotIn("retains every normalized response through first EOS", safe)
        self.assertIn("forwards non-terminal output to the next filter without waiting for EOS", reference)
        self.assertIn("Before commitment, it finishes P4 on the current EOS-containing "
                      "brigade before forwarding any of its data.", reference)
        self.assertIn("It retains no response brigades across filter calls.", reference)
        self.assertNotIn("retains every normalized response brigade through first EOS", reference)
        self.assertNotIn("saved all-response brigade", reference)
        self.assertIn("leitet nichtterminale Ausgabe ohne Warten auf EOS an den nächsten Filter weiter", reference_de)
        self.assertIn("Vor dem Commit beendet es P4 für die aktuelle EOS enthaltende Brigade, "
                      "bevor es deren Daten weiterleitet.", reference_de)
        self.assertIn("Es hält keine Response-Brigaden über Filteraufrufe hinweg zurück.", reference_de)
        self.assertNotIn("hält jede normalisierte Response-Brigade bis zum ersten EOS zurück", reference_de)

    def test_rogue_handler_exercises_late_output_after_a_phase4_eos(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")
        handler = ROGUE_HANDLER.read_text(encoding="utf-8")
        self.assertIn("apr_bucket_immortal_create", handler)
        self.assertIn("phase4-rogue-prefix-", handler)
        self.assertIn("no-crs-response-body-marker", handler)
        self.assertIn("phase4-rogue-late-after-deny", handler)
        self.assertIn("phase4-rogue-suffix-after-eos", handler)
        self.assertIn("phase4_rogue_pass(r, \"phase4-rogue-late-after-deny\", 1, 1,", handler)
        self.assertIn("phase4_rogue_pass(r, NULL, 0, 0, NULL)", handler)
        self.assertIn("phase4-rogue-prefix-no-crs-response-body-marker", handler)
        self.assertIn("phase4-terminal-rogue-precommit", handler)
        self.assertIn("precommit=%d", handler)
        self.assertIn("phase4_rogue_handler=phase4-terminal-rogue-precommit", harness)
        self.assertIn("precommit=$APACHE_PHASE4_ROGUE_PRECOMMIT", harness)
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn('APACHE_PHASE4_ROGUE_PRECOMMIT="${rogue_precommit:-0}"', runner)
        for mode in ("rogue-h1", "rogue-h2", "rogue-error-document-h1", "rogue-error-document-h2"):
            with self.subTest(mode=mode):
                branch = runner.split(f"    {mode})", 1)[1].split("        ;;", 1)[0]
                self.assertIn("rogue_precommit=1", branch)
        self.assertIn("late_rc=0", harness)
        self.assertIn("--http2 --trace-ids", harness)
        self.assertIn("did not reuse the connection after denial", harness)
        self.assertIn("sole terminal Phase-4 response", harness)
        self.assertIn("APACHE_PHASE4_ROGUE_EXPECT", harness)
        self.assertIn("APACHE_PHASE4_ROGUE_PHASE", harness)
        self.assertIn("response_headers_before_commit", harness)
        self.assertIn("APACHE_PHASE4_ROGUE_HEADER_MUTATION", harness)
        self.assertIn("X-Phase3-Late", harness)
        self.assertIn("Phase-3 header-freeze H2", harness)
        self.assertIn("header_mutation=%d", handler)
        self.assertIn('"no-etag", "1"', handler)
        self.assertIn("phase3_etag[1] = 'X'", handler)
        self.assertIn("response_note_no_etag_snapshot", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("response_env_force_no_vary_snapshot", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("apr_table_clone", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("apache_phase3_clone_content_languages", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("response_header_only_snapshot", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("r->header_only = 1", handler)

    def test_internal_redirect_regression_has_explicit_pre_fix_bypass_and_post_fix_abort_modes(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")
        handler = ROGUE_HANDLER.read_text(encoding="utf-8")
        self.assertIn("APACHE_PHASE4_INTERNAL_REDIRECT_TEST", harness)
        self.assertIn("APACHE_PHASE4_INTERNAL_REDIRECT_EXPECT", harness)
        self.assertIn("send_phase4_internal_redirect_request", harness)
        self.assertIn("response_not_committed", harness)
        self.assertIn("phase4-internal-redirect", harness)
        self.assertIn("redirect-bypass-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-abort-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-bypass-h2", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-abort-h2", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-target-config-bypass-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-target-config-abort-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-uri-bypass-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("redirect-uri-abort-h1", RUNNER.read_text(encoding="utf-8"))
        self.assertIn("ap_internal_redirect", handler)
        self.assertIn("/__phase4_internal_redirect_target.txt", handler)
        connector = (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8")
        self.assertIn("apache_phase4_redirect_is_terminal_error_emission", connector)
        self.assertIn("apache_phase4_fail_normal_redirect", connector)
        self.assertIn("request transaction cannot be safely rebound to the target URI", connector)
        self.assertNotIn("apache_phase4_redirect_can_reattach", connector)
        self.assertNotIn("transaction_conf", connector)
        self.assertIn("apache_phase3_snapshot_response_state", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("apache_phase3_restore_response_state", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("assert_single_h2_status", harness)
        self.assertIn("phase4_terminal_test_uses_h2", harness)
        self.assertIn("APACHE_PHASE4_INTERNAL_REDIRECT_TARGET_CONFIG_TEST", harness)
        self.assertIn("APACHE_PHASE4_INTERNAL_REDIRECT_URI_POLICY_TEST", harness)
        self.assertIn("phase4_redirect_direct_rule_event_count", harness)
        self.assertIn("2190410", harness)
        self.assertIn("2190411", (CASE_ROOT / "redirect-uri-policy.yaml").read_text(encoding="utf-8"))
        self.assertNotIn("effective ModSecurity configuration changed", harness)

    def test_normal_internal_redirect_refuses_the_target_handler_before_it_runs(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")
        handler = ROGUE_HANDLER.read_text(encoding="utf-8")
        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn("redirect-target-handler-abort-h1", runner)
        self.assertIn("redirect-target-handler-abort-h2", runner)
        self.assertIn("APACHE_PHASE4_INTERNAL_REDIRECT_TARGET_HANDLER_TEST", harness)
        self.assertIn("target_handler_abort", harness)
        self.assertIn("assert_phase4_internal_redirect_target_handler_was_not_run", harness)
        self.assertIn("ModSecurity Phase4 redirect target handler executed", harness)
        self.assertIn("phase4-internal-redirect-target-handler-test", handler)
        self.assertIn("phase4-internal-redirect-target-handler-marker", handler)
        self.assertIn("/__phase4_internal_redirect_target_handler_target", handler)
        connector = (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8")
        self.assertIn("hook_phase4_redirect_quick_handler", connector)
        self.assertIn("hook_phase4_redirect_handler", connector)
        self.assertIn("ap_hook_quick_handler(hook_phase4_redirect_quick_handler", connector)
        self.assertIn("ap_hook_handler(hook_phase4_redirect_handler", connector)
        self.assertIn("apache_phase4_terminal_error_redirect_note", connector)

    def test_downstream_apache_error_after_commit_is_a_bounded_abort_path(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")
        handler = ROGUE_HANDLER.read_text(encoding="utf-8")
        runner = RUNNER.read_text(encoding="utf-8")
        downstream_start = harness.index("send_phase4_downstream_error_request() {")
        downstream_end = harness.index("send_phase4_upstream_error_request() {", downstream_start)
        downstream = harness[downstream_start:downstream_end]
        self.assertIn("APACHE_PHASE4_DOWNSTREAM_ERROR_TEST", harness)
        self.assertIn("APACHE_PHASE4_UPSTREAM_ERROR_TEST", harness)
        self.assertIn("send_phase4_downstream_error_request", harness)
        self.assertIn("send_phase4_upstream_error_request", harness)
        self.assertIn("phase4-downstream-error-document", harness)
        self.assertIn("downstream-error-document-h1", runner)
        self.assertIn("downstream-error-document-h2", runner)
        self.assertIn("upstream-error-document-h1", runner)
        self.assertIn("upstream-error-document-h2", runner)
        self.assertIn("phase4_downstream_error_filter", handler)
        self.assertIn("ap_bucket_error_create(HTTP_INTERNAL_SERVER_ERROR", handler)
        self.assertIn("PHASE4_DOWNSTREAM_ERROR", handler)
        self.assertIn("AP_FTYPE_CONTENT_SET - 2", handler)
        self.assertIn("no-crs-response-body-marker", handler)
        self.assertIn("phase4_upstream_error_pass", handler)
        self.assertIn("phase4-upstream-error", handler)
        self.assertIn("AP_BUCKET_IS_ERROR", FILTERS.read_text(encoding="utf-8"))
        self.assertIn("apache_phase4_error_bucket_status", FILTERS.read_text(encoding="utf-8"))
        filters = FILTERS.read_text(encoding="utf-8")
        self.assertIn("apache_emit_contract_failure_event_with_action", filters)
        self.assertIn('"abort_connection"', filters)
        self.assertIn(
            "Phase-4 downstream error must abort the post-commit response",
            downstream,
        )
        self.assertIn('"actual_action":"abort_connection"', downstream)
        self.assertIn('"connection_aborted":true', downstream)
        self.assertIn('"transport_result":"connection_aborted"', downstream)
        self.assertIn('grep -F "$HTTP2_PROTOCOL_LABEL"', downstream)
        self.assertIn('grep -E "$CURL_H2_ALPN_ACCEPT_PATTERN"', downstream)
        self.assertNotIn(
            "Phase-4 downstream error TLS client did not negotiate HTTP/2",
            downstream,
        )
        self.assertNotIn("assert_phase4_error_document_headers", downstream)
        self.assertNotIn(
            "sole configured ErrorDocument body", downstream
        )

    def test_downstream_output_failure_is_a_canonical_connector_error(self) -> None:
        filters = FILTERS.read_text(encoding="utf-8")
        start = filters.index("static apr_status_t apache_phase4_release_response_brigade")
        end = filters.index("apr_status_t phase4_terminal_guard_filter", start)
        release = filters[start:end]

        self.assertIn("rc = ap_pass_brigade(f->next, brigade);", release)
        self.assertIn("if (rc != APR_SUCCESS)", release)
        self.assertIn("msc_apache_contract_fail(msr,", release)
        self.assertIn("MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR", release)
        self.assertIn("response_phase4_terminal_output", release)

    def test_error_document_redirect_boundary_is_single_hop_and_preoutput_fail_closed(self) -> None:
        harness = HARNESS.read_text(encoding="utf-8")
        handler = ROGUE_HANDLER.read_text(encoding="utf-8")
        runner = RUNNER.read_text(encoding="utf-8")
        connector = (source_path('connectors/apache/src/mod_security3.c', root=ROOT)).read_text(encoding="utf-8")
        self.assertIn("APACHE_PHASE4_NESTED_ERROR_REDIRECT_TEST", harness)
        self.assertIn("APACHE_PHASE4_PREOUTPUT_ERROR_DOCUMENT_TEST", harness)
        self.assertIn("send_phase4_nested_error_document_redirect_request", harness)
        self.assertIn("send_phase4_preoutput_error_document_request", harness)
        self.assertIn("nested-error-document-redirect-h1", runner)
        self.assertIn("preoutput-error-document-h1", runner)
        self.assertIn("preoutput-error-document-h2", runner)
        self.assertIn("phase4_nested_error_document_redirect_handler", handler)
        self.assertIn("phase4_preoutput_error_document_handler", handler)
        self.assertIn("HTTP_NOT_FOUND before any response brigade", handler)
        self.assertIn("no_local_copy", connector)
        self.assertIn("response_phase4_terminal_error_redirect_seen", connector)
        self.assertIn("request transaction cannot be safely rebound to the target URI", harness)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
