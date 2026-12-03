"""Synthetic unit contracts for observed No-CRS host lifecycle receipts."""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
import os
import sys
import subprocess
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework import hostruntime_receipt as receipt
from modsecurity_test_framework.connector_context import load_source, test_root

collector = load_source(test_root() / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/collect-no-crs-source.py")
baseline = load_source(test_root() / "ci/checks/catalog/no_crs_baseline.py")
writer = load_source(test_root() / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/write-hostruntime-record.py")


class HostruntimeReceiptTest(unittest.TestCase):
    def identity(self):
        return {"connector": "haproxy", "run_id": "unit-receipt", "connector_commit": "a" * 40,
                "framework_commit": "b" * 40, "integration_mode": "spoe-spop-agent"}

    def fixture(self, root, case_id="allow_without_marker", status=200):
        directory = root / case_id
        directory.mkdir()
        config = directory / "haproxy.cfg"
        config.write_text("unit configuration fixture\n")
        result = directory / "result.json"
        result.write_text(json.dumps({"case_id": case_id, "case": case_id, "status": "pass",
                                     "actual_status": status, "run_id": "unit-receipt",
                                     "source_revision": "a" * 40, "evidence_path": str(result)}))
        observed = {"schema_version": receipt.SCHEMA, **self.identity(), "case_id": case_id,
                    "processes": [{"pid": pid, "start_time": 123,
                                   "executable_sha256": "d" * 64} for pid in (987654, 987655, 987656)],
                    "configuration_artifacts": {str(config.relative_to(root)): receipt.digest(config.read_bytes())},
                    "binary_sha256": "d" * 64, "config_sha256": receipt.digest(config.read_bytes()),
                    "config_path": str(config.relative_to(root)),
                    "config_check_stdout_sha256": "e" * 64, "config_check_stderr_sha256": "f" * 64,
                    "listen_port": 18082, "result_path": str(result.relative_to(root)),
                    "result_sha256": receipt.digest(result.read_bytes()),
                    "expected_status": status, "observed_status": status,
                    **dict.fromkeys(receipt.DIMENSIONS, True)}
        output = directory / "no-crs-hostruntime-receipt.json"
        output.write_text(json.dumps(observed))
        return observed, result, output

    def test_artifact_admission_rejects_tamper_and_link_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observed, result, output = self.fixture(root)
            identity = self.identity()
            self.assertEqual(receipt.admit(observed, root, identity), observed)
            result.write_text("{}")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                receipt.admit(observed, root, identity)
            result.unlink()
            result.symlink_to(output)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                receipt.admit(observed, root, identity)

    def test_closed_receipt_rejects_foreign_missing_and_conflicting_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            observed, _, _ = self.fixture(Path(temporary))
            mutations = [dict(observed, run_id="foreign"), dict(observed, cleanup_verified=False),
                         dict(observed, readiness_verified="PASS"), dict(observed, observed_status=403),
                         dict(observed, result_path="../foreign"), dict(observed, arbitrary=True),
                         dict(observed, processes=[observed["processes"][0]] * 2)]
            missing = dict(observed)
            del missing["cleanup_verified"]
            mutations.append(missing)
            identity = self.identity()
            for broken in mutations:
                with self.subTest(broken=broken):
                    with self.assertRaises(ValueError):
                        receipt.validate(broken, identity)

    def test_validation_preserves_artifact_process_and_result_boundaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            observed, _, _ = self.fixture(Path(temporary))
            identity = self.identity()
            mutations = []
            for field in ("config_path", "result_path"):
                for value in ("", "/absolute", "a//b", "a/./b", "a/../b", "a" * 1025, None):
                    mutations.append(dict(observed, **{field: value}))
            for field in ("config_sha256", "binary_sha256", "result_sha256",
                          "config_check_stdout_sha256", "config_check_stderr_sha256"):
                for value in (None, "g" * 64, "a" * 63):
                    mutations.append(dict(observed, **{field: value}))
            for value in ({}, {"../outside": "a" * 64}, {"a": None},
                          {str(n): "a" * 64 for n in range(5)}):
                mutations.append(dict(observed, configuration_artifacts=value))
            for field, value in (("pid", True), ("pid", 1), ("start_time", False),
                                 ("start_time", 0), ("executable_sha256", "g" * 64)):
                processes = deepcopy(observed["processes"])
                processes[0][field] = value
                mutations.append(dict(observed, processes=processes))
            processes = deepcopy(observed["processes"])
            processes[1]["pid"] = processes[0]["pid"]
            mutations.append(dict(observed, processes=processes))
            for field, values in (("listen_port", (True, 1023, 65536)),
                                  ("expected_status", (True, 99, 600)),
                                  ("observed_status", (True, 403))):
                mutations.extend(dict(observed, **{field: value}) for value in values)
            for index, broken in enumerate(mutations):
                with self.subTest(index=index):
                    with self.assertRaises(ValueError):
                        receipt.validate(broken, identity)
            self.assertEqual(receipt.validate(observed, identity), observed)

    def test_completion_requires_same_dead_process_and_successful_client_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            observed, result, output = self.fixture(root)
            state = {key: value for key, value in observed.items()
                     if key not in {*receipt.DIMENSIONS, "result_sha256", "result_path", "expected_status", "observed_status"}}
            state_path = root / "start.json"
            state_path.write_text(json.dumps(state))
            output.unlink()
            args = argparse.Namespace(runtime_root=str(root), state=str(state_path),
                                      integration_mode="spoe-spop-agent", result=str(result),
                                      expected_status=200, output=str(output))
            with mock.patch.object(receipt, "identity_from_environment", return_value=self.identity()):
                with mock.patch.object(receipt, "process_alive", return_value=True):
                    with self.assertRaisesRegex(ValueError, "remains after cleanup"):
                        receipt.finish(args)
                self.assertFalse(output.exists())
                with mock.patch.object(receipt, "process_alive", return_value=False):
                    receipt.finish(args)
                self.assertEqual(json.loads(output.read_text()), observed)
                output.unlink()
                broken = json.loads(result.read_text())
                broken["status"] = "fail"
                result.write_text(json.dumps(broken))
                with mock.patch.object(receipt, "process_alive", return_value=False):
                    with self.assertRaisesRegex(ValueError, "successful client result"):
                        receipt.finish(args)

    def test_collector_requires_both_case_bound_receipts_and_current_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allow, first, _ = self.fixture(root)
            deny, second, output = self.fixture(root, "deny_header_marker_403", 403)
            rows = root / "results.jsonl"
            rows.write_text(first.read_text() + "\n" + second.read_text() + "\n")
            args = argparse.Namespace(source_results_jsonl=[rows], connector="haproxy", stage_rc=0)
            with mock.patch.object(receipt, "identity_from_environment", return_value=self.identity()):
                self.assertEqual(collector.collected_hostruntime_receipts(args, root, []), [allow, deny])
                broken = deepcopy(deny)
                broken["connector_commit"] = "c" * 40
                output.write_text(json.dumps(broken))
                self.assertEqual(collector.collected_hostruntime_receipts(args, root, []), [])
                output.unlink()
                self.assertEqual(collector.collected_hostruntime_receipts(args, root, []), [])

    def test_finalizer_projects_only_checked_receipts_into_writer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allow, _, _ = self.fixture(root)
            deny, _, _ = self.fixture(root, "deny_header_marker_403", 403)
            records = [{"case_id": "allow_without_marker", "status": "PASS", "actual_status": 200},
                       {"case_id": "deny_header_marker_403", "status": "PASS", "actual_status": 403}]
            source = {"hostruntime_receipts": [allow, deny]}
            evidence = baseline.finalized_hostruntime_evidence(self.identity(), [source], records)
            self.assertIsNotNone(evidence)
            statuses, reason = writer.evidence_status({"status": "PASS", "hostruntime_evidence": evidence})
            self.assertIsNone(reason)
            self.assertEqual(set(statuses.values()), {"PASS"})
            for payload, selected in (({}, records), ({"hostruntime_receipts": [allow]}, records),
                                      ({"hostruntime_receipts": [allow, allow]}, records),
                                      (source, [records[0], dict(records[1], status="FAIL")])):
                self.assertIsNone(baseline.finalized_hostruntime_evidence(self.identity(), [payload], selected))
                self.assertEqual(writer.evidence_status({"status": "PASS"})[1], "missing_evidence_object")

    def test_canonical_finalize_and_writer_recheck_receipt_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            allow, _, _ = self.fixture(root)
            deny, _, _ = self.fixture(root, "deny_header_marker_403", 403)
            capabilities = {
                "schema_version": 1, "connector": "haproxy", "host_name": "haproxy",
                "integration_mode": "spoe-spop-agent", "host_model_constraints": [],
                "capabilities": {name: {"state": "verified" if name in {"request_headers", "phase1", "deny"}
                                        else "unsupported_by_host_model", "reason": "unit fixture"}
                                 for name in baseline.CAPABILITIES},
                "evidence_stages": {name: {"status": "not_executed", "reason": "unit fixture", "evidence": []}
                                    for name in baseline.EVIDENCE_STAGES}}
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(capabilities))
            plan = root / "plan.json"
            self.assertEqual(baseline.main([
                "select", "--connector", "haproxy", "--capabilities", str(capability_path),
                "--evidence-stage", "minimal_runtime_smoke", "--output", str(plan)]), 0)
            run = root / "evidence/haproxy/unit-receipt"
            self.assertEqual(baseline.main([
                "init", "--connector", "haproxy", "--capabilities", str(capability_path),
                "--evidence-stage", "minimal_runtime_smoke", "--plan", str(plan),
                "--run-dir", str(run), "--run-id", "unit-receipt", "--host-version", "3.2.21",
                "--libmodsecurity-version", "3.0.17", "--connector-commit", "a" * 40,
                "--framework-commit", "b" * 40]), 0)
            source = root / "source.json"
            source.write_text(json.dumps({"connector": "haproxy", "status": "PASS", "started": True,
                                          "requests_sent": True, "allowed_request_status": 200,
                                          "blocked_request_status": 403, "observed_rule_ids": [1100001],
                                          "hostruntime_receipts": [allow, deny]}))
            events = root / "events.jsonl"
            events.write_text(json.dumps({"connector": "haproxy", "transaction_id": "unit-transaction",
                                          "rule_id": 1100001, "phase": 1, "status": 403,
                                          "integration_mode": "spoe-spop-agent"}) + "\n")
            connector_root = root / "connector"
            connector_root.mkdir()
            # Repository identity is a synthetic fixture here; this is a
            # finalizer/writer contract test and makes no live host claim.
            with mock.patch.object(baseline, "git_worktree_clean", return_value=True), \
                    mock.patch.object(baseline, "git_value", side_effect=lambda path, *args:
                                      "b" * 40 if path == baseline.FRAMEWORK_ROOT else "a" * 40):
                self.assertEqual(baseline.main([
                    "finalize", "--run-dir", str(run), "--capabilities", str(capability_path),
                    "--connector-root", str(connector_root), "--source-result", str(source),
                    "--source-events", str(events), "--stage-rc", "0",
                    "--host-version", "3.2.21", "--libmodsecurity-version", "3.0.17"]), 0)
            result_path = run / "result.json"
            result = json.loads(result_path.read_text())
            self.assertEqual(result["status"], "PASS")
            self.assertIn("hostruntime_evidence", result)
            self.assertEqual(baseline.status_errors(run), [])
            output = run / "unit-hostruntime.json"
            self.assertEqual(writer.main(["--result", str(result_path), "--output", str(output),
                                          "--runtime-root", str(root), "--connector", "haproxy",
                                          "--profile", "spoe-spop-agent"]), 0)
            self.assertEqual(json.loads(output.read_text())["status"], "PASS")
            result["hostruntime_evidence"]["receipt_sha256"][0] = "0" * 64
            result_path.write_text(json.dumps(result))
            self.assertIn("hostruntime_evidence is inconsistent with retained lifecycle receipts",
                          baseline.status_errors(run))

    def test_begin_observes_selected_process_config_and_owned_listener(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "haproxy.cfg"
            config.write_text("unit configuration fixture\n")
            binary = Path(sys.executable).resolve()
            binary_sha = receipt.digest(binary.read_bytes())
            state = root / "start.json"
            args = argparse.Namespace(runtime_root=str(root), state=str(state),
                                      integration_mode="spoe-spop-agent", config=str(config),
                                      binary=str(binary), pid=[987654, 987655, 987656], port=18082,
                                      config_artifact=[str(config)],
                                      case_id="allow_without_marker")
            read_bytes = Path.read_bytes
            def command_bytes(path):
                if str(path) == "/proc/987654/cmdline":
                    return os.fsencode(binary) + b"\0-f\0" + os.fsencode(config) + b"\0"
                return read_bytes(path)
            with mock.patch.object(receipt, "identity_from_environment", return_value=self.identity()), \
                    mock.patch.object(receipt, "process", side_effect=lambda pid: {"pid": pid, "start_time": 123,
                                                                              "executable_sha256": binary_sha}), \
                    mock.patch.object(receipt, "process_alive", return_value=True), \
                    mock.patch.object(receipt, "listener_owned", return_value=True) as owned, \
                    mock.patch.object(Path, "read_bytes", command_bytes), \
                    mock.patch.object(receipt.subprocess, "run", return_value=subprocess.CompletedProcess(
                        [], 0, b"configuration accepted", b"")) as config_check, \
                    mock.patch.object(receipt.socket, "create_connection") as connect:
                receipt.begin(args)
                self.assertEqual(config_check.call_args.args[0], [str(binary), "-c", "-f", str(config)])
                owned.assert_called_once_with(987654, 18082)
                connect.assert_called_once_with(("127.0.0.1", 18082), timeout=5)
                connect.return_value.close.assert_called_once_with()
                captured = json.loads(state.read_text())
                self.assertEqual(captured["config_sha256"], receipt.digest(config.read_bytes()))
                self.assertNotIn("configuration accepted", state.read_text())
                state.unlink()
                owned.return_value = False
                with self.assertRaisesRegex(ValueError, "does not belong"):
                    receipt.begin(args)
                self.assertFalse(state.exists())
                owned.return_value = True
                config_check.return_value = subprocess.CompletedProcess([], 1, b"", b"rejected")
                with self.assertRaisesRegex(ValueError, "configuration check failed"):
                    receipt.begin(args)
                self.assertFalse(state.exists())

    def test_process_identity_and_socket_owner_are_observed_from_proc(self):
        import socket
        actual = receipt.process(os.getpid())
        self.assertTrue(receipt.process_alive(actual))
        self.assertFalse(receipt.process_alive(dict(actual, start_time=actual["start_time"] + 1)))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertTrue(receipt.listener_owned(os.getpid(), port))
        self.assertFalse(receipt.listener_owned(os.getpid(), port))

    def test_spop_receipt_success_cleans_once_and_failures_keep_exit_cleanup(self):
        source = (test_root() / "connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh").read_text()
        marker = '    if [ "$NO_CRS_HOSTRUNTIME_RECEIPT" = "1" ]; then'
        corridor = marker + source.split(marker, 1)[1].split(
            '    if [ "$HAPROXY_EVIDENCE_RECEIPT" = "1" ]; then', 1)[0]
        exit_cleanup = 'cleanup_on_exit() {' + source.split('cleanup_on_exit() {', 1)[1].split(
            'require_haproxy_evidence_sha() {', 1)[0]
        for name, enabled, cleanup_fails, stopped_fails, helper_rc, expected_rc, expected_cleanup in (
                ("success", "1", "0", "0", "0", 0, 1),
                ("cleanup-failure", "1", "1", "0", "0", 1, 2),
                ("stopped-failure", "1", "0", "1", "0", 1, 2),
                ("receipt-failure", "1", "0", "0", "42", 42, 2),
                ("ordinary-success", "0", "0", "0", "0", 0, 1)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                count = root / "cleanup-count"
                called = root / "receipt-called"
                helper = root / "helper"
                helper.write_text('#!/bin/sh\nprintf called > ' + shlex.quote(str(called)) +
                                  '\nexit "$HELPER_RC"\n')
                helper.chmod(0o700)
                script = '\n'.join([
                    'cleanup() {',
                    '  count=0; [ ! -f "$COUNT_FILE" ] || count=$(cat "$COUNT_FILE")',
                    '  count=$((count + 1)); printf "%s" "$count" > "$COUNT_FILE"',
                    '  [ "$CLEANUP_FAILS" = 0 ] && [ "$count" -eq 1 ]',
                    '}',
                    'require_runtime_process_stopped() { [ "$STOPPED_FAILS" = 0 ]; }',
                    'fail() { exit 1; }', exit_cleanup,
                    'trap cleanup_on_exit EXIT', "trap 'exit 130' INT", "trap 'exit 143' TERM",
                    corridor, 'exit 0'])
                env = {**os.environ, "COUNT_FILE": str(count), "CLEANUP_FAILS": cleanup_fails,
                       "STOPPED_FAILS": stopped_fails, "HELPER_RC": helper_rc,
                       "NO_CRS_HOSTRUNTIME_RECEIPT": enabled,
                       "HAPROXY_PID": "101", "AGENT_PID": "102", "BACKEND_PID": "103",
                       "PYTHON_BIN": str(helper), "NO_CRS_HOSTRUNTIME_ROOT": str(root),
                       "LOG_DIR": str(root), "EXPECT_STATUS": "200"}
                actual = subprocess.run(["sh", "-eu", "-c", script], env=env,
                                        capture_output=True, text=True, check=False)
                self.assertEqual(actual.returncode, expected_rc, actual.stderr)
                self.assertEqual(int(count.read_text()), expected_cleanup)
                self.assertEqual(called.exists(), name in {"success", "receipt-failure"})
