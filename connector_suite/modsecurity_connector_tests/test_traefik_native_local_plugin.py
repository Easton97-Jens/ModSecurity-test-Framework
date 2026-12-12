from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

import concurrent.futures
import errno
import fcntl
import importlib.util
import io
import json
import os
import re
import socket
import stat
import struct
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest import mock


ROOT = connector_root()
PLUGIN = source_path('connectors/traefik/native_middleware', root=ROOT)
RUNNER_PATH = source_path('connectors/traefik/scripts/runtime_native_smoke.py', root=ROOT)


def load_runner():
    module = load_source(RUNNER_PATH)
    return module


runner = load_runner()


def engine_socket_parent(path: Path) -> object:
    return runner.EngineSocketParent(
        path=path,
        identity=runner.private_directory_identity(path, "test parent"),
    )


def short_socket_temporary_directory() -> tempfile.TemporaryDirectory:
    """Allocate test state under a writable, short existing temp boundary."""

    default_root = Path(tempfile.gettempdir())
    for candidate in (default_root.parent, default_root):
        if candidate == Path(candidate.anchor) or not candidate.is_dir():
            continue
        if not os.access(candidate, os.W_OK | os.X_OK):
            continue
        longest_socket = (
            candidate
            / ("q" + "f" * 8)
            / (
                runner.ENGINE_SOCKET_DIRECTORY_PREFIX
                + "f" * runner.ENGINE_SOCKET_DIRECTORY_RANDOM_HEX_LENGTH
            )
            / runner.ENGINE_SOCKET_FILENAME
        )
        if len(os.fsencode(str(longest_socket))) <= 100:
            return tempfile.TemporaryDirectory(prefix="q", dir=candidate)
    raise RuntimeError("no writable short temporary directory is available for AF_UNIX tests")


def assert_native_hostruntime_shared_contract(test: unittest.TestCase, receipt: dict, starts: dict) -> None:
    """Exercise the actual producer shape through the closed shared collector contract."""
    from modsecurity_connector_ci.runtime.lifecycle import traefik_hostruntime as contract

    terminal = json.loads(json.dumps(receipt))
    terminal["process_terminal_receipts"] = {}
    for role, name in (("traefik", "traefik"), ("engine", "engine")):
        start = starts[role]
        terminal["process_terminal_receipts"][name] = {
            "start": json.loads(json.dumps(start)), "pid": start["pid"],
            "identity_verified": True, "premature_exit": False, "termination_requested": True,
            "timed_out": False, "forced_kill": False, "wait_completed": True, "returncode": 0,
            "stop_method": "SIGTERM", "identity_absent_after_wait": True, "verified": True,
        }
    terminal["result"] = {"host_outcome_events": 5, "client_observations_verified": True}
    terminal["cleanup"] = dict.fromkeys(("processes", "upstream_thread", "socket", "workspaces", "verified"), True)
    terminal["evidence"] = dict.fromkeys(contract.HOSTRUNTIME_EVIDENCE_FIELDS, True)
    expected = {
        "schema_version": 1, "run_id": "native-current", "source_revision": "a" * 40,
        "framework_revision": "b" * 40, "host_profile": "native-middleware",
        "selection_profile": "traefik_native_h1_v1", "artifact_profile": "full_lifecycle",
        "phase4_mode": "safe", "transport_protocol": "http1",
        "integration_mode": "native-traefik-middleware",
    }
    source = {"hostruntime_evidence": terminal["evidence"], "hostruntime_observations": terminal}
    untouched = json.loads(json.dumps(source))
    retained = contract.validate_hostruntime_source(source, expected)
    test.assertEqual(source, untouched)
    test.assertEqual(retained["hostruntime_observations"]["process"]["host"],
                     {"pid": 123, "observed_alive": True})
    test.assertNotIn("process_terminal_receipts", retained["hostruntime_observations"])
    test.assertNotIn("native_config_snapshot", retained["hostruntime_observations"]["config"])
    sigterm = json.loads(json.dumps(source))
    sigterm["hostruntime_observations"]["process_terminal_receipts"]["traefik"]["returncode"] = -15
    test.assertTrue(contract.validate_hostruntime_source(sigterm, expected)["hostruntime_evidence"]["cleanup_verified"])
    mutations = (
        (("unexpected",), True),
        (("process", "host", "unexpected"), True),
        (("process", "host", "run_id"), "foreign-run"),
        (("process", "engine", "source_revision"), "c" * 40),
        (("process", "host", "framework_revision"), "c" * 40),
        (("process", "host", "pid"), True),
        (("process", "host", "process_identity", "inode"), True),
        (("process", "host", "observed_start_ns"), 99),
        (("process", "engine", "pid"), 123),
        (("config", "unexpected"), True),
        (("config", "native_config_snapshot", "path"), "relative/native-config-snapshot.json"),
        (("config", "native_config_snapshot", "path"), "/private/../native-config-snapshot.json"),
        (("config", "native_config_snapshot", "path"), "/private/native-config-snapshot.json\x00"),
        (("config", "native_config_snapshot", "sha256"), "bad"),
        (("process_terminal_receipts", "engine", "unexpected"), True),
        (("process_terminal_receipts", "engine", "pid"), 999),
        (("process_terminal_receipts", "engine", "start", "run_id"), "foreign-run"),
        (("process_terminal_receipts", "traefik", "forced_kill"), True),
        (("process_terminal_receipts", "traefik", "timed_out"), True),
        (("process_terminal_receipts", "traefik", "premature_exit"), True),
        (("process_terminal_receipts", "traefik", "wait_completed"), False),
        (("process_terminal_receipts", "traefik", "identity_absent_after_wait"), False),
        (("process_terminal_receipts", "engine", "returncode"), True),
        (("process_terminal_receipts", "engine", "returncode"), 1),
        (("cleanup", "processes"), False),
    )
    for path, value in mutations:
        mutated = json.loads(json.dumps(source))
        cursor = mutated["hostruntime_observations"]
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with test.subTest(path=path), test.assertRaises(ValueError):
            contract.validate_hostruntime_source(mutated, expected)
    for path in (("process", "host", "process_identity", "device"),
                 ("process_terminal_receipts", "engine", "verified")):
        mutated = json.loads(json.dumps(source))
        cursor = mutated["hostruntime_observations"]
        for key in path[:-1]:
            cursor = cursor[key]
        cursor.pop(path[-1])
        with test.subTest(missing=path), test.assertRaises(ValueError):
            contract.validate_hostruntime_source(mutated, expected)


class TraefikNativeLocalPluginTest(unittest.TestCase):
    def test_constructor_selection_is_bound_and_inherited_context_is_removed(self):
        inputs = SimpleNamespace(run_id="canonical.with-dots", runtime_root=Path("/unused"))
        setup = SimpleNamespace(engine_socket=Path("/private/engine.sock"))
        first = runner.native_constructor_selection(inputs.run_id, setup.engine_socket)
        self.assertRegex(first["run_id"], r"^r[0-9a-f]{64}$")
        vector = runner.native_constructor_selection("unit.capture", setup.engine_socket)
        self.assertEqual(vector["run_id"], "r1af40195f5adefc0a19a08f5f9dda303b934c7e22910c2bb22e535c18b02c92b")
        self.assertEqual(vector["config_sha256"], "4e37e33ffb8680cbe221a2566ac008f8e38bb5e90ee98129d5d05a890fd938d9")
        self.assertEqual(vector["selection_sha256"], "02781fa677c7a5b04c3d033003b08b18129ffd3465aadc91ae04f1b3ce829128")
        for run, socket in (("foreign", setup.engine_socket), (inputs.run_id, Path("/other/engine.sock"))):
            self.assertNotEqual(first["selection_sha256"], runner.native_constructor_selection(run, socket)["selection_sha256"])
        with mock.patch.dict(os.environ, {runner.CONSTRUCTOR_RUN_ENV: "foreign", runner.CONSTRUCTOR_SELECTION_ENV: "foreign",
                                          runner.CONSTRUCTOR_PATH_ENV: "/foreign"}):
            ordinary = runner.native_constructor_environment(inputs, setup, False)
            self.assertNotIn(runner.CONSTRUCTOR_RUN_ENV, ordinary)
            self.assertNotIn(runner.CONSTRUCTOR_SELECTION_ENV, ordinary)
            self.assertNotIn(runner.CONSTRUCTOR_PATH_ENV, ordinary)
            with tempfile.TemporaryDirectory(prefix="native-selection-") as temporary:
                inputs.runtime_root = Path(temporary)
                with mock.patch.object(runner, "selected_phase4_mode", return_value="safe"):
                    selected = runner.native_constructor_environment(inputs, setup, True)
                    self.assertEqual(selected[runner.CONSTRUCTOR_PATH_ENV], str(inputs.runtime_root / runner.CONSTRUCTOR_RECEIPT_LEAF))
                    (inputs.runtime_root / runner.CONSTRUCTOR_RECEIPT_LEAF).touch()
                    with self.assertRaises(RuntimeError):
                        runner.native_constructor_environment(inputs, setup, True)
            self.assertEqual(selected[runner.CONSTRUCTOR_RUN_ENV], first["run_id"])
            self.assertEqual(selected[runner.CONSTRUCTOR_SELECTION_ENV], first["selection_sha256"])
            with mock.patch.object(runner, "selected_phase4_mode", return_value="strict"), self.assertRaises(RuntimeError):
                runner.native_constructor_environment(inputs, setup, True)

    def test_receipt_stdout_rejects_missing_duplicate_partial_and_injected_json(self):
        good = b'traefik_engine_runtime_config={"run_id":"unit"}\n'
        invalid = (b"", good + good, good.rstrip(b"\n"),
                   b'traefik_engine_runtime_config={"pid":1,"pid":2}\n',
                   b'traefik_engine_runtime_config={"x":"' + b"x" * 2050 + b'"}\n')
        with tempfile.TemporaryDirectory(prefix="native-values-") as temporary:
            path = Path(temporary) / "engine.stdout.log"
            for raw in invalid:
                path.write_bytes(raw)
                with self.subTest(length=len(raw)), self.assertRaises(RuntimeError):
                    runner.read_native_stdout_receipt(path, "engine")
            path.write_bytes(b"ordinary startup\n" + good)
            record, evidence = runner.read_native_stdout_receipt(path, "engine")
            self.assertEqual(record, {"run_id": "unit"})
            self.assertEqual(evidence["line_offset"], len(b"ordinary startup\n"))
            self.assertEqual(evidence["line_utf8"].encode(), good)
            path.unlink()
            path.symlink_to(Path(temporary) / "foreign")
            with self.assertRaises(ValueError):
                runner.read_native_stdout_receipt(path, "engine")

    def test_constructor_receipt_requires_exact_selection_types_and_false_boundaries(self):
        selection = runner.native_constructor_selection("unit", Path("/private/engine.sock"))
        expected = {"schema_version": 1, "kind": runner.CONSTRUCTOR_RECEIPT_KIND, "process_id": 42,
                    **selection, "plugin_values_attested": True, "provider_configuration_attested": False,
                    "host_protocol_attested": False, "engine_rules_loaded_attested": False}
        runner.check_native_constructor_receipt(expected, selection, 42)
        for key, value in (("process_id", 43), ("schema_version", True), ("plugin_values_attested", 1),
                           ("provider_configuration_attested", True), ("run_id", "foreign"),
                           ("selection_sha256", "0" * 64), ("max_header_bytes", 1)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                runner.check_native_constructor_receipt({**expected, key: value}, selection, 42)

    def test_engine_scalar_receipt_does_not_promote_config_rules_or_terminal_claims(self):
        record = {"schema_version": 1, "run_id": "unit", "pid": 42,
                  "runtime_values_observed": True, "full_effective_config_attested": False,
                  "rules_loaded_attested": False, "include_closure_attested": False,
                  "values": dict.fromkeys(runner.ENGINE_VALUE_FIELDS, 0)}
        runner.check_native_engine_value_receipt(record, "unit", 42)
        for key, value in (("pid", 43), ("schema_version", True), ("rules_loaded_attested", True)):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                runner.check_native_engine_value_receipt({**record, key: value}, "unit", 42)
        for values in ({}, {**record["values"], "enabled": True}, {**record["values"], "enabled": -1}):
            with self.subTest(values=values), self.assertRaises(RuntimeError):
                runner.check_native_engine_value_receipt({**record, "values": values}, "unit", 42)

    def test_constructor_file_rejects_nonprivate_links_extra_lines_and_changed_bytes(self):
        with tempfile.TemporaryDirectory(prefix="native-constructor-file-") as temporary:
            path = Path(temporary) / runner.CONSTRUCTOR_RECEIPT_LEAF
            raw = b'{"kind":"unit"}\n'
            path.write_bytes(raw)
            path.chmod(0o600)
            record, source = runner.read_native_constructor_file(path)
            self.assertEqual(record, {"kind": "unit"})
            self.assertEqual(source["line_utf8"].encode(), raw)
            path.chmod(0o644)
            with self.assertRaises(RuntimeError):
                runner.read_native_constructor_file(path)
            path.chmod(0o600)
            linked = path.parent / "hard-link"
            os.link(path, linked)
            with self.assertRaises(RuntimeError):
                runner.read_native_constructor_file(path)
            linked.unlink()
            observed = path.stat()
            changed = SimpleNamespace(**{key: getattr(observed, key) for key in (
                "st_dev", "st_ino", "st_size", "st_mode", "st_uid", "st_nlink", "st_mtime_ns", "st_ctime_ns")})
            changed.st_mtime_ns += 1
            with mock.patch.object(runner.os, "fstat", side_effect=(observed, changed)), self.assertRaises(RuntimeError):
                runner.read_native_constructor_file(path)
            for invalid in (raw + raw, raw.rstrip(b"\n"), b"x" * 2050):
                path.write_bytes(invalid)
                with self.subTest(length=len(invalid)), self.assertRaises(RuntimeError):
                    runner.read_native_constructor_file(path)
            path.unlink()
            path.symlink_to(linked)
            with self.assertRaises(OSError):
                runner.read_native_constructor_file(path)

    def test_receipt_capture_binds_owned_children_and_preserves_false_claims(self):
        with tempfile.TemporaryDirectory(prefix="native-values-capture-") as temporary:
            root = Path(temporary)
            logs = root / "logs"
            logs.mkdir()
            inputs = SimpleNamespace(run_id="unit.capture", runtime_root=root)
            setup = SimpleNamespace(engine_socket=Path("/private/engine.sock"))
            artifacts = SimpleNamespace(logs_dir=logs, result_path=root / "result.json")
            selection = runner.native_constructor_selection(inputs.run_id, setup.engine_socket)
            plugin = {"schema_version": 1, "kind": runner.CONSTRUCTOR_RECEIPT_KIND, "process_id": 42,
                      **selection, "plugin_values_attested": True, "provider_configuration_attested": False,
                      "host_protocol_attested": False, "engine_rules_loaded_attested": False}
            engine = {"schema_version": 1, "run_id": inputs.run_id, "pid": 43,
                      "runtime_values_observed": True, "full_effective_config_attested": False,
                      "rules_loaded_attested": False, "include_closure_attested": False,
                      "values": dict.fromkeys(runner.ENGINE_VALUE_FIELDS, 0)}
            (logs / "engine.stdout.log").write_text("traefik_engine_runtime_config=" + json.dumps(engine) + "\n")
            constructor_path = root / runner.CONSTRUCTOR_RECEIPT_LEAF
            constructor_path.write_text(json.dumps(plugin) + "\n")
            constructor_path.chmod(0o600)
            processes = runner.NativeProcesses(traefik=SimpleNamespace(pid=42), engine=SimpleNamespace(pid=43),
                starts={"engine": {"pid": 43}, "traefik": {"pid": 42}})
            env = {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "CONNECTOR_REVISION": "a" * 40,
                   "FRAMEWORK_REVISION": "b" * 40}
            with mock.patch.dict(os.environ, env), mock.patch.object(runner, "check_native_loaded_child") as check:
                runner.record_native_runtime_value_receipts(inputs, artifacts, setup, processes)
                self.assertEqual(check.call_count, 4)
                processes.engine.pid = 42
                with self.assertRaises(RuntimeError):
                    runner.record_native_runtime_value_receipts(inputs, artifacts, setup, processes)
                processes.engine.pid = 43
                check.side_effect = RuntimeError("foreign process")
                with self.assertRaises(RuntimeError):
                    runner.record_native_runtime_value_receipts(inputs, artifacts, setup, processes)
            saved = json.loads((root / runner.NATIVE_VALUE_RECEIPTS_NAME).read_text())
            for field in ("canonical_evidence", "engine_values_compared_to_expected", "full_effective_config_attested",
                          "rules_loaded_attested", "host_protocol_attested", "terminal_status_attested"):
                self.assertIs(saved[field], False)
            self.assertEqual(saved["run_id"], inputs.run_id)
            self.assertEqual(saved["roles"]["traefik"]["record"], plugin)
            lifecycle = {"run_id": inputs.run_id, "source_revision": "a" * 40, "framework_revision": "b" * 40}
            reference = runner.native_runtime_value_reference(artifacts, lifecycle)
            self.assertEqual(reference["native_runtime_value_receipts"]["path"], str(root / runner.NATIVE_VALUE_RECEIPTS_NAME))
            lifecycle["run_id"] = "foreign"
            with self.assertRaises(RuntimeError):
                runner.native_runtime_value_reference(artifacts, lifecycle)

    @staticmethod
    def fail_with_sensitive_runner_error(*_args) -> None:
        process = SimpleNamespace(poll=lambda: 1, returncode="sensitive-request-body")
        runner.wait_for_socket(Path("/sensitive/runtime/path"), process, "secret-authorization")

    def test_main_failure_reports_source_origin_without_sensitive_message(self) -> None:
        output = io.StringIO()
        with mock.patch.object(
            runner, "run", side_effect=self.fail_with_sensitive_runner_error
        ), mock.patch.object(runner.sys, "stderr", output):
            self.assertEqual(runner.main(), 1)
        self.assertRegex(output.getvalue(), r"RuntimeError at wait_for_socket:\d+\n$")
        for sensitive in ("sensitive-request-body", "secret-authorization", "/sensitive/runtime/path"):
            self.assertNotIn(sensitive, output.getvalue())

    def test_runtime_failure_artifact_retains_safe_origin_and_cleanup(self) -> None:
        output = io.StringIO()
        setup = SimpleNamespace(upstream=mock.Mock(), upstream_thread=mock.Mock(), engine_socket_dir=object())
        inputs = SimpleNamespace(engine_socket_parent=object())
        artifacts = SimpleNamespace(result_path=Path("/unused/result.json"))
        with mock.patch.multiple(
            runner,
            collect_native_runtime_inputs=mock.DEFAULT,
            stage_native_runtime=mock.DEFAULT,
            start_native_runtime_setup=mock.DEFAULT,
            run_native_requests=mock.DEFAULT,
            stop_native_processes=mock.DEFAULT,
            remove_private_engine_socket_dir=mock.DEFAULT,
            cleanup_staged_runtime_workspaces=mock.DEFAULT,
            write_json=mock.DEFAULT,
        ) as patched, mock.patch.dict(os.environ, {"MSCONNECTOR_CRS_RUNTIME": "0"}), mock.patch.object(
            runner.sys, "stderr", output
        ):
            patched["collect_native_runtime_inputs"].return_value = inputs
            patched["stage_native_runtime"].return_value = artifacts
            patched["start_native_runtime_setup"].return_value = setup
            patched["run_native_requests"].side_effect = self.fail_with_sensitive_runner_error
            patched["stop_native_processes"].return_value = (True, True)
            patched["remove_private_engine_socket_dir"].return_value = True
            patched["cleanup_staged_runtime_workspaces"].return_value = True
            setup.upstream_thread.is_alive.return_value = False
            self.assertEqual(runner.run(), 1)
        result_writes = [call for call in patched["write_json"].call_args_list
                         if call.args[0] == artifacts.result_path]
        self.assertEqual(len(result_writes), 1)
        payload = result_writes[0].args[1]
        self.assertEqual(payload["status"], "FAIL")
        self.assertFalse(payload["production_ready"])
        self.assertTrue(payload["processes_stopped"])
        self.assertRegex(payload["error_origin"], r"^wait_for_socket:\d+$")
        self.assertIn(payload["error_origin"], output.getvalue())
        for sensitive in ("sensitive-request-body", "secret-authorization", "/sensitive/runtime/path"):
            self.assertNotIn(sensitive, json.dumps(payload) + output.getvalue())
        setup.upstream.shutdown.assert_called_once_with()
        setup.upstream.server_close.assert_called_once_with()
        patched["cleanup_staged_runtime_workspaces"].assert_called_once_with(inputs, artifacts)

    def test_canonical_success_is_written_only_after_all_owned_cleanup(self) -> None:
        for upstream_alive, socket_ok, workspace_ok in ((False, True, True),
                                                       (True, True, True),
                                                       (False, False, True),
                                                       (False, True, False)):
            with self.subTest(upstream_alive=upstream_alive, socket=socket_ok, workspace=workspace_ok):
                setup = SimpleNamespace(upstream=mock.Mock(), upstream_thread=mock.Mock(),
                                        engine_socket_dir=object())
                setup.upstream_thread.is_alive.return_value = upstream_alive
                inputs = SimpleNamespace(engine_socket_parent=object())
                artifacts = SimpleNamespace(result_path=Path("/unused/result.json"))
                evidence = {name: True for name in ("host_process_verified", "config_loaded",
                           "readiness_verified", "interaction_verified", "result_verified")}
                evidence["cleanup_verified"] = False
                lifecycle = {"evidence": evidence, "result": {}}
                calls = []
                with mock.patch.multiple(
                    runner, collect_native_runtime_inputs=mock.DEFAULT,
                    stage_native_runtime=mock.DEFAULT, start_native_runtime_setup=mock.DEFAULT,
                    run_native_requests=mock.DEFAULT, observe_live_native_host=mock.DEFAULT,
                    native_hostruntime_lifecycle=mock.DEFAULT, stop_native_processes=mock.DEFAULT,
                    capture_native_cleanup_allocation=mock.DEFAULT,
                    finalize_native_host_observations=mock.DEFAULT,
                    remove_private_engine_socket_dir=mock.DEFAULT,
                    cleanup_staged_runtime_workspaces=mock.DEFAULT,
                    write_native_success=mock.DEFAULT, write_native_failure=mock.DEFAULT,
                    write_json=mock.DEFAULT,
                ) as patched, mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                    runner.sys, "stderr", io.StringIO()
                ):
                    patched["collect_native_runtime_inputs"].return_value = inputs
                    patched["stage_native_runtime"].return_value = artifacts
                    patched["start_native_runtime_setup"].return_value = setup
                    patched["native_hostruntime_lifecycle"].return_value = lifecycle
                    patched["stop_native_processes"].return_value = (True, True)
                    patched["finalize_native_host_observations"].return_value = 7
                    patched["remove_private_engine_socket_dir"].return_value = socket_ok
                    patched["cleanup_staged_runtime_workspaces"].side_effect = lambda *_: (
                        calls.append("cleanup") or workspace_ok)
                    patched["write_native_success"].side_effect = lambda *_: calls.append("success")
                    result = runner.run()
                patched["capture_native_cleanup_allocation"].assert_called_once_with(
                    inputs, setup, mock.ANY)
                setup.upstream_thread.join.assert_called_once_with(timeout=3)
                if upstream_alive or not socket_ok or not workspace_ok:
                    self.assertEqual(result, 1)
                    patched["write_native_success"].assert_not_called()
                    self.assertFalse(evidence["cleanup_verified"])
                    patched["write_native_failure"].assert_called_once()
                else:
                    self.assertEqual(result, 0)
                    self.assertEqual(calls, ["cleanup", "success"])
                    self.assertTrue(all(lifecycle["cleanup"].values()))
                    self.assertTrue(evidence["cleanup_verified"])
                    patched["write_native_failure"].assert_not_called()

    def test_cleanup_exceptions_attempt_all_later_actions_and_write_failure(self) -> None:
        for failing in ("terminal_artifact", "shutdown", "server_close", "join", "socket", "workspace"):
            with self.subTest(failing=failing):
                setup = SimpleNamespace(upstream=mock.Mock(), upstream_thread=mock.Mock(),
                                        engine_socket_dir=object())
                setup.upstream_thread.is_alive.return_value = False
                inputs = SimpleNamespace(engine_socket_parent=object())
                artifacts = SimpleNamespace(result_path=Path("/unused/result.json"))
                with mock.patch.multiple(
                    runner, collect_native_runtime_inputs=mock.DEFAULT,
                    stage_native_runtime=mock.DEFAULT, start_native_runtime_setup=mock.DEFAULT,
                    run_native_requests=mock.DEFAULT, observe_live_native_host=mock.DEFAULT,
                    native_hostruntime_lifecycle=mock.DEFAULT, stop_native_processes=mock.DEFAULT,
                    finalize_native_host_observations=mock.DEFAULT,
                    remove_private_engine_socket_dir=mock.DEFAULT,
                    cleanup_staged_runtime_workspaces=mock.DEFAULT,
                    write_native_success=mock.DEFAULT, write_native_failure=mock.DEFAULT,
                    write_json=mock.DEFAULT,
                ) as patched, mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                    runner.sys, "stderr", io.StringIO()
                ):
                    patched["collect_native_runtime_inputs"].return_value = inputs
                    patched["stage_native_runtime"].return_value = artifacts
                    patched["start_native_runtime_setup"].return_value = setup
                    patched["native_hostruntime_lifecycle"].return_value = None
                    patched["stop_native_processes"].return_value = (True, True)
                    patched["remove_private_engine_socket_dir"].return_value = True
                    patched["cleanup_staged_runtime_workspaces"].return_value = True
                    actions = {"terminal_artifact": patched["write_json"],
                               "shutdown": setup.upstream.shutdown,
                               "server_close": setup.upstream.server_close,
                               "join": setup.upstream_thread.join,
                               "socket": patched["remove_private_engine_socket_dir"],
                               "workspace": patched["cleanup_staged_runtime_workspaces"]}
                    actions[failing].side_effect = OSError("injected cleanup failure")
                    self.assertEqual(runner.run(), 1)
                for action in actions.values():
                    self.assertEqual(action.call_count, 1)
                patched["write_native_success"].assert_not_called()
                self.assertEqual(patched["write_native_failure"].call_args.args[2],
                                 "host_runtime_cleanup_incomplete")

    def test_native_process_stop_exception_does_not_skip_other_process(self) -> None:
        host, engine = object(), object()
        host_start, engine_start = {"pid": 11}, {"pid": 12}
        processes = runner.NativeProcesses(traefik=host, engine=engine,
                                          starts={"traefik": host_start, "engine": engine_start})
        engine_terminal = {"verified": True, "wait_completed": True, "returncode": 0}
        with mock.patch.object(runner, "stop_process",
                               side_effect=[OSError("stop failed"), engine_terminal]) as stop:
            self.assertEqual(runner.stop_native_processes(processes), (False, True))
        self.assertEqual(stop.call_args_list,
                         [mock.call(host, host_start), mock.call(engine, engine_start)])
        self.assertIs(processes.traefik, host)
        self.assertIsNone(processes.engine)
        self.assertIs(processes.terminals["engine"], engine_terminal)
        self.assertFalse(processes.terminals["traefik"]["verified"])
        self.assertNotIn("stop failed", json.dumps(processes.terminals))

    def test_partial_setup_cleanup_continues_after_shutdown_exception(self) -> None:
        upstream, thread = mock.Mock(), mock.Mock()
        receipts = mock.Mock(spec=runner.NativeUpstreamReceipts)
        thread.ident = 123
        thread.is_alive.return_value = False
        upstream.shutdown.side_effect = OSError("injected shutdown failure")
        inputs = SimpleNamespace(engine_socket_parent=object(), module_name="module", rules_file=Path("rules"),
                                 run_id="fixture-setup-failure")
        artifacts = SimpleNamespace(static_config=Path("static"), dynamic_config=Path("dynamic"),
                                    engine_config=Path("engine"), event_path=Path("events"),
                                    result_path=Path("/unused/result.json"))
        with mock.patch.multiple(
            runner, create_private_engine_socket_dir=mock.DEFAULT, free_port=mock.DEFAULT,
            write_static_config=mock.DEFAULT, write_dynamic_config=mock.DEFAULT,
            write_engine_config=mock.DEFAULT, NativeRuntimeSetup=mock.DEFAULT,
            NativeUpstreamReceipts=mock.DEFAULT, ReceiptThreadingHTTPServer=mock.DEFAULT,
            remove_private_engine_socket_dir=mock.DEFAULT,
        ) as patched, mock.patch.object(runner.threading, "Thread", return_value=thread), \
                mock.patch.dict(os.environ, {"CONNECTOR_REVISION": "a" * 40,
                                            "FRAMEWORK_REVISION": "b" * 40}, clear=True):
            child = SimpleNamespace(path=Path("private-socket"))
            patched["create_private_engine_socket_dir"].return_value = child
            patched["NativeUpstreamReceipts"].return_value = receipts
            patched["ReceiptThreadingHTTPServer"].return_value = upstream
            patched["NativeRuntimeSetup"].side_effect = RuntimeError("setup receipt failed")
            patched["remove_private_engine_socket_dir"].return_value = True
            with self.assertRaisesRegex(RuntimeError, "safe cleanup was refused"):
                runner.start_native_runtime_setup(inputs, artifacts)
        upstream.shutdown.assert_called_once_with()
        upstream.server_close.assert_called_once_with()
        thread.join.assert_called_once_with(timeout=3)
        receipts.abort.assert_called_once_with()
        patched["NativeUpstreamReceipts"].assert_called_once_with(
            artifacts.result_path.parent, inputs.run_id, "a" * 40, "b" * 40)
        patched["remove_private_engine_socket_dir"].assert_called_once_with(child, inputs.engine_socket_parent)

    def test_setup_failure_records_failure_before_returning(self) -> None:
        artifacts = SimpleNamespace(result_path=Path("unused-result"))
        with mock.patch.multiple(
            runner, collect_native_runtime_inputs=mock.DEFAULT, stage_native_runtime=mock.DEFAULT,
            start_native_runtime_setup=mock.DEFAULT, cleanup_staged_runtime_workspaces=mock.DEFAULT,
            write_native_failure=mock.DEFAULT,
        ) as patched:
            patched["stage_native_runtime"].return_value = artifacts
            patched["start_native_runtime_setup"].side_effect = OSError("setup failed")
            patched["cleanup_staged_runtime_workspaces"].return_value = True
            with self.assertRaises(OSError):
                runner.run()
        self.assertEqual(patched["write_native_failure"].call_args.args[2], "host_runtime_setup_failed")
        self.assertFalse(patched["write_native_failure"].call_args.args[3])

    def test_hostruntime_identity_requires_current_native_run_and_both_revisions(self) -> None:
        environment = {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "NO_CRS_RUN_ID": "native-current",
                       "CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40,
                       "FULL_LIFECYCLE_HOST_PROFILE": "native-middleware",
                       "NO_CRS_ARTIFACT_PROFILE": "full_lifecycle"}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root = root / "effective-config"
            config_root.mkdir()
            (root / "logs").mkdir()
            inputs = SimpleNamespace(run_id="native-current", runtime_root=root,
                                     module_name="example.test/native_middleware")
            artifacts = SimpleNamespace(
                static_config=config_root / runner.config_snapshot.FILES["static"],
                dynamic_config=config_root / runner.config_snapshot.FILES["dynamic"],
                engine_config=config_root / runner.config_snapshot.FILES["engine"],
                event_path=root / "logs/events.jsonl",
            )
            setup = SimpleNamespace(traefik_port=18080, upstream_port=18081,
                                    engine_socket=root / "engine.sock")
            with mock.patch.dict(os.environ, environment, clear=True):
                context = runner.native_config_context(inputs, artifacts, setup)
                for role, text in runner.config_snapshot.rendered_configs(context).items():
                    Path(context["paths"][role]).write_text(text, encoding="utf-8")
                snapshot = runner.capture_native_config_snapshot(inputs, artifacts, setup)
                runner.verify_native_config_snapshot(inputs, artifacts, setup, snapshot)
            host = SimpleNamespace(poll=lambda: None, pid=123)
            engine = SimpleNamespace(poll=lambda: None, pid=124)
            processes = runner.NativeProcesses(traefik=host, engine=engine, readiness_verified=True)
            def started(pid):
                return {"pid": pid, "observed_alive": True,
                        "process_identity": {"pid": pid, "device": 87, "inode": pid + 1000, "created_ns": 100},
                        "observed_start_ns": 101, "run_id": environment["NO_CRS_RUN_ID"],
                        "source_revision": environment["CONNECTOR_REVISION"],
                        "framework_revision": environment["FRAMEWORK_REVISION"]}
            processes.starts = {"traefik": started(123), "engine": started(124)}
            observation = SimpleNamespace(plugin_loaded=True, upstream_requests=3,
                                          request_body_bytes=32, response_chunks=6)
            with mock.patch.dict(os.environ, environment, clear=True):
                receipt = runner.native_hostruntime_lifecycle(inputs, artifacts, processes, observation)
            self.assertEqual(receipt["run_id"], "native-current")
            self.assertEqual(receipt["framework_revision"], "b" * 40)
            self.assertEqual(receipt["host_profile"], "native-middleware")
            self.assertEqual(receipt["selection_profile"], "traefik_native_h1_v1")
            snapshot_path = root / runner.config_snapshot.LEAF
            config_receipt = receipt["config"]["native_config_snapshot"]
            self.assertEqual(config_receipt["path"], str(snapshot_path))
            self.assertEqual(config_receipt["sha256"],
                             runner.hashlib.sha256(snapshot_path.read_bytes()).hexdigest())
            self.assertFalse(snapshot["config_loaded_attested"])
            self.assertFalse(receipt["evidence"]["cleanup_verified"])
            self.assertFalse(receipt["evidence"]["result_verified"])
            assert_native_hostruntime_shared_contract(self, receipt, processes.starts)
            for key, value in (("NO_CRS_RUN_ID", "foreign-run"),
                               ("FRAMEWORK_REVISION", ""),
                               ("CONNECTOR_REVISION", "invalid"),
                               ("FULL_LIFECYCLE_HOST_PROFILE", "response-observer")):
                with self.subTest(key=key), mock.patch.dict(os.environ, {**environment, key: value}, clear=True):
                    self.assertRaises(RuntimeError, runner.native_hostruntime_lifecycle,
                                      inputs, artifacts, processes, observation)
            for attribute in ("traefik", "engine"):
                with self.subTest(process=attribute), mock.patch.dict(os.environ, environment, clear=True):
                    with mock.patch.object(processes, attribute, None):
                        self.assertRaises(RuntimeError, runner.native_hostruntime_lifecycle,
                                          inputs, artifacts, processes, observation)

    def test_failure_origin_excludes_external_frames(self) -> None:
        try:
            raise RuntimeError("sensitive external error")
        except RuntimeError as exc:
            self.assertEqual(runner.native_failure_origin(exc), "unknown")

    def test_normal_client_waits_for_server_eof_after_declared_body(self) -> None:
        body_sent = threading.Event()
        finish_handler = threading.Event()
        requests = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)

            def serve() -> None:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(3)
                    request = b""
                    while b"\r\n\r\n" not in request:
                        request += peer.recv(4096)
                    requests.append(request)
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
                    body_sent.set()
                    if not finish_handler.wait(3):
                        raise RuntimeError("test handler completion barrier timed out")

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                server = pool.submit(serve)
                client = pool.submit(
                    runner.request_through_traefik,
                    listener.getsockname()[1], b"", "completion-control", 200,
                )
                try:
                    self.assertTrue(body_sent.wait(3))
                    self.assertFalse(client.done())
                finally:
                    finish_handler.set()
                self.assertEqual(client.result(timeout=3), (200, 3))
                server.result(timeout=3)
            self.assertIn(b"Connection: close", requests[0])

    def test_physical_eof_timeout_and_extra_tail_are_failures(self) -> None:
        for payload in (None, b"unexpected-tail"):
            with self.subTest(payload=payload):
                left, right = socket.socketpair()
                with left, right:
                    left.settimeout(0.02)
                    if payload is not None:
                        right.sendall(payload)
                    with self.assertRaises(RuntimeError):
                        runner.require_response_socket_eof(left)

    def test_completion_timeout_waits_for_fin_on_same_request(self) -> None:
        body_sent = threading.Event()
        eof_timeout = threading.Event()
        requests = []
        owned = []
        original_require_eof = runner.require_response_socket_eof

        class TimeoutOnceSocket:
            def __init__(self, sock):
                self.sock = sock
                self.calls = 0

            def gettimeout(self):
                return self.sock.gettimeout()

            def settimeout(self, value):
                self.sock.settimeout(value)

            def recv(self, amount):
                self.calls += 1
                if self.calls == 1:
                    eof_timeout.set()
                    raise TimeoutError("one physical-close wait expired")
                return self.sock.recv(amount)

        def observe_eof(sock, *, deadline):
            proxy = TimeoutOnceSocket(sock)
            owned.append(proxy)
            original_require_eof(proxy, deadline=deadline)

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)

            def serve():
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(3)
                    request = b""
                    while b"\r\n\r\n" not in request:
                        request += peer.recv(4096)
                    requests.append(request)
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
                    body_sent.set()
                    self.assertTrue(eof_timeout.wait(3))
                    peer.shutdown(socket.SHUT_WR)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                server = pool.submit(serve)
                with mock.patch.object(runner, "require_response_socket_eof", side_effect=observe_eof):
                    client = pool.submit(
                        runner.request_through_traefik,
                        listener.getsockname()[1], b"", "timeout-then-fin", 200,
                    )
                    self.assertTrue(body_sent.wait(3))
                    self.assertEqual(client.result(timeout=3), (200, 3))
                server.result(timeout=3)
        self.assertEqual(len(requests), 1)
        self.assertEqual(len(owned), 1)
        self.assertEqual(owned[0].calls, 2)
        self.assertEqual(owned[0].sock.fileno(), -1)

    def test_completion_timeout_remains_bounded_by_request_deadline(self) -> None:
        completion = mock.Mock()
        completion.gettimeout.return_value = 2
        completion.recv.side_effect = TimeoutError("peer remains open")
        with mock.patch.object(runner.time, "monotonic", side_effect=[10, 11, 12, 15]):
            with self.assertRaises(runner.ResponseSocketEOFTimeout) as raised:
                runner.require_response_socket_eof(completion, deadline=15)
        self.assertIsInstance(raised.exception.__cause__, TimeoutError)
        self.assertEqual(completion.recv.call_count, 2)
        self.assertEqual(completion.settimeout.call_args_list, [mock.call(2), mock.call(2), mock.call(2)])

    def test_completion_deadline_does_not_retry_extra_tail_or_reset(self) -> None:
        for extra in (b"extra", ConnectionResetError("peer reset")):
            with self.subTest(extra=type(extra).__name__):
                completion = mock.Mock()
                completion.gettimeout.return_value = 2
                if isinstance(extra, Exception):
                    completion.recv.side_effect = extra
                else:
                    completion.recv.return_value = extra
                with mock.patch.object(runner.time, "monotonic", return_value=10):
                    with self.assertRaises(RuntimeError) as raised:
                        runner.require_response_socket_eof(completion, deadline=15)
                self.assertNotIsInstance(raised.exception, runner.ResponseSocketEOFTimeout)
                completion.recv.assert_called_once_with(1)

    def test_completion_duplicate_closes_when_response_setup_fails(self) -> None:
        owned = []
        original_dup = socket.socket.dup

        def tracked_dup(sock):
            duplicate = original_dup(sock)
            owned.append(duplicate)
            return duplicate

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            with mock.patch.object(socket.socket, "dup", tracked_dup), mock.patch.object(
                runner.CompletionHTTPResponse, "begin", side_effect=RuntimeError("setup failed")
            ):
                with self.assertRaisesRegex(RuntimeError, "setup failed"):
                    runner.request_through_traefik(port, b"", "failure", 200)
            peer, _ = listener.accept()
            peer.close()
        self.assertEqual(len(owned), 1)
        self.assertEqual(owned[0].fileno(), -1)

    def test_unbuffered_chunked_response_handles_actual_short_reads(self) -> None:
        left, right = socket.socketpair()
        first_body_read = threading.Event()
        with left, right:
            left.settimeout(3)
            right.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na")
            response = runner.CompletionHTTPResponse(left)
            response.begin()
            original_read = response.fp.read

            def observe_read(amount):
                result = original_read(amount)
                if result == b"a":
                    first_body_read.set()
                return result

            response.fp.read = observe_read
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                body = pool.submit(runner.read_response_body, response)
                try:
                    self.assertTrue(first_body_read.wait(3))
                finally:
                    right.sendall(b"bc\r\n0\r\n\r\n")
                    right.shutdown(socket.SHUT_WR)
                self.assertEqual(body.result(timeout=3), (200, 3))
            response.close()

    def test_unbuffered_content_length_handles_actual_short_reads(self) -> None:
        left, right = socket.socketpair()
        first_body_read = threading.Event()
        with left, right:
            left.settimeout(3)
            right.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na")
            response = runner.CompletionHTTPResponse(left)
            response.begin()
            original_read = response.fp.read

            def observe_read(amount):
                result = original_read(amount)
                if result == b"a":
                    first_body_read.set()
                return result

            response.fp.read = observe_read
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                body = pool.submit(runner.read_response_body, response)
                try:
                    self.assertTrue(first_body_read.wait(3))
                finally:
                    right.sendall(b"bc")
                    right.shutdown(socket.SHUT_WR)
                self.assertEqual(body.result(timeout=3), (200, 3))
            response.close()

    def test_physical_tcp_reset_is_not_normal_eof(self) -> None:
        with socket.socket() as listener, socket.socket() as client:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            client.settimeout(3)
            client.connect(listener.getsockname())
            peer, _ = listener.accept()
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            peer.close()
            with self.assertRaisesRegex(RuntimeError, "physical socket EOF"):
                runner.require_response_socket_eof(client)

    def test_sized_body_read_rejects_truncation_and_inflight_timeout(self) -> None:
        for close_peer in (True, False):
            with self.subTest(close_peer=close_peer):
                left, right = socket.socketpair()
                with left, right:
                    left.settimeout(0.02)
                    right.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
                    if close_peer:
                        right.shutdown(socket.SHUT_WR)
                    response = runner.CompletionHTTPResponse(left)
                    try:
                        response.begin()
                        with self.assertRaisesRegex(RuntimeError, "incomplete body|did not complete"):
                            runner.read_response_body(response)
                        if close_peer:
                            self.assertEqual(response.length, 7)
                    finally:
                        response.close()

    def test_request_truncation_and_body_timeout_close_owned_sockets(self) -> None:
        original_connection = runner.http.client.HTTPConnection
        original_dup = socket.socket.dup
        original_response_init = runner.CompletionHTTPResponse.__init__
        for close_peer in (True, False):
            owned = []
            retained_responses = []
            retained_errors = []

            def track_response(response, *args, **kwargs):
                original_response_init(response, *args, **kwargs)
                retained_responses.append((response, response.fp, response.fp.fileno()))

            def tracked_dup(sock):
                duplicate = original_dup(sock)
                owned.append(duplicate)
                return duplicate

            def bounded_connection(host, port, timeout):
                return original_connection(host, port, timeout=0.05)

            with self.subTest(close_peer=close_peer), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(3)
                port = listener.getsockname()[1]

                def serve():
                    peer, _ = listener.accept()
                    with peer:
                        peer.settimeout(3)
                        request = b""
                        while b"\r\n\r\n" not in request:
                            request += peer.recv(4096)
                        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc")
                        if close_peer:
                            peer.shutdown(socket.SHUT_WR)
                        self.assertEqual(peer.recv(1), b"")

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    server = pool.submit(serve)
                    with mock.patch.object(socket.socket, "dup", tracked_dup), mock.patch.object(
                        runner.http.client, "HTTPConnection", bounded_connection
                    ), mock.patch.object(
                        runner.CompletionHTTPResponse, "__init__", track_response
                    ):
                        client = pool.submit(runner.request_through_traefik, port, b"", "truncated", 200)
                        retained_error = client.exception(timeout=3)
                        self.assertIsInstance(retained_error, RuntimeError)
                        self.assertIsNotNone(retained_error.__traceback__)
                        retained_errors.append(retained_error)
                    server.result(timeout=3)
                self.assertEqual(len(owned), 1)
                self.assertEqual(owned[0].fileno(), -1)
                self.assertEqual(len(retained_errors), 1)
                self.assertRegex(str(retained_errors[0]), "incomplete body|did not complete")
                if not close_peer:
                    self.assertIsInstance(retained_errors[0].__cause__, TimeoutError)
                self.assertEqual(len(retained_responses), 1)
                response, response_file, response_fd = retained_responses[0]
                self.assertTrue(response_file.closed)
                self.assertIsNone(response.fp)
                with self.assertRaises(OSError) as closed:
                    fcntl.fcntl(response_fd, fcntl.F_GETFD)
                self.assertEqual(closed.exception.errno, errno.EBADF)

    def test_response_cleanup_closes_all_resources_and_preserves_original_error(self) -> None:
        original = RuntimeError("original body failure")
        response = mock.Mock()
        response.close.side_effect = OSError("response close failed")
        connection = mock.Mock()
        connection.close.side_effect = OSError("connection close failed")
        completion = mock.Mock()
        with self.assertRaises(RuntimeError) as raised:
            try:
                raise original
            finally:
                runner.close_response_resources(response, connection, completion)
        self.assertIs(raised.exception, original)
        self.assertIn("cleanup failures", original.__notes__[0])
        response.close.assert_called_once()
        connection.close.assert_called_once()
        completion.close.assert_called_once()

        with self.assertRaises(OSError):
            runner.close_response_resources(response, connection, completion)
        self.assertEqual(completion.close.call_count, 2)

    def test_unbuffered_http_parser_does_not_hide_extra_tail(self) -> None:
        left, right = socket.socketpair()
        with left, right:
            left.settimeout(3)
            right.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcEXTRA")
            right.shutdown(socket.SHUT_WR)
            response = runner.CompletionHTTPResponse(left)
            response.begin()
            self.assertEqual(response.read(), b"abc")
            with self.assertRaisesRegex(RuntimeError, "beyond its declared body"):
                runner.require_response_socket_eof(left)
            response.close()

    def test_uds_is_the_only_engine_mode_and_reference_default(self) -> None:
        source = (PLUGIN / "middleware.go").read_text(encoding="utf-8")
        reference = (
            source_path('examples/traefik/configuration-reference.md', root=ROOT)
        ).read_text(encoding="utf-8")
        reference_de = (
            source_path('examples/traefik/configuration-reference.de.md', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn('EngineMode:                   "uds",', source)
        self.assertIn('if value.EngineMode != "uds" {', source)
        self.assertIn("unsupported engineMode", source)
        self.assertNotIn("| passthrough \\| uds |", reference)
        self.assertNotIn("| passthrough \\| uds |", reference_de)
        self.assertIn("Legacy source-only passthrough is rejected", reference)
        self.assertIn("Legacy-source-only-passthrough wird", reference_de)

    def test_uds_only_contract_is_consistent_in_manifest_manual_docs_and_inventory(self) -> None:
        manifest = (PLUGIN / ".traefik.yml").read_text(encoding="utf-8")
        readme = (source_path('examples/traefik/README.md', root=ROOT)).read_text(
            encoding="utf-8"
        )
        readme_de = (
            source_path('examples/traefik/README.de.md', root=ROOT)
        ).read_text(encoding="utf-8")
        generator = (
            source_path('ci/checks/documentation/connector_config_reference.py', root=ROOT)
        ).read_text(encoding="utf-8")
        inventory = json.loads(
            (source_path('reports/connector-configuration-inventory.json', root=ROOT)).read_text(
                encoding="utf-8"
            )
        )

        self.assertIn("engineMode: uds", manifest)
        self.assertIn("engineSocketPath: /run/traefik-msconnector/engine.sock", manifest)
        self.assertNotIn("engineMode: passthrough", manifest)
        self.assertIn("Legacy `passthrough` is rejected.", readme)
        self.assertIn("Legacy-`passthrough` wird abgewiesen.", readme_de)
        self.assertIn('ALLOWED_VALUES_TRAEFIK_ENGINE_MODE = "uds"', generator)
        engine_modes = [
            option
            for option in inventory["options"]
            if option["connector"] == "traefik" and option["name"].endswith("engineMode")
        ]
        self.assertTrue(engine_modes)
        self.assertTrue(
            all(
                option["allowed_values"] == "uds" and option["default"] == "uds"
                for option in engine_modes
            )
        )

    def test_native_config_fields_have_bilingual_inventory_parity(self) -> None:
        source = (PLUGIN / "middleware.go").read_text(encoding="utf-8")
        reference = (source_path('examples/traefik/configuration-reference.md', root=ROOT)).read_text(
            encoding="utf-8"
        )
        reference_de = (
            source_path('examples/traefik/configuration-reference.de.md', root=ROOT)
        ).read_text(encoding="utf-8")
        selected_example = (
            source_path('examples/traefik/safe/traefik-dynamic.yaml', root=ROOT)
        ).read_text(encoding="utf-8")
        inventory = json.loads(
            (source_path('reports/connector-configuration-inventory.json', root=ROOT)).read_text(
                encoding="utf-8"
            )
        )
        config_block = re.search(
            r"(?ms)^type Config struct \{(?P<body>.*?)^\}", source
        )
        self.assertIsNotNone(config_block)
        fields = [
            tag.split(",", 1)[0]
            for tag in re.findall(r'`json:"([^"]+)', config_block.group("body"))
        ]
        # Two decoder tombstones reject removed inspection limits; they are
        # not configurable host controls and must stay out of the inventory.
        removed_fields = {"maxRequestBodyBytes", "maxResponseBodyBytes"}
        self.assertEqual(len(fields), 11)
        self.assertTrue(removed_fields.issubset(fields))
        active_fields = set(fields) - removed_fields
        native_options = {
            option["name"]
            for option in inventory["options"]
            if option.get("connector") == "traefik"
            and option["name"].startswith(
                "http.middlewares.modsecurity-native-streaming.plugin.modsecurityNative."
            )
        }
        prefix = "http.middlewares.modsecurity-native-streaming.plugin.modsecurityNative."
        self.assertEqual(native_options, {prefix + field for field in active_fields})
        for field in removed_fields:
            with self.subTest(removed_field=field):
                self.assertNotIn(prefix + field, reference)
                self.assertNotIn(prefix + field, reference_de)
                self.assertNotIn(f"{field}:", selected_example)
        for field in active_fields:
            path = (
                "http.middlewares.modsecurity-native-streaming.plugin.modsecurityNative."
                + field
            )
            with self.subTest(field=field):
                self.assertIn(path, reference)
                self.assertIn(path, reference_de)
                self.assertIn(path, native_options)
                self.assertIn(f"{field}:", selected_example)
        self.assertIn("uds maximum 32768", reference)
        self.assertIn("maximum 60000 milliseconds", reference)
        self.assertIn("UDS-Maximum 32768", reference_de)
        self.assertIn(
            '"default": "32768"',
            (source_path('reports/connector-configuration-inventory.json', root=ROOT)).read_text(
                encoding="utf-8"
            ),
        )

    def test_local_plugin_package_matches_module_suffix(self) -> None:
        module = re.search(
            r"(?m)^module\s+([^\s]+)\s*$",
            (PLUGIN / "go.mod").read_text(encoding="utf-8"),
        )
        package = re.search(
            r"(?m)^package\s+([A-Za-z_][A-Za-z0-9_]*)\s*$",
            (PLUGIN / "middleware.go").read_text(encoding="utf-8"),
        )
        self.assertIsNotNone(module)
        self.assertIsNotNone(package)
        assert module is not None
        assert package is not None
        self.assertEqual(module.group(1).rsplit("/", 1)[-1], package.group(1))

    def test_native_host_runner_stages_plugin_and_refuses_promotion(self) -> None:
        source = (
            source_path('connectors/traefik/scripts/runtime_native_smoke.py', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn('"plugins-local/src"', source)
        self.assertIn('"rule_evaluation": "host_runtime_observed_not_promoted"', source)
        self.assertNotIn('"rule_evaluation": "not_wired"', source)
        self.assertIn('"capability_promotion": "not_permitted"', source)
        self.assertIn('"integration_mode": "native-traefik-middleware"', source)
        self.assertIn("config_snapshot.render_dynamic(", source)
        with tempfile.TemporaryDirectory() as temporary, mock.patch.dict(
            os.environ, {}, clear=True
        ):
            dynamic = Path(temporary) / "dynamic.yaml"
            engine_socket = Path(temporary) / "engine.sock"
            runner.write_dynamic_config(dynamic, 18081, engine_socket)
            rendered = dynamic.read_text(encoding="utf-8")
        self.assertEqual(rendered, runner.config_snapshot.render_dynamic(18081, engine_socket, "safe"))
        self.assertIn('rule: "PathPrefix(`/`)"', rendered)

    def test_native_host_runner_uses_a_short_private_uds_root(self) -> None:
        source = RUNNER_PATH.read_text(encoding="utf-8")
        self.assertIn("tempfile.mkdtemp", source)
        self.assertIn("TRAEFIK_ENGINE_SOCKET_PARENT", source)
        self.assertIn("resolve_engine_socket_parent", source)
        self.assertNotIn('dir="/var/tmp"', source)
        self.assertNotIn("ENGINE_SOCKET_FALLBACK_ALLOCATION_ROOT", source)
        self.assertNotIn("TMPDIR", source)
        self.assertIn("ENGINE_SOCKET_PATH_MAX_BYTES", source)
        self.assertIn("def start_native_runtime_setup(", source)
        self.assertIn("create_private_engine_socket_dir(inputs.engine_socket_parent)", source)
        self.assertIn('"host_runtime_cleanup_incomplete"', source)
        self.assertIn("DirectoryIdentity", source)

    def test_engine_socket_parent_resolution_requires_explicit_private_input(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            explicit = root / "explicit"
            explicit.mkdir(mode=0o700)
            with mock.patch.dict(
                os.environ,
                {runner.ENGINE_SOCKET_PARENT_ENV: str(explicit)},
                clear=False,
            ):
                selected = runner.resolve_engine_socket_parent()
                self.assertEqual(selected.path, explicit)
            with mock.patch.dict(
                os.environ,
                {
                    runner.ENGINE_SOCKET_PARENT_ENV: "",
                    "TMPDIR": str(explicit),
                },
                clear=False,
            ):
                with self.assertRaisesRegex(runner.MissingDependency, "TRAEFIK_ENGINE_SOCKET_PARENT"):
                    runner.resolve_engine_socket_parent()

    def test_engine_socket_parent_rejects_unsafe_explicit_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            private = root / "private"
            private.mkdir(mode=0o700)
            nonprivate = root / "nonprivate"
            nonprivate.mkdir(mode=0o700)
            symlink = root / "symlink"
            symlink.symlink_to(private, target_is_directory=True)
            regular = root / "regular"
            regular.write_text("not a directory", encoding="utf-8")
            for candidate, reason in (
                (Path("relative"), "absolute"),
                (Path(os.sep), "too broad"),
                (ROOT, "outside checkout"),
                (symlink, "symlink"),
                (regular, "directory"),
            ):
                with self.subTest(candidate=candidate):
                    with self.assertRaisesRegex(runner.MissingDependency, reason):
                        runner.assert_private_engine_socket_parent(candidate, "test parent")
            with mock.patch.object(
                runner.stat,
                "S_IMODE",
                return_value=stat.S_IRUSR | stat.S_IXUSR,
            ):
                with self.assertRaisesRegex(runner.MissingDependency, "private"):
                    runner.assert_private_engine_socket_parent(nonprivate, "test parent")

    def test_native_runtime_root_requires_an_owner_controlled_ancestor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            safe_parent = root / "safe"
            safe_parent.mkdir(mode=0o700)
            safe_parent.chmod(0o700)
            selected = safe_parent / "nested" / "runtime"
            self.assertEqual(runner.assert_runtime_root(selected), selected)

            replaceable_parent = root / "replaceable"
            replaceable_parent.mkdir(mode=0o777)
            replaceable_parent.chmod(0o777)
            with self.assertRaisesRegex(runner.MissingDependency, "must not be group or world writable"):
                runner.assert_runtime_root(replaceable_parent / "runtime")

            root_alias = root / "safe-alias"
            root_alias.symlink_to(safe_parent, target_is_directory=True)
            with self.assertRaisesRegex(runner.MissingDependency, "symlink"):
                runner.assert_runtime_root(root_alias / "runtime")

    def test_native_runtime_root_rejects_shared_temporary_directories_through_permissions(self) -> None:
        for shared_root in (Path("/tmp"), Path("/var/tmp")):
            with self.subTest(shared_root=shared_root):
                with self.assertRaisesRegex(
                    runner.MissingDependency, "must not be group or world writable"
                ):
                    runner.assert_runtime_root(shared_root)

    def make_staged_runtime_workspace(
        self, temporary_root: Path
    ) -> tuple[object, object, dict[str, Path]]:
        """Create the owned temporary inputs plus retained runtime evidence."""

        runtime_root = temporary_root / "runtime-root"
        runtime_root.mkdir(mode=0o700)
        socket_parent = temporary_root / "socket-parent"
        socket_parent.mkdir(mode=0o700)
        workspaces: dict[str, Path] = {}
        for name in ("plugins-local", "effective-config", "engine-build"):
            workspace = runtime_root / name
            workspace.mkdir(mode=0o700)
            (workspace / "owned-marker").write_text(name, encoding="utf-8")
            workspaces[name] = workspace

        logs_dir = runtime_root / "logs"
        logs_dir.mkdir(mode=0o700)
        event_path = logs_dir / "events.jsonl"
        event_path.write_text('{"event":"host-runtime"}\n', encoding="utf-8")
        result_path = runtime_root / "result.json"
        result_path.write_text('{"status":"PASS"}\n', encoding="utf-8")
        observations_path = runtime_root / "transport-observations.diagnostic.json"
        observations_path.write_text('{"cleanup":"pending"}\n', encoding="utf-8")
        retained = runtime_root / "retained-unrelated"
        retained.mkdir(mode=0o700)
        (retained / "marker").write_text("retain", encoding="utf-8")
        nested = runtime_root / "nested"
        nested.mkdir(mode=0o700)
        nested_workspace = nested / "plugins-local"
        nested_workspace.mkdir(mode=0o700)
        (nested_workspace / "marker").write_text("not a direct child", encoding="utf-8")

        effective_config = workspaces["effective-config"]
        static_config = effective_config / "traefik-static.yaml"
        dynamic_config = effective_config / "traefik-dynamic.yaml"
        engine_config = effective_config / "engine.conf"
        for config in (static_config, dynamic_config, engine_config):
            config.write_text("generated\n", encoding="utf-8")
        rules_file = temporary_root / "rules.conf"
        rules_file.write_text("SecRuleEngine On\n", encoding="utf-8")
        inputs = runner.NativeRuntimeInputs(
            runtime_root=runtime_root,
            engine_socket_parent=engine_socket_parent(socket_parent),
            run_id=None,
            first_byte_output=None,
            binary=Path("/bin/true"),
            include_dir=temporary_root,
            library_dir=temporary_root,
            rules_file=rules_file,
            rule_ids={},
            rules_profile="test",
            module_name="test-plugin",
        )
        artifacts = runner.NativeRuntimeArtifacts(
            logs_dir=logs_dir,
            result_path=result_path,
            transport_observations_path=observations_path,
            static_config=static_config,
            dynamic_config=dynamic_config,
            engine_config=engine_config,
            event_path=event_path,
        )
        return inputs, artifacts, {
            **workspaces,
            "event_path": event_path,
            "nested_workspace": nested_workspace,
            "observations_path": observations_path,
            "result_path": result_path,
            "retained": retained,
        }

    def test_readonly_plugin_source_stages_private_copy_and_cleans_it_safely(self) -> None:
        with tempfile.TemporaryDirectory(prefix="traefik-readonly-stage-") as temporary:
            root = Path(temporary)
            source = root / "sealed-plugin"
            source.mkdir(mode=0o700)
            (source / "nested").mkdir(mode=0o700)
            files = {
                "go.mod": "module example.test/native_middleware\n",
                "middleware.go": "package native_middleware\n",
                "engine_uds.go": "package native_middleware\n",
                ".traefik.yml": "import: example.test/native_middleware\n",
                "nested/marker": "sealed source remains unchanged\n",
            }
            for relative, content in files.items():
                (source / relative).write_text(content, encoding="utf-8")
                (source / relative).chmod(0o444)
            (source / "nested").chmod(0o555)
            source.chmod(0o555)
            inputs = SimpleNamespace(
                runtime_root=root / "runtime",
                module_name=runner.read_plugin_module(source),
            )
            try:
                with mock.patch.object(runner, "PLUGIN_SOURCE", source):
                    artifacts = runner.stage_native_runtime(inputs)
                workspace = inputs.runtime_root / "plugins-local"
                for candidate in (workspace, *workspace.rglob("*")):
                    expected = 0o700 if candidate.is_dir() else 0o600
                    self.assertEqual(stat.S_IMODE(candidate.stat().st_mode), expected)
                artifacts.event_path.write_text("host evidence\n", encoding="utf-8")
                self.assertTrue(runner.cleanup_staged_runtime_workspaces(inputs, artifacts))
                self.assertFalse(workspace.exists())
                self.assertEqual(artifacts.event_path.read_text(), "host evidence\n")
                self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o555)
                self.assertEqual(stat.S_IMODE((source / "nested").stat().st_mode), 0o555)
                for relative, content in files.items():
                    self.assertEqual((source / relative).read_text(), content)
                    self.assertEqual(stat.S_IMODE((source / relative).stat().st_mode), 0o444)
            finally:
                # Restore only this test's owned copies for temporary cleanup,
                # including the intentionally failing pre-fix execution.
                for candidate in (root, *root.rglob("*")):
                    candidate.chmod(0o700 if candidate.is_dir() else 0o600)

    def test_staged_workspace_cleanup_removes_only_owned_directories_and_keeps_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-cleanup-") as temporary:
            inputs, artifacts, paths = self.make_staged_runtime_workspace(Path(temporary))

            self.assertTrue(runner.cleanup_staged_runtime_workspaces(inputs, artifacts))

            for name in ("plugins-local", "effective-config", "engine-build"):
                self.assertFalse(paths[name].exists(), name)
            self.assertEqual(paths["event_path"].read_text(encoding="utf-8"), '{"event":"host-runtime"}\n')
            self.assertEqual(paths["result_path"].read_text(encoding="utf-8"), '{"status":"PASS"}\n')
            self.assertEqual(
                paths["observations_path"].read_text(encoding="utf-8"),
                '{"cleanup":"pending"}\n',
            )
            self.assertTrue(paths["retained"].is_dir())
            self.assertTrue(paths["nested_workspace"].is_dir())

    def test_staged_workspace_cleanup_refuses_symlinked_owned_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-cleanup-") as temporary:
            root = Path(temporary)
            inputs, artifacts, paths = self.make_staged_runtime_workspace(root)
            plugin_workspace = paths["plugins-local"]
            (plugin_workspace / "owned-marker").unlink()
            plugin_workspace.rmdir()
            foreign = root / "foreign-workspace"
            foreign.mkdir(mode=0o700)
            sentinel = foreign / "must-not-delete"
            sentinel.write_text("foreign", encoding="utf-8")
            plugin_workspace.symlink_to(foreign, target_is_directory=True)

            self.assertFalse(runner.cleanup_staged_runtime_workspaces(inputs, artifacts))

            self.assertTrue(plugin_workspace.is_symlink())
            self.assertTrue(sentinel.is_file())
            self.assertTrue(paths["effective-config"].is_dir())
            self.assertTrue(paths["engine-build"].is_dir())

    def test_staged_workspace_cleanup_refuses_runtime_root_replaced_by_outside_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-cleanup-") as temporary:
            root = Path(temporary)
            inputs, artifacts, paths = self.make_staged_runtime_workspace(root)
            original_runtime_root = root / "original-runtime-root"
            inputs.runtime_root.rename(original_runtime_root)
            outside = root / "outside-runtime-root"
            outside.mkdir(mode=0o700)
            outside_workspace = outside / "plugins-local"
            outside_workspace.mkdir(mode=0o700)
            sentinel = outside_workspace / "must-not-delete"
            sentinel.write_text("foreign", encoding="utf-8")
            inputs.runtime_root.symlink_to(outside, target_is_directory=True)

            self.assertFalse(runner.cleanup_staged_runtime_workspaces(inputs, artifacts))

            self.assertTrue(sentinel.is_file())
            self.assertTrue((original_runtime_root / "plugins-local").is_dir())
            self.assertTrue((original_runtime_root / "logs" / "events.jsonl").is_file())

    def test_staged_workspace_cleanup_refuses_nonprivate_runtime_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-cleanup-") as temporary:
            inputs, artifacts, paths = self.make_staged_runtime_workspace(Path(temporary))
            inputs.runtime_root.chmod(0o755)

            self.assertFalse(runner.cleanup_staged_runtime_workspaces(inputs, artifacts))

            self.assertTrue(paths["plugins-local"].is_dir())
            self.assertTrue(paths["effective-config"].is_dir())
            self.assertTrue(paths["engine-build"].is_dir())

    def test_write_json_refuses_result_symlink_without_touching_external_sentinel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-json-") as temporary:
            root = Path(temporary)
            output_parent = root / "runtime"
            output_parent.mkdir(mode=0o700)
            sentinel = root / "external-sentinel.json"
            sentinel.write_text('{"must":"remain"}\n', encoding="utf-8")
            result_path = output_parent / "result.json"
            result_path.symlink_to(sentinel)

            with self.assertRaisesRegex(runner.MissingDependency, "artifact path is unsafe"):
                runner.write_json(result_path, {"status": "PASS"})

            self.assertTrue(result_path.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), '{"must":"remain"}\n')

    def test_write_json_atomically_replaces_regular_result_with_private_valid_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-json-") as temporary:
            root = Path(temporary)
            output_parent = root / "runtime"
            output_parent.mkdir(mode=0o700)
            result_path = output_parent / "result.json"
            result_path.write_text('{"old":true}\n', encoding="utf-8")
            result_path.chmod(0o644)
            previous_inode = result_path.lstat().st_ino
            payload = {"status": "PASS", "transaction": "traefik-json-unit"}

            runner.write_json(result_path, payload)

            result_stat = result_path.lstat()
            self.assertTrue(stat.S_ISREG(result_stat.st_mode))
            self.assertFalse(result_path.is_symlink())
            self.assertNotEqual(result_stat.st_ino, previous_inode)
            self.assertEqual(stat.S_IMODE(result_stat.st_mode), 0o600)
            self.assertEqual(json.loads(result_path.read_text(encoding="utf-8")), payload)
            self.assertEqual([entry.name for entry in output_parent.iterdir()], ["result.json"])

    def test_write_json_refuses_symlinked_parent_without_touching_external_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-json-") as temporary:
            root = Path(temporary)
            external_parent = root / "external-runtime"
            external_parent.mkdir(mode=0o700)
            sentinel = external_parent / "result.json"
            sentinel.write_text('{"must":"remain"}\n', encoding="utf-8")
            output_parent = root / "runtime-alias"
            output_parent.symlink_to(external_parent, target_is_directory=True)

            with self.assertRaisesRegex(runner.MissingDependency, "contains a symlink"):
                runner.write_json(output_parent / "result.json", {"status": "PASS"})

            self.assertTrue(output_parent.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), '{"must":"remain"}\n')

    def collect_full_lifecycle_inputs(
        self,
        temporary_root: Path,
        evidence_root: Path | None,
        evidence_output: Path | None,
    ) -> object:
        """Collect inputs while leaving first-byte path validation unmocked."""

        runtime_root = temporary_root / "traefik-runtime"
        socket_parent = temporary_root / "socket-parent"
        socket_parent.mkdir(mode=0o700)
        environment = {
            "MSCONNECTOR_CRS_RUNTIME": "0",
            "NO_CRS_ARTIFACT_PROFILE": "full_lifecycle",
            "TRAEFIK_BIN": "/bin/true",
            "TRAEFIK_NATIVE_RUNTIME_ROOT": str(runtime_root),
        }
        if evidence_root is not None:
            environment["TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT"] = str(evidence_root)
        if evidence_output is not None:
            environment["FULL_LIFECYCLE_EVIDENCE_OUTPUT"] = str(evidence_output)
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(
            runner, "resolve_engine_socket_parent", return_value=engine_socket_parent(socket_parent)
        ), mock.patch.object(
            runner, "require_local_executable", return_value=Path("/bin/true")
        ), mock.patch.object(
            runner, "require_modsecurity_environment", return_value=(temporary_root, temporary_root)
        ), mock.patch.object(
            runner, "select_engine_rules", return_value=(temporary_root / "rules.conf", {}, "test")
        ), mock.patch.object(runner, "require_engine_inputs"), mock.patch.object(
            runner, "read_plugin_module", return_value="test-plugin"
        ):
            return runner.collect_native_runtime_inputs()

    def test_full_lifecycle_first_byte_output_requires_a_declared_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            output = root / "first-byte-evidence.json"

            with self.assertRaisesRegex(runner.MissingDependency, "TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT"):
                self.collect_full_lifecycle_inputs(root, None, output)

    def test_full_lifecycle_first_byte_output_rejects_regular_file_outside_declared_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            evidence_root = root / "evidence-root"
            evidence_root.mkdir(mode=0o700)
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            output = outside / "first-byte-evidence.json"
            output.write_text('{"must":"remain"}\n', encoding="utf-8")

            with self.assertRaises(runner.MissingDependency):
                self.collect_full_lifecycle_inputs(root, evidence_root, output)

            self.assertEqual(output.read_text(encoding="utf-8"), '{"must":"remain"}\n')

    def test_full_lifecycle_first_byte_output_rejects_noncanonical_name(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            evidence_root = root / "evidence-root"
            evidence_root.mkdir(mode=0o700)
            output = evidence_root / "unexpected-evidence.json"
            output.write_text('{"must":"remain"}\n', encoding="utf-8")

            with self.assertRaises(runner.MissingDependency):
                self.collect_full_lifecycle_inputs(root, evidence_root, output)

            self.assertEqual(output.read_text(encoding="utf-8"), '{"must":"remain"}\n')

    def test_full_lifecycle_first_byte_output_rejects_nested_fixed_name(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            evidence_root = root / "evidence-root"
            evidence_root.mkdir(mode=0o700)
            nested = evidence_root / "nested"
            nested.mkdir(mode=0o700)

            with self.assertRaises(runner.MissingDependency):
                self.collect_full_lifecycle_inputs(
                    root, evidence_root, nested / "first-byte-evidence.json"
                )

    def test_full_lifecycle_first_byte_output_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            evidence_root = root / "evidence-root"
            evidence_root.mkdir(mode=0o700)
            sentinel = root / "external-sentinel.json"
            sentinel.write_text('{"must":"remain"}\n', encoding="utf-8")
            output = evidence_root / "first-byte-evidence.json"
            output.symlink_to(sentinel)

            with self.assertRaises(runner.MissingDependency):
                self.collect_full_lifecycle_inputs(root, evidence_root, output)

            self.assertTrue(output.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), '{"must":"remain"}\n')

    def test_full_lifecycle_first_byte_output_accepts_only_fixed_direct_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-first-byte-") as temporary:
            root = Path(temporary)
            evidence_root = root / "evidence-root"
            evidence_root.mkdir(mode=0o700)
            output = evidence_root / "first-byte-evidence.json"

            inputs = self.collect_full_lifecycle_inputs(root, evidence_root, output)

            self.assertEqual(inputs.first_byte_output, output)

    def test_engine_socket_parent_ancestor_requires_no_cross_user_replacement(self) -> None:
        owned_child = SimpleNamespace(
            st_mode=stat.S_IFDIR | stat.S_IRWXU,
            st_uid=os.geteuid(),
        )
        mutable_ancestor = SimpleNamespace(
            st_mode=stat.S_IFDIR | stat.S_IRWXU | stat.S_IRWXG | stat.S_IRWXO,
            st_uid=os.geteuid(),
        )
        sticky_ancestor = SimpleNamespace(
            st_mode=mutable_ancestor.st_mode | stat.S_ISVTX,
            st_uid=os.geteuid(),
        )
        self.assertFalse(
            runner.directory_entry_is_protected_from_cross_user_replacement(
                mutable_ancestor, owned_child
            )
        )
        self.assertTrue(
            runner.directory_entry_is_protected_from_cross_user_replacement(
                sticky_ancestor, owned_child
            )
        )
        for uid in (0, os.geteuid()):
            ancestor = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=uid)
            self.assertTrue(runner.directory_entry_is_protected_from_cross_user_replacement(ancestor, owned_child))
        foreign_uid = os.geteuid() + 100001
        for mode in (0o755, 0o700, 0o1777):
            ancestor = SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=foreign_uid)
            self.assertFalse(runner.directory_entry_is_protected_from_cross_user_replacement(ancestor, owned_child))
        foreign_child = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=foreign_uid)
        self.assertFalse(runner.directory_entry_is_protected_from_cross_user_replacement(sticky_ancestor, foreign_child))

    def test_engine_socket_parent_rejects_control_characters_and_yaml_quotes_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            control_parent = root / "private\ninjection"
            control_parent.mkdir(mode=0o700)
            with mock.patch.dict(
                os.environ,
                {runner.ENGINE_SOCKET_PARENT_ENV: str(control_parent)},
                clear=False,
            ):
                with self.assertRaisesRegex(runner.MissingDependency, "control characters"):
                    runner.resolve_engine_socket_parent()

            dynamic_config = root / "dynamic.yaml"
            unusual_socket = root / "socket: # value" / "engine.sock"
            runner.write_dynamic_config(dynamic_config, 18080, unusual_socket)
            self.assertIn(
                f"engineSocketPath: {json.dumps(str(unusual_socket))}",
                dynamic_config.read_text(encoding="utf-8"),
            )

    @mock.patch.object(runner, "ENGINE_SOCKET_PATH_MAX_BYTES", 1000)
    def test_engine_socket_child_is_private_short_and_cleanup_keeps_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            parent = Path(temporary)
            selected_parent = engine_socket_parent(parent)
            child = runner.create_private_engine_socket_dir(selected_parent)
            self.assertEqual(child.path.parent, parent)
            self.assertTrue(child.path.name.startswith(runner.ENGINE_SOCKET_DIRECTORY_PREFIX))
            self.assertEqual(child.path.stat().st_mode & 0o777, 0o700)
            self.assertLessEqual(
                len(os.fsencode(str(child.path / "engine.sock"))), runner.ENGINE_SOCKET_PATH_MAX_BYTES
            )
            self.assertTrue(runner.remove_private_engine_socket_dir(child, selected_parent))
            self.assertFalse(child.path.exists())
            self.assertTrue(parent.is_dir())

    @mock.patch.object(runner, "ENGINE_SOCKET_PATH_MAX_BYTES", 1000)
    def test_engine_socket_children_allocate_without_collision_for_parallel_runs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            parent = Path(temporary)
            selected_parent = engine_socket_parent(parent)
            barrier = threading.Barrier(2)

            def allocate_child() -> object:
                barrier.wait(timeout=5)
                return runner.create_private_engine_socket_dir(selected_parent)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                first_future = executor.submit(allocate_child)
                second_future = executor.submit(allocate_child)
                first = first_future.result(timeout=5)
                second = second_future.result(timeout=5)
            try:
                self.assertNotEqual(first.path, second.path)
                self.assertTrue(first.path.is_dir())
                self.assertTrue(second.path.is_dir())
                self.assertEqual(first.path.parent, parent)
                self.assertEqual(second.path.parent, parent)
            finally:
                self.assertTrue(runner.remove_private_engine_socket_dir(first, selected_parent))
                self.assertTrue(runner.remove_private_engine_socket_dir(second, selected_parent))

    @mock.patch.object(runner, "ENGINE_SOCKET_PATH_MAX_BYTES", 1000)
    def test_engine_socket_child_preserves_an_existing_foreign_socket(self) -> None:
        with short_socket_temporary_directory() as temporary:
            parent = Path(temporary)
            selected_parent = engine_socket_parent(parent)
            foreign_child = runner.create_private_engine_socket_dir(selected_parent)
            foreign_socket = foreign_child.path / "engine.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                server.bind(os.fspath(foreign_socket))
                next_child = runner.create_private_engine_socket_dir(selected_parent)
                try:
                    self.assertNotEqual(next_child, foreign_child)
                    self.assertTrue(foreign_socket.exists())
                    self.assertFalse((next_child.path / "engine.sock").exists())
                finally:
                    self.assertTrue(
                        runner.remove_private_engine_socket_dir(
                            next_child, selected_parent
                        )
                    )
            finally:
                server.close()
                self.assertFalse(
                    runner.remove_private_engine_socket_dir(foreign_child, selected_parent)
                )
                self.assertTrue(foreign_socket.exists())
                foreign_socket.unlink()
                self.assertTrue(
                    runner.remove_private_engine_socket_dir(foreign_child, selected_parent)
                )

    @mock.patch.object(runner, "ENGINE_SOCKET_PATH_MAX_BYTES", 1000)
    def test_engine_socket_cleanup_refuses_replaced_child(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            selected_parent = engine_socket_parent(root)
            child = runner.create_private_engine_socket_dir(selected_parent)
            child.path.rmdir()
            child.path.mkdir(mode=0o700)
            self.assertFalse(runner.remove_private_engine_socket_dir(child, selected_parent))
            self.assertTrue(child.path.exists())
            child.path.rmdir()

    def test_engine_socket_setup_failure_removes_the_allocated_child(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            root = Path(temporary)
            runtime_root = root / "runtime"
            parent_path = root / "socket-parent"
            parent_path.mkdir(mode=0o700)
            selected_parent = engine_socket_parent(parent_path)
            with mock.patch.dict(
                os.environ,
                {"TRAEFIK_NATIVE_RUNTIME_ROOT": str(runtime_root), "TRAEFIK_BIN": "/bin/true"},
                clear=False,
            ), mock.patch.object(runner, "assert_runtime_root", return_value=runtime_root), mock.patch.object(
                runner, "require_local_executable", return_value=Path("/bin/true")
            ), mock.patch.object(
                runner, "require_modsecurity_environment", return_value=(root, root)
            ), mock.patch.object(
                runner, "select_engine_rules", return_value=(root / "rules", {}, "test")
            ), mock.patch.object(
                runner, "require_engine_inputs"
            ), mock.patch.object(
                runner, "read_plugin_module", return_value="test-plugin"
            ), mock.patch.object(
                runner, "resolve_engine_socket_parent", return_value=selected_parent
            ), mock.patch.object(
                runner, "free_port", side_effect=RuntimeError("injected setup failure")
            ), mock.patch.object(
                runner, "ENGINE_SOCKET_PATH_MAX_BYTES", 1000
            ):
                with self.assertRaisesRegex(RuntimeError, "injected setup failure"):
                    runner.run()
            self.assertEqual(list(parent_path.iterdir()), [])
            for name in ("plugins-local", "effective-config", "engine-build"):
                self.assertFalse((runtime_root / name).exists(), name)

    def test_missing_engine_socket_parent_fails_before_runtime_root_setup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            temporary_root = Path(temporary)
            runtime_root = temporary_root / "runtime"
            inherited_tmpdir = temporary_root / "valid-inherited-tmpdir"
            inherited_tmpdir.mkdir(mode=0o700)
            with mock.patch.dict(
                os.environ,
                {
                    "TRAEFIK_NATIVE_RUNTIME_ROOT": str(runtime_root),
                    runner.ENGINE_SOCKET_PARENT_ENV: "",
                    "TMPDIR": str(inherited_tmpdir),
                },
                clear=False,
            ):
                with self.assertRaisesRegex(
                    runner.MissingDependency, "TRAEFIK_ENGINE_SOCKET_PARENT"
                ):
                    runner.run()
            self.assertFalse(runtime_root.exists())

    def test_engine_socket_parent_length_is_checked_before_child_allocation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-test-") as temporary:
            parent = Path(temporary) / ("x" * 90)
            parent.mkdir(mode=0o700)
            with self.assertRaisesRegex(runner.MissingDependency, "too long"):
                runner.assert_engine_socket_path_length(parent)

    def test_engine_service_runtime_test_uses_a_short_private_uds_root(self) -> None:
        source = (
            source_path('connectors/traefik/build/test-engine-service-runtime.sh', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn('SOCKET_PARENT="${TRAEFIK_ENGINE_SOCKET_TEST_PARENT:-}"', source)
        self.assertIn('must name an existing private 0700 directory', source)
        self.assertIn('protected from cross-user ancestor replacement', source)
        self.assertIn('os.path.realpath(candidate)', source)
        self.assertIn('stat.S_ISVTX', source)
        self.assertIn('mktemp -d "$SOCKET_PARENT"/msconnector-traefik-engine-test.XXXXXX', source)
        self.assertIn('SOCKET_PATH="$SOCKET_DIR/engine.sock"', source)
        self.assertIn('[ "${#SOCKET_PATH}" -le 100 ]', source)
        self.assertIn('rmdir "$SOCKET_DIR"', source)
        self.assertIn("replacement-sentinel", source)
        self.assertNotIn('rm -f "$SOCKET_PATH"', source)

    def test_engine_service_binds_cleanup_to_the_created_socket_identity(self) -> None:
        source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn("traefik_engine_socket_identity", source)
        self.assertIn("traefik_engine_capture_bound_socket_identity", source)
        self.assertIn("traefik_engine_remove_owned_socket", source)
        self.assertIn("traefik_engine_listener_accepts_self_probe", source)
        self.assertIn("SO_PEERCRED", source)
        self.assertIn("TRAEFIK_ENGINE_LISTENER_POST_BIND_CHECK(socket_path)", source)
        self.assertIn("TRAEFIK_ENGINE_LISTENER_POST_PROBE_CHECK(socket_path)", source)
        self.assertIn("traefik_engine_private_directory_is_safe", source)
        self.assertIn("traefik_engine_socket_parent_is_safe", source)
        self.assertNotIn("umask(", source)
        listener_source = source[
            source.index("static int traefik_engine_create_listener") : source.index(
                "static void traefik_engine_shutdown_active_workers_locked"
            )
        ]
        serve_source = source[
            source.index("static int traefik_engine_serve(const char *config_path") : source.index(
                "static int traefik_engine_parse_positive_size"
            )
        ]
        self.assertNotIn("(void)unlink(socket_path);", listener_source)
        self.assertNotIn("(void)unlink(socket_path);", serve_source)

    def test_engine_service_bounds_active_admission_without_lifetime_shutdown(self) -> None:
        source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn("TRAEFIK_ENGINE_DEFAULT_MAX_WORKERS 64U", source)
        self.assertIn("TRAEFIK_ENGINE_HARD_MAX_WORKERS 256U", source)
        self.assertIn("service->worker_count >= service->max_workers", source)
        self.assertIn("TRAEFIK_ENGINE_WORKER_CAPACITY", source)
        self.assertIn(
            "worker_result == TRAEFIK_ENGINE_WORKER_CAPACITY", source
        )
        self.assertIn("if (max_connections != 0U &&", source)
        self.assertIn("if (max_connections != 0U) {\n            ++*accepted_connections;", source)
        self.assertNotIn("TRAEFIK_ENGINE_DEFAULT_MAX_CONNECTIONS", source)
        self.assertNotIn("max_connections = TRAEFIK_ENGINE_DEFAULT_MAX_CONNECTIONS", source)

    def test_crs_requests_send_the_canonical_framework_run_id(self) -> None:
        """The normalizer may only report a run ID that the host received."""

        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-crs-") as temporary:
            root = Path(temporary)
            logs = root / "logs"
            logs.mkdir()
            inputs = SimpleNamespace(
                rules_profile="framework-crs-v4.29.0",
                runtime_root=root,
                include_dir=root,
                library_dir=root,
                binary=root / "traefik",
                run_id="traefik-crs-run-42",
            )
            artifacts = SimpleNamespace(
                logs_dir=logs,
                engine_config=root / "engine.conf",
                event_path=logs / "events.jsonl",
                static_config=root / "traefik.yaml",
            )
            receipts = mock.Mock(spec=runner.NativeUpstreamReceipts)
            setup = SimpleNamespace(engine_socket=root / "engine.sock", traefik_port=18443,
                                    state=runner.UpstreamState(upstream_receipts=receipts))
            processes = runner.NativeProcesses()
            live_process = SimpleNamespace(poll=lambda: None, returncode=None)
            observed_headers: dict[str, dict[str, str] | None] = {}

            def request(
                _port: int,
                _body: bytes,
                request_id: str,
                expected_status: int,
                extra_headers: dict[str, str] | None = None,
                **_kwargs: object,
            ) -> tuple[int, int]:
                observed_headers[request_id] = extra_headers
                return expected_status, 1

            with mock.patch.object(runner, "build_engine_service", return_value=root / "engine"), mock.patch.object(
                runner, "wait_for_socket"
            ), mock.patch.object(runner, "wait_for_port"), mock.patch.object(
                runner.subprocess, "Popen", side_effect=(live_process, live_process)
            ), mock.patch.object(runner, "native_process_start",
                                 return_value={"pid": 101, "process_identity": {"start_ticks": 42}}), \
                    mock.patch.object(runner, "native_loaded_file_binding", return_value={"fixture": True}), \
                    mock.patch.object(runner, "native_loaded_library_binding", return_value={"fixture": True}), \
                    mock.patch.object(runner, "record_native_loaded_processes"), \
                    mock.patch.object(runner, "request_through_traefik", side_effect=request):
                results = runner.run_crs_requests(inputs, artifacts, setup, processes)

            self.assertEqual(results.allow_status, 200)
            self.assertEqual(results.block_status, 403)
            self.assertEqual(results.bypass_status, 403)
            self.assertEqual(receipts.register.call_args_list, [
                mock.call(results.request_ids.allow, "crs_allow", True),
                mock.call(results.request_ids.block, "crs_sqli", False),
                mock.call(results.request_ids.bypass, "crs_bypass", False)])
            for request_id in (
                results.request_ids.allow,
                results.request_ids.block,
                results.request_ids.bypass,
            ):
                self.assertEqual(observed_headers[request_id]["X-Framework-Run-ID"], inputs.run_id)

    def test_running_traefik_host_preserves_owned_processes_and_diagnostics(self) -> None:
        """Both runtime profiles share startup without changing process ownership."""

        with tempfile.TemporaryDirectory(prefix="msconnector-traefik-host-") as temporary:
            root = Path(temporary)
            logs = root / "logs"
            logs.mkdir()
            inputs = SimpleNamespace(
                runtime_root=root,
                include_dir=root,
                library_dir=root,
                binary=root / "traefik",
            )
            artifacts = SimpleNamespace(
                logs_dir=logs,
                engine_config=root / "engine.conf",
                static_config=root / "traefik.yaml",
            )
            setup = SimpleNamespace(engine_socket=root / "engine.sock", traefik_port=18443)
            processes = runner.NativeProcesses()
            engine_process = object()
            traefik_process = object()
            engine_start = {"pid": 101, "process_identity": {"start_ticks": 42}}
            traefik_start = {"pid": 102, "process_identity": {"start_ticks": 43}}

            with mock.patch.object(
                runner, "build_engine_service", return_value=root / "engine"
            ), mock.patch.object(runner, "wait_for_socket") as wait_for_socket, mock.patch.object(
                runner, "wait_for_port"
            ) as wait_for_port, mock.patch.object(
                runner.subprocess, "Popen", side_effect=(engine_process, traefik_process)
            ) as popen, mock.patch.object(
                runner, "native_process_start", side_effect=(engine_start, traefik_start)
            ) as process_start, mock.patch.object(
                runner, "native_loaded_file_binding", return_value={"fixture": True}
            ), mock.patch.object(
                runner, "native_loaded_library_binding", return_value={"fixture": True}
            ) as library_binding, mock.patch.object(runner, "record_native_loaded_processes") as loaded:
                with runner.running_traefik_host(
                    inputs,
                    artifacts,
                    setup,
                    processes,
                    engine_description="persistent test engine",
                    host_description="test Traefik host",
                ):
                    self.assertIs(processes.engine, engine_process)
                    self.assertIs(processes.traefik, traefik_process)

            wait_for_socket.assert_called_once_with(
                setup.engine_socket, engine_process, "persistent test engine"
            )
            wait_for_port.assert_called_once_with(setup.traefik_port, traefik_process, "test Traefik host")
            self.assertEqual(process_start.call_args_list,
                             [mock.call(engine_process), mock.call(traefik_process)])
            self.assertEqual(processes.starts, {"engine": engine_start, "traefik": traefik_start})
            self.assertEqual(popen.call_count, 2)
            library_binding.assert_called_once_with(inputs.library_dir)
            self.assertEqual([call.args[-1] for call in loaded.call_args_list], ["ready", "before_shutdown"])
            self.assertEqual(popen.call_args_list[0].kwargs["cwd"], root)
            self.assertEqual(
                popen.call_args_list[1].args[0], [str(inputs.binary), f"--configFile={artifacts.static_config}"]
            )

    def test_crs_transaction_ids_are_not_reused_across_run_ids(self) -> None:
        first = runner.crs_request_ids("traefik-crs-run-one")
        second = runner.crs_request_ids("traefik-crs-run-two")

        self.assertEqual(len({first.allow, first.block, first.bypass}), 3)
        self.assertEqual(len({second.allow, second.block, second.bypass}), 3)
        self.assertFalse({first.allow, first.block, first.bypass} & {second.allow, second.block, second.bypass})
        self.assertIn("traefik-crs-run-one", first.allow)
        self.assertIn("traefik-crs-run-two", second.allow)



class NativeCanonicalRunIdentityTest(unittest.TestCase):
    def test_operator_run_id_is_passed_only_for_canonical_native_execution(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(runner.canonical_engine_run_arguments(), [])
        with mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "NO_CRS_RUN_ID": "task-run-1"}, clear=True):
            self.assertEqual(runner.canonical_engine_run_arguments(), ["--run-id", "task-run-1"])
        for value in ("", "bad/run", "bad value"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "NO_CRS_RUN_ID": value}, clear=True):
                with self.assertRaises(RuntimeError):
                    runner.canonical_engine_run_arguments()


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
