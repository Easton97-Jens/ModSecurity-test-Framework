"""Closed Common Rust parser/lifecycle controls; synthetic unit inputs are not host proof."""

from __future__ import annotations

import hashlib
import ctypes
import signal
import tomllib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stderr, redirect_stdout

from connector_native_tests import common_rust as common
from connector_native_tests.native_common import NativeLaneError

ROOT = Path(__file__).resolve().parents[2]


def result(scenario="valid-length"):
    case = next(row for row in common.CASES if row[0] == scenario)
    return {
        "case_id": case[1] + ".case",
        "status": "passed",
        "compatibility_status": case[3],
        "compatibility_length": case[4]
        if case[4] is not None
        else (1 << (struct.calcsize("P") * 8)) - 1,
        "usize_bits": struct.calcsize("P") * 8,
        "native_waf_transactions": 0,
        "function": "modsecurity_core::headers::parse_content_length",
    }


class UnitCaseLane:
    """Fault injection only, never a ProductAdmission or execution receipt authority."""

    def __init__(self, directory, raw=None, code=0, mutate=None):
        self.directory = directory
        self.context = SimpleNamespace(tests=ROOT)
        self.binary = directory / "fixture-elf"
        shutil.copyfile("/usr/bin/true", self.binary)
        self.binary.chmod(0o555)
        self.artifact = common.tool(self.binary)
        self.source = directory / "bound-source"
        self.source.write_bytes(b"unit source")
        self.inputs = (
            (directory, "bound-source", hashlib.sha256(b"unit source").hexdigest()),
        )
        self.receipt = {"checks": []}
        self.product_admission = SimpleNamespace(recheck=Mock())
        self.raw, self.code, self.mutate = raw, code, mutate
        self.calls = []

    def bindings(self):
        self.product_admission.recheck()
        common.verify_inputs(self.inputs)
        common.require(
            common.tool(self.binary) == self.artifact, "fixture artifact changed"
        )

    def stage(self, name, command, timeout):
        self.calls.append(command)
        (self.directory / (name + ".stdout")).write_bytes(
            json.dumps(result(command[-1])).encode() if self.raw is None else self.raw
        )
        (self.directory / (name + ".stderr")).write_bytes(b"")
        if self.mutate:
            self.mutate(self)
        return self.code


class CommonRustCaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_exact_original_vectors_and_two_retained_active_ids(self):
        rows = common.reference_cases(ROOT)
        self.assertEqual(
            [row["case_id"] for row in rows],
            [
                "common.header-valid-length.case",
                "common.header-duplicate-length.case",
                "rust.common.header-overflow-length.case",
            ],
        )
        self.assertEqual(
            [row["active_inventory_case"] for row in rows], [True, True, False]
        )
        self.assertEqual([row["expected_status"] for row in rows], [1, -1, -1])

    def test_all_three_actual_result_shapes_remain_common_only(self):
        for scenario, *_rest in common.CASES:
            with self.subTest(scenario=scenario):
                case = common.select_case(scenario, ROOT)
                parsed = common.parse_output(
                    json.dumps(result(scenario)).encode(), case
                )
                self.assertEqual(parsed, result(scenario))

    def test_missing_empty_extra_duplicate_and_nonfinite_json_are_refused(self):
        valid = json.dumps(result()).encode()
        for raw in (
            b"",
            b" ",
            b"[]",
            b"null",
            b"{}",
            b"\xff",
            valid + valid,
            valid[:-1] + b',"case_id":"forged"}',
            valid.replace(b": 42", b": NaN"),
        ):
            with (
                self.subTest(raw=raw[:64]),
                self.assertRaises((NativeLaneError, ValueError)),
            ):
                common.parse_output(raw, common.select_case("valid-length", ROOT))

    def test_boolean_numeric_extra_field_forged_ids_and_zero_native_counts_are_refused(
        self,
    ):
        mutations = [
            (name, True)
            for name in (
                "compatibility_status",
                "compatibility_length",
                "usize_bits",
                "native_waf_transactions",
            )
        ]
        mutations += [
            ("case_id", "forged.case"),
            ("status", "failed"),
            ("compatibility_status", 0),
            ("compatibility_length", 0),
            ("usize_bits", 32),
            ("native_waf_transactions", 1),
            ("native_waf_events", 1),
            ("function", "foreign"),
            ("extra", 0),
        ]
        for key, value in mutations:
            document = dict(result(), **{key: value})
            with self.subTest(key=key), self.assertRaises(NativeLaneError):
                common.parse_output(
                    json.dumps(document).encode(),
                    common.select_case("valid-length", ROOT),
                )

    def test_runner_executes_exact_scenario_then_binds_result(self):
        lane = UnitCaseLane(self.root)
        value = common.run_case(lane, "valid-length")
        self.assertEqual(lane.calls, [[str(lane.binary), "valid-length"]])
        self.assertEqual(value["case_id"], "common.header-valid-length.case")
        self.assertEqual(value["observed"], result())
        self.assertEqual(len(lane.receipt["checks"]), 1)
        self.assertGreaterEqual(lane.product_admission.recheck.call_count, 2)

    def test_unknown_scenario_never_launches(self):
        for scenario in ("other", "../valid-length", "", True, None):
            lane = Mock()
            with (
                self.subTest(scenario=scenario),
                self.assertRaises((NativeLaneError, ValueError)),
            ):
                common.run_case(lane, scenario)
            lane.stage.assert_not_called()

    def test_nonzero_and_empty_results_never_become_checks(self):
        for raw, code in ((json.dumps(result()).encode(), 7), (b"", 0), (b"{}", 0)):
            with tempfile.TemporaryDirectory(dir=self.root) as name:
                lane = UnitCaseLane(Path(name), raw=raw, code=code)
                with self.assertRaises(NativeLaneError):
                    common.run_case(lane, "valid-length")
                self.assertEqual(lane.receipt["checks"], [])

    def test_changed_source_artifact_or_diagnostic_is_rejected_after_process(self):
        def source(lane):
            lane.source.write_bytes(b"changed source")

        def artifact(lane):
            lane.binary.chmod(0o600)
            lane.binary.write_bytes(b"changed artifact")
            lane.binary.chmod(0o555)

        def diagnostic(lane):
            (lane.directory / "case-valid-length.stderr").write_bytes(b"error")

        for mutate in (source, artifact, diagnostic):
            with tempfile.TemporaryDirectory(dir=self.root) as name:
                lane = UnitCaseLane(Path(name), mutate=mutate)
                with self.assertRaises(NativeLaneError):
                    common.run_case(lane, "valid-length")
                self.assertEqual(lane.receipt["checks"], [])

    def test_projection_changes_only_authenticated_core_path(self):
        parent = Path(os.environ["CONNECTOR_ROOT"])
        proof = common.project_fixture(ROOT, parent, self.root / "fixture")
        for relative in ("Cargo.lock", "src/main.rs"):
            self.assertEqual(
                (self.root / "fixture" / relative).read_bytes(),
                (
                    ROOT / "connector_native_tests/fixtures/common_headers" / relative
                ).read_bytes(),
            )
        manifest = (self.root / "fixture/Cargo.toml").read_text()
        self.assertIn(str(parent / "modsecurity-core"), manifest)
        self.assertEqual(proof["graph"]["packages"], 16)
        self.assertEqual(proof["graph"]["registry_packages"], 14)

    def test_tool_wrappers_links_and_writable_files_are_refused(self):
        script = self.root / "wrapper"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o700)
        binary = self.root / "tool"
        shutil.copyfile("/usr/bin/true", binary)
        binary.chmod(0o777)
        link = self.root / "link"
        link.symlink_to(script)
        for selected in (script, binary, link, Path("relative")):
            with (
                self.subTest(path=selected),
                self.assertRaises((NativeLaneError, OSError)),
            ):
                common.tool(selected)

    def test_compiler_environment_drops_injected_flags_wrappers_and_preloads(self):
        with patch.dict(
            os.environ,
            {
                "RUSTC_WRAPPER": "/untrusted",
                "LD_PRELOAD": "/untrusted",
                "RUSTFLAGS": "--cfg injected",
                "CARGO_BUILD_TARGET": "foreign",
            },
        ):
            environment = common.compiler_environment(
                self.root / "cargo",
                self.root / "rustc",
                self.root,
                self.root / "target",
                self.root / "tmp",
            )
        self.assertEqual(environment["RUSTFLAGS"], "-Dwarnings")
        self.assertEqual(environment["RUSTC"], str(self.root / "rustc"))
        for name in (
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "CARGO_BUILD_TARGET",
            "CARGO_ENCODED_RUSTFLAGS",
        ):
            self.assertNotIn(name, environment)

    def test_actual_ancestor_cargo_configuration_is_refused_before_tools_execute(self):
        parent = self.root / "project"
        parent.mkdir(mode=0o700)
        cache = self.root / "cache"
        cache.mkdir(mode=0o700)
        directory = self.root / "not-a-toolchain"
        args = SimpleNamespace(
            cargo=directory / "cargo",
            rustc=directory / "rustc",
            cargo_home=cache,
            rust_version="1.100.1",
            rust_host="x86_64-unknown-linux-gnu",
        )
        rogue = self.root / ".cargo"
        rogue.mkdir(mode=0o700)
        (rogue / "config.toml").write_text('[build]\nrustc-wrapper="/untrusted"\n')
        with (
            patch.object(
                common, "tool", side_effect=AssertionError("tool touched")
            ) as selected,
            self.assertRaisesRegex(NativeLaneError, "Cargo configuration"),
        ):
            common._tool_inputs(args, parent)
        selected.assert_not_called()

    def test_late_ancestor_configuration_is_rechecked_by_actual_lane_bindings(self):
        parent = self.root / "project"
        parent.mkdir(mode=0o700)
        cache = self.root / "cache"
        cache.mkdir(mode=0o700)
        lane = object.__new__(common.Lane)
        lane.context = SimpleNamespace(connector=parent)
        lane.product_admission = SimpleNamespace(recheck=Mock())
        lane.binding, lane.inputs, lane.tools, lane.binary = {}, (), {}, None
        lane.configuration_roots = (cache, parent)
        with patch.object(common.native_common, "_binding", return_value={}):
            lane.bindings()
            rogue = self.root / ".cargo"
            rogue.mkdir(mode=0o700)
            (rogue / "config").write_text('[build]\nrustc-wrapper="/untrusted"\n')
            with self.assertRaisesRegex(NativeLaneError, "Cargo configuration"):
                lane.bindings()

    def stage_lane(self):
        lane = object.__new__(common.Lane)
        lane.context = SimpleNamespace(connector=self.root)
        lane.directory = self.root
        lane.receipt = {"stages": []}
        lane.environment = {"PATH": "/usr/bin:/bin"}
        lane.deadline = time.monotonic() + 5
        lane.bindings = Mock()
        return lane

    def test_actual_stage_cwd_is_neutral_and_group_disappearance_is_observed(self):
        lane = self.stage_lane()
        lane.stage(
            "cwd", [sys.executable, "-c", "import os; print(os.getcwd())"], timeout=2
        )
        self.assertEqual((self.root / "cwd.stdout").read_text(), "/\n")
        self.assertEqual(lane.receipt["stages"][0]["cwd"], "/")
        self.assertIs(lane.receipt["stages"][0]["process_group_gone"], True)

    def test_exit_zero_with_remaining_owned_child_is_reaped_and_refused(self):
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        self.assertEqual(libc.prctl(37, ctypes.byref(previous), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)
        try:
            for detached in (False, True):
                lane = self.stage_lane()
                name = "leftover-" + str(int(detached))
                program = (
                    "import subprocess,sys; p=subprocess.Popen("
                    '[sys.executable,"-c","import time; time.sleep(60)"],'
                    "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,"
                    f"start_new_session={detached}); print(p.pid,flush=True)"
                )
                try:
                    with (
                        self.subTest(detached=detached),
                        self.assertRaises(NativeLaneError),
                    ):
                        lane.stage(name, [sys.executable, "-c", program], timeout=2)
                    self.assertTrue(lane.receipt["stages"][-1]["process_group_gone"])
                finally:
                    path = self.root / (name + ".stdout")
                    if path.exists() and path.read_text().strip():
                        pid = int(path.read_text())
                        owned = (
                            Path(f"/proc/self/task/{os.getpid()}/children")
                            .read_text()
                            .split()
                        )
                        if str(pid) in owned:
                            descriptor = os.pidfd_open(pid)
                            try:
                                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                                os.waitpid(pid, 0)
                            finally:
                                os.close(descriptor)
        finally:
            self.assertEqual(libc.prctl(36, previous.value, 0, 0, 0), 0)

    def test_fixture_lock_rejects_another_local_parent_package(self):
        parent = Path(os.environ["CONNECTOR_ROOT"])
        document = tomllib.loads((parent / "Cargo.lock").read_text())
        other = next(
            row
            for row in document["package"]
            if "source" not in row and row["name"] != "modsecurity-core"
        )
        selected = ROOT / "connector_native_tests/fixtures/common_headers/Cargo.lock"
        changed = self.root / "Cargo.lock"
        changed.write_text(
            selected.read_text()
            + "\n[[package]]\nname = "
            + json.dumps(other["name"])
            + "\nversion = "
            + json.dumps(other["version"])
            + "\n"
        )
        with self.assertRaisesRegex(NativeLaneError, "path dependency"):
            common.fixture_graph(changed, parent / "Cargo.lock")

    def test_mismatched_captured_context_is_refused_before_tools_or_output(self):
        context = SimpleNamespace(
            profile=common.PROFILE, connector=self.root, output=self.root
        )
        admission = SimpleNamespace(
            recheck=Mock(),
            contract=SimpleNamespace(context=object()),
            receipt_binding=lambda: {"product_contract_id": "rust-product-v1"},
        )
        with (
            patch.object(
                common, "_tool_inputs", side_effect=AssertionError("tool reached")
            ) as tools,
            self.assertRaisesRegex(NativeLaneError, "context"),
        ):
            common.Lane(SimpleNamespace(), context=context, product_admission=admission)
        tools.assert_not_called()

    def test_existing_foreign_child_is_never_signalled_by_stage(self):
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"]
        )
        try:
            lane = self.stage_lane()
            with self.assertRaisesRegex(
                NativeLaneError, "pre-existing foreign children"
            ):
                lane.stage("foreign", [sys.executable, "-c", "pass"], timeout=1)
            self.assertIsNone(process.poll())
        finally:
            process.terminate()
            process.wait(timeout=5)

    def test_ignored_sigchld_is_refused_before_spawn(self):
        previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            with self.assertRaisesRegex(NativeLaneError, "SIGCHLD"):
                self.stage_lane().stage(
                    "ignored", [sys.executable, "-c", "pass"], timeout=1
                )
        finally:
            signal.signal(signal.SIGCHLD, previous)

    def test_restore_failure_preserves_signal_handler_and_mask(self):
        stage = common.common_stage
        previous = stage.subreaper()
        handler = signal.getsignal(signal.SIGTERM)
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        original = stage._prctl
        changed = []

        def fail_restore(option, value):
            if option == 36:
                changed.append(value)
                if len(changed) == 2:
                    raise stage.StageSupervisionError("unit restore error")
            return original(option, value)

        try:
            with (
                patch.object(stage, "_prctl", side_effect=fail_restore),
                self.assertRaisesRegex(NativeLaneError, "unit restore error"),
            ):
                self.stage_lane().stage(
                    "restore", [sys.executable, "-c", "pass"], timeout=2
                )
            self.assertEqual(signal.getsignal(signal.SIGTERM), handler)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), mask)
        finally:
            original(36, previous)
            signal.signal(signal.SIGTERM, handler)
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def test_real_termination_restores_caller_state_and_reaps_process(self):
        stage = common.common_stage
        before = stage.subreaper()
        handler = signal.getsignal(signal.SIGTERM)
        lane = self.stage_lane()
        program = "import os,signal,time; os.kill(os.getppid(),signal.SIGTERM); time.sleep(60)"
        with self.assertRaises(SystemExit) as stopped:
            lane.stage("terminate", [sys.executable, "-c", program], timeout=2)
        self.assertEqual(stopped.exception.code, 128 + signal.SIGTERM)
        self.assertTrue(lane.receipt["stages"][-1]["process_group_gone"])
        self.assertEqual(stage.subreaper(), before)
        self.assertEqual(signal.getsignal(signal.SIGTERM), handler)

    def test_live_extra_os_thread_is_refused_before_spawn(self):
        ready, finish = threading.Event(), threading.Event()

        def wait():
            ready.set()
            finish.wait(5)

        worker = threading.Thread(target=wait)
        worker.start()
        ready.wait(2)
        try:
            with self.assertRaisesRegex(NativeLaneError, "single OS thread"):
                self.stage_lane().stage(
                    "threaded", [sys.executable, "-c", "pass"], timeout=1
                )
        finally:
            finish.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())

    def test_measured_compiler_header_release_and_host_all_must_match(self):
        raw = (
            b"rustc 1.100.1 (unit)\nrelease: 1.100.1\nhost: x86_64-unknown-linux-gnu\n"
        )
        self.assertEqual(
            common._version(raw, "rustc", "1.100.1", "x86_64-unknown-linux-gnu")[
                "release"
            ],
            "1.100.1",
        )
        for changed in (
            raw.replace(b"rustc ", b"cargo "),
            raw.replace(b"release: 1.100.1", b"release: 1.90.0"),
            raw.replace(b"host: x86_64", b"host: foreign"),
            raw + b"host: x86_64-unknown-linux-gnu\n",
        ):
            with self.subTest(raw=changed), self.assertRaises(NativeLaneError):
                common._version(changed, "rustc", "1.100.1", "x86_64-unknown-linux-gnu")

    def test_native_stage_timeout_reaps_owned_process_group(self):
        lane = object.__new__(common.Lane)
        lane.context = SimpleNamespace(connector=self.root)
        lane.directory = self.root
        lane.receipt = {"stages": []}
        lane.environment = {"PATH": "/usr/bin:/bin"}
        lane.deadline = time.monotonic() + 2
        lane.bindings = Mock()
        program = "import os,time; print(os.getpid(),flush=True); time.sleep(60)"
        with self.assertRaises(subprocess.TimeoutExpired):
            lane.stage("timeout", [sys.executable, "-c", program], timeout=0.2)
        pid = int((self.root / "timeout.stdout").read_text())
        self.assertFalse(common.native_common.active._process_group_exists(pid))


class CommonRustCLITests(unittest.TestCase):
    """Consumer unit fakes never supply runtime or canonical acceptance evidence."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.context = SimpleNamespace(
            connector=self.root, tests=ROOT, output=self.root, profile=common.PROFILE
        )
        self.binding = {
            "product_contract_id": "rust-product-v1",
            "combination_mode": "development",
            "standard_combination": False,
        }
        self.admission = SimpleNamespace(
            recheck=Mock(), receipt_binding=lambda: dict(self.binding)
        )
        self.inventory = SimpleNamespace(
            product_admission=self.admission,
            executions=[
                {
                    "id": "common.header-valid-length",
                    "selector": {"kind": "rust-common", "scenario": "valid-length"},
                    "cases": [{"id": "common.header-valid-length.case"}],
                }
            ],
        )
        self.arguments = [
            "--scenario",
            "valid-length",
            "--cargo",
            "/physical/cargo",
            "--rustc",
            "/physical/rustc",
            "--cargo-home",
            "/physical/cache",
            "--rust-version",
            "1.100.1",
            "--rust-host",
            "x86_64-unknown-linux-gnu",
        ]
        self.out, self.err = io.StringIO(), io.StringIO()

    def invoke(self, factory, *, inventory=None, failure=None, extra=()):
        with (
            patch.object(
                common.ConnectorContext, "from_environment", return_value=self.context
            ),
            patch.object(
                common.native_common.active,
                "load_product_inventory",
                side_effect=failure,
                return_value=inventory or self.inventory,
            ) as loader,
            redirect_stdout(self.out),
            redirect_stderr(self.err),
        ):
            code = common.main(self.arguments + list(extra), lane_factory=factory)
        return code, loader

    def factory(self, args, *, context, product_admission):
        self.assertIs(context, self.context)
        self.assertIs(product_admission, self.admission)
        directory = self.root / "lane"
        directory.mkdir(mode=0o700)
        lane = UnitCaseLane(directory)
        lane.product_admission = product_admission
        lane.receipt["product_admission"] = dict(self.binding)
        lane.receipt["cleanup"] = {}
        lane.prepare = Mock()
        lane.cleanup = Mock()
        self.lane = lane
        return lane

    def test_notice_is_one_closed_json_binding_private_receipt_and_admission(self):
        code, loader = self.invoke(
            self.factory, extra=["--development-framework-revision", "a" * 40]
        )
        self.assertEqual(code, 0, self.err.getvalue())
        notice = json.loads(self.out.getvalue())
        self.assertEqual(
            set(notice),
            {
                "schema_version",
                "product_contract_id",
                "case_id",
                "status",
                "native_waf_transactions",
                "receipt_path",
                "receipt_sha256",
            },
        )
        self.assertEqual(notice["status"], "passed")
        self.assertEqual(notice["case_id"], "common.header-valid-length.case")
        path = Path(notice["receipt_path"])
        self.assertTrue(path.is_relative_to(self.root))
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertEqual(
            hashlib.sha256(path.read_bytes()).hexdigest(), notice["receipt_sha256"]
        )
        receipt = json.loads(path.read_bytes())
        self.assertEqual(receipt["product_admission"], self.binding)
        self.lane.prepare.assert_called_once()
        self.lane.cleanup.assert_called_once()
        loader.assert_called_once_with(
            self.context,
            expected_product_contract_id="rust-product-v1",
            development_framework_revision="a" * 40,
        )

    def test_failed_admission_never_constructs_lane_or_emits_notice(self):
        factory = Mock()
        code, _loader = self.invoke(
            factory, failure=NativeLaneError("uncommitted registry")
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(self.out.getvalue(), "")
        factory.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_forged_admitted_case_never_constructs_lane(self):
        self.inventory.executions[0]["cases"][0]["id"] = "foreign.case"
        factory = Mock()
        code, _loader = self.invoke(factory)
        self.assertNotEqual(code, 0)
        factory.assert_not_called()

    def test_timeout_keeps_failure_receipt_and_cleanup_without_success_notice(self):
        def factory(*args, **kwargs):
            lane = self.factory(*args, **kwargs)
            lane.prepare.side_effect = subprocess.TimeoutExpired("unit stage", 1)
            return lane

        code, _loader = self.invoke(factory)
        self.assertEqual(code, 124)
        self.assertEqual(self.out.getvalue(), "")
        receipt = json.loads((self.lane.directory / "summary.json").read_bytes())
        self.assertEqual(receipt["status"], "FAIL")
        self.lane.cleanup.assert_called_once()

    def test_no_case_checks_cannot_be_a_successful_notice(self):
        with patch.object(common, "run_case", return_value=None):
            code, _loader = self.invoke(self.factory)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.out.getvalue(), "")

    def test_cleanup_failure_cannot_leave_success_notice(self):
        def factory(*args, **kwargs):
            lane = self.factory(*args, **kwargs)
            lane.cleanup.side_effect = NativeLaneError("unit cleanup failure")
            return lane

        code, _loader = self.invoke(factory)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.out.getvalue(), "")
        self.assertEqual(
            json.loads((self.lane.directory / "summary.json").read_bytes())["status"],
            "FAIL",
        )

    def test_cli_rejects_manifest_command_unknown_scenario_and_short_revision(self):
        variants = [
            self.arguments + ["--manifest-path", "/untrusted"],
            self.arguments + ["--command", "echo"],
            ["--scenario", "unknown", *self.arguments[2:]],
            self.arguments + ["--development-framework-revision", "abc"],
        ]
        for arguments in variants:
            with (
                self.subTest(arguments=arguments),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as stopped,
            ):
                common.main(arguments)
            self.assertEqual(stopped.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
