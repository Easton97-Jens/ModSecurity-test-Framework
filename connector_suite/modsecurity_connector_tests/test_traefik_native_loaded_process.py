from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from modsecurity_test_framework.connector_context import connector_root, load_source, source_path

ROOT = connector_root()
runner = load_source(source_path("connectors/traefik/scripts/runtime_native_smoke.py", root=ROOT))


@contextlib.contextmanager
def actual_loaded_child(*, soname_alias=False):
    with tempfile.TemporaryDirectory(prefix="loaded-native-") as temporary:
        root = Path(temporary)
        library = root / "libmodsecurity-observer-fixture.so"
        # A real ELF library gives genuine file mappings without requiring a
        # connector host or fabricating a successful /proc observation.
        original = Path("/usr/lib/x86_64-linux-gnu/libm.so.6")
        shutil.copyfile(original.resolve(strict=True), library)
        if soname_alias:
            linker = root / "libmodsecurity.so"
            shutil.copyfile(library, linker)
            library = root / "libmodsecurity.so.3"
            shutil.copyfile(linker, library)
            (root / "libmodsecurity-observer-fixture.so").unlink()
        child = subprocess.Popen([sys.executable, "-c",
            "import ctypes,sys,time; loaded=ctypes.CDLL(sys.argv[1]); print('ready',flush=True); time.sleep(60)",
            str(library)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            if child.stdout.readline() != b"ready\n":
                raise RuntimeError("actual mapped-library child failed to become ready")
            start = runner.native_process_start(child)
            executable = runner.native_loaded_file_binding(Path(sys.executable))
            expected_library = (runner.native_loaded_library_binding(root) if soname_alias
                                else runner.native_loaded_file_binding(library))
            yield root, child, start, executable, expected_library
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=5)
            child.stdout.close()
            child.stderr.close()


class NativeLoadedProcessTest(unittest.TestCase):
    def test_actual_child_executable_and_mapped_library_are_observed(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            actual = runner.observe_native_loaded_child(child, start, executable, library)
            self.assertEqual(actual["pid"], child.pid)
            self.assertEqual(actual["executable"]["sha256"], executable["sha256"])
            self.assertTrue(any("x" in row["permissions"] for row in actual["library_mappings"]))
            self.assertTrue(all(row["inode"] == library["inode"] for row in actual["library_mappings"]))
            self.assertIs(actual["resident_memory_digest_attested"], False)

    def test_distinct_inode_loader_alias_binds_selected_linker_bytes(self):
        with tempfile.TemporaryDirectory(prefix="loaded-alias-") as temporary:
            root = Path(temporary)
            linker = root / "libmodsecurity.so"
            loader = root / "libmodsecurity.so.3"
            linker.write_bytes(b"selected pinned library bytes")
            shutil.copyfile(linker, loader)
            self.assertNotEqual(linker.stat().st_ino, loader.stat().st_ino)
            binding = runner.native_loaded_library_binding(root)
            self.assertEqual(binding["resolved_path"], str(loader))
            self.assertEqual(binding["inode"], loader.stat().st_ino)
            self.assertEqual(binding["linker_input"]["inode"], linker.stat().st_ino)
            self.assertEqual(binding["sha256"], binding["linker_input"]["sha256"])
            self.assertEqual(runner.current_native_library_binding(binding), binding)
            shutil.copyfile(Path("/usr/lib/x86_64-linux-gnu/libm.so.6").resolve(), loader)
            with self.assertRaisesRegex(RuntimeError, "differs from selected linker input"):
                runner.native_loaded_library_binding(root)

    def test_actual_child_loads_distinct_inode_soname_alias(self):
        with actual_loaded_child(soname_alias=True) as (_root, child, start, executable, library):
            self.assertNotEqual(library["inode"], library["linker_input"]["inode"])
            actual = runner.observe_native_loaded_child(child, start, executable, library)
            self.assertTrue(actual["library_mappings"])
            self.assertTrue(all(row["resolved_path"] == library["resolved_path"]
                                and row["inode"] == library["inode"]
                                and row["device"] == library["mapping_device"]
                                for row in actual["library_mappings"]))

    def test_selected_library_alias_cannot_escape_directory_even_with_matching_bytes(self):
        with tempfile.TemporaryDirectory(prefix="loaded-alias-") as temporary:
            root = Path(temporary)
            selected = root / "selected"
            selected.mkdir()
            foreign = root / "foreign.so"
            foreign.write_bytes(b"identical bytes")
            for name in ("libmodsecurity.so", "libmodsecurity.so.3"):
                (selected / name).write_bytes(foreign.read_bytes())
            for name in ("libmodsecurity.so", "libmodsecurity.so.3"):
                path = selected / name
                path.unlink()
                path.symlink_to(foreign)
                with self.subTest(alias=name), self.assertRaisesRegex(RuntimeError, "escapes selected directory"):
                    runner.native_loaded_library_binding(selected)
                path.unlink()
                path.write_bytes(foreign.read_bytes())

    def test_selected_library_alias_change_during_binding_fails(self):
        with tempfile.TemporaryDirectory(prefix="loaded-alias-") as temporary:
            root = Path(temporary)
            for name in ("libmodsecurity.so", "libmodsecurity.so.3"):
                (root / name).write_bytes(b"selected bytes")
            original = runner.native_loaded_file_binding
            calls = 0
            def replaced(path):
                nonlocal calls
                calls += 1
                value = original(path)
                return {**value, "inode": value["inode"] + 1} if calls == 3 else value
            with mock.patch.object(runner, "native_loaded_file_binding", side_effect=replaced):
                with self.assertRaisesRegex(RuntimeError, "aliases changed during binding"):
                    runner.native_loaded_library_binding(root)

    def test_real_loader_alias_mapping_keeps_exact_inode_and_rejects_foreign_map(self):
        with actual_loaded_child() as (root, child, start, executable, library):
            linker = root / "libmodsecurity.so"
            loader = root / "libmodsecurity.so.3"
            shutil.copyfile(library["path"], linker)
            shutil.copyfile(library["path"], loader)
            binding = runner.native_loaded_library_binding(root)
            original = runner.read_native_loaded_maps(child.pid)
            for mutation in (
                lambda rows: rows,
                lambda rows: [line.replace(library["resolved_path"], str(loader)) for line in rows],
            ):
                mutated = mutation(original)
                with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                    runner.native_library_mappings(mutated, binding)
            good = (f"1000-2000 r-xp 00000000 {os.major(binding['mapping_device']):02x}:"
                    f"{os.minor(binding['mapping_device']):02x} {binding['inode']} {loader}")
            self.assertEqual(runner.native_library_mappings([good], binding)[0]["inode"], loader.stat().st_ino)
            for bad in (good + " (deleted)", good.replace(str(loader), library["resolved_path"])):
                with self.subTest(extra=bad), self.assertRaises(RuntimeError):
                    runner.native_library_mappings([good, bad], binding)
            linker.write_bytes(b"changed selected bytes")
            with self.assertRaisesRegex(RuntimeError, "differs from selected linker input"):
                runner.current_native_library_binding(binding)

    def test_actual_child_dead_or_foreign_process_identity_fails(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            changed = {**start, "process_identity": {**start["process_identity"], "inode": 0}}
            with self.assertRaises(RuntimeError):
                runner.observe_native_loaded_child(child, changed, executable, library)
            child.terminate()
            child.wait(timeout=5)
            with self.assertRaises(RuntimeError):
                runner.observe_native_loaded_child(child, start, executable, library)

    def test_foreign_executable_or_modified_library_fails(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            with self.assertRaises(RuntimeError):
                runner.observe_native_loaded_child(child, start, library, library)
            changed = {**library, "sha256": "0" * 64}
            with self.assertRaises(RuntimeError):
                runner.observe_native_loaded_child(child, start, executable, changed)

    def test_missing_foreign_deleted_and_ambiguous_mappings_fail(self):
        expected = {"device": os.makedev(8, 1), "inode": 42,
                    "resolved_path": "/private/libmodsecurity.so"}
        good = "1000-2000 r-xp 00000000 08:01 42 /private/libmodsecurity.so"
        candidates = [[], [good.replace("42", "43")], [good + " (deleted)"],
                      [good.replace("/private/", "/foreign/")], [good, good],
                      [good.replace("r-xp", "r--p")]]
        for rows in candidates:
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                runner.native_library_mappings(rows, expected)
        self.assertEqual(len(runner.native_library_mappings([good], expected)), 1)

    def test_mapping_receipt_retains_kernel_and_file_devices_separately(self):
        expected = {"device": os.makedev(46, 0), "mapping_device": os.makedev(44, 0),
                    "inode": 42, "resolved_path": "/private/libmodsecurity.so"}
        row = "1000-2000 r-xp 00000000 2c:00 42 /private/libmodsecurity.so"
        mapping = runner.native_library_mappings([row], expected)[0]
        self.assertEqual(mapping["device"], expected["mapping_device"])
        self.assertEqual(mapping["file_device"], expected["device"])
        self.assertNotEqual(mapping["device"], mapping["file_device"])

    def test_library_disappearance_and_unreadable_maps_fail(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            with mock.patch.object(runner, "read_native_loaded_maps", side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    runner.observe_native_loaded_child(child, start, executable, library)
            Path(library["path"]).unlink()
            with self.assertRaises(FileNotFoundError):
                runner.observe_native_loaded_child(child, start, executable, library)

    def test_process_identity_is_rechecked_after_actual_observation(self):
        with actual_loaded_child() as (_root, child, start, executable, library):
            original = runner.process_directory_identity(child.pid)
            with mock.patch.object(runner, "process_directory_identity", side_effect=(original, {"pid": 0})):
                with self.assertRaises(RuntimeError):
                    runner.observe_native_loaded_child(child, start, executable, library)

    def test_raw_pair_receipt_binds_run_revisions_and_both_checkpoints(self):
        with actual_loaded_child() as (root, child, start, executable, library):
            processes = runner.NativeProcesses(engine=child, traefik=child,
                starts={"engine": start, "traefik": start})
            expected = {"engine": executable, "traefik": executable, "library": library}
            inputs = SimpleNamespace(run_id="loaded-fixture")
            artifacts = SimpleNamespace(result_path=root / "result.json")
            with mock.patch.dict(os.environ, {"CONNECTOR_REVISION": "a" * 40, "FRAMEWORK_REVISION": "b" * 40}):
                for checkpoint in ("ready", "before_shutdown"):
                    runner.record_native_loaded_processes(inputs, artifacts, processes, expected, checkpoint)
            receipt = json.loads((root / runner.LOADED_PROCESS_NAME).read_text())
            self.assertEqual(receipt["run_id"], "loaded-fixture")
            self.assertEqual(receipt["source_revision"], "a" * 40)
            self.assertEqual(receipt["framework_revision"], "b" * 40)
            self.assertEqual([row["status"] for row in receipt["checkpoints"]], ["PASS", "PASS"])
            self.assertFalse(receipt["canonical_evidence"])
            self.assertFalse(receipt["config_loaded_attested"])

    def test_failure_retains_payload_free_diagnostic_before_reraising(self):
        with actual_loaded_child() as (root, child, start, executable, library):
            processes = runner.NativeProcesses(engine=child, traefik=child,
                starts={"engine": start, "traefik": start})
            expected = {"engine": executable, "traefik": executable,
                        "library": {**library, "sha256": "0" * 64}}
            with self.assertRaises(RuntimeError):
                runner.record_native_loaded_processes(SimpleNamespace(run_id="failed-fixture"),
                    SimpleNamespace(result_path=root / "result.json"), processes, expected, "ready")
            receipt = json.loads((root / runner.LOADED_PROCESS_NAME).read_text())
            self.assertEqual(receipt["checkpoints"][0]["status"], "FAIL")
            self.assertEqual(receipt["checkpoints"][0]["error_class"], "RuntimeError")
            self.assertEqual(receipt["checkpoints"][0]["error_reason"], "expected-library-changed")
            self.assertFalse(receipt["canonical_evidence"])


    def test_error_reason_requires_exact_fixed_runtime_validation_message(self):
        known = "Native observed command line differs from the selected invocation"
        self.assertEqual(runner.native_loaded_error_reason(RuntimeError(known)), "observed-argv-mismatch")
        for error in (RuntimeError(known + ": /private/secret"),
                      RuntimeError("/private/secret"), RuntimeError("secret" * 1024),
                      RuntimeError(known, "/private/secret"), ValueError(known),
                      OSError(known), RuntimeError(known.encode())):
            with self.subTest(error_class=type(error).__name__):
                self.assertIsNone(runner.native_loaded_error_reason(error))

    def test_unknown_failure_retains_class_without_exception_payload(self):
        with tempfile.TemporaryDirectory(prefix="loaded-failure-") as temporary:
            root = Path(temporary)
            processes = runner.NativeProcesses(starts={"engine": {}, "traefik": {}})
            expected = {"engine": {}, "traefik": {}, "library": {}}
            for error in (RuntimeError("Native loaded executable path differs: /private/secret"),
                          FileNotFoundError(2, "private secret", "/private/auth-file")):
                with mock.patch.object(runner, "observe_native_loaded_child", side_effect=error):
                    with self.assertRaisesRegex(RuntimeError, "Native loaded process observation failed"):
                        runner.record_native_loaded_processes(SimpleNamespace(run_id="failed-fixture"),
                            SimpleNamespace(result_path=root / "result.json"), processes, expected, "ready")
                receipt = json.loads((root / runner.LOADED_PROCESS_NAME).read_text())
                row = receipt["checkpoints"][-1]
                self.assertEqual(row, {"checkpoint": "ready", "observed_ns": row["observed_ns"],
                    "status": "FAIL", "roles": {}, "error_class": type(error).__name__})
                self.assertNotIn("secret", json.dumps(receipt))
                self.assertNotIn("auth-file", json.dumps(receipt))


if __name__ == "__main__":
    unittest.main()
