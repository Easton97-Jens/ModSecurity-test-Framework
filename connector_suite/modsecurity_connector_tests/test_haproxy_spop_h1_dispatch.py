"""Named SPOP H1 dispatch binds canonical cases to retained native originals."""
from __future__ import annotations

from contextlib import contextmanager, redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework import haproxy_spop_h1_admission as contract
from modsecurity_test_framework.connector_context import connector_root, load_source, test_root
from modsecurity_connector_tests import test_haproxy_spop_h1_admission as fixtures

ROOT = test_root()
DIRECTORY = ROOT / "connector_suite/modsecurity_connector_ci/runtime/lifecycle"
RUNNER = load_source(DIRECTORY / "run-haproxy-spop-h1-observer.py")
BASELINE = load_source(ROOT / "ci/checks/catalog/no_crs_baseline.py")
RESOLVER = load_source(DIRECTORY / "resolve-full-lifecycle-profile.py")
COLLECTOR = load_source(DIRECTORY / "collect-no-crs-source.py")
PROOF = fixtures.PROOF
NATIVE_VERSIONS = RUNNER.native_versions


class NamedH1DispatchTests(unittest.TestCase):
    def environment(self, root):
        return {**os.environ, "ON_DEMAND_TESTS": "1", "NO_CRS_ARTIFACT_PROFILE": "generic",
                "NO_CRS_SELECTION_PROFILE": contract.SELECTION_PROFILE, "NO_CRS_RUN_ID": "unit-h1-observer",
                "FIVE_CONNECTOR_PROFILE": "", "FULL_LIFECYCLE_HOST_PROFILE": "", "FULL_LIFECYCLE_EXECUTED_TARGET": "",
                "NO_CRS_PROTOCOL_CLIENT": "0", "NO_CRS_DOWNSTREAM_PROTOCOL": "http1", "VERIFIED_RUN_ROOT": str(root),
                "RUNTIME_RUN_ROOT": str(root / "runs"), "RUNTIME_LOG_ROOT": str(root / "run-logs"),
                "EVIDENCE_ROOT": str(root / "evidence"), "HAPROXY_SPOP_H1_SOCKET_ROOT": str(root / "s"),
                "HAPROXY_SPOP_H1_HTX_MANIFEST": str(root / "builds/htx.json"),
                "HAPROXY_SPOP_H1_SPOA_MANIFEST": str(root / "builds/spoa.json")}

    @contextmanager
    def prepared(self, root):
        environment = self.environment(root)
        ids = {"parent_sha": BASELINE.git_value(connector_root(), "rev-parse", "HEAD"),
               "framework_sha": BASELINE.git_value(ROOT, "rev-parse", "HEAD"),
               "mrts_sha": BASELINE.git_value(ROOT, "rev-parse", "HEAD:tools/MRTS"),
               "parent_framework_gitlink": BASELINE.git_value(connector_root(), "rev-parse", "HEAD:modules/ModSecurity-test-Framework")}
        builds = root / "builds"
        builds.mkdir(mode=0o700)
        manifests = {}
        for name, leaf in (("haproxy", "htx.json"), ("spoa", "spoa.json")):
            path = builds / leaf
            path.write_bytes(fixtures.encoded({"synthetic_build_admission": name}))
            manifests[name] = {"path": str(path), "sha256": PROOF.PREPARED.digest(path)}
        selected = {"source_identities": ids, "producer_identity": "test_only_observer", "build_manifests": manifests,
                    "binaries": {"haproxy": "/native/haproxy", "spoa": "/native/spoa"}}
        modules = {str(contract.OBSERVER_RELATIVE): PROOF, "ci/checks/catalog/no_crs_baseline.py": BASELINE,
                   str((DIRECTORY / "resolve-full-lifecycle-profile.py").relative_to(ROOT)): RESOLVER,
                   str((DIRECTORY / "collect-no-crs-source.py").relative_to(ROOT)): COLLECTOR}

        def load(path):
            return modules[str(path.relative_to(ROOT))]

        def versions(current):
            return {"host_version": "3.2.0-unit", "libmodsecurity_version": "3.0.14-unit",
                    "run_id": current.run_id, "source_identities": ids,
                    "build_manifest_sha256": manifests["haproxy"]["sha256"],
                    "synthetic_native_version_provenance": True}

        # Compiled artifact admission and source cleanliness are synthetic; all runtime proof bytes are validated.
        with mock.patch.dict(os.environ, environment), mock.patch.object(RUNNER, "load_source", side_effect=load), \
                mock.patch.object(contract, "load_source", return_value=PROOF), \
                mock.patch.object(PROOF.PREPARED, "validate_observer_pair", return_value=selected), \
                mock.patch.object(PROOF.evidence, "source_identities", return_value=ids), \
                mock.patch.object(BASELINE, "git_worktree_clean", return_value=True), \
                mock.patch.object(RUNNER, "native_versions", side_effect=versions):
            yield environment, selected

    def test_closed_named_selection_and_conservative_source_availability(self):
        source = json.loads((connector_root() / "connectors/haproxy/capabilities.json").read_text())
        effective = RESOLVER.effective_manifest(source, contract.HOST_PROFILE)
        self.assertNotEqual(effective["integration_mode"], "native-htx-filter")
        self.assertEqual(effective["integration_mode"], contract.INTEGRATION_MODE)
        self.assertEqual(BASELINE.SPOP_H1_INTEGRATION_MODE, contract.INTEGRATION_MODE)
        catalog = BASELINE.load_catalog()
        with self.assertRaises(BASELINE.ContractError):
            BASELINE.select_cases("haproxy", source, catalog, "no_crs_baseline", "generic", "http1", contract.SELECTION_PROFILE)
        self.assertTrue(all(value["state"] != "verified" for value in effective["capabilities"].values()))
        plan = BASELINE.select_cases("haproxy", effective, BASELINE.load_catalog(), "no_crs_baseline", "generic", "http1", contract.SELECTION_PROFILE)
        self.assertEqual({row["case_id"] for row in plan["cases"]}, BASELINE.SPOP_H1_CASE_IDS)
        self.assertEqual(len(plan["cases"]), 8)
        for connector, stage, artifacts, protocol in (("apache", "no_crs_baseline", "generic", "http1"),
                ("haproxy", "minimal_runtime_smoke", "generic", "http1"),
                ("haproxy", "no_crs_baseline", "full_lifecycle", "http1"),
                ("haproxy", "no_crs_baseline", "generic", "h2")):
            with self.subTest(protocol=protocol, connector=connector, stage=stage, artifacts=artifacts), self.assertRaises(BASELINE.ContractError):
                BASELINE.validate_named_selection(contract.SELECTION_PROFILE, connector, stage, artifacts, protocol)
        with self.assertRaises(BASELINE.ContractError):
            BASELINE.validate_selection_host_profile(contract.SELECTION_PROFILE, "native-htx-filter")
        with self.assertRaises(ValueError):
            RESOLVER.effective_manifest({**source, "connector": "nginx"}, contract.HOST_PROFILE)

    def test_invalid_selection_or_preparation_fails_before_host_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            environment = self.environment(root)
            mutations = [{"ON_DEMAND_TESTS": "0"}, {"NO_CRS_ARTIFACT_PROFILE": "full_lifecycle"},
                         {"NO_CRS_SELECTION_PROFILE": "full_catalog"}, {"NO_CRS_DOWNSTREAM_PROTOCOL": "h2"},
                         {"NO_CRS_PROTOCOL_CLIENT": "1"}, {"FULL_LIFECYCLE_HOST_PROFILE": "native-htx-filter"}]
            for change in mutations:
                with self.subTest(change=change), mock.patch.object(RUNNER, "load_source") as load:
                    with self.assertRaises(ValueError):
                        RUNNER.context_from_environment({**environment, **change})
                    load.assert_not_called()
            with self.prepared(root) as (environment, _):
                with mock.patch.object(PROOF.PREPARED, "validate_observer_pair", side_effect=ValueError("foreign prepared source")):
                    with self.assertRaisesRegex(ValueError, "foreign prepared source"):
                        RUNNER.context_from_environment(environment)
                self.assertFalse((root / "runs").exists())
                self.assertFalse((root / "evidence").exists())

    def test_named_run_executes_host_boundary_and_revalidates_original_retention(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.prepared(root) as (environment, selected):
                context = RUNNER.context_from_environment(environment)
                def host(current):
                    self.assertIs(current, context)
                    producer = current.raw / "observer"
                    producer.mkdir(mode=0o700)
                    helper = fixtures.H1ReceiptAdmissionTests()
                    _, _, receipt, originals = helper.make_originals(producer)
                    receipt["admission"] = selected
                    helper.seal(producer, receipt, originals)
                    return PROOF.validate_run(producer, parent=current.parent, framework=current.framework, run_id=current.run_id)
                output, diagnostics = io.StringIO(), io.StringIO()
                with mock.patch.object(RUNNER, "run_host", side_effect=host) as dispatch, \
                        redirect_stdout(output), redirect_stderr(diagnostics):
                    result = RUNNER.run_named(context)
                dispatch.assert_called_once_with(context)
                self.assertEqual(result["status"], "PASS", diagnostics.getvalue())
                canonical = json.loads((context.canonical / "result.json").read_text())
                self.assertEqual(canonical["selection_profile"], contract.SELECTION_PROFILE)
                self.assertEqual(canonical["host_profile"], contract.HOST_PROFILE)
                self.assertEqual(canonical["cases_passed"], 8)
                self.assertEqual(canonical["spop_h1_observer_receipt"]["canonical_import"], "PASS")
                scoped = json.loads((context.raw / "effective-capabilities.json").read_text())
                self.assertFalse(any("no canonical case projection or lifecycle PASS" in note
                                     for note in scoped["host_model_constraints"]))
                self.assertTrue(any("sealed exact receipt/source and all eight original validations" in note
                                    for note in scoped["host_model_constraints"]))
                for name in RUNNER.EARNED_CAPABILITIES:
                    capability = scoped["capabilities"][name]
                    self.assertEqual(capability["state"], "implemented_not_asserted")
                    self.assertIn(canonical["spop_h1_observer_receipt"]["receipt_sha256"], capability["reason"])
                    self.assertIn(context.run_id, capability["reason"])
                self.assertEqual(BASELINE.validation_capabilities_path(context.parent, "haproxy", context.canonical, None),
                                 context.canonical / BASELINE.CAPABILITIES_INVENTORY_FILE_PATH)
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(context.canonical,
                    {**canonical, "status": "NOT_EXECUTED"}, []))
                with self.assertRaisesRegex(ValueError, "fresh"):
                    RUNNER.run_named(context)

    def test_host_failure_is_retained_as_failure_without_request_only_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.prepared(Path(temporary)) as (environment, _):
                context = RUNNER.context_from_environment(environment)
                with mock.patch.object(RUNNER, "run_host", side_effect=ValueError("synthetic host failure")) as host, \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, "synthetic host failure"):
                        RUNNER.run_named(context)
                host.assert_called_once_with(context)
                result = json.loads((context.canonical / "result.json").read_text())
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["cases_passed"], 0)
                self.assertNotIn("spop_h1_observer_receipt", result)
                missing = {**result, "status": "NOT_EXECUTED"}
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(context.canonical, missing, []))

    def test_missing_original_terminal_cases_cannot_earn_capabilities(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.prepared(Path(temporary)) as (environment, selected):
                context = RUNNER.context_from_environment(environment)
                def old_host(current):
                    producer = current.raw / "observer"
                    producer.mkdir(mode=0o700)
                    helper = fixtures.H1ReceiptAdmissionTests()
                    _, _, receipt, originals = helper.make_originals(producer)
                    receipt["admission"] = selected
                    for case in ("phase4_strict", "phase4_reject"):
                        del originals[case]
                        del receipt["cases"][case]
                    helper.seal(producer, receipt, originals)
                with mock.patch.object(RUNNER, "run_host", side_effect=old_host), \
                        redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(ValueError, "incomplete H1 observer selection"):
                        RUNNER.run_named(context)
                capabilities = json.loads((context.raw / "effective-capabilities.json").read_text())
                for name in RUNNER.EARNED_CAPABILITIES:
                    self.assertEqual(capabilities["capabilities"][name]["state"], "not_implemented")
                result = json.loads((context.canonical / "result.json").read_text())
                self.assertEqual((result["status"], result["cases_passed"]), ("FAIL", 0))

    def test_native_versions_are_bound_to_admitted_artifact_hashes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.prepared(root) as (environment, selected):
                context = RUNNER.context_from_environment(environment)
                binary, library = root / "builds/haproxy", root / "builds/libmodsecurity.so"
                binary.write_bytes(b"synthetic-native-binary")
                library.write_bytes(b"synthetic-native-library")
                manifest = {"binary_sha256": PROOF.PREPARED.digest(binary), "modsecurity_library": str(library),
                            "modsecurity_library_sha256": PROOF.PREPARED.digest(library)}
                path = Path(selected["build_manifests"]["haproxy"]["path"])
                path.write_bytes(fixtures.encoded(manifest))
                selected["build_manifests"]["haproxy"]["sha256"] = PROOF.PREPARED.digest(path)
                selected["binaries"]["haproxy"] = str(binary)
                command = subprocess.CompletedProcess([str(binary), "-v"], 0, "HAProxy version 3.2.0-unit 2026-12-03\n")
                native = mock.Mock()
                instance = 0x1234
                native.msc_init.return_value = instance
                native.msc_who_am_i.return_value = b"ModSecurity v3.0.14-unit (unit fixture)"
                with mock.patch.object(RUNNER.subprocess, "run", return_value=command) as execute, \
                        mock.patch.object(RUNNER.ctypes, "CDLL", return_value=native) as loaded:
                    version = NATIVE_VERSIONS(context)
                    self.assertEqual((version["host_version"], version["libmodsecurity_version"]),
                                     ("3.2.0-unit", "3.0.14-unit"))
                    self.assertEqual(version["source_identities"], selected["source_identities"])
                    self.assertEqual(version["build_manifest_sha256"], selected["build_manifests"]["haproxy"]["sha256"])
                    self.assertEqual(execute.call_args.args[0], [str(binary), "-v"])
                    loaded.assert_called_once_with(str(library))
                    self.assertEqual(native.mock_calls, [mock.call.msc_init(),
                        mock.call.msc_who_am_i(instance), mock.call.msc_cleanup(instance)])
                    self.assertEqual(native.msc_init.argtypes, [])
                    self.assertIs(native.msc_init.restype, RUNNER.ctypes.c_void_p)
                    self.assertEqual(native.msc_who_am_i.argtypes, [RUNNER.ctypes.c_void_p])
                    self.assertIs(native.msc_who_am_i.restype, RUNNER.ctypes.c_char_p)
                    self.assertEqual(native.msc_cleanup.argtypes, [RUNNER.ctypes.c_void_p])
                    self.assertIsNone(native.msc_cleanup.restype)
                    native.reset_mock()
                    native.msc_who_am_i.return_value = b"foreign version output"
                    with self.assertRaisesRegex(ValueError, "concrete admitted ModSecurity version"):
                        NATIVE_VERSIONS(context)
                    self.assertEqual(native.mock_calls, [mock.call.msc_init(),
                        mock.call.msc_who_am_i(instance), mock.call.msc_cleanup(instance)])
                    native.reset_mock()
                    native.msc_who_am_i.side_effect = OSError("synthetic native identity failure")
                    with self.assertRaises(ValueError):
                        NATIVE_VERSIONS(context)
                    self.assertEqual(native.mock_calls, [mock.call.msc_init(),
                        mock.call.msc_who_am_i(instance), mock.call.msc_cleanup(instance)])
                    native.reset_mock()
                    native.msc_who_am_i.side_effect = None
                    native.msc_init.return_value = None
                    with self.assertRaises(ValueError):
                        NATIVE_VERSIONS(context)
                    native.msc_init.assert_called_once_with()
                    native.msc_who_am_i.assert_not_called()
                    native.msc_cleanup.assert_not_called()
                    loaded.reset_mock()
                    library.write_bytes(b"changed-native-library")
                    with self.assertRaisesRegex(ValueError, "ModSecurity library changed"):
                        NATIVE_VERSIONS(context)
                    loaded.assert_not_called()

    def test_both_shell_dispatches_have_no_connector_or_profile_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            spy = root / "python-spy"
            spy.write_text("#!/bin/sh\nprintf '%s\n' \"$*\" > \"$SPY_OUTPUT\"\n")
            spy.chmod(0o700)
            environment = {**self.environment(root), "PYTHON": str(spy), "SPY_OUTPUT": str(root / "command"),
                           "TEST_ROOT": str(ROOT), "CONNECTOR_ROOT": str(connector_root())}
            for script, mode in (("run-no-crs-baseline.sh", "run"), ("run-connector-stage.sh", "host")):
                command = ["sh", str(DIRECTORY / script), "haproxy", "no_crs_baseline"]
                completed = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=5)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual((root / "command").read_text().strip(), str(DIRECTORY / "run-haproxy-spop-h1-observer.py") + " " + mode)
                for connector, profile in (("nginx", contract.SELECTION_PROFILE), ("haproxy", "unknown-profile")):
                    (root / "command").unlink(missing_ok=True)
                    completed = subprocess.run(["sh", str(DIRECTORY / script), connector, "no_crs_baseline"],
                        env={**environment, "NO_CRS_SELECTION_PROFILE": profile}, capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertFalse((root / "command").exists())


if __name__ == "__main__":
    unittest.main()
