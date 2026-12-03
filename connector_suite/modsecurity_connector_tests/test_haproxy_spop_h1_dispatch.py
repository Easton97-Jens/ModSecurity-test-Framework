"""Named SPOP H1 dispatch remains opt-in, source-bound and canonically incomplete."""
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

        # Compiled artifact admission and source cleanliness are synthetic; all runtime proof bytes are validated.
        with mock.patch.dict(os.environ, environment), mock.patch.object(RUNNER, "load_source", side_effect=load), \
                mock.patch.object(contract, "load_source", return_value=PROOF), \
                mock.patch.object(PROOF.PREPARED, "validate_observer_pair", return_value=selected), \
                mock.patch.object(PROOF.evidence, "source_identities", return_value=ids), \
                mock.patch.object(BASELINE, "git_worktree_clean", return_value=True):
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
                self.assertEqual(result["status"], "NOT_EXECUTED", diagnostics.getvalue())
                canonical = json.loads((context.canonical / "result.json").read_text())
                self.assertEqual(canonical["selection_profile"], contract.SELECTION_PROFILE)
                self.assertEqual(canonical["host_profile"], contract.HOST_PROFILE)
                self.assertEqual(canonical["cases_passed"], 0)
                self.assertEqual(canonical["spop_h1_observer_receipt"]["canonical_import"], "NOT_EXECUTED")
                self.assertEqual(BASELINE.validation_capabilities_path(context.parent, "haproxy", context.canonical, None),
                                 context.canonical / BASELINE.CAPABILITIES_INVENTORY_FILE_PATH)
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(context.canonical,
                    {**canonical, "status": "PASS"}, {}, []))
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
                self.assertTrue(BASELINE.spop_h1_observer_retention_errors(context.canonical, missing, {}, []))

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
