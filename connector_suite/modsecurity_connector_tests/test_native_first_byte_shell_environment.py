"""First-byte shell orchestration doubles; no native connector executes."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = connector_root()
SCRIPT = source_path('ci/runtime/lifecycle/run-native-first-byte.sh', root=ROOT)


class FirstByteShellEnvironmentTests(unittest.TestCase):
    def test_lifecycle_captures_first_byte_output_and_preserves_prior_stage_failure(self):
        lifecycle = source_path('ci/runtime/lifecycle/run-no-crs-baseline.sh', root=ROOT).read_text()
        start = lifecycle.index("                native_first_byte_rc=0")
        end = lifecycle.index("\n            fi", start)
        block = lifecycle[start:end]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-native-first-byte.sh"
            script.parent.mkdir(parents=True)
            script.write_text('echo first-byte-out\necho first-byte-error >&2\nexit 23\n')
            environment = dict(os.environ)
            for name in re.findall(r"\$([A-Z][A-Z_0-9]*)", block):
                environment[name] = str(root)
            environment.update(TEST_ROOT=str(root), LOG_DIR=str(root), connector="apache")
            for prior, expected in ((0, 23), (2, 2)):
                with self.subTest(prior=prior):
                    runner = f"set -eu\nstage_rc={prior}\n" + block + '\nprintf "%s" "$stage_rc" > "$LOG_DIR/observed-exit"\n'
                    completed = subprocess.run(["sh", "-c", runner], env=environment,
                                               capture_output=True, text=True, check=False)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, "")
                    self.assertEqual(completed.stderr, "")
                    self.assertEqual((root / "observed-exit").read_text(), str(expected))
                    self.assertEqual((root / "native-first-byte.stdout.log").read_text(), "first-byte-out\n")
                    self.assertEqual((root / "native-first-byte.stderr.log").read_text(), "first-byte-error\n")
                    self.assertIn("first-byte-out", (root / "stdout.log").read_text())
                    self.assertIn("first-byte-error", (root / "stderr.log").read_text())

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.parent = self.root / "parent with spaces"
        self.framework = self.root / "framework with spaces"
        upstream = self.framework / "tests/runners/synchronized_upstream.py"
        upstream.parent.mkdir(parents=True)
        upstream.write_text("# Recording fixture only; never invoked.\n")
        wrapper = self.framework / "connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text('#!/bin/sh\n"$PYTHON" - "$@" <<\'PY\'\n'
                           "import json, os, sys\nfrom pathlib import Path\n"
                           "Path(os.environ['UNIT_WRAPPER']).write_text(json.dumps(sys.argv[1:]))\n"
                           'PY\nexec "$@"\n')
        wrapper.chmod(0o700)
        validator = self.framework / "connector_suite/modsecurity_connector_ci/runtime/common/validate-nginx-harness-paths.py"
        validator.parent.mkdir(parents=True)
        validator.write_text("import json, os, sys\nfrom pathlib import Path\n"
                             "Path(os.environ['UNIT_VALIDATOR']).write_text(json.dumps(sys.argv))\n"
                             "sys.exit(int(os.environ.get('UNIT_VALIDATOR_EXIT', '0')))\n")
        self.env = dict(os.environ, CONNECTOR_ROOT=str(self.parent),
                        FRAMEWORK_ROOT=str(self.framework), TEST_ROOT=str(self.framework), PYTHON=os.sys.executable,
                        VERIFIED_RUN_ROOT=str(self.root), BUILD_ROOT=str(self.root / "build"),
                        RESULTS_DIR=str(self.root / "results"), HOST_RUNTIME_ROOT=str(self.root / "host"),
                        NO_CRS_RULES_FILE=str(self.root / "rules with spaces.conf"),
                        FULL_LIFECYCLE_EVIDENCE_OUTPUT=str(self.root / "barrier.json"),
                        SYNCHRONIZED_UPSTREAM_CONTROL_ROOT=str(self.root / "control"),
                        NGINX_DOCROOT_PROJECTION_PARENT=str(self.root / "projections"),
                        NGINX_DOCROOT_PROJECTION_ROOT=str(self.root / "projections/batch-seed"),
                        APACHE_CASE_OUTPUT_ROOT=str(self.root / "stale unrelated build"),
                        NO_CRS_RUN_ID="first-byte-shell-run", CONNECTOR_REVISION="a" * 40,
                        UNIT_CAPTURE=str(self.root / "capture.json"),
                        UNIT_WRAPPER=str(self.root / "wrapper.json"),
                        UNIT_VALIDATOR=str(self.root / "validator.json"), CDPATH=str(self.framework))

    def harness(self, connector):
        harness = self.framework / f"connector_suite/adapters/{connector}/harness/run_{connector}_smoke.sh"
        harness.parent.mkdir(parents=True)
        harness.write_text('#!/bin/sh\n"$PYTHON" - "$@" <<\'PY\'\n'
                           "import json, os, sys\nfrom pathlib import Path\n"
                           "Path(os.environ['UNIT_CAPTURE']).write_text(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ)}))\n"
                           "if os.environ.get('UNIT_VALIDATE_OUTPUT_AUTHORITY') == '1':\n"
                           "    authority = Path(os.environ['APACHE_CASE_OUTPUT_ROOT']).resolve()\n"
                           "    for key, name in [('RUNTIME_ROOT', 'conf/materialized.conf'), ('LOG_DIR', 'request-window.json'), ('RESULTS_DIR', 'case.jsonl')]:\n"
                           "        output = Path(os.environ[key]) / name\n"
                           "        output.resolve().relative_to(authority)\n"
                           "        output.parent.mkdir(parents=True, exist_ok=True)\n"
                           "        output.write_text('recording fixture only\\n')\n"
                           'PY\nexit "${UNIT_HARNESS_EXIT:-23}"\n')
        harness.chmod(0o700)
        return harness

    def run_script(self, connector):
        return subprocess.run(["rtk", "proxy", "sh", str(SCRIPT), connector],
                              env=self.env, capture_output=True, text=True, timeout=10)

    def test_recording_apache_boundary_preserves_environment_paths_and_exit(self):
        harness = self.harness("apache")
        result = self.run_script("apache")
        self.assertEqual(result.returncode, 23, result.stderr)
        actual = json.loads((self.root / "capture.json").read_text())
        self.assertEqual(actual["argv"], [])
        env = actual["env"]
        for key in ("CONNECTOR_ROOT", "FRAMEWORK_ROOT", "BUILD_ROOT", "NO_CRS_RULES_FILE",
                    "FULL_LIFECYCLE_EVIDENCE_OUTPUT", "RESULTS_DIR"):
            self.assertEqual(env[key], self.env[key])
        self.assertEqual(env["MODSECURITY_RULE_PREAMBLE_FILE"], self.env["NO_CRS_RULES_FILE"])
        self.assertEqual(env["TEST_CASE"], str(self.framework / "tests/cases/no-crs-baseline/full-lifecycle/phase4_first_byte_before_response_end.yaml"))
        self.assertEqual(env["RUNTIME_COMPONENT_TARGET"], "apache")
        self.assertEqual(env["PORT"], "19280")
        self.assertEqual(env["RUNTIME_ROOT"], str(self.root / "host/first-byte-apache"))
        self.assertEqual(env["LOG_DIR"], str(self.root / "host/apache-first-byte-logs"))
        self.assertEqual(env["APACHE_CASE_OUTPUT_ROOT"], str(self.root))
        self.assertEqual(env["SYNCHRONIZED_UPSTREAM_CONTROL_ROOT"], str(self.root / "control"))
        wrapper_args = json.loads((self.root / "wrapper.json").read_text())
        self.assertEqual(wrapper_args[0], "env")
        self.assertEqual(wrapper_args[-1], str(harness))
        self.assertIn("MODSECURITY_RULE_PREAMBLE_FILE=" + self.env["NO_CRS_RULES_FILE"], wrapper_args)
        self.assertIn("APACHE_CASE_OUTPUT_ROOT=" + str(self.root), wrapper_args)
        self.assertFalse((self.root / "results/apache-first-byte-results.jsonl").exists())

    def test_apache_materialization_and_results_share_raw_run_authority(self):
        self.harness("apache")
        raw = self.root / "runs/apache/recording-run"
        self.env.update(BUILD_ROOT=str(self.root / "build/apache/recording-run"),
                        HOST_RUNTIME_ROOT=str(raw / "host-runtime"),
                        RESULTS_DIR=str(raw / "results"),
                        APACHE_CASE_OUTPUT_ROOT=str(self.root / "stale-build-authority"),
                        UNIT_VALIDATE_OUTPUT_AUTHORITY="1")
        result = self.run_script("apache")
        self.assertEqual(result.returncode, 23, result.stderr)
        captured = json.loads((self.root / "capture.json").read_text())["env"]
        self.assertEqual(captured["APACHE_CASE_OUTPUT_ROOT"], str(raw))
        for path in (raw / "host-runtime/first-byte-apache/conf/materialized.conf",
                     raw / "host-runtime/apache-first-byte-logs/request-window.json",
                     raw / "results/case.jsonl"):
            self.assertTrue(path.is_file(), path)
        self.assertFalse(Path(self.env["BUILD_ROOT"]).exists())
        self.assertFalse(Path(self.env["APACHE_CASE_OUTPUT_ROOT"]).exists())

    def test_successful_apache_passes_its_observed_request_to_the_source_writer(self):
        harness = self.harness("apache")
        harness.write_text(
            '#!/bin/sh\nset -eu\nmkdir -p "$LOG_DIR"\n'
            'printf "{}\\n" > "$LOG_DIR/phase4.log"\n'
            'printf "{}\\n" > "$FULL_LIFECYCLE_EVIDENCE_OUTPUT"\n'
        )
        writer = self.framework / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/write-first-byte-source-results.py"
        writer.parent.mkdir(parents=True)
        writer.write_text(
            "import json, os, sys\nfrom pathlib import Path\n"
            "Path(os.environ['UNIT_CAPTURE']).write_text(json.dumps(sys.argv[1:]))\n"
        )
        result = self.run_script("apache")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = json.loads((self.root / "capture.json").read_text())
        expected = {
            "--connector": "apache",
            "--phase4-log": str(self.root / "host/apache-first-byte-logs/phase4.log"),
            "--request-window": str(self.root / "host/apache-first-byte-logs/request-window.json"),
            "--client-status-file": str(self.root / "host/apache-first-byte-logs/first-byte-status.txt"),
            "--run-id": self.env["NO_CRS_RUN_ID"],
            "--source-revision": self.env["CONNECTOR_REVISION"],
        }
        for name, value in expected.items():
            self.assertEqual(arguments[arguments.index(name) + 1], value)

    def test_recording_nginx_boundary_retains_safe_mode_and_fresh_projection(self):
        self.harness("nginx")
        self.env["APACHE_CASE_OUTPUT_ROOT"] = str(self.root / "unused-apache-authority")
        result = self.run_script("nginx")
        self.assertEqual(result.returncode, 23, result.stderr)
        actual = json.loads((self.root / "capture.json").read_text())["env"]
        self.assertEqual(actual["RUNTIME_COMPONENT_TARGET"], "nginx")
        self.assertEqual(actual["NGINX_SYNCHRONIZED_PHASE4_MODE"], "safe")
        self.assertEqual(actual["NGINX_PHASE4_LOG_SCOPE"], "server_with_location_override")
        self.assertEqual(actual["NGINX_DOCROOT_PROJECTION"], "1")
        self.assertEqual(actual["APACHE_CASE_OUTPUT_ROOT"], self.env["HOST_RUNTIME_ROOT"])
        projection = Path(actual["NGINX_DOCROOT_PROJECTION_ROOT"])
        self.assertEqual(projection.parent, Path(self.env["NGINX_DOCROOT_PROJECTION_PARENT"]))
        self.assertRegex(projection.name, r"^nginx-first-byte-[0-9a-f]{32}$")
        self.assertNotEqual(str(projection), self.env["NGINX_DOCROOT_PROJECTION_ROOT"])
        self.assertFalse(projection.exists())
        args = json.loads((self.root / "validator.json").read_text())
        self.assertEqual(args[0], str(self.framework / "connector_suite/modsecurity_connector_ci/runtime/common/validate-nginx-harness-paths.py"))
        self.assertIn(self.env["NGINX_DOCROOT_PROJECTION_ROOT"], args)
        self.assertFalse((self.root / "results/nginx-first-byte-results.jsonl").exists())

    def test_missing_harness_and_upstream_remain_blocked(self):
        self.assertEqual(self.run_script("apache").returncode, 77)
        self.harness("apache")
        (self.framework / "tests/runners/synchronized_upstream.py").unlink()
        self.assertEqual(self.run_script("apache").returncode, 77)
        self.assertFalse((self.root / "capture.json").exists())

    def test_unknown_connector_remains_rejected(self):
        self.assertEqual(self.run_script("future").returncode, 2)
        self.assertFalse((self.root / "capture.json").exists())

    def test_projection_validator_failure_prevents_harness_invocation(self):
        self.harness("nginx")
        self.env["UNIT_VALIDATOR_EXIT"] = "19"
        result = self.run_script("nginx")
        self.assertEqual(result.returncode, 19, result.stderr)
        self.assertFalse((self.root / "capture.json").exists())
        self.assertFalse((self.root / "wrapper.json").exists())

    def test_successful_double_without_log_or_barrier_is_not_evidence(self):
        self.harness("apache")
        self.env["UNIT_HARNESS_EXIT"] = "0"
        result = self.run_script("apache")
        self.assertEqual(result.returncode, 1)
        self.assertIn("without a Phase-4 event", result.stderr)
        log = self.root / "host/apache-first-byte-logs/phase4.log"
        log.parent.mkdir(parents=True)
        log.write_text("unit bytes only, not native evidence\n")
        result = self.run_script("apache")
        self.assertEqual(result.returncode, 1)
        self.assertIn("without barrier evidence", result.stderr)
        self.assertFalse((self.root / "results/apache-first-byte-results.jsonl").exists())

    @unittest.skipUnless(shutil.which("shellcheck"), "ShellCheck is not installed")
    def test_lifecycle_scripts_have_no_warning_level_diagnostics(self):
        paths = [SCRIPT, source_path('ci/runtime/lifecycle/run-no-crs-baseline.sh', root=ROOT),
                 source_path('ci/runtime/lifecycle/run-connector-stage.sh', root=ROOT)]
        result = subprocess.run(["rtk", "proxy", "shellcheck", "-S", "warning", *map(str, paths)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
