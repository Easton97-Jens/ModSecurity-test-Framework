"""Shell boundary checks only; no connector build or native host executes."""
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = connector_root()
BASELINE = source_path('ci/runtime/lifecycle/run-no-crs-baseline.sh', root=ROOT)


class BaselineShellEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.source = BASELINE.read_text(encoding="utf-8")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def command_block(self, marker, leaf):
        start = self.source.index(marker) + len(marker)
        end_marker = 'sh "$TEST_ROOT/connector_suite/modsecurity_connector_ci/runtime/lifecycle/' + leaf + '" "$connector"'
        end = self.source.index(end_marker, start) + len(end_marker)
        if leaf == "run-connector-stage.sh":
            end += len(' "$evidence_stage"')
        return self.source[start:end].strip()

    def check_child_boundary(self, block, leaf, expected_args, connector="nginx"):
        framework = self.root / "framework with spaces"
        lifecycle = framework / "connector_suite/modsecurity_connector_ci/runtime/lifecycle"
        lifecycle.mkdir(parents=True)
        keys = re.findall(r"^\s*([A-Z_]+)=", block, flags=re.MULTILINE)
        self.assertTrue(keys)
        child = lifecycle / leaf
        child.write_text(
            '"$PYTHON" - "$@" <<\'PY\'\n'
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "Path(os.environ['UNIT_CAPTURE']).write_text(json.dumps({'argv': sys.argv[1:], "
            "'env': {key: os.environ.get(key) for key in " + repr(keys) + "}}))\n"
            "PY\nexit 23\n", encoding="utf-8")
        env = dict(os.environ)
        for name in re.findall(r"\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)", block):
            env[name] = "outer " + name
        env.update(CONNECTOR_ROOT=str(self.root / "parent with spaces"),
                   TEST_ROOT=str(framework), FRAMEWORK_ROOT=str(framework), PYTHON=os.sys.executable,
                   UNIT_CAPTURE=str(self.root / "capture.json"), connector=connector,
                   evidence_stage="no_crs_baseline", SHARED_COMPONENT_CACHE="resolved cache",
                   VERIFIED_COMPONENT_CACHE="resolved cache",
                   STAGE_BUILD_ROOT="stage build", BUILD_ROOT="outer BUILD_ROOT",
                   NO_CRS_RULES_FILE="outer rules", CONNECTOR_RUN_ROOT=str(self.root / "runs" / connector / "recording-run"),
                   SYNCHRONIZED_UPSTREAM_CONTROL_ROOT="inherited control authority")
        result = subprocess.run(["rtk", "proxy", "sh", "-c", block +
            '\nrc=$?\nprintf "%s|%s|%s\\n" "$rc" "$BUILD_ROOT" "$NO_CRS_RULES_FILE"'],
            env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = json.loads((self.root / "capture.json").read_text())
        self.assertEqual(actual["argv"], expected_args)
        self.assertEqual(actual["env"]["CONNECTOR_ROOT"], env["CONNECTOR_ROOT"])
        self.assertEqual(actual["env"]["BUILD_ROOT"], "stage build")
        self.assertEqual(actual["env"]["NO_CRS_RULES_FILE"], "outer rules")
        self.assertTrue(all(value is not None for value in actual["env"].values()))
        if leaf == "run-connector-stage.sh":
            self.assertEqual(actual["env"]["RULES_FILE"], "outer rules")
            self.assertEqual(actual["env"]["MSCONNECTOR_RULES_FILE"], "outer rules")
            self.assertEqual(actual["env"]["VERIFIED_COMPONENT_CACHE"], "resolved cache")
            self.assertEqual(actual["env"]["CONNECTOR_COMPONENT_CACHE"], "resolved cache")
            expected_control = env["CONNECTOR_RUN_ROOT"] if connector == "apache" else env["SYNCHRONIZED_UPSTREAM_CONTROL_ROOT"]
            self.assertEqual(actual["env"]["SYNCHRONIZED_UPSTREAM_CONTROL_ROOT"], expected_control)
        else:
            self.assertEqual(actual["env"]["SKIP_RUNTIME_COMPONENT_PREPARE"], "1")
        self.assertEqual(result.stdout.strip(), "23|outer BUILD_ROOT|outer rules")

    def test_stage_outer_expansions_child_environment_exit_and_parent_scope(self):
        block = self.command_block("set +e\n", "run-connector-stage.sh")
        self.check_child_boundary(block, "run-connector-stage.sh", ["nginx", "no_crs_baseline"])

    def test_first_byte_outer_expansions_child_environment_exit_and_parent_scope(self):
        block = self.command_block("native_first_byte_rc=0\n", "run-native-first-byte.sh")
        self.check_child_boundary(block, "run-native-first-byte.sh", ["nginx"])

    def test_apache_batch_controls_are_bound_to_the_canonical_raw_run(self):
        block = self.command_block("set +e\n", "run-connector-stage.sh")
        self.check_child_boundary(block, "run-connector-stage.sh", ["apache", "no_crs_baseline"], "apache")

    def test_haproxy_first_byte_stage_output_is_admitted_and_copied(self):
        start = self.source.index('FIRST_BYTE_EVIDENCE=$CONNECTOR_RUN_ROOT/')
        selection = self.source[start:self.source.index('ENGINE_ARTIFACT_DIR=', start)]
        start = self.source.index('    if [ -n "$FIRST_BYTE_EVIDENCE_SOURCE" ]; then')
        copying = self.source[start:self.source.index('    elif [ ! -f "$FIRST_BYTE_EVIDENCE" ]; then', start)] + "\n    fi\n"
        raw = self.root / "raw run"
        runtime = raw / "host/runtime"
        runtime.mkdir(parents=True)
        payload = b'{"observation":"host-produced"}\n'
        (runtime / "first-byte-evidence.json").write_bytes(payload)
        env = dict(os.environ, connector="haproxy", NO_CRS_ARTIFACT_PROFILE="full_lifecycle",
                   CONNECTOR_RUN_ROOT=str(raw), RAW_DIR=str(raw),
                   STAGE_RUNTIME_ROOT=str(runtime))
        result = subprocess.run(["rtk", "proxy", "sh", "-eu", "-c", selection + copying],
                                env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((raw / "first-byte-evidence.json").read_bytes(), payload)
        (raw / "first-byte-evidence.json").unlink()
        (runtime / "first-byte-evidence.json").unlink()
        foreign = self.root / "foreign.json"
        foreign.write_bytes(payload)
        (runtime / "first-byte-evidence.json").symlink_to(foreign)
        result = subprocess.run(["rtk", "proxy", "sh", "-eu", "-c", selection + copying],
                                env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not be a symlink", result.stderr)
        self.assertFalse((raw / "first-byte-evidence.json").exists())

    def test_native_snapshot_handoff_keeps_fixed_literal_path_and_success_scope(self):
        marker = '    if [ "$connector:$FULL_LIFECYCLE_HOST_PROFILE:$stage_rc" = traefik:native-middleware:0 ]; then'
        start = self.source.index(marker)
        block = self.source[start:self.source.index("    fi\n", start) + len("    fi\n")]
        capture = self.root / "snapshot-args.json"
        injection_marker = self.root / "shell-executed"
        raw = str(self.root / f"raw with spaces; touch {injection_marker}")
        for connector, profile, stage, expected in (
                ("traefik", "native-middleware", "0", True),
                ("traefik", "native-middleware", "1", False),
                ("traefik", "forwardauth-response-observer", "0", False),
                ("envoy", "native-middleware", "0", False)):
            with self.subTest(connector=connector, profile=profile, stage=stage):
                environment = dict(os.environ, connector=connector, FULL_LIFECYCLE_HOST_PROFILE=profile,
                                   stage_rc=stage, RAW_DIR=raw, CAPTURE=str(capture), PYTHON=os.sys.executable)
                script = 'set -- original\n' + block + '\n"$PYTHON" - "$@" <<\'PY\'\n' + (
                    "import json, os, sys\n"
                    "from pathlib import Path\n"
                    "Path(os.environ['CAPTURE']).write_text(json.dumps(sys.argv[1:]))\nPY\n")
                result = subprocess.run(["rtk", "proxy", "sh", "-eu", "-c", script],
                                        env=environment, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                arguments = ["original"]
                if expected:
                    arguments += ["--source-artifact", "native_config_snapshot=" + raw +
                                  "/traefik-source/native-config-snapshot.json",
                                  "--source-artifact", "native_upstream_bundle=" + raw +
                                  "/traefik-source/upstream-terminal.json",
                                  "--source-artifact", "native_cleanup_bundle=" + raw +
                                  "/traefik-source/native-filesystem-cleanup.json"]
                self.assertEqual(json.loads(capture.read_text()), arguments)
                self.assertFalse(injection_marker.exists())

    def test_post_snapshot_live_cache_reassertion_without_unused_export(self):
        start = self.source.index("CONNECTOR_COMPONENT_CACHE=$SHARED_COMPONENT_CACHE", self.source.index("runtime_env=$RUNTIME_COMPONENT_ENV_SNAPSHOT"))
        end = self.source.index("RUNTIME_COMPONENT_ENV_SNAPSHOT=$runtime_env", start)
        reset = self.source[start:end]
        self.assertNotIn("VERIFIED_COMPONENT_CACHE", reset)
        env = dict(os.environ, SHARED_COMPONENT_CACHE="actual resolved cache",
                   CONNECTOR_COMPONENT_CACHE="stale snapshot cache")
        env.pop("VERIFIED_COMPONENT_CACHE", None)
        result = subprocess.run(["rtk", "proxy", "sh", "-eu", "-c", reset +
            '\n"' + os.sys.executable + '" -c \'import os; print(os.environ["CONNECTOR_COMPONENT_CACHE"]); print(os.environ.get("VERIFIED_COMPONENT_CACHE", "missing"))\''],
            env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["actual resolved cache", "missing"])

    @unittest.skipUnless(shutil.which("shellcheck"), "ShellCheck is not installed")
    def test_baseline_has_no_shellcheck_warnings(self):
        result = subprocess.run(["rtk", "proxy", "shellcheck", "-S", "warning", str(BASELINE)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
