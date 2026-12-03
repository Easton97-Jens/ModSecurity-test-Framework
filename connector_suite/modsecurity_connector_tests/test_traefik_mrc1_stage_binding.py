from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import test_root

ROOT = test_root()
LIFECYCLE = ROOT / "connector_suite/modsecurity_connector_ci/runtime/lifecycle"
spec = importlib.util.spec_from_file_location("mrc1_transport_writer", LIFECYCLE / "write-transport-lifecycle-artifacts.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)


class Mrc1StageBindingTests(unittest.TestCase):
    def stage_guard(self, connector, profile, target):
        # Execute the real admission prefix, stopping before provisioning/host dispatch.
        prefix = (LIFECYCLE / "run-connector-stage.sh").read_text().split(
            '[ -f "$FRAMEWORK_ROOT/ci/lib/common.sh" ] || {', 1
        )[0]
        env = dict(os.environ, TEST_ROOT=str(ROOT), NO_CRS_ARTIFACT_PROFILE="full_lifecycle",
                   FULL_LIFECYCLE_HOST_PROFILE=profile, FULL_LIFECYCLE_EXECUTED_TARGET=target)
        return subprocess.run(["sh", "-c", prefix + '\nprintf "admitted\\n"\n',
                               str(LIFECYCLE / "run-connector-stage.sh"), connector, "no_crs_baseline"],
                              env=env, text=True, capture_output=True, check=False)

    def test_exact_native_and_mrc1_stage_pairs_are_admitted(self):
        for profile, target in (("native-middleware", "full-lifecycle-traefik-native"),
                                ("classic-mrc1-response-observer", "full-lifecycle-traefik-mrc1")):
            with self.subTest(profile=profile):
                result = self.stage_guard("traefik", profile, target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("admitted", result.stdout)

    def test_mixed_unknown_and_other_connector_pairs_are_rejected(self):
        for connector, profile, target in (
            ("traefik", "classic-mrc1-response-observer", "full-lifecycle-traefik-native"),
            ("traefik", "native-middleware", "full-lifecycle-traefik-mrc1"),
            ("traefik", "unknown", "full-lifecycle-traefik-mrc1"),
            ("envoy", "classic-mrc1-response-observer", "full-lifecycle-traefik-mrc1"),
        ):
            with self.subTest(connector=connector, profile=profile, target=target):
                result = self.stage_guard(connector, profile, target)
                self.assertEqual(result.returncode, 1)
                self.assertIn("profile/target mismatch", result.stderr)
                self.assertNotIn("admitted", result.stdout)

    def test_empty_failed_stage_artifacts_keep_mrc1_identity(self):
        observations, lifecycle, barriers, counts = writer.build_artifacts(
            "traefik", "failed-run", [], "classic-mrc1-response-observer")
        for document in (observations, lifecycle):
            self.assertEqual(document["integration_mode"], "forwardAuth")
        self.assertEqual(observations["observations"], [])
        self.assertEqual(lifecycle["records"], [])
        self.assertEqual(barriers, [])
        self.assertEqual(counts["events"], 0)
        self.assertEqual(writer.build_artifacts("traefik", "native", [])[0]["integration_mode"],
                         "native-traefik-middleware")

    def test_cli_writes_both_mrc1_sidecars_and_effective_config_with_same_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            events = root / "events.jsonl"
            events.write_text("")
            result = writer.main(["--connector", "traefik", "--host-profile", "classic-mrc1-response-observer",
                                  "--run-id", "failed-run", "--runtime-root", str(root),
                                  "--events", str(events), "--output-dir", str(root / "transport"),
                                  "--effective-config-dir", str(root / "config")])
            self.assertEqual(result, 0)
            for path in (root / "transport/transport-observations.json",
                         root / "transport/connection-lifecycle.json", root / "config/manifest.json"):
                self.assertEqual(json.loads(path.read_text())["integration_mode"], "forwardAuth")

    def test_mrc1_barrier_records_keep_selected_host_identity(self):
        event = {"transport_case_id": "phase4_first_byte_before_response_end", "transaction_id": "tx",
                 "negotiated_protocol": "http1", "phase": 4, "rule_id": 1100301,
                 "event": "phase4_intervention", "message_id": "MSCONN_EVENT_PHASE4",
                 "requested_action": "deny", "actual_action": "log_only", "transport_result": "log_only",
                 "response_committed": True, "client_first_byte_received": True,
                 "first_byte_before_response_end": True, "upstream_paused": True,
                 "upstream_eos_sent_at_first_byte": False}
        observations, lifecycle, barriers, _counts = writer.build_artifacts(
            "traefik", "mrc1-run", [event], "classic-mrc1-response-observer")
        self.assertEqual(len(barriers), 1)
        self.assertEqual(barriers[0]["integration_mode"], "forwardAuth")
        self.assertEqual(barriers[0]["run_id"], "mrc1-run")
        for document in (observations, lifecycle):
            self.assertEqual(document["integration_mode"], "forwardAuth")

    def test_other_native_host_profile_identities_are_preserved(self):
        for connector, profile in (("apache", "native-httpd-module"), ("nginx", "native-nginx-http-module"),
                                   ("haproxy", "native-htx-filter"), ("envoy", "ext_proc"),
                                   ("lighttpd", "patched-native"), ("traefik", "native-middleware")):
            with self.subTest(connector=connector):
                document = writer.build_artifacts(connector, "native-run", [], profile)[0]
                self.assertEqual(document["integration_mode"], writer.CONNECTOR_INTEGRATION_MODES[connector])

    def test_writer_refuses_unknown_and_cross_connector_profile(self):
        for connector, profile in (("traefik", "unknown"), ("envoy", "classic-mrc1-response-observer")):
            with self.subTest(connector=connector, profile=profile):
                with self.assertRaises(ValueError):
                    writer.build_artifacts(connector, "run", [], profile)
                with self.assertRaises(ValueError):
                    writer.main(["--connector", connector, "--host-profile", profile,
                                 "--run-id", "run", "--runtime-root", "/uncreated", "--events", "/absent",
                                 "--output-dir", "/uncreated/output"])

    def test_canonical_runner_passes_profile_to_transport_and_config_writers(self):
        source = (LIFECYCLE / "run-no-crs-baseline.sh").read_text()
        self.assertEqual(source.count('--host-profile "$FULL_LIFECYCLE_HOST_PROFILE"'), 2)
