"""Contracts for the fixed Traefik build-root to raw-run staging bridge."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

import importlib.util
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = connector_root()
CI_LIB = source_path('ci/lib', root=ROOT)


STAGER = load_source(source_path('ci/runtime/lifecycle/stage-traefik-runtime-artifacts.py', root=ROOT))


class StageTraefikRuntimeArtifactsTest(unittest.TestCase):
    def test_moves_only_fixed_regular_outputs_into_raw_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="stage-traefik-runtime-") as temporary:
            parent = Path(temporary)
            build_root = parent / "build"
            runtime_root = build_root / "traefik-runtime"
            events = runtime_root / "logs" / "events.jsonl"
            events.parent.mkdir(parents=True)
            result = runtime_root / "result.json"
            result.write_text('{"connector":"traefik"}\n', encoding="utf-8")
            events.write_text('{"event":"blocked"}\n', encoding="utf-8")
            raw_root = parent / "raw"

            staged = STAGER.stage_traefik_runtime_artifacts(build_root, raw_root)

            expected_result = raw_root / "traefik-source" / "result.json"
            expected_events = raw_root / "traefik-source" / "events.jsonl"
            self.assertEqual(staged, (expected_result, expected_events))
            self.assertFalse(result.exists())
            self.assertFalse(events.exists())
            self.assertEqual(expected_result.read_text(encoding="utf-8"), '{"connector":"traefik"}\n')
            self.assertEqual(expected_events.read_text(encoding="utf-8"), '{"event":"blocked"}\n')
            self.assertEqual(stat.S_IMODE(expected_result.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(expected_events.stat().st_mode), 0o600)

    def test_observations_relocate_only_fixed_references(self):
        import json
        with tempfile.TemporaryDirectory(prefix="stage-traefik-observations-") as temporary:
            parent = Path(temporary)
            build = parent / "build"
            runtime = build / "traefik-runtime"
            (runtime / "logs").mkdir(parents=True)
            (runtime / "logs/events.jsonl").write_text("{}\n")
            observations = runtime / "probe-observations.jsonl"
            observations.write_text(json.dumps({"decision_log_path": str(runtime / "logs/events.jsonl")}) + "\n")
            (runtime / "result.json").write_text(json.dumps({"probe_observations_path": str(observations)}))
            raw = parent / "raw"
            STAGER.stage_traefik_runtime_artifacts(build, raw)
            summary = json.loads((raw / "traefik-source/result.json").read_text())
            self.assertEqual(summary["probe_observations_path"], str(raw / "traefik-source/probe-observations.jsonl"))
            row = json.loads((raw / "traefik-source/probe-observations.jsonl").read_text())
            self.assertEqual(row["decision_log_path"], str(raw / "traefik-source/events.jsonl"))

    def test_sentinel_artifacts_relocate_with_hashes_and_real_event_join(self):
        import json
        from modsecurity_connector_tests.test_traefik_canonical_collection import TraefikSentinelProofTest
        from modsecurity_test_framework.traefik_sentinel_proof import verify, FILES
        for foreign in (False, True):
            with self.subTest(foreign=foreign), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                runtime = root / "build/traefik-runtime"
                logs = runtime / "logs"
                logs.mkdir(parents=True)
                row, events = TraefikSentinelProofTest().fixture(logs)
                row["decision_log_path"] = str(logs / "events.jsonl")
                (logs / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
                if foreign:
                    row["native_sentinel_proof"]["files"]["audit"] = str(root / "foreign")
                observations = runtime / "probe-observations.jsonl"
                observations.write_text(json.dumps(row) + "\n")
                (runtime / "result.json").write_text(json.dumps({"probe_observations_path": str(observations)}))
                raw = root / "raw"
                if foreign:
                    with self.assertRaisesRegex(ValueError, "foreign artifact"):
                        STAGER.stage_traefik_runtime_artifacts(root / "build", raw)
                    continue
                STAGER.stage_traefik_runtime_artifacts(root / "build", raw)
                relocated = json.loads((raw / "traefik-source/probe-observations.jsonl").read_text())
                for name, leaf in FILES.items():
                    self.assertEqual(relocated["native_sentinel_proof"]["files"][name], str(raw / "traefik-source" / leaf))
                self.assertEqual(verify(relocated, raw, events)["rule_id"], "1100399")

    def test_mrc1_sentinel_relocation_preserves_classic_adapter_identity(self):
        import json
        from modsecurity_connector_tests.test_traefik_canonical_collection import MRC1SentinelProofTest
        from modsecurity_test_framework.traefik_sentinel_proof import verify
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime = root / "build/traefik-runtime"
            logs = runtime / "logs"
            logs.mkdir(parents=True)
            row, events = MRC1SentinelProofTest().fixture(logs)
            row["decision_log_path"] = str(logs / "events.jsonl")
            (logs / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
            observations = runtime / "probe-observations.jsonl"
            observations.write_text(json.dumps(row) + "\n")
            (runtime / "result.json").write_text(json.dumps({"probe_observations_path": str(observations)}))
            raw = root / "raw"
            STAGER.stage_traefik_runtime_artifacts(root / "build", raw)
            relocated = json.loads((raw / "traefik-source/probe-observations.jsonl").read_text())
            self.assertEqual(verify(relocated, raw, events)["integration_mode"], "forwardAuth")

    def test_foreign_observation_event_reference_fails_closed(self):
        import json
        with tempfile.TemporaryDirectory(prefix="stage-traefik-foreign-") as temporary:
            parent = Path(temporary)
            build = parent / "build"
            runtime = build / "traefik-runtime"
            (runtime / "logs").mkdir(parents=True)
            (runtime / "logs/events.jsonl").write_text("{}\n")
            observations = runtime / "probe-observations.jsonl"
            observations.write_text(json.dumps({"decision_log_path": str(parent / "foreign")}) + "\n")
            (runtime / "result.json").write_text(json.dumps({"probe_observations_path": str(observations)}))
            with self.assertRaisesRegex(ValueError, "foreign event"):
                STAGER.stage_traefik_runtime_artifacts(build, parent / "raw")

    def test_event_failure_after_result_move_fails_closed_before_collection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="stage-traefik-runtime-failure-") as temporary:
            parent = Path(temporary)
            build_root = parent / "build"
            runtime_root = build_root / "traefik-runtime"
            runtime_root.mkdir(parents=True)
            result = runtime_root / "result.json"
            result.write_text('{"connector":"traefik"}\n', encoding="utf-8")
            logs = runtime_root / "logs"
            logs.mkdir()
            event_directory = logs / "events.jsonl"
            event_directory.mkdir()
            raw_root = parent / "raw"

            with self.assertRaisesRegex(ValueError, "existing regular file"):
                STAGER.stage_traefik_runtime_artifacts(build_root, raw_root)

            self.assertFalse(result.exists())
            self.assertTrue((raw_root / "traefik-source" / "result.json").is_file())
            self.assertTrue(event_directory.is_dir())

    def test_absence_stays_absence_and_symlink_sources_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="stage-traefik-runtime-absence-") as temporary:
            parent = Path(temporary)
            build_root = parent / "build"
            raw_root = parent / "raw"
            build_root.mkdir()
            self.assertEqual(STAGER.stage_traefik_runtime_artifacts(build_root, raw_root), ())
            with self.assertRaisesRegex(ValueError, "must remain separate"):
                STAGER.stage_traefik_runtime_artifacts(build_root, build_root)

            runtime_root = build_root / "traefik-runtime"
            runtime_root.mkdir()
            target = parent / "outside.json"
            target.write_text("outside\n", encoding="utf-8")
            (runtime_root / "result.json").symlink_to(target)
            with self.assertRaisesRegex(
                ValueError, "symbolic link|must not use symbolic links|below the runtime root"
            ):
                STAGER.stage_traefik_runtime_artifacts(build_root, raw_root)



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
