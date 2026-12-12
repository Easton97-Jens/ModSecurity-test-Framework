"""Contracts for the fixed Traefik build-root to raw-run staging bridge."""

from __future__ import annotations
import importlib.util
import copy
import hashlib
import json
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_tool, load_source

from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = connector_root()
CI_LIB = source_path('ci/lib', root=ROOT)


STAGER = load_source(source_path('ci/runtime/lifecycle/stage-traefik-runtime-artifacts.py', root=ROOT))


class StageTraefikRuntimeArtifactsTest(unittest.TestCase):
    def native_config_fixture(self, parent):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        runtime = parent / "build/traefik-runtime"
        configs = runtime / "effective-config"
        configs.mkdir(parents=True)
        (runtime / "logs").mkdir()
        context = {"run_id": "native-config-fixture", "source_revision": "a" * 40,
            "framework_revision": "b" * 40, "runtime_root": str(runtime), "phase4_mode": "safe",
            "module_name": "example.test/native", "host_port": 8080, "upstream_port": 8081,
            "engine_socket": str(parent / "socket/engine.sock"),
            "rules_file": str(configs / "phase4-probe-rules.conf"),
            "event_path": str(runtime / "logs/events.jsonl"),
            "paths": {role: str(configs / leaf) for role, leaf in snapshot.FILES.items()}}
        context["spawn_config_paths"] = {"engine": context["paths"]["engine"], "host": context["paths"]["static"]}
        for role, text in snapshot.rendered_configs(context).items():
            Path(context["paths"][role]).write_text(text)
        receipt = snapshot.make_snapshot(context)
        summary = {"hostruntime_observations": {**{key: context[key] for key in snapshot.IDENTITY},
            "host_profile": "native-middleware", "phase4_mode": "safe", "config": {
                "effective_config_sha256": {role: row["sha256"] for role, row in receipt["configs"].items()}}}}
        self.bind_native_runtime_values(runtime, summary)
        self.bind_native_snapshot(runtime, receipt, summary)
        return runtime, receipt, summary

    def bind_native_runtime_values(self, runtime, summary):
        lifecycle = summary["hostruntime_observations"]
        envelope = {"schema_version": 1, "kind": "native-runtime-value-receipts",
            **{key: lifecycle[key] for key in ("run_id", "source_revision", "framework_revision")},
            "selection": {}, "roles": {"engine": {}, "traefik": {}},
            **{key: False for key in STAGER.NATIVE_RUNTIME_UNATTESTED}}
        data = (json.dumps(envelope, sort_keys=True) + "\n").encode()
        path = runtime / STAGER.NATIVE_RUNTIME_VALUES_LEAF
        path.write_bytes(data)
        summary["native_runtime_value_receipts"] = {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
        return envelope

    def test_native_runtime_value_bytes_relocate_without_claim_promotion(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime, _, summary = self.native_config_fixture(parent)
            source = runtime / STAGER.NATIVE_RUNTIME_VALUES_LEAF
            original = source.read_bytes()
            raw = parent / "raw"
            staged = STAGER.stage_traefik_runtime_artifacts(parent / "build", raw)
            target = raw / "traefik-source" / STAGER.NATIVE_RUNTIME_VALUES_LEAF
            self.assertIn(target, staged)
            self.assertEqual(target.read_bytes(), original)
            relocated = json.loads((raw / "traefik-source/result.json").read_text())
            self.assertEqual(relocated["native_runtime_value_receipts"],
                {"path": str(target), "sha256": hashlib.sha256(original).hexdigest()})
            self.assertTrue(all(json.loads(original)[key] is False for key in STAGER.NATIVE_RUNTIME_UNATTESTED))

    def test_native_runtime_values_reject_missing_unsafe_foreign_or_rebound_claims(self):
        for mutation in ("missing", "reference", "symlink", "oversize", "foreign_path", "digest", "run", "claim", "duplicate"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime, _, summary = self.native_config_fixture(parent)
                path = runtime / STAGER.NATIVE_RUNTIME_VALUES_LEAF
                envelope = json.loads(path.read_bytes())
                if mutation == "missing":
                    path.unlink()
                elif mutation == "reference":
                    del summary["native_runtime_value_receipts"]
                elif mutation == "symlink":
                    outside = parent / "outside.json"
                    outside.write_bytes(path.read_bytes())
                    path.unlink()
                    path.symlink_to(outside)
                elif mutation == "oversize":
                    path.write_bytes(b"x" * (STAGER.MAX_NATIVE_RUNTIME_VALUES_BYTES + 1))
                elif mutation == "foreign_path":
                    summary["native_runtime_value_receipts"]["path"] = str(parent / "foreign")
                elif mutation == "digest":
                    path.write_bytes(path.read_bytes() + b" ")
                else:
                    if mutation == "run":
                        envelope["run_id"] = "foreign"
                    elif mutation == "claim":
                        envelope["full_effective_config_attested"] = True
                    data = json.dumps(envelope).encode()
                    if mutation == "duplicate":
                        data = data[:-1] + b',"schema_version":1}'
                    path.write_bytes(data)
                    summary["native_runtime_value_receipts"]["sha256"] = hashlib.sha256(data).hexdigest()
                (runtime / "result.json").write_text(json.dumps(summary))
                with self.assertRaises((ValueError, OSError)):
                    STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")

    def test_native_runtime_value_after_move_mutation_rejects_relocation(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime, _, _ = self.native_config_fixture(parent)
            raw = parent / "raw"
            original = STAGER.move_runtime_artifact_atomic
            def move_and_change(*args, **kwargs):
                target = original(*args, **kwargs)
                if target.name == STAGER.NATIVE_RUNTIME_VALUES_LEAF:
                    target.write_bytes(target.read_bytes() + b" ")
                return target
            with mock.patch.object(STAGER, "move_runtime_artifact_atomic", side_effect=move_and_change):
                with self.assertRaisesRegex(ValueError, "Staged Native runtime value receipt digest"):
                    STAGER.stage_traefik_runtime_artifacts(parent / "build", raw)
            result = json.loads((raw / "traefik-source/result.json").read_text())
            self.assertEqual(result["native_runtime_value_receipts"]["path"], str(runtime / STAGER.NATIVE_RUNTIME_VALUES_LEAF))

    def bind_native_snapshot(self, runtime, receipt, summary):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        data = snapshot.encode(receipt)
        (runtime / snapshot.LEAF).write_bytes(data)
        summary["hostruntime_observations"]["config"]["native_config_snapshot"] = {
            "path": str(runtime / snapshot.LEAF), "sha256": hashlib.sha256(data).hexdigest()}
        (runtime / "result.json").write_text(json.dumps(summary))

    def test_generated_native_snapshot_preserves_exact_bytes_after_source_cleanup(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime, receipt, summary = self.native_config_fixture(parent)
            for path in receipt["context"]["paths"].values():
                Path(path).unlink()
            raw = parent / "raw"
            staged = STAGER.stage_traefik_runtime_artifacts(parent / "build", raw)
            target = raw / "traefik-source" / snapshot.LEAF
            self.assertIn(target, staged)
            loaded = snapshot.decode_snapshot(target.read_bytes(), receipt["context"])
            self.assertEqual(loaded, receipt)
            relocated = json.loads((raw / "traefik-source/result.json").read_text())
            self.assertEqual(relocated["hostruntime_observations"]["config"]["native_config_snapshot"]["path"], str(target))
            self.assertFalse(loaded["config_loaded_attested"])

    def test_native_snapshot_rejects_missing_symlink_oversize_or_foreign_artifacts(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        for mutation in ("missing", "symlink", "oversize", "foreign_path", "digest", "run", "revision", "mode"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime, receipt, summary = self.native_config_fixture(parent)
                path = runtime / snapshot.LEAF
                if mutation == "missing":
                    path.unlink()
                elif mutation == "symlink":
                    outside = parent / "foreign.json"
                    outside.write_bytes(path.read_bytes())
                    path.unlink()
                    path.symlink_to(outside)
                elif mutation == "oversize":
                    path.write_bytes(b"x" * (snapshot.MAX_SNAPSHOT_BYTES + 1))
                elif mutation == "foreign_path":
                    summary["hostruntime_observations"]["config"]["native_config_snapshot"]["path"] = str(parent / "foreign")
                    (runtime / "result.json").write_text(json.dumps(summary))
                elif mutation == "digest":
                    path.write_bytes(path.read_bytes() + b" ")
                else:
                    field = {"run": "run_id", "revision": "framework_revision", "mode": "phase4_mode"}[mutation]
                    receipt["context"][field] = {"run": "foreign", "revision": "c" * 40, "mode": "strict"}[mutation]
                    self.bind_native_snapshot(runtime, receipt, summary)
                with self.assertRaises((ValueError, OSError)):
                    STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")

    def test_native_config_template_rejects_credentials_payload_and_mutation_with_rebound_hash(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        for role in snapshot.FILES:
            for extra in ("\npassword=secret\n", "\nbody=private-document\n", "\n# changed\n"):
                with self.subTest(role=role, extra=extra), tempfile.TemporaryDirectory() as temporary:
                    parent = Path(temporary)
                    runtime, receipt, summary = self.native_config_fixture(parent)
                    receipt["configs"][role]["text"] += extra
                    receipt["configs"][role]["sha256"] = hashlib.sha256(receipt["configs"][role]["text"].encode()).hexdigest()
                    summary["hostruntime_observations"]["config"]["effective_config_sha256"][role] = receipt["configs"][role]["sha256"]
                    self.bind_native_snapshot(runtime, receipt, summary)
                    with self.assertRaisesRegex(ValueError, "privacy template"):
                        STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")

    def test_native_snapshot_capture_rejects_modified_source_bytes_and_unsafe_paths(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        for mutation in ("changed", "missing", "symlink", "oversize", "spawn", "scalar"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime, receipt, summary = self.native_config_fixture(parent)
                context = copy.deepcopy(receipt["context"])
                source = Path(context["paths"]["engine"])
                if mutation == "changed":
                    source.write_text(source.read_text() + "password=private\n")
                elif mutation == "missing":
                    source.unlink()
                elif mutation == "symlink":
                    other = parent / "outside.conf"
                    other.write_bytes(source.read_bytes())
                    source.unlink()
                    source.symlink_to(other)
                elif mutation == "oversize":
                    source.write_bytes(b"x" * (snapshot.MAX_CONFIG_BYTES + 1))
                elif mutation == "spawn":
                    context["spawn_config_paths"]["host"] = str(parent / "foreign.yaml")
                else:
                    context["host_port"] = True
                with self.assertRaises((ValueError, OSError)):
                    snapshot.make_snapshot(context)

    def test_producer_captures_before_spawn_and_rejects_later_config_changes(self):
        import os
        from types import SimpleNamespace
        from unittest import mock
        from modsecurity_test_framework import traefik_native_config_snapshot as snapshot
        from modsecurity_test_framework.connector_context import test_root as framework_root
        producer = load_source(framework_root() / "connector_suite/adapters/traefik/scripts/runtime_native_smoke.py")
        for mutation in ("unchanged", "config", "saved"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime, receipt, summary = self.native_config_fixture(parent)
                (runtime / snapshot.LEAF).unlink()
                context = receipt["context"]
                inputs = SimpleNamespace(runtime_root=runtime, run_id=context["run_id"], module_name=context["module_name"])
                artifacts = SimpleNamespace(static_config=Path(context["paths"]["static"]),
                    dynamic_config=Path(context["paths"]["dynamic"]), engine_config=Path(context["paths"]["engine"]),
                    event_path=Path(context["event_path"]))
                setup = SimpleNamespace(traefik_port=context["host_port"], upstream_port=context["upstream_port"],
                    engine_socket=Path(context["engine_socket"]))
                environment = {"TRAEFIK_CANONICAL_OBSERVATIONS": "1", "CONNECTOR_REVISION": context["source_revision"],
                    "FRAMEWORK_REVISION": context["framework_revision"], producer.PHASE4_MODE_ENV: "safe"}
                with mock.patch.dict(os.environ, environment):
                    captured = producer.capture_native_config_snapshot(inputs, artifacts, setup)
                    if mutation == "config":
                        artifacts.engine_config.write_text(artifacts.engine_config.read_text() + "password=private\n")
                    elif mutation == "saved":
                        altered = copy.deepcopy(captured)
                        altered["context"]["framework_revision"] = "c" * 40
                        (runtime / snapshot.LEAF).write_bytes(snapshot.encode(altered))
                    if mutation == "unchanged":
                        producer.verify_native_config_snapshot(inputs, artifacts, setup, captured)
                    else:
                        with self.assertRaises((ValueError, RuntimeError)):
                            producer.verify_native_config_snapshot(inputs, artifacts, setup, captured)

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


class StageNativeCleanupArtifactsTest(unittest.TestCase):
    def test_fixed_cleanup_bytes_retain_failure_and_partial_proof_semantics(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime = parent / "build/traefik-runtime"
            runtime.mkdir(parents=True)
            expected = {
                "process-terminal.json": b'{"verified":false}\n',
                "native-filesystem-cleanup.json": b'{"canonical_evidence":false,"complete_cleanup_attested":false}\n',
            }
            for leaf, raw in expected.items():
                (runtime / leaf).write_bytes(raw)
            staged = STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")
            for leaf, raw in expected.items():
                target = parent / "raw/traefik-source" / leaf
                self.assertIn(target, staged)
                self.assertEqual(target.read_bytes(), raw)
                self.assertFalse((runtime / leaf).exists())

    def test_fixed_cleanup_symlinks_are_rejected(self):
        for leaf in ("process-terminal.json", "native-filesystem-cleanup.json"):
            with self.subTest(leaf=leaf), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime = parent / "build/traefik-runtime"
                runtime.mkdir(parents=True)
                outside = parent / "foreign"
                outside.write_text("{}")
                (runtime / leaf).symlink_to(outside)
                with self.assertRaises(ValueError):
                    STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")


class StageNativeUpstreamArtifactsTest(unittest.TestCase):
    def test_fixed_upstream_bytes_are_retained_without_claim_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            runtime = parent / "build/traefik-runtime"
            runtime.mkdir(parents=True)
            expected = {"upstream-receipts.jsonl": b"{\"event\":\"diagnostic\"}\n",
                        "upstream-terminal.json": b"{\"status\":\"FAIL\",\"canonical_evidence\":false}\n"}
            for leaf, raw in expected.items():
                (runtime / leaf).write_bytes(raw)
            staged = STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")
            for leaf, raw in expected.items():
                target = parent / "raw/traefik-source" / leaf
                self.assertIn(target, staged)
                self.assertEqual(target.read_bytes(), raw)
                self.assertFalse((runtime / leaf).exists())

    def test_fixed_upstream_source_symlinks_are_rejected(self):
        for leaf in ("upstream-receipts.jsonl", "upstream-terminal.json"):
            with self.subTest(leaf=leaf), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                runtime = parent / "build/traefik-runtime"
                runtime.mkdir(parents=True)
                outside = parent / "foreign"
                outside.write_text("{}")
                (runtime / leaf).symlink_to(outside)
                with self.assertRaises(ValueError):
                    STAGER.stage_traefik_runtime_artifacts(parent / "build", parent / "raw")
