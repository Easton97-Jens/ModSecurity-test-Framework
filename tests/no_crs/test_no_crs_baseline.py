from __future__ import annotations

import importlib.util
import inspect
import io
import json
import os
from contextlib import redirect_stderr
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import yaml


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("no_crs_baseline", ROOT / "ci/checks/catalog/no_crs_baseline.py")
assert SPEC is not None
assert SPEC.loader is not None
no_crs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(no_crs)
CHECK_SPEC = importlib.util.spec_from_file_location(
    "check_full_lifecycle_evidence", ROOT / "ci/checks/evidence/check_full_lifecycle_evidence.py"
)
assert CHECK_SPEC is not None
assert CHECK_SPEC.loader is not None
full_lifecycle_check = importlib.util.module_from_spec(CHECK_SPEC)
CHECK_SPEC.loader.exec_module(full_lifecycle_check)
from runner_core import load_case, write_rules_file  # noqa: E402
from case_cli import phase4_runtime_evidence  # noqa: E402
from synchronized_upstream import (  # noqa: E402
    SynchronizedStreamingUpstream,
    first_byte_evidence_errors,
    main as streaming_main,
    merge_first_byte_evidence,
    run_client_barrier,
    serve_with_control_files,
    write_evidence,
)


def require_control_file_port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError("control-file upstream_port must be an integer in the range 1..65535")
    return value


def connect_control_file_loopback(address: dict[str, object], timeout: float) -> socket.socket:
    port = require_control_file_port(address.get("upstream_port"))
    return socket.create_connection(("127.0.0.1", port), timeout=timeout)


def manifest(
    connector: str = "envoy",
    executable: set[str] | None = None,
    integration_mode: str = "unit-test-host-model",
) -> dict[str, object]:
    executable = executable or {"request_headers", "phase1", "deny"}
    capabilities = {
        name: {
            "state": "verified" if name in executable else "unsupported_by_host_model",
            "reason": "unit-test executable capability" if name in executable else "unit-test host boundary",
        }
        for name in no_crs.CAPABILITIES
    }
    return {
        "schema_version": 1,
        "connector": connector,
        "host_name": connector,
        "integration_mode": integration_mode,
        "host_model_constraints": [],
        "capabilities": capabilities,
        "evidence_stages": {
            stage: {"status": "not_executed", "reason": "unit-test stage not executed", "evidence": []}
            for stage in no_crs.EVIDENCE_STAGES
        },
    }



class NativeConfigSnapshotFinalizationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-config-finalize-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.run = self.root / "canonical"
        self.run.mkdir()
        self.source = self.root / "raw/traefik-source/native-config-snapshot.json"
        self.source.parent.mkdir(parents=True)
        self.identity = {"run_id": "native-finalize", "source_revision": "a" * 40,
                         "framework_revision": "b" * 40}
        runtime = self.root / "build/traefik-runtime"
        configs = runtime / "effective-config"
        context = dict(self.identity, runtime_root=str(runtime), phase4_mode="safe",
                       module_name="github.com/example/native", host_port=18080, upstream_port=18081,
                       engine_socket=str(self.root / "socket/engine.sock"),
                       rules_file=str(configs / "phase4-probe-rules.conf"),
                       event_path=str(runtime / "logs/events.jsonl"),
                       paths={role: str(configs / leaf) for role, leaf in no_crs.native_config_snapshot.FILES.items()})
        context["spawn_config_paths"] = {"engine": context["paths"]["engine"], "host": context["paths"]["static"]}
        configs.mkdir(parents=True)
        for role, text in no_crs.native_config_snapshot.rendered_configs(context).items():
            Path(context["paths"][role]).write_text(text)
        snapshot = no_crs.native_config_snapshot.make_snapshot(context)
        self.source.write_bytes(no_crs.native_config_snapshot.encode(snapshot))
        self.lifecycle = dict(self.identity, host_profile="native-middleware", phase4_mode="safe", config={
            "native_config_snapshot": {"path": str(self.source), "sha256": no_crs.sha256_file(self.source)},
            "effective_config_sha256": {role: record["sha256"] for role, record in snapshot["configs"].items()}})
        self.manifest = {"connector": "traefik", "host_profile": "native-middleware",
                         "run_id": self.identity["run_id"], "connector_commit": self.identity["source_revision"],
                         "framework_commit": self.identity["framework_revision"], "artifacts": {}}
        self.write_result()

    def write_result(self):
        (self.source.parent / "result.json").write_text(json.dumps({"hostruntime_observations": self.lifecycle}))

    def copy(self, source=None, connector="traefik", manifest=None):
        no_crs.copy_engine_lifecycle_artifacts(self.run,
            ["native_config_snapshot=" + str(source or self.source)], connector, "full_lifecycle",
            self.manifest if manifest is None else manifest)

    def test_static_provider_filename_roundtrips_real_yaml_for_adversarial_paths(self):
        base = no_crs.native_config_snapshot.decode_snapshot(self.source.read_bytes(), self.identity)["context"]
        for leaf in ('runtime "quoted"', r"runtime\new\tool", "runtime\twith-tab", 'runtime "quoted"\\path\tend'):
            with self.subTest(path=leaf):
                runtime = self.root / leaf
                configs = runtime / "effective-config"
                context = dict(base, runtime_root=str(runtime),
                               rules_file=str(configs / "phase4-probe-rules.conf"),
                               event_path=str(runtime / "logs/events.jsonl"),
                               paths={role: str(configs / name)
                                      for role, name in no_crs.native_config_snapshot.FILES.items()})
                context["spawn_config_paths"] = {"engine": context["paths"]["engine"],
                                                 "host": context["paths"]["static"]}
                configs.mkdir(parents=True)
                for role, text in no_crs.native_config_snapshot.rendered_configs(context).items():
                    Path(context["paths"][role]).write_text(text)
                static = yaml.safe_load(Path(context["paths"]["static"]).read_text())
                self.assertEqual(static["providers"]["file"]["filename"], context["paths"]["dynamic"])
                snapshot = no_crs.native_config_snapshot.make_snapshot(context)
                decoded = no_crs.native_config_snapshot.decode_snapshot(
                    no_crs.native_config_snapshot.encode(snapshot), self.identity)
                self.assertEqual(yaml.safe_load(decoded["configs"]["static"]["text"])
                                 ["providers"]["file"]["filename"], decoded["context"]["paths"]["dynamic"])

    def test_exact_snapshot_bytes_and_false_attestation_survive_canonical_copy(self):
        raw = self.source.read_bytes()
        self.copy()
        destination = self.run / "inventory/native-config-snapshot.json"
        self.assertEqual(destination.read_bytes(), raw)
        self.assertIs(json.loads(destination.read_bytes())["config_loaded_attested"], False)
        self.assertEqual(self.manifest["artifacts"]["native_config_snapshot"],
                         no_crs.artifact_entry("inventory/native-config-snapshot.json", "produced",
                                               sha256=no_crs.sha256_file(self.source)))

    def test_rebound_run_revision_mode_hash_and_inventory_are_rejected(self):
        original = json.loads(json.dumps(self.lifecycle))
        mutations = (("run_id", "foreign"), ("source_revision", "c" * 40),
                     ("framework_revision", "c" * 40), ("phase4_mode", "off"),
                     ("host_profile", "forwardauth-response-observer"))
        for field, value in mutations:
            with self.subTest(field=field):
                self.lifecycle = dict(original, **{field: value})
                self.write_result()
                with self.assertRaises(no_crs.ContractError):
                    self.copy()
        for field, value in (("native_config_snapshot", {"path": str(self.source), "sha256": "0" * 64}),
                             ("effective_config_sha256", {})):
            with self.subTest(field=field):
                self.lifecycle = json.loads(json.dumps(original))
                self.lifecycle["config"][field] = value
                self.write_result()
                with self.assertRaises(no_crs.ContractError):
                    self.copy()
        self.assertEqual(self.manifest["artifacts"], {})

    def test_snapshot_mutation_cannot_pass_by_rehashing_producer_reference(self):
        payload = json.loads(self.source.read_bytes())
        payload["configs"]["engine"]["text"] += "additional_credential=value\n"
        self.source.write_text(json.dumps(payload))
        self.lifecycle["config"]["native_config_snapshot"]["sha256"] = no_crs.sha256_file(self.source)
        self.write_result()
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.assertFalse((self.run / "inventory/native-config-snapshot.json").exists())

    def test_missing_symlink_hardlink_foreign_name_and_profile_are_rejected(self):
        raw = self.source.read_bytes()
        self.source.unlink()
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        foreign = self.root / "foreign.json"
        foreign.write_bytes(raw)
        self.source.symlink_to(foreign)
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.source.unlink()
        os.link(foreign, self.source)
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.source.unlink()
        self.source.write_bytes(raw)
        with self.assertRaises(no_crs.ContractError):
            self.copy(foreign)
        with self.assertRaises(no_crs.ContractError):
            self.copy(connector="envoy")
        with self.assertRaises(no_crs.ContractError):
            self.copy(manifest=dict(self.manifest, host_profile="default"))

    def test_missing_or_symlinked_result_and_duplicate_snapshot_args_are_rejected(self):
        result = self.source.parent / "result.json"
        result.unlink()
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        foreign = self.root / "result.json"
        foreign.write_text(json.dumps({"hostruntime_observations": self.lifecycle}))
        result.symlink_to(foreign)
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        with self.assertRaises(no_crs.ContractError):
            no_crs.parse_engine_lifecycle_artifact("native_config_snapshot=" + str(self.source),
                                                   {"native_config_snapshot"})

    def test_malformed_producer_lifecycle_has_a_bounded_contract_failure(self):
        for summary in ([], {"hostruntime_observations": None},
                        {"hostruntime_observations": {"config": False}}):
            with self.subTest(summary=summary):
                (self.source.parent / "result.json").write_text(json.dumps(summary))
                with self.assertRaises(no_crs.ContractError):
                    self.copy()

    def test_successful_native_finalizer_requires_snapshot_even_when_other_artifacts_exist(self):
        from types import SimpleNamespace
        context = SimpleNamespace(connector="traefik", host_profile="native-middleware",
                                  artifact_profile="full_lifecycle")
        args = SimpleNamespace(first_byte_evidence=None, stage_rc=0,
                               source_artifact=["engine_version=/not-a-snapshot"])
        with self.assertRaisesRegex(no_crs.ContractError, "requires its config snapshot"):
            no_crs.copy_finalize_supporting_artifacts(context, args)



class NativeUpstreamCanonicalFinalizationTest(unittest.TestCase):
    def setUp(self):
        from connector_suite.modsecurity_connector_tests.test_traefik_native_upstream_receipts import NativeUpstreamReceiptsTest
        self.temporary = tempfile.TemporaryDirectory(prefix="native-upstream-canonical-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "raw/traefik-source/upstream-terminal.json"
        self.source.parent.mkdir(parents=True)
        self.run = self.root / "canonical"
        self.run.mkdir()
        fixture = NativeUpstreamReceiptsTest()
        receipts, _, server, thread = fixture.start_fixture(self.source.parent)
        receipts.register("request-one", "allow_without_marker", True)
        receipts.register("request-blocked", "deny_header_marker_403", False)
        try:
            self.assertEqual(fixture.request(server), 200)
        finally:
            complete = fixture.stop_fixture(receipts, server, thread)
        self.assertTrue(complete)
        self.events = self.source.parent / "upstream-receipts.jsonl"
        self.manifest = {"connector": "traefik", "host_profile": "native-middleware", "run_id": "fixture-run",
                         "connector_commit": "a" * 40, "framework_commit": "b" * 40, "artifacts": {}}

    def copy(self, source=None, manifest=None):
        no_crs.copy_engine_lifecycle_artifacts(self.run,
            ["native_upstream_bundle=" + str(source or self.source)], "traefik", "full_lifecycle",
            self.manifest if manifest is None else manifest)

    def mutate_events(self, transform):
        rows = [json.loads(line) for line in self.events.read_bytes().splitlines()]
        transform(rows)
        self.events.write_text("".join(json.dumps(row) + "\n" for row in rows))
        terminal = json.loads(self.source.read_bytes())
        terminal["events_sha256"] = no_crs.sha256_file(self.events)
        terminal["events_records"] = len(rows)
        self.source.write_text(json.dumps(terminal))

    def streaming_source(self, confirm_deny=True):
        """Produce the fixed P2 backend-contact diagnostic with real sockets."""
        from connector_suite.modsecurity_connector_tests.test_traefik_native_upstream_receipts import NativeUpstreamReceiptsTest
        fixture = NativeUpstreamReceiptsTest()
        directory = self.root / "streaming/traefik-source"
        directory.mkdir(parents=True)
        receipts, _, server, thread = fixture.start_fixture(directory)
        receipts.register("request-one", "allow_without_marker", True)
        receipts.register_streaming_rejection("traefik-native-p2-deny", "deny_request_body_marker_403")
        try:
            self.assertEqual(fixture.request(server), 200)
            connection = socket.create_connection(("127.0.0.1", server.server_port), timeout=3)
            try:
                connection.sendall(
                    b"POST / HTTP/1.1\r\nHost: fixture\r\nX-Request-Id: traefik-native-p2-deny\r\n"
                    b"Content-Length: 26\r\nConnection: close\r\n\r\nn"
                )
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(4096):
                    pass
            finally:
                connection.close()
        finally:
            if confirm_deny:
                event = {**receipts.context, "transaction_id": "traefik-native-p2-deny",
                         "phase": "request_body", "status": "blocked", "requested_action": "deny",
                         "actual_action": "deny", "visible_http_status": 403, "rule_id": "1100101"}
                receipts.confirm_streaming_rejection("traefik-native-p2-deny", 403, event, "1100101")
            complete = fixture.stop_fixture(receipts, server, thread)
        self.assertIs(complete, confirm_deny)
        return directory / "upstream-terminal.json", directory / "upstream-receipts.jsonl"

    def test_real_streaming_producer_bytes_survive_with_false_promotion(self):
        source, events = self.streaming_source()
        original = (events.read_bytes(), source.read_bytes())
        self.copy(source=source)
        for (_, relative), raw in zip(no_crs.NATIVE_UPSTREAM_ARTIFACTS.items(), original, strict=True):
            self.assertEqual((self.run / relative).read_bytes(), raw)
        terminal = json.loads(original[1])
        self.assertEqual(terminal["status"], "PASS")
        self.assertFalse(terminal["canonical_evidence"])
        self.assertEqual(terminal["capability_promotion"], "not_permitted")

    def test_rehashed_streaming_event_mutations_are_rejected(self):
        source, events = self.streaming_source()
        original_events, original_terminal = events.read_bytes(), source.read_bytes()
        changes = (
            ("streaming_rejection_received", "received_body_sha256", "0" * 64),
            ("streaming_rejection_received", "body_complete", True),
            ("streaming_rejection_received", "terminal_reason", "body_complete"),
            ("streaming_rejection_received", "fixture_prefix_verified", False),
            ("streaming_rejection_finished", "response_bytes_written", 1),
            ("streaming_rejection_denied", "client_status", 200),
            ("streaming_rejection_denied", "rule_id", "1100201"),
            ("streaming_rejection_denied", "phase", "response_body"),
            ("streaming_rejection_denied", "actual_action", "allow"),
            ("streaming_rejection_denied", "deny_order_attested", True),
        )
        for kind, field, value in changes:
            with self.subTest(event=kind, field=field):
                rows = [json.loads(line) for line in original_events.splitlines()]
                next(row for row in rows if row["event"] == kind)[field] = value
                events.write_text("".join(json.dumps(row) + "\n" for row in rows))
                terminal = json.loads(original_terminal)
                terminal["events_sha256"] = no_crs.sha256_file(events)
                source.write_text(json.dumps(terminal))
                with self.assertRaises(no_crs.ContractError):
                    self.copy(source=source)

    def test_streaming_inventory_and_honest_failure_are_bounded(self):
        source, events = self.streaming_source()
        original_events, original_terminal = events.read_bytes(), source.read_bytes()
        for field, value in (("upstream_allowed", True), ("denial_verified", False),
                             ("streaming_rejection_observation", False), ("case_id", "foreign_case")):
            with self.subTest(field=field):
                terminal = json.loads(original_terminal)
                next(row for row in terminal["expected_requests"]
                     if row["transaction_id"] == "traefik-native-p2-deny")[field] = value
                source.write_text(json.dumps(terminal))
                with self.assertRaises(no_crs.ContractError):
                    self.copy(source=source)
        rows = [json.loads(line) for line in original_events.splitlines()]
        rows = [row for row in rows if row["event"] != "streaming_rejection_denied"]
        events.write_text("".join(json.dumps(row) + "\n" for row in rows))
        terminal = json.loads(original_terminal)
        terminal["events_sha256"] = no_crs.sha256_file(events)
        terminal["events_records"] = len(rows)
        source.write_text(json.dumps(terminal))
        with self.assertRaises(no_crs.ContractError):
            self.copy(source=source)

    def test_honest_streaming_failure_cannot_be_promoted(self):
        source, _ = self.streaming_source(confirm_deny=False)
        self.copy(source=source)
        retained = json.loads((self.run / "inventory/native-upstream-terminal.json").read_bytes())
        self.assertEqual(retained["status"], "FAIL")
        self.assertFalse(retained["canonical_evidence"])
        terminal = json.loads(source.read_bytes())
        terminal.update(status="PASS", identity_inventory_verified=True)
        source.write_text(json.dumps(terminal))
        with self.assertRaises(no_crs.ContractError):
            self.copy(source=source)

    def test_real_producer_bytes_survive_with_false_promotion(self):
        expected = (self.events.read_bytes(), self.source.read_bytes())
        self.copy()
        for (name, relative), raw in zip(no_crs.NATIVE_UPSTREAM_ARTIFACTS.items(), expected, strict=True):
            self.assertEqual((self.run / relative).read_bytes(), raw)
            self.assertEqual(self.manifest["artifacts"][name], no_crs.artifact_entry(relative, "produced", sha256=no_crs.sha256_file(self.run / relative)))
        self.assertFalse(json.loads(expected[1])["canonical_evidence"])

    def test_foreign_context_and_rebound_registered_case_are_rejected(self):
        for key in ("run_id", "connector_commit", "framework_commit", "host_profile"):
            with self.subTest(field=key), self.assertRaises(no_crs.ContractError):
                self.copy(manifest=dict(self.manifest, **{key: "foreign"}))
        self.mutate_events(lambda rows: rows[1].update(case_id="foreign_case"))
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.assertEqual(self.manifest["artifacts"], {})

    def test_rehashed_incomplete_write_and_terminal_claim_are_rejected(self):
        self.mutate_events(lambda rows: rows[3].update(response_write_complete=False, terminal_reason="short_write"))
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.assertEqual(self.manifest["artifacts"], {})

    def test_rehashed_missing_or_reordered_events_are_rejected(self):
        original_events, original_terminal = self.events.read_bytes(), self.source.read_bytes()
        for mutate in (lambda rows: rows.pop(2), lambda rows: rows.reverse(),
                       lambda rows: rows[-1].update(forced_close=True),
                       lambda rows: rows[2].update(received_body_bytes=0),
                       lambda rows: rows[0].update(payload="private")):
            with self.subTest(mutation=mutate):
                self.events.write_bytes(original_events)
                self.source.write_bytes(original_terminal)
                self.mutate_events(mutate)
                with self.assertRaises(no_crs.ContractError):
                    self.copy()

    def test_missing_symlinked_tampered_pair_and_duplicate_option_are_rejected(self):
        original = self.events.read_bytes()
        self.events.unlink()
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        outside = self.root / "foreign"
        outside.write_bytes(original)
        self.events.symlink_to(outside)
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.events.unlink()
        self.events.write_bytes(original + b" ")
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        with self.assertRaises(no_crs.ContractError):
            no_crs.parse_engine_lifecycle_artifact("native_upstream_bundle=" + str(self.source), {"native_upstream_bundle"})

    def test_honest_failure_diagnostics_are_retained_without_success(self):
        self.mutate_events(lambda rows: rows[3].update(response_write_complete=False, terminal_reason="short_write"))
        terminal = json.loads(self.source.read_bytes())
        terminal.update(status="FAIL", identity_inventory_verified=False, errors=["incomplete_response_write"])
        self.source.write_text(json.dumps(terminal))
        self.copy()
        retained = json.loads((self.run / "inventory/native-upstream-terminal.json").read_bytes())
        self.assertEqual(retained["status"], "FAIL")
        self.assertFalse(retained["canonical_evidence"])

    def test_terminal_metadata_and_success_flags_cannot_hide_foreign_data(self):
        original = self.source.read_bytes()
        for field, value in (("private_payload", "unexpected"), ("canonical_evidence", True),
                             ("cleanup_verified", False), ("identity_inventory_verified", False),
                             ("errors", ["authorization_bearer"]), ("observed_request_ids", ["foreign"])):
            with self.subTest(field=field):
                terminal = json.loads(original)
                terminal[field] = value
                self.source.write_text(json.dumps(terminal))
                with self.assertRaises(no_crs.ContractError):
                    self.copy()
        self.assertEqual(self.manifest["artifacts"], {})

    def test_successful_finalizer_requires_upstream_pair_after_snapshot(self):
        from types import SimpleNamespace
        context = SimpleNamespace(connector="traefik", host_profile="native-middleware", artifact_profile="full_lifecycle")
        args = SimpleNamespace(first_byte_evidence=None, stage_rc=0, source_artifact=["native_config_snapshot=/present"])
        with self.assertRaisesRegex(no_crs.ContractError, "requires its upstream receipts"):
            no_crs.copy_finalize_supporting_artifacts(context, args)

class NativeCleanupCanonicalFinalizationTest(unittest.TestCase):
    def setUp(self):
        from tests.no_crs.test_chat07_closure import Chat07ClosureTest
        self.fixture = Chat07ClosureTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        receipt = self.fixture.native_cleanup_receipt_fixture()
        self.root = self.fixture.root
        self.run = self.root / "canonical"
        self.run.mkdir()
        self.source = self.root / "raw/traefik-source/native-filesystem-cleanup.json"
        self.source.parent.mkdir(parents=True)
        for original, leaf in (("inventory/native-filesystem-cleanup.json", self.source.name),
                               ("inventory/native-process-terminal.json", "process-terminal.json"),
                               ("inventory/native-config-snapshot.json", "native-config-snapshot.json"),
                               ("source.json", "result.json")):
            (self.source.parent / leaf).write_bytes((self.root / original).read_bytes())
        self.manifest = {"connector": "traefik", "host_profile": "native-middleware",
                         "run_id": receipt["run_id"], "connector_commit": self.fixture.pins["parent_sha"],
                         "framework_commit": self.fixture.pins["framework_sha"], "artifacts": {}}
        source_result = self.source.parent / "result.json"
        summary = json.loads(source_result.read_bytes())
        summary["hostruntime_observations"]["config"]["native_config_snapshot"]["path"] = str(
            self.source.parent / "native-config-snapshot.json")
        source_result.write_text(json.dumps(summary))

    def copy(self, source=None, connector="traefik", manifest=None):
        no_crs.copy_engine_lifecycle_artifacts(self.run,
            ["native_cleanup_bundle=" + str(source or self.source)], connector, "full_lifecycle",
            self.manifest if manifest is None else manifest)

    def test_actual_cleanup_bytes_are_retained_without_changing_producer_attestation(self):
        expected = [(self.source.parent / name).read_bytes()
                    for name in ("process-terminal.json", self.source.name)]
        self.copy()
        for (name, relative), raw in zip(no_crs.NATIVE_CLEANUP_ARTIFACTS.items(), expected, strict=True):
            self.assertEqual((self.run / relative).read_bytes(), raw)
            self.assertEqual(self.manifest["artifacts"][name],
                no_crs.artifact_entry(relative, "produced", sha256=no_crs.sha256_file(self.run / relative)))
        self.assertFalse(json.loads(expected[1])["complete_cleanup_attested"])

    def test_staged_raw_evidence_is_separate_from_connector_build_authority(self):
        build = self.root / "connector-build"
        build.mkdir(mode=0o700)
        with mock.patch.dict(os.environ, {"BUILD_ROOT": str(build)}):
            self.copy()
        self.assertEqual(set(self.manifest["artifacts"]), set(no_crs.NATIVE_CLEANUP_ARTIFACTS))

    def test_cleanup_rejects_foreign_run_revisions_profile_and_connector(self):
        for key in ("run_id", "connector_commit", "framework_commit", "host_profile"):
            with self.subTest(field=key), self.assertRaises(no_crs.ContractError):
                self.copy(manifest={**self.manifest, key: "foreign"})
        with self.assertRaises(no_crs.ContractError):
            self.copy(connector="envoy")
        self.assertEqual(self.manifest["artifacts"], {})

    def test_cleanup_rejects_rebound_resource_or_process_failure_before_copy(self):
        files = ((self.source, lambda value: value["removal_results"].update(workspaces=False)),
                 (self.source.parent / "process-terminal.json",
                  lambda value: value["processes"]["engine"].update(forced_kill=True)),
                 (self.source.parent / "result.json",
                  lambda value: value["hostruntime_observations"]["process"]["engine"].update(pid=999999)))
        for path, mutate in files:
            with self.subTest(file=path.name):
                original = path.read_bytes()
                value = json.loads(original)
                mutate(value)
                path.write_text(json.dumps(value))
                with self.assertRaises(no_crs.ContractError):
                    self.copy()
                path.write_bytes(original)
                self.assertEqual(self.manifest["artifacts"], {})

    def test_cleanup_rejects_missing_symlinked_or_foreign_stage_paths(self):
        original = self.source.read_bytes()
        self.source.unlink()
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        outside = self.root / "foreign.json"
        outside.write_bytes(original)
        self.source.symlink_to(outside)
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.source.unlink()
        self.source.write_bytes(original)
        with self.assertRaises(no_crs.ContractError):
            self.copy(source=outside)
        self.assertEqual(self.manifest["artifacts"], {})

    def test_cleanup_rejects_malformed_lifecycle_and_rebound_snapshot_before_copy(self):
        path = self.source.parent / "result.json"
        original = path.read_bytes()
        for summary in ([], {"hostruntime_observations": None},
                        {"hostruntime_observations": {"config": False}}):
            with self.subTest(summary=summary):
                path.write_text(json.dumps(summary))
                with self.assertRaises(no_crs.ContractError):
                    self.copy()
        summary = json.loads(original)
        summary["hostruntime_observations"]["config"]["native_config_snapshot"]["sha256"] = "0" * 64
        path.write_text(json.dumps(summary))
        with self.assertRaises(no_crs.ContractError):
            self.copy()
        self.assertEqual(self.manifest["artifacts"], {})

    def test_cleanup_rejects_duplicate_option_and_missing_successful_bundle(self):
        from types import SimpleNamespace
        with self.assertRaises(no_crs.ContractError):
            no_crs.parse_engine_lifecycle_artifact("native_cleanup_bundle=" + str(self.source), {"native_cleanup_bundle"})
        context = SimpleNamespace(connector="traefik", host_profile="native-middleware", artifact_profile="full_lifecycle")
        args = SimpleNamespace(first_byte_evidence=None, stage_rc=0,
            source_artifact=["native_config_snapshot=/present", "native_upstream_bundle=/present"])
        with self.assertRaisesRegex(no_crs.ContractError, "requires its process/filesystem cleanup receipts"):
            no_crs.copy_finalize_supporting_artifacts(context, args)


class NoCrsBaselineTest(unittest.TestCase):
    def test_git_value_disables_repository_fsmonitor_hook(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-git-fsmonitor-") as temporary:
            root = Path(temporary)
            repository = root / "repository"
            marker = root / "fsmonitor-executed"
            hook = root / "fsmonitor-hook"
            hook.write_text(
                "#!/bin/sh\n"
                f"touch {marker}\n"
                "printf '%s\\n' 'last_update_token'\n",
                encoding="utf-8",
            )
            hook.chmod(0o755)
            subprocess.run(["git", "init", "--quiet", str(repository)], check=True)
            subprocess.run(
                ["git", "-C", str(repository), "config", "core.fsmonitor", str(hook)],
                check=True,
            )

            self.assertEqual(no_crs.git_value(repository, "status", "--porcelain=v1"), "")
            self.assertFalse(marker.exists())

    def normalize_phase4(
        self,
        case_id: str,
        event: dict[str, object],
        *,
        raw: dict[str, object] | None = None,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "case_id": case_id,
            "status": "PASS",
            "live_executed": True,
            "observed_rule_ids": [1100301],
        }
        if raw:
            payload.update(raw)
        catalog = no_crs.load_catalog()
        record = no_crs.normalize_case_record(
            payload,
            "apache",
            {case["case_id"]: case for case in no_crs.catalog_cases(catalog)},
            [event],
        )
        self.assertIsNotNone(record)
        return record  # type: ignore[return-value]

    @staticmethod
    def phase4_event(**fields: object) -> dict[str, object]:
        event: dict[str, object] = {
            "connector": "apache",
            "event": "phase4_intervention",
            "message_id": "phase4-1100301",
            "transaction_id": "tx-phase4",
            "rule_id": 1100301,
            "phase": 4,
            "status": "intervened",
        }
        event.update(fields)
        return event

    def test_source_records_accepts_collector_case_list(self) -> None:
        records = no_crs.source_records({
            "cases": [
                {"case_id": "allow_without_marker", "status": "PASS"},
                {"case_id": "deny_header_marker_403", "status": "PASS"},
            ]
        })
        self.assertEqual(
            [record["case_id"] for record in records],
            ["allow_without_marker", "deny_header_marker_403"],
        )

    def test_failed_source_status_alias_cannot_clear_the_source_failure_gate(self) -> None:
        errors = no_crs.status_source_failure_errors(
            {"source_statuses": ["FAILED"], "source_failure": False}
        )
        self.assertTrue(errors)

    def test_missing_source_status_is_a_failed_source(self) -> None:
        self.assertEqual(no_crs.normalize_source_status(None), "FAIL")

    def test_finalize_copies_allowlisted_engine_lifecycle_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-engine-artifacts-") as temporary:
            root = Path(temporary)
            run_dir = root / "run"
            run_dir.mkdir()
            version = root / "engine-version.txt"
            library = root / "engine-library-sha256.txt"
            ruleset = root / "ruleset-sha256.txt"
            counts = root / "transaction-counts.json"
            lifecycle = root / "lifecycle-counters.json"
            version.write_text("git:abc;build:def\n", encoding="utf-8")
            library.write_text("a" * 64 + "\n", encoding="utf-8")
            ruleset.write_text("b" * 64 + "\n", encoding="utf-8")
            no_crs.write_json(counts, {
                "schema_version": 1,
                "connector": "envoy",
                "transactions_observed": 1,
                "transaction_ids": ["tx-1"],
            })
            no_crs.write_json(lifecycle, {
                "schema_version": 1,
                "connector": "envoy",
                "transactions_started": 1,
                "transactions_finished": 1,
                "transactions_destroyed": 1,
                "request_body_finishes": 0,
                "response_body_finishes": 0,
                "interventions_seen": 0,
                "intentional_aborts": 0,
                "unexpected_engine_errors": 0,
            })
            manifest: dict[str, object] = {"artifacts": {}}
            no_crs.copy_engine_lifecycle_artifacts(
                run_dir,
                [
                    f"engine_version={version}",
                    f"engine_library_sha256={library}",
                    f"ruleset_sha256={ruleset}",
                    f"transaction_counts={counts}",
                    f"lifecycle_counters={lifecycle}",
                ],
                "envoy",
                "full_lifecycle",
                manifest,
            )
            artifacts = manifest["artifacts"]
            self.assertEqual(
                artifacts["engine_version"]["path"],
                "engine-version.txt",  # type: ignore[index]
            )
            self.assertTrue((run_dir / "lifecycle-counters.json").is_file())

    def test_engine_lifecycle_artifacts_reject_non_full_lifecycle_profile(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-engine-artifacts-") as temporary:
            root = Path(temporary)
            source = root / "engine-version.txt"
            source.write_text("git:abc;build:def\n", encoding="utf-8")
            with self.assertRaises(no_crs.ContractError):
                no_crs.copy_engine_lifecycle_artifacts(
                    root,
                    [f"engine_version={source}"],
                    "envoy",
                    "generic",
                    {"artifacts": {}},
                )

    def test_engine_version_artifact_rejects_sensitive_or_unbounded_text(self) -> None:
        for content in (
            "Authorization: Bearer untrusted-secret\\n",
            "v" * 513 + "\\n",
        ):
            with self.subTest(content_length=len(content)):
                with tempfile.TemporaryDirectory(prefix="no-crs-engine-artifacts-") as temporary:
                    root = Path(temporary)
                    source = root / "engine-version.txt"
                    source.write_text(content, encoding="utf-8")
                    with self.assertRaises(no_crs.ContractError):
                        no_crs.copy_engine_lifecycle_artifacts(
                            root / "run",
                            [f"engine_version={source}"],
                            "envoy",
                            "full_lifecycle",
                            {"artifacts": {}},
                        )

    def test_protocol_client_artifacts_copy_only_the_payload_free_allowlist(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-protocol-artifacts-") as temporary:
            root = Path(temporary)
            source = root / "source-client"
            source.mkdir()
            (source / "client-version.txt").write_text("curl 8.1.0\n", encoding="utf-8")
            (source / "client-features.txt").write_text("features=HTTP2\n", encoding="utf-8")
            (source / "client-command.txt").write_text(
                "curl --output /dev/null --http2 https://host/[redacted-path]\n", encoding="utf-8"
            )
            no_crs.write_json(source / "client-protocol-observation.json", {
                "schema_version": 1,
                "status": "PASS",
                "requested_protocol": "h2",
                "downstream_protocol": "h2",
                "negotiated_protocol": "h2",
                "transport": "tls_tcp",
                "alpn": "h2",
                "stream_id": 1,
                "fallback_used": False,
            })
            # Arbitrary files must not be copied into a canonical run.
            (source / "response-body.txt").write_text("not copied", encoding="utf-8")
            run_dir = root / "run"
            (run_dir / "inventory").mkdir(parents=True)
            manifest: dict[str, object] = {"artifacts": {}}
            destination = no_crs.copy_protocol_client_artifacts(
                run_dir, str(source), "full_lifecycle", manifest,
            )
            self.assertEqual(run_dir / "inventory" / "protocol-client", destination)
            self.assertTrue((destination / "client-protocol-observation.json").is_file())
            self.assertFalse((destination / "response-body.txt").exists())
            artifacts = manifest["artifacts"]
            self.assertIn("client_protocol_observation", artifacts)  # type: ignore[operator]

    def test_protocol_client_bundle_is_bound_to_the_case_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-protocol-binding-") as temporary:
            root = Path(temporary)
            for name, content in {
                "client-version.txt": "curl 8.1.0\n",
                "client-features.txt": (
                    "curl_executable=curl\n"
                    "curl_version=8.1.0\n"
                    "protocol=h2\n"
                    "features=HTTP2\n"
                    "required_features=HTTP2\n"
                    "missing_features=\n"
                    "required_options=--fail-with-body,--header,--http2,--max-time,--output,--request,--show-error,--silent,--write-out\n"
                    "missing_options=\n"
                    "preflight_status=READY\n"
                    "preflight_reason=\n"
                    "writeout_mode=json\n"
                ),
                "client-command.txt": "curl --fail-with-body --output /dev/null --header [redacted] --http2 https://host/[redacted-path]\n",
            }.items():
                (root / name).write_text(content, encoding="utf-8")
            no_crs.write_json(root / "client-protocol-observation.json", {
                "schema_version": 1,
                "status": "PASS",
                "connector": "nginx",
                "integration_mode": "native-nginx-http-module",
                "run_id": "h2-run",
                "transaction_id": "tx-h2",
                "transport_case_id": "case-h2-identity",
                "rule_id": "1100001",
                "phase": "1",
                "requested_protocol": "h2",
                "downstream_protocol": "h2",
                "negotiated_protocol": "h2",
                "transport": "tls_tcp",
                "alpn": "h2",
                "stream_id": 1,
                "fallback_used": False,
                "http_status": 403,
                "curl_exit_code": 22,
                "transport_error": "http_response_error",
            })
            record: dict[str, object] = {
                "expected_result": "h2_phase1_deny",
                "connector": "nginx",
                "integration_mode": "native-nginx-http-module",
                "run_id": "h2-run",
                "transaction_ids": ["tx-h2"],
                "expected_rule_id": 1100001,
                "phase": 1,
                "stream_id": 1,
                "transport_case_id": "case-h2-identity",
            }
            self.assertEqual(
                no_crs.protocol_client_artifact_errors(root, record, "h2"), [],
            )
            record["run_id"] = "other-run"
            self.assertTrue(no_crs.protocol_client_artifact_errors(root, record, "h2"))

    def test_run_validation_rechecks_a_modern_protocol_pass_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-protocol-recheck-") as temporary:
            root = Path(temporary)
            no_crs.write_json(root / "manifest.json", {"artifacts": {}})
            no_crs.write_jsonl(root / "results.jsonl", [{
                "case_id": "protocol_h2_negotiated",
                "status": "PASS",
                "expected_result": "protocol_h2_negotiated",
                "requested_protocol": "h2",
                "downstream_protocol": "h2",
                "negotiated_protocol": "h2",
            }])
            errors = no_crs.protocol_client_errors(root)
            self.assertTrue(any("protocol client artifact is missing" in error for error in errors))
            self.assertTrue(any("artifact directory is missing" in error for error in errors))

    def test_traefik_hostruntime_projection_is_bound_and_fail_closed(self) -> None:
        context = mock.Mock()
        context.connector = "traefik"
        context.artifact_profile = "full_lifecycle"
        context.host_profile = "native-middleware"
        context.plan = {
            "selection_profile": "traefik_native_h1_v1",
            "downstream_protocol": "http1",
        }
        context.manifest = {
            "run_id": "hostruntime-run",
            "connector_commit": "a" * 40,
            "framework_commit": "b" * 40,
            "integration_mode": "native-traefik-middleware",
        }
        evidence = {name: True for name in no_crs.HOSTRUNTIME_EVIDENCE_FIELDS}
        observations = {
            "schema_version": 1,
            "run_id": context.manifest["run_id"],
            "source_revision": context.manifest["connector_commit"],
            "framework_revision": context.manifest["framework_commit"],
            "integration_mode": context.manifest["integration_mode"],
            "host_profile": context.host_profile,
            "selection_profile": context.plan["selection_profile"],
            "artifact_profile": context.artifact_profile,
            "phase4_mode": "safe",
            "transport_protocol": "http1",
            "process": {"host": {"pid": 1234, "observed_alive": True},
                        "engine": {"pid": 1235, "observed_alive": True}},
            "config": {"plugin_loaded": True, "effective_config_sha256": {
                "static": "c" * 64, "dynamic": "d" * 64, "engine": "e" * 64}},
            "readiness": {"host_port_ready": True, "engine_socket_ready": True},
            "interaction": {"upstream_requests": 3, "request_body_bytes": 12, "response_chunks": 2},
            "result": {"host_outcome_events": 6, "client_observations_verified": True},
            "cleanup": {"processes": True, "upstream_thread": True, "socket": True,
                        "workspaces": True, "verified": True},
        }
        source = {
            "hostruntime_evidence": evidence,
            "hostruntime_observations": observations,
        }
        self.assertIsNone(no_crs.project_traefik_hostruntime_evidence(context, []))
        self.assertEqual(
            no_crs.project_traefik_hostruntime_evidence(context, [source]), evidence,
        )
        mutations = (
            ("process", "host", {"pid": 1234, "observed_alive": False}),
            ("config", "plugin_loaded", False), ("readiness", "host_port_ready", False),
            ("interaction", "upstream_requests", 0), ("result", "host_outcome_events", 0),
            ("cleanup", "workspaces", False),
        )
        for dimension, field, value in mutations:
            changed_observations = dict(observations)
            changed_observations[dimension] = dict(observations[dimension], **{field: value})
            with self.subTest(dimension=dimension), self.assertRaises(no_crs.ContractError):
                no_crs.project_traefik_hostruntime_evidence(context, [
                    dict(source, hostruntime_observations=changed_observations),
                ])
        incomplete = dict(source, hostruntime_evidence=dict(evidence, result_verified=False))
        self.assertFalse(no_crs.project_traefik_hostruntime_evidence(context, [incomplete])["result_verified"])
        for field in ("unexpected", "phase4_mode"):
            changed_observations = dict(observations, **{field: "foreign"})
            with self.subTest(field=field), self.assertRaises(no_crs.ContractError):
                no_crs.project_traefik_hostruntime_evidence(context, [
                    dict(source, hostruntime_observations=changed_observations),
                ])
        for field in ("run_id", "source_revision", "framework_revision", "host_profile",
                      "selection_profile", "integration_mode", "transport_protocol"):
            with self.subTest(field=field):
                changed = dict(source, hostruntime_observations=dict(observations, **{field: "foreign"}))
                with self.assertRaises(no_crs.ContractError):
                    no_crs.project_traefik_hostruntime_evidence(context, [changed])
        with self.assertRaises(no_crs.ContractError):
            no_crs.project_traefik_hostruntime_evidence(context, [source, source])
        with self.assertRaises(no_crs.ContractError):
            no_crs.project_traefik_hostruntime_evidence(context, [
                dict(source, hostruntime_evidence={"cleanup_verified": True}),
            ])
        with self.assertRaises(no_crs.ContractError):
            no_crs.project_traefik_hostruntime_evidence(context, [
                dict(source, hostruntime_observations=dict(observations, cleanup={"verified": False})),
            ])
        with self.assertRaises(no_crs.ContractError):
            no_crs.project_traefik_hostruntime_evidence(context, [
                dict(source, hostruntime_observations=dict(observations, cleanup={"process_stopped": False, "verified": True})),
            ])
        with self.assertRaises(no_crs.ContractError):
            no_crs.project_traefik_hostruntime_evidence(context, [
                dict(source, hostruntime_observations=dict(observations, interaction={})),
            ])

    def test_traefik_mrc1_hostruntime_direct_projection_rechecks_observations(self) -> None:
        context = mock.Mock()
        context.connector = "traefik"
        context.artifact_profile = "full_lifecycle"
        context.host_profile = "classic-mrc1-response-observer"
        context.plan = {"selection_profile": "traefik_mrc1_h1_v1", "downstream_protocol": "http1"}
        context.manifest = {"run_id": "hostruntime-mrc1", "connector_commit": "a" * 40,
                            "framework_commit": "b" * 40, "integration_mode": "forwardAuth"}
        evidence = {name: True for name in no_crs.HOSTRUNTIME_EVIDENCE_FIELDS}
        observations = {
            "schema_version": 1, "run_id": "hostruntime-mrc1", "source_revision": "a" * 40,
            "framework_revision": "b" * 40, "integration_mode": "forwardAuth",
            "host_profile": context.host_profile, "selection_profile": "traefik_mrc1_h1_v1",
            "artifact_profile": "full_lifecycle", "phase4_mode": "safe", "transport_protocol": "http1",
            "process": {"host": {"pid": 1234, "observed_alive": True},
                        "service": {"pid": 1235, "observed_alive": True}, "upstream_thread_alive": True},
            "config": {"check_exit_code": 0, "service_sha256": "c" * 64,
                       "dynamic_sha256": "d" * 64, "rules_sha256": "e" * 64},
            "readiness": {"route_verified": True, "companion_socket_verified": True,
                          "provenance_socket_verified": True},
            "interaction": {"case_ids": ["allow_without_marker"], "transaction_ids": ["tx-1"],
                            "completed_case_count": 1, "expected_case_count": 1},
            "result": {"native_rule_match_verified": True, "sentinel_observation_verified": True,
                       "first_byte_verified": True, "identity_verified": True, "status": "PASS"},
            "cleanup": {"processes": True, "upstream": True, "socket": True,
                        "provenance_socket": True, "verified": True},
        }
        source = {"hostruntime_evidence": evidence, "hostruntime_observations": observations}
        self.assertEqual(no_crs.project_traefik_hostruntime_evidence(context, [source]), evidence)
        mutations = (
            ("process", "upstream_thread_alive", False), ("config", "check_exit_code", 1),
            ("readiness", "route_verified", False), ("interaction", "completed_case_count", 0),
            ("interaction", "case_ids", ["../outside"]), ("result", "status", "FAIL"),
            ("result", "first_byte_verified", False), ("cleanup", "socket", False),
        )
        for dimension, field, value in mutations:
            changed_observations = dict(observations)
            changed_observations[dimension] = dict(observations[dimension], **{field: value})
            with self.subTest(dimension=dimension, field=field), self.assertRaises(no_crs.ContractError):
                no_crs.project_traefik_hostruntime_evidence(context, [
                    dict(source, hostruntime_observations=changed_observations),
                ])
        changed_observations = dict(observations, result=dict(observations["result"], status="FAIL"))
        projected = no_crs.project_traefik_hostruntime_evidence(context, [dict(
            source, hostruntime_observations=changed_observations,
            hostruntime_evidence=dict(evidence, result_verified=False),
        )])
        self.assertFalse(projected["result_verified"])

    def test_traefik_hostruntime_canonical_schema_and_status_roundtrip(self) -> None:
        from modsecurity_connector_tests.test_collect_no_crs_source_helpers import CollectNoCrsSourceHelpersTest

        source = CollectNoCrsSourceHelpersTest().hostruntime_source()
        source.update(connector="traefik", status="NOT_EXECUTED", started=False, requests_sent=False)
        with tempfile.TemporaryDirectory(prefix="traefik-hostruntime-roundtrip-") as temporary:
            root = Path(temporary)
            connector_root = root / "connector"
            connector_root.mkdir()
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest(
                "traefik", integration_mode="native-traefik-middleware",
            )), encoding="utf-8")
            source_path = root / "source.json"
            source_path.write_text(json.dumps(source), encoding="utf-8")
            artifact_args = []
            for name in ("source-events", "stdout-log", "stderr-log", "host-log"):
                path = root / (name + ".log")
                path.write_text("", encoding="utf-8")
                artifact_args.extend(("--" + name, str(path)))
            first_byte_path = root / "first-byte-evidence.json"
            write_evidence(first_byte_path, {
                "schema_version": 1, "evidence_type": "synchronized_first_byte",
                "evidence_origin": "synthetic_harness", "promotion_eligible": False,
                "client_first_byte_received": True, "first_byte_before_response_end": True,
                "first_chunk_size": 1, "upstream_paused": True,
                "upstream_eos_sent_at_first_byte": False, "upstream_response_finished_at_first_byte": False,
                "response_committed": True, "body_bytes_seen": None, "body_bytes_inspected": None,
                "no_full_response_buffering": None, "connector_owned_full_response_buffer": None,
                "transport_protocol": "http1", "body_payload_persisted": False, "outcome": "PASS",
            }, control_root=root)
            run_dir = root / "evidence/traefik/hostruntime-run"
            with mock.patch.object(no_crs, "git_worktree_clean", return_value=True), \
                    mock.patch.object(no_crs, "git_value", side_effect=lambda path, *args:
                                      "b" * 40 if path == no_crs.FRAMEWORK_ROOT else "a" * 40):
                self.assertEqual(no_crs.main([
                    "init", "--connector", "traefik", "--capabilities", str(capability_path),
                    "--run-dir", str(run_dir), "--run-id", "hostruntime-run", "--host-version", "3.6.1",
                    "--artifact-profile", "full_lifecycle", "--host-profile", "native-middleware",
                    "--evidence-stage", "no_crs_baseline", "--downstream-protocol", "http1",
                    "--selection-profile", "traefik_native_h1_v1", "--connector-commit", "a" * 40,
                    "--framework-commit", "b" * 40,
                    "--connector-root", str(connector_root),
                ]), 0)
                self.assertEqual(no_crs.main([
                    "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                    "--source-result", str(source_path), "--stage-rc", "1", "--host-version", "3.6.1",
                    "--first-byte-evidence", str(first_byte_path), *artifact_args,
                    "--connector-root", str(connector_root),
                ]), 1)
            capabilities = no_crs.load_capability_manifest(capability_path, "traefik")
            result_path = run_dir / "result.json"
            result = no_crs.load_json(result_path)
            self.assertEqual(result["hostruntime_evidence"], source["hostruntime_evidence"])
            self.assertEqual(no_crs.schema_errors(run_dir, "traefik", capabilities), [])
            self.assertEqual(no_crs.status_errors(run_dir), [])
            result["hostruntime_evidence"]["cleanup_verified"] = False
            no_crs.write_json(result_path, result)
            self.assertEqual(no_crs.schema_errors(run_dir, "traefik", capabilities), [])
            self.assertIn("hostruntime_evidence is inconsistent with retained lifecycle receipts",
                          no_crs.status_errors(run_dir))
            result["hostruntime_evidence"]["unexpected"] = True
            no_crs.write_json(result_path, result)
            self.assertTrue(no_crs.schema_errors(run_dir, "traefik", capabilities))

    def test_finalizer_validation_includes_protocol_client_evidence(self) -> None:
        self.assertEqual(
            no_crs.FINALIZE_VALIDATION_CHECKS,
            (
                "schema", "completeness", "capability", "claim-policy", "layout",
                "body-payload", "protocol-client", "status",
            ),
        )
        self.assertIn(
            "checks=FINALIZE_VALIDATION_CHECKS",
            inspect.getsource(no_crs.finalize_run),
        )

    def test_makefile_propagates_connector_root_to_finalize_and_validation(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        finalizer_wrapper = (ROOT / "ci" / "tools" / "run-no-crs-finalize.py").read_text(
            encoding="utf-8",
        )
        validation_recipe = makefile.split("define RUN_NO_CRS_CHECK", 1)[1].split("endef", 1)[0]
        finalize_recipe = makefile.split("no-crs-finalize:", 1)[1].split("no-crs-summary:", 1)[0]
        expected = '--connector-root "$(CONNECTOR_ROOT)"'
        self.assertIn(expected, validation_recipe)
        self.assertIn("export CONNECTOR_ROOT", makefile)
        self.assertIn(
            '$(PYTHON) "$(dir $(abspath $(lastword $(MAKEFILE_LIST))))ci/tools/run-no-crs-finalize.py"',
            finalize_recipe,
        )
        self.assertNotIn(expected, finalize_recipe)
        self.assertIn('required_environment_value("CONNECTOR_ROOT")', finalizer_wrapper)
        self.assertIn('"--connector-root",', finalizer_wrapper)
        self.assertIn("subprocess.run(command, check=False, shell=False)", finalizer_wrapper)
        self.assertIn("NO_CRS_ARTIFACT_PROFILE ?= generic", makefile)
        self.assertIn("NO_CRS_PROTOCOL_CLIENT_ARTIFACT_DIR ?=", makefile)
        self.assertIn("NO_CRS_PROTOCOL_CLIENT_ARTIFACT_DIR", finalizer_wrapper)
        self.assertIn('--artifact-profile "$(NO_CRS_ARTIFACT_PROFILE)"', makefile)
        for target in (
            "check-first-byte-before-response-end:",
            "check-no-full-response-buffering:",
            "check-full-lifecycle-event-privacy:",
            "check-full-lifecycle-promotion:",
        ):
            self.assertIn(target, makefile)

    def test_full_lifecycle_validation_uses_run_local_effective_capabilities(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-validation-capabilities-") as temporary:
            root = Path(temporary)
            run_dir = root / "evidence" / "lighttpd" / "selected-native"
            (run_dir / "inventory").mkdir(parents=True)
            no_crs.write_json(
                run_dir / "manifest.json",
                {"artifact_profile": "full_lifecycle"},
            )
            self.assertEqual(
                run_dir / "inventory/capabilities.json",
                no_crs.validation_capabilities_path(
                    root,
                    "lighttpd",
                    run_dir,
                    None,
                ),
            )
            explicit = root / "explicit-capabilities.json"
            self.assertEqual(
                explicit,
                no_crs.validation_capabilities_path(
                    root,
                    "lighttpd",
                    run_dir,
                    str(explicit),
                ),
            )
            generic_run = root / "evidence" / "lighttpd" / "generic"
            generic_run.mkdir(parents=True)
            no_crs.write_json(
                generic_run / "manifest.json",
                {"artifact_profile": "generic"},
            )
            self.assertEqual(
                root / "connectors/lighttpd/capabilities.json",
                no_crs.validation_capabilities_path(
                    root,
                    "lighttpd",
                    generic_run,
                    None,
                ),
            )

    def test_generic_legacy_plan_is_stamped_with_required_canonical_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            plan_path = root / "legacy-generic-plan.json"
            run_dir = root / "evidence/envoy/generic"
            self.assertEqual(no_crs.main([
                "select", "--connector", "envoy", "--capabilities", str(capability_path),
                "--output", str(plan_path),
            ]), 0)
            legacy_plan = no_crs.load_json(plan_path)
            self.assertEqual(legacy_plan["artifact_profile"], "generic")
            legacy_plan.pop("artifact_profile")
            no_crs.write_json(plan_path, legacy_plan)
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--plan", str(plan_path), "--run-dir", str(run_dir), "--run-id", "generic",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stage-rc", "0",
            ]), 0)
            for relative_path in (
                "plan.json", "manifest.json", "inventory/run.json", "result.json",
            ):
                payload = no_crs.load_json(run_dir / relative_path)
                self.assertEqual(payload["artifact_profile"], "generic")
                self.assertEqual(payload["host_profile"], "default")
            self.assertFalse((run_dir / "events.jsonl").exists())
            self.assertFalse((run_dir / "logs/stdout.log").exists())
            self.assertFalse((run_dir / "logs/stderr.log").exists())
            self.assertFalse((run_dir / "logs/host.log").exists())
            self.assertEqual(no_crs.layout_errors(run_dir), [])

            # A profile-less external plan remains a supported init input, but
            # profile-less run artifacts are no longer canonical evidence.
            for schema_name in ("result", "manifest", "inventory"):
                schema = no_crs.load_json(
                    ROOT / f"tests/schemas/no-crs-baseline/{schema_name}.schema.json"
                )
                self.assertTrue(
                    {"artifact_profile", "host_profile"}.issubset(schema["required"])
                )
            result = no_crs.load_json(run_dir / "result.json")
            result.pop("artifact_profile")
            self.assertTrue(any(
                "missing artifact_profile" in error
                for error in no_crs.result_only_summary_errors(result, "envoy")
            ))
            no_crs.write_json(run_dir / "result.json", result)
            manifest_payload = no_crs.load_json(run_dir / "manifest.json")
            manifest_payload["artifacts"]["result"]["sha256"] = no_crs.sha256_file(
                run_dir / "result.json"
            )
            no_crs.write_json(run_dir / "manifest.json", manifest_payload)
            capabilities = no_crs.load_capability_manifest(capability_path, "envoy")
            self.assertTrue(any(
                "artifact_profile" in error
                for error in no_crs.validate_run(
                    run_dir, "envoy", capabilities, tuple(no_crs.VALID_CHECKS),
                )
            ))

    def test_init_persists_an_explicit_host_profile_across_canonical_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-profile-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest("envoy")), encoding="utf-8")
            run_dir = root / "evidence/envoy/profile"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "profile",
                "--host-profile", "ext_proc",
                "--executed-target", "full-lifecycle-envoy-ext-proc",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stage-rc", "77",
            ]), 0)
            for relative_path in ("manifest.json", "inventory/run.json", "result.json"):
                payload = no_crs.load_json(run_dir / relative_path)
                self.assertEqual(payload["host_profile"], "ext_proc")

    def test_full_lifecycle_artifact_profile_requires_host_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            plan_path = root / "full-lifecycle-plan.json"
            run_dir = root / "evidence/envoy/full-lifecycle"
            self.assertEqual(no_crs.main([
                "select", "--connector", "envoy", "--capabilities", str(capability_path),
                "--artifact-profile", "full_lifecycle", "--output", str(plan_path),
            ]), 0)
            plan = no_crs.load_json(plan_path)
            self.assertEqual(plan["artifact_profile"], "full_lifecycle")
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--artifact-profile", "full_lifecycle", "--plan", str(plan_path),
                "--run-dir", str(run_dir), "--run-id", "full-lifecycle",
            ]), 0)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(no_crs.main([
                    "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                    "--stage-rc", "0",
                ]), 1)
            self.assertIn(
                "full_lifecycle artifact profile requires host-produced",
                stderr.getvalue(),
            )

            events_path = root / "events.jsonl"
            stdout_path = root / "stdout.log"
            stderr_path = root / "stderr.log"
            host_log_path = root / "host.log"
            first_byte_path = root / "first-byte-evidence.json"
            events_path.write_text(
                '{"connector":"envoy","integration_mode":"unit-test-host-model"}\n',
                encoding="utf-8",
            )
            for path in (stdout_path, stderr_path, host_log_path):
                path.write_text("", encoding="utf-8")
            write_evidence(first_byte_path, {
                "schema_version": 1,
                "evidence_type": "synchronized_first_byte",
                "evidence_origin": "synthetic_harness",
                "promotion_eligible": False,
                "client_first_byte_received": True,
                "first_byte_before_response_end": True,
                "first_chunk_size": 1,
                "upstream_paused": True,
                "upstream_eos_sent_at_first_byte": False,
                "upstream_response_finished_at_first_byte": False,
                "response_committed": True,
                "body_bytes_seen": None,
                "body_bytes_inspected": None,
                "no_full_response_buffering": None,
                "connector_owned_full_response_buffer": None,
                "transport_protocol": "http1",
                "body_payload_persisted": False,
                "outcome": "PASS",
            }, control_root=root)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--source-events", str(events_path), "--stdout-log", str(stdout_path),
                "--stderr-log", str(stderr_path), "--host-log", str(host_log_path),
                "--first-byte-evidence", str(first_byte_path),
                "--stage-rc", "0",
            ]), 0)
            expected_paths = dict(no_crs.FULL_LIFECYCLE_REQUIRED_ARTIFACTS)
            for name, relative_path in expected_paths.items():
                with self.subTest(artifact=name):
                    self.assertTrue((run_dir / relative_path).is_file())
            for path in ("result.json", "manifest.json", "inventory/run.json"):
                payload = no_crs.load_json(run_dir / path)
                self.assertEqual(payload["artifact_profile"], "full_lifecycle")
            self.assertEqual(no_crs.layout_errors(run_dir), [])
            capabilities = no_crs.load_capability_manifest(capability_path, "envoy")
            self.assertEqual(
                no_crs.validate_run(
                    run_dir, "envoy", capabilities, tuple(no_crs.VALID_CHECKS),
                ),
                [],
            )
            # A selected full-lifecycle run must keep a payload-free barrier
            # artifact even if it makes no P4 streaming claim.  The strict
            # checks must not turn that deliberate NOT_EXECUTED boundary into
            # a demand for synthetic first-byte promotion.
            self.assertEqual(full_lifecycle_check.first_byte_errors(run_dir), [])
            self.assertEqual(
                full_lifecycle_check.no_full_response_buffering_errors(run_dir),
                [],
            )
            self.assertEqual(full_lifecycle_check.promotion_errors(run_dir), [])

    def test_post_execution_missing_evidence_is_fail_not_exit_77(self) -> None:
        source = (ROOT / "ci/lib/connector-smoke-common.sh").read_text(encoding="utf-8")
        block = source[source.index('if [ "$rc" -eq 0 ] && [ "${RUN_ONE_CASE:-0}" = "1" ]'):]
        block = block[:block.index('\n    return "$rc"\n}')]
        self.assertIn('FAIL 1 failed "RUN_ONE_CASE result.json missing after execution"', block)
        self.assertIn("<<'PY_RUN_ONE_CASE' || exit 1", block)
        self.assertIn('FAIL 1 failed "runtime harness produced no case evidence after execution"', block)
        self.assertNotIn("exit 77", block)

    def test_catalog_has_complete_mandatory_core_and_native_rule_contract(self) -> None:
        catalog = no_crs.load_catalog()
        self.assertEqual(no_crs.validate_catalog(catalog), [])
        # Keep the closed case count aligned with the current catalog,
        # including the Traefik P4 allow sentinel case.
        self.assertEqual(len(no_crs.catalog_cases(catalog)), 170)
        by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        self.assertTrue(
            {
                "protocol_h2_negotiated",
                "protocol_h2_no_http1_fallback",
                "protocol_h2c_prior_knowledge",
                "protocol_h3_negotiated",
                "protocol_h3_quic_transport",
                "protocol_h3_no_h2_fallback",
                "protocol_h3_alt_svc_advertised",
                "h2_phase1_deny",
                "h2_phase2_deny",
                "h2_phase3_deny",
                "h2_phase4_safe",
                "h2_phase4_strict",
                "h3_phase1_deny",
                "h3_phase2_deny",
                "h3_phase3_deny",
                "h3_phase4_safe",
                "h3_phase4_strict",
                "h2_parallel_stream_transaction_isolation",
                "h2_deny_does_not_abort_unrelated_stream",
                "h2_parallel_cleanup_balanced",
                "h3_parallel_stream_transaction_isolation",
                "h3_reset_does_not_abort_unrelated_stream",
                "h3_parallel_cleanup_balanced",
                "h2_first_byte_before_response_end",
                "h2_no_full_response_buffering",
                "h3_first_byte_before_response_end",
                "h3_no_full_response_buffering",
                "h2_client_rst_stream",
                "h2_server_rst_stream",
                "h2_upstream_reset",
                "h3_client_stream_cancel",
                "h3_server_stream_reset",
                "h3_upstream_reset",
            }.issubset(by_id)
        )
        self.assertTrue(
            {
                "phase4_rule_observed",
                "phase4_deny_before_commit",
                "phase4_deny_after_commit_log_only",
                "phase4_deny_after_commit_abort",
                "phase4_event_contains_original_status",
                "phase4_event_contains_late_intervention_action",
            }.issubset(set(no_crs.PHASE4_CASE_IDS))
        )
        self.assertTrue(no_crs.FULL_LIFECYCLE_REQUIRED_IDS.issubset(by_id))
        self.assertEqual(
            {
                case_id: by_id[case_id]["request"]["late_intervention_mode"]
                for case_id in (
                    "phase4_deny_after_commit_log_only_minimal",
                    "phase4_deny_after_commit_log_only_safe",
                    "phase4_deny_after_commit_abort_strict",
                )
            },
            {
                "phase4_deny_after_commit_log_only_minimal": "safe",
                "phase4_deny_after_commit_log_only_safe": "safe",
                "phase4_deny_after_commit_abort_strict": "strict",
            },
        )
        self.assertEqual(
            {
                capability
                for case in by_id.values()
                for capability in case["required_capabilities"]
                if capability in {
                    "request_body_incremental_ingest",
                    "response_body_incremental_ingest",
                    "phase4_end_of_stream_evaluation",
                    "no_full_response_buffering",
                    "first_byte_before_response_end",
                    "content_type_scope",
                    "request_body_limits",
                    "response_body_limits",
                    "header_limits",
                    "transport_metadata",
                }
            },
            {
                "request_body_incremental_ingest",
                "response_body_incremental_ingest",
                "phase4_end_of_stream_evaluation",
                "no_full_response_buffering",
                "first_byte_before_response_end",
                "content_type_scope",
                "request_body_limits",
                "response_body_limits",
                "header_limits",
                "transport_metadata",
            },
        )
        self.assertEqual(
            by_id["deny_response_body_marker_403"]["deprecated_alias_for"],
            "phase4_deny_before_commit",
        )
        self.assertEqual(by_id["deny_response_body_marker_403"]["expected_status"], 403)
        self.assertNotIn("runner_case", by_id["deny_response_body_marker_403"])
        self.assertEqual(
            by_id["phase4_deny_before_commit"]["runner_case"],
            "deny_response_body_marker_403.yaml",
        )
        runner_cases = [case for case in no_crs.catalog_cases(catalog) if case.get("runner_case")]
        self.assertEqual(
            {case["case_id"] for case in runner_cases},
            {
                "apache_phase4_off_sentinel",
                "apache_phase4_off_deny",
                "allow_without_marker",
                "deny_header_marker_403",
                "deny_with_alternative_status",
                "transaction_id_present",
                "transaction_id_generated_or_fallback",
                "deny_request_body_marker_403",
                "phase4_deny_before_commit",
                "case_insensitive_header_name",
                "multiple_headers",
                "duplicate_header_names",
                "empty_header_value",
                "log_only",
                "redirect_if_supported",
                "phase3_deny_before_commit",
                "phase3_redirect_before_commit",
            },
        )
        self.assertNotIn("deny_response_header_marker_403", {case["case_id"] for case in runner_cases})
        self.assertEqual(
            by_id["phase3_deny_before_commit"]["runner_case"],
            "full-lifecycle/phase3_deny_before_commit.yaml",
        )
        self.assertEqual(
            by_id["phase3_redirect_before_commit"]["runner_case"],
            "full-lifecycle/phase3_redirect_before_commit.yaml",
        )
        rules = no_crs.RULES_PATH.read_text(encoding="utf-8")
        self.assertIn('REQUEST_HEADERS:X-Modsec-Smoke "@streq block"', rules)
        self.assertIn("id:1100001,phase:1,deny,status:403", rules)
        self.assertIn("id:1100202,phase:3,redirect", rules)
        self.assertNotIn("Include", rules)

    def test_all_declared_runner_cases_materialize_the_full_ruleset_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            audit_log_dir = root / "audit"
            audit_log_dir.mkdir(mode=0o700)
            for catalog_case in no_crs.catalog_cases(no_crs.load_catalog()):
                runner_case = catalog_case.get("runner_case")
                if not runner_case:
                    continue
                case = load_case(no_crs.CATALOG_PATH.parent / str(runner_case))
                output = root / f"{catalog_case['case_id']}.conf"
                write_rules_file(
                    case,
                    output,
                    output_root=root,
                    audit_log_file=root / "audit.log",
                    audit_log_dir=audit_log_dir,
                    rules_preamble_file=no_crs.RULES_PATH,
                )
                content = output.read_text(encoding="utf-8")
                self.assertEqual(content.count("id:1100001,"), 1)
                self.assertIn("id:1100403,", content)
                self.assertNotIn("@@AUDIT_LOG@@", content)

    def test_full_lifecycle_fixtures_are_future_inventory_until_a_host_runs_them(self) -> None:
        catalog = no_crs.load_catalog()
        fixture_cases = [
            case for case in no_crs.catalog_cases(catalog)
            if isinstance(case.get("request"), dict) and case["request"].get("fixture")
        ]
        self.assertGreaterEqual(len(fixture_cases), 8)
        for catalog_case in fixture_cases:
            with self.subTest(case_id=catalog_case["case_id"]):
                fixture_path = no_crs.CATALOG_PATH.parent / catalog_case["request"]["fixture"]
                fixture = load_case(fixture_path)
                self.assertEqual(fixture["status"], "future")
                self.assertEqual(fixture["full_lifecycle"]["evidence_status"], "not_executed_until_real_host")
                if catalog_case["case_id"] in {
                    "phase3_deny_before_commit",
                    "phase3_redirect_before_commit",
                }:
                    self.assertEqual(
                        catalog_case["request"]["fixture"],
                        catalog_case["runner_case"],
                    )
                else:
                    self.assertNotIn("runner_case", catalog_case)

    def test_full_lifecycle_phase2_split_requires_chunk_evidence(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        event = {
            "connector": "apache",
            "transaction_id": "tx-phase2-split",
            "rule_id": 1100101,
            "phase": 2,
            "status": 403,
            "marker_split_across_chunks": True,
            "body_bytes_seen": 27,
            "body_bytes_inspected": 27,
        }
        raw = {
            "case_id": "phase2_marker_split_across_chunks",
            "status": "PASS",
            "live_executed": True,
            "actual_status": 403,
            "observed_rule_ids": [1100101],
            "transaction_id": "tx-phase2-split",
        }
        record = no_crs.normalize_case_record(raw, "apache", case_by_id, [event])
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "PASS")
        missing = dict(event)
        missing.pop("marker_split_across_chunks")
        record = no_crs.normalize_case_record(raw, "apache", case_by_id, [missing])
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")

    def test_phase3_prefers_a_matching_host_confirmed_outcome(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        raw = {
            "case_id": "phase3_deny_before_commit",
            "status": "PASS",
            "live_executed": True,
            "actual_status": 403,
            "transaction_id": "tx-host-outcome",
            "observed_rule_ids": [1100201],
        }
        decision = {
            "connector": "lighttpd",
            "integration_mode": "patched-native-lighttpd",
            "event": "MSCONN_EVENT_RESPONSE_BLOCKED",
            "message_id": "MSCONN_EVENT_RESPONSE_BLOCKED",
            "transaction_id": "tx-host-outcome",
            "rule_id": 1100201,
            "phase": 3,
            "status": "blocked",
            "http_status": 403,
            "original_http_status": 200,
            "visible_http_status": 200,
            "requested_action": "deny",
            "actual_action": "deny",
            "late_intervention": False,
            "headers_sent": False,
            "connection_aborted": False,
            "response_committed": False,
            "transport_result": "",
        }
        outcome = dict(decision)
        outcome.update({"visible_http_status": 403, "transport_result": "http_status"})
        record = no_crs.normalize_case_record(
            raw,
            "lighttpd",
            case_by_id,
            [decision, outcome],
            "patched-native-lighttpd",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["visible_http_status"], 403)

        false_outcome = dict(outcome)
        false_outcome["visible_http_status"] = 429
        record = no_crs.normalize_case_record(
            raw,
            "lighttpd",
            case_by_id,
            [decision, false_outcome],
            "patched-native-lighttpd",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")

        wrong_mode = dict(outcome)
        wrong_mode["integration_mode"] = "stock-lighttpd-plugin"
        record = no_crs.normalize_case_record(
            raw,
            "lighttpd",
            case_by_id,
            [wrong_mode],
            "patched-native-lighttpd",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")
        self.assertIn("integration_mode", record["reason"])

        not_executed = dict(raw)
        not_executed.update({"status": "NOT_EXECUTED", "live_executed": False})
        record = no_crs.normalize_case_record(
            not_executed,
            "lighttpd",
            case_by_id,
            [wrong_mode],
            "patched-native-lighttpd",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "NOT_EXECUTED")

    def test_full_lifecycle_first_byte_proof_requires_a_causal_barrier_event(self) -> None:
        event = self.phase4_event(
            marker_split_across_chunks=True,
            end_of_stream_evaluation=True,
            no_full_response_buffering=True,
            client_first_byte_received=True,
            first_byte_before_response_end=True,
            first_chunk_size=17,
            upstream_paused=True,
            upstream_eos_sent_at_first_byte=False,
            upstream_response_finished_at_first_byte=False,
            response_committed=True,
            body_bytes_seen=17,
            body_bytes_inspected=17,
        )
        record = self.normalize_phase4("phase4_first_byte_before_response_end", event)
        self.assertEqual(record["status"], "PASS")
        missing_barrier = dict(event)
        missing_barrier.pop("upstream_response_finished_at_first_byte")
        record = self.normalize_phase4("phase4_first_byte_before_response_end", missing_barrier)
        self.assertEqual(record["status"], "FAIL")
        buffered = dict(event)
        buffered["upstream_response_finished_at_first_byte"] = True
        record = self.normalize_phase4("phase4_no_full_response_buffering", buffered)
        self.assertEqual(record["status"], "FAIL")

    def test_first_byte_cases_choose_the_barrier_event_after_an_ordinary_phase4_event(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        ordinary = self.phase4_event(
            actual_action="log_only",
            body_bytes_seen=27,
            body_bytes_inspected=27,
            response_committed=True,
        )
        barrier = self.phase4_event(
            transaction_id="tx-streaming-barrier",
            actual_action="log_only",
            no_full_response_buffering=True,
            client_first_byte_received=True,
            first_byte_before_response_end=True,
            first_chunk_size=17,
            upstream_paused=True,
            upstream_eos_sent_at_first_byte=False,
            upstream_response_finished_at_first_byte=False,
            response_committed=True,
            body_bytes_seen=44,
            body_bytes_inspected=44,
        )
        for case_id in (
            "phase4_first_byte_before_response_end",
            "phase4_no_full_response_buffering",
        ):
            with self.subTest(case_id=case_id):
                record = no_crs.normalize_case_record(
                    {
                        "case_id": case_id,
                        "status": "PASS",
                        "live_executed": True,
                        "observed_rule_ids": [1100301],
                        # The first-byte helper has a separate event stream;
                        # do not rely on a transaction ID to associate it.
                        "first_byte_before_response_end": True,
                        "first_chunk_size": 17,
                        "upstream_paused": True,
                        "upstream_eos_sent_at_first_byte": False,
                        "upstream_response_finished_at_first_byte": False,
                        "response_committed": True,
                        "body_bytes_seen": 44,
                        "body_bytes_inspected": 44,
                        "no_full_response_buffering": True,
                    },
                    "apache",
                    case_by_id,
                    [ordinary, barrier],
                )
                self.assertIsNotNone(record)
                self.assertEqual(record["status"], "PASS")
                self.assertIn("first_byte_before_response_end", record["observed_event_fields"])

    def test_end_of_stream_case_chooses_the_causal_eos_event(self) -> None:
        catalog = no_crs.load_catalog()
        case = next(
            item for item in no_crs.catalog_cases(catalog)
            if item["case_id"] == "phase4_end_of_stream_evaluation"
        )
        early_decision = self.phase4_event(
            transaction_id="tx-eos",
            requested_action="deny",
            actual_action="deny",
            eos_seen=False,
        )
        causal_eos = self.phase4_event(
            transaction_id="tx-eos",
            requested_action="deny",
            actual_action="log_only",
            late_intervention=True,
            late_intervention_mode="safe",
            end_of_stream_evaluation=True,
            eos_seen=True,
        )
        self.assertIs(
            causal_eos,
            no_crs.event_for_case(
                [early_decision, causal_eos], 1100301, case, ["tx-eos"],
            ),
        )

    def test_marker_split_case_chooses_event_with_split_and_eos(self) -> None:
        case = next(
            item for item in no_crs.catalog_cases(no_crs.load_catalog())
            if item["case_id"] == "phase4_marker_split_across_chunks"
        )
        decision = self.phase4_event(
            transaction_id="tx-split",
            requested_action="deny",
            actual_action="log_only",
            late_intervention=True,
            late_intervention_mode="safe",
        )
        eos_only = dict(decision, end_of_stream_evaluation=True)
        split_eos = dict(eos_only, marker_split_across_chunks=True)
        self.assertIs(
            split_eos,
            no_crs.event_for_case([decision, eos_only, split_eos], 1100301, case, ["tx-split"]),
        )
        self.assertFalse(no_crs.phase4_event_matches_outcome(eos_only, case["expected_result"]))

    def test_synchronized_upstream_emits_payload_free_barrier_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="first-byte-probe-") as temporary:
            root = Path(temporary)
            output = root / "first-byte-evidence.json"
            with SynchronizedStreamingUpstream() as upstream:
                address = upstream.address
                evidence = run_client_barrier(
                    target_host=address.host,
                    target_port=address.port,
                    upstream=upstream,
                    host_metadata={
                        "response_committed": True,
                        "body_bytes_seen": 17,
                        "body_bytes_inspected": 17,
                        "no_full_response_buffering": True,
                        "connector_owned_full_response_buffer": False,
                    },
                )
            self.assertEqual(first_byte_evidence_errors(evidence, require_complete_proof=True), [])
            self.assertEqual(evidence["evidence_origin"], "synthetic_harness")
            self.assertFalse(evidence["promotion_eligible"])
            self.assertTrue(evidence["client_first_byte_received"])
            self.assertTrue(evidence["upstream_paused"])
            self.assertFalse(evidence["upstream_eos_sent_at_first_byte"])
            self.assertGreater(evidence["first_chunk_size"], 0)
            write_evidence(output, evidence, control_root=root)
            serialized = output.read_text(encoding="utf-8")
            self.assertNotIn("first-byte-prefix", serialized)
            self.assertNotIn("no-crs-response-body-marker", serialized)

    def test_synthetic_first_byte_evidence_cannot_promote_cases(self) -> None:
        records = [
            {
                "case_id": "phase4_first_byte_before_response_end",
                "status": "PASS",
                "operation_status": "ok",
                "reason": "synthetic test fixture",
            },
            {
                "case_id": "phase4_no_full_response_buffering",
                "status": "PASS",
                "operation_status": "ok",
                "reason": "synthetic test fixture",
            },
        ]
        no_crs.prevent_synthetic_first_byte_promotion(
            records, {"evidence_origin": "synthetic_harness"}
        )
        self.assertEqual([record["status"] for record in records], ["FAIL", "FAIL"])
        self.assertTrue(all("cannot promote" in record["reason"] for record in records))

    def test_control_file_port_validation_prevents_invalid_loopback_connections(self) -> None:
        for invalid_port in (True, False, 0, -1, 65536, "8080", 1.5, None):
            with self.subTest(invalid_port=invalid_port):
                with mock.patch.object(socket, "create_connection") as create_connection:
                    with self.assertRaises(ValueError):
                        connect_control_file_loopback({"upstream_port": invalid_port}, timeout=2.0)
                create_connection.assert_not_called()

        with mock.patch.object(socket, "create_connection", return_value=mock.sentinel.connection) as create_connection:
            connection = connect_control_file_loopback({"upstream_port": 8080}, timeout=2.0)
        self.assertIs(mock.sentinel.connection, connection)
        create_connection.assert_called_once_with(("127.0.0.1", 8080), timeout=2.0)

    def test_control_file_daemon_pauses_until_the_harness_releases_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="first-byte-daemon-") as temporary:
            root = Path(temporary)
            ready = root / "ready.json"
            paused = root / "paused.json"
            release = root / "release"
            server_evidence = root / "server-evidence.json"
            failures: list[Exception] = []

            def serve() -> None:
                try:
                    serve_with_control_files(
                        control_root=root,
                        ready_file=ready,
                        paused_file=paused,
                        release_file=release,
                        server_evidence_file=server_evidence,
                        timeout=5.0,
                    )
                except Exception as exc:  # capture daemon-thread failures for assertions
                    failures.append(exc)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            deadline = time.monotonic() + 2.0
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.is_file())
            address = json.loads(ready.read_text(encoding="utf-8"))
            self.assertEqual(address["upstream_host"], "127.0.0.1")
            self.assertIsInstance(address["upstream_port"], int)
            with connect_control_file_loopback(address, timeout=2.0) as client:
                client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                received = bytearray()
                while b"\r\n\r\n" not in received or not received.split(b"\r\n\r\n", 1)[1]:
                    received.extend(client.recv(4096))
                deadline = time.monotonic() + 2.0
                while not paused.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(paused.is_file())
                paused_payload = json.loads(paused.read_text(encoding="utf-8"))
                self.assertTrue(paused_payload["upstream_paused"])
                self.assertFalse(paused_payload["upstream_eos_sent"])
                self.assertGreater(paused_payload["first_chunk_size"], 0)
                merged = merge_first_byte_evidence(
                    paused_payload,
                    client_first_byte_received=True,
                    evidence_origin="real_host",
                    host_metadata={
                        "response_committed": True,
                        "body_bytes_seen": paused_payload["first_chunk_size"],
                        "body_bytes_inspected": paused_payload["first_chunk_size"],
                        "no_full_response_buffering": True,
                        "connector_owned_full_response_buffer": False,
                    },
                )
                self.assertEqual(
                    first_byte_evidence_errors(
                        merged, require_real_host=True, require_complete_proof=True
                    ), []
                )
                release.touch()
                while client.recv(4096):
                    continue
            thread.join(timeout=3.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(failures, [])
            daemon_evidence = json.loads(server_evidence.read_text(encoding="utf-8"))
            self.assertTrue(daemon_evidence["upstream_eos_sent"])
            self.assertNotIn("no-crs-response-body-marker", json.dumps(daemon_evidence))

    def test_merge_cli_uses_only_client_file_size_and_writes_payload_free_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="first-byte-merge-") as temporary:
            root = Path(temporary)
            paused = root / "paused.json"
            client_output = root / "client-body.bin"
            metadata = root / "host-metadata.json"
            output = root / "first-byte-evidence.json"
            paused.write_text(json.dumps({
                "schema_version": 1,
                "evidence_type": "synchronized_upstream_paused",
                "first_chunk_size": 7,
                "upstream_paused": True,
                "upstream_eos_sent": False,
                "body_payload_persisted": False,
            }), encoding="utf-8")
            client_output.write_bytes(b"payload-is-never-read")
            metadata.write_text(json.dumps({
                "response_committed": True,
                "body_bytes_seen": 7,
                "body_bytes_inspected": 7,
                "no_full_response_buffering": True,
                "connector_owned_full_response_buffer": False,
            }), encoding="utf-8")
            self.assertEqual(streaming_main([
                "--merge-evidence", "--control-root", str(root), "--paused-file", str(paused),
                "--client-first-byte-file", str(client_output),
                "--host-metadata-json", str(metadata), "--evidence-origin", "real_host",
                "--output", str(output),
            ]), 0)
            serialized = output.read_text(encoding="utf-8")
            self.assertNotIn("payload-is-never-read", serialized)
            evidence = json.loads(serialized)
            self.assertEqual(first_byte_evidence_errors(
                evidence, require_real_host=True, require_complete_proof=True
            ), [])

    def build_full_lifecycle_phase4_run(self, root: Path) -> Path:
        connector = "envoy"
        run_id = "real-host"
        integration_mode = "envoy_ext_proc"
        capability_path = root / "capabilities.json"
        capability_path.write_text(
            json.dumps(manifest(
                connector,
                executable=set(no_crs.CAPABILITIES),
                integration_mode=integration_mode,
            )),
            encoding="utf-8",
        )
        run_dir = root / f"evidence/{connector}/{run_id}"
        self.assertEqual(no_crs.main([
            "init", "--connector", connector, "--capabilities", str(capability_path),
            "--artifact-profile", "full_lifecycle", "--run-dir", str(run_dir),
            "--run-id", run_id, "--host-version", "1.0", "--libmodsecurity-version", "3.0",
        ]), 0)
        event = {
            "connector": connector,
            "run_id": run_id,
            "integration_mode": integration_mode,
            "event": "phase4_intervention",
            "message_id": "phase4-first-byte",
            "transaction_id": "tx-first-byte",
            "rule_id": 1100301,
            "phase": 4,
            "status": "intervened",
            "no_full_response_buffering": True,
            "client_first_byte_received": True,
            "first_byte_before_response_end": True,
            "first_chunk_size": 17,
            "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False,
            "response_committed": True,
            "body_bytes_seen": 17,
            "body_bytes_inspected": 17,
        }
        events_path = root / "events.jsonl"
        events_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        source_path = root / "source-results.json"
        source_path.write_text(json.dumps({"status": "PASS", "cases": [
            {
                "case_id": "phase4_first_byte_before_response_end",
                "status": "PASS", "live_executed": True,
                "observed_rule_ids": [1100301], "transaction_id": "tx-first-byte",
            },
            {
                "case_id": "phase4_no_full_response_buffering",
                "status": "PASS", "live_executed": True,
                "observed_rule_ids": [1100301], "transaction_id": "tx-first-byte",
            },
        ]}), encoding="utf-8")
        stdout_path = root / "stdout.log"
        stderr_path = root / "stderr.log"
        host_log_path = root / "host.log"
        for path in (stdout_path, stderr_path, host_log_path):
            path.write_text("", encoding="utf-8")
        first_byte_path = root / "first-byte-evidence.json"
        write_evidence(first_byte_path, {
            "schema_version": 1,
            "evidence_type": "synchronized_first_byte",
            "evidence_origin": "real_host",
            "promotion_eligible": True,
            "client_first_byte_received": True,
            "first_byte_before_response_end": True,
            "first_chunk_size": 17,
            "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False,
            "response_committed": True,
            "body_bytes_seen": 17,
            "body_bytes_inspected": 17,
            "no_full_response_buffering": True,
            "connector_owned_full_response_buffer": False,
            "transport_protocol": "http1",
            "body_payload_persisted": False,
            "outcome": "PASS",
        }, control_root=root)
        self.assertEqual(no_crs.main([
            "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
            "--source-result", str(source_path), "--source-events", str(events_path),
            "--stdout-log", str(stdout_path), "--stderr-log", str(stderr_path),
            "--host-log", str(host_log_path), "--first-byte-evidence", str(first_byte_path),
            "--stage-rc", "0", "--host-version", "1.0", "--libmodsecurity-version", "3.0",
        ]), 0)
        return run_dir

    def assert_full_lifecycle_identity_rejected(self, run_dir: Path) -> None:
        self.assertTrue(full_lifecycle_check.first_byte_errors(run_dir))
        self.assertTrue(full_lifecycle_check.no_full_response_buffering_errors(run_dir))
        self.assertTrue(full_lifecycle_check.promotion_errors(run_dir))

    def test_full_lifecycle_checker_accepts_selected_workload_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="full-lifecycle-check-") as temporary:
            run_dir = self.build_full_lifecycle_phase4_run(Path(temporary))
            self.assertEqual(full_lifecycle_check.first_byte_errors(run_dir), [])
            self.assertEqual(full_lifecycle_check.no_full_response_buffering_errors(run_dir), [])
            self.assertEqual(full_lifecycle_check.event_privacy_errors(run_dir), [])
            self.assertEqual(full_lifecycle_check.promotion_errors(run_dir), [])

    def test_full_lifecycle_checker_rejects_foreign_or_missing_event_identity(self) -> None:
        mutations = {
            "foreign_connector": ("connector", "nginx"),
            "foreign_run": ("run_id", "foreign-run"),
            "missing_run": ("run_id", None),
            "foreign_integration_mode": ("integration_mode", "unit-test-host-model"),
            "foreign_transaction": ("transaction_id", "tx-foreign"),
            "missing_transaction": ("transaction_id", None),
        }
        for name, (field, value) in mutations.items():
            with self.subTest(identity=name), tempfile.TemporaryDirectory(
                prefix="full-lifecycle-identity-"
            ) as temporary:
                run_dir = self.build_full_lifecycle_phase4_run(Path(temporary))
                events_path = run_dir / "events.jsonl"
                event = json.loads(events_path.read_text(encoding="utf-8").splitlines()[0])
                if value is None:
                    event.pop(field, None)
                else:
                    event[field] = value
                events_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
                self.assert_full_lifecycle_identity_rejected(run_dir)

    def test_full_lifecycle_checker_rejects_result_manifest_identity_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="full-lifecycle-identity-") as temporary:
            run_dir = self.build_full_lifecycle_phase4_run(Path(temporary))
            manifest_path = run_dir / "manifest.json"
            manifest_payload = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest_payload["run_id"] = "foreign-run"
            manifest_path.write_text(json.dumps(manifest_payload), encoding="utf-8")
            self.assert_full_lifecycle_identity_rejected(run_dir)

    def test_full_lifecycle_checker_rejects_selected_phase4_record_identity_mismatch(self) -> None:
        mutations = {
            "foreign_run": ("run_id", "foreign-run"),
            "foreign_integration_mode": ("integration_mode", "unit-test-host-model"),
        }
        for name, (field, value) in mutations.items():
            with self.subTest(identity=name), tempfile.TemporaryDirectory(
                prefix="full-lifecycle-identity-"
            ) as temporary:
                run_dir = self.build_full_lifecycle_phase4_run(Path(temporary))
                records_path = run_dir / "results.jsonl"
                records = [
                    json.loads(line)
                    for line in records_path.read_text(encoding="utf-8").splitlines()
                ]
                first_byte_record = next(
                    record
                    for record in records
                    if record.get("case_id") == "phase4_first_byte_before_response_end"
                )
                first_byte_record[field] = value
                records_path.write_text(
                    "\n".join(json.dumps(record) for record in records) + "\n",
                    encoding="utf-8",
                )
                first_byte_errors = full_lifecycle_check.first_byte_errors(run_dir)
                self.assertTrue(any(
                    "selected workload identity" in error for error in first_byte_errors
                ))
                self.assert_full_lifecycle_identity_rejected(run_dir)

    def test_full_lifecycle_late_modes_require_their_actual_runtime_mode(self) -> None:
        base = {
            "http_status": 403,
            "requested_action": "deny",
            "original_http_status": 200,
            "visible_http_status": 200,
            "late_intervention": True,
            "headers_sent": True,
        }
        # The retained minimal case ID is a Safe-mode legacy identity.
        safe = self.phase4_event(
            **base,
            actual_action="log_only",
            late_intervention_mode="safe",
            connection_aborted=False,
        )
        for case_id in (
            "phase4_deny_after_commit_log_only_minimal",
            "phase4_deny_after_commit_log_only_safe",
        ):
            with self.subTest(case_id=case_id, mode="safe"):
                self.assertEqual(
                    self.normalize_phase4(
                        case_id, safe, raw={"actual_status": 200},
                    )["status"],
                    "PASS",
                )
            for wrong_mode in ("minimal", "off", "strict"):
                wrong = dict(safe, late_intervention_mode=wrong_mode)
                with self.subTest(case_id=case_id, mode=wrong_mode):
                    self.assertEqual(
                        self.normalize_phase4(
                            case_id, wrong, raw={"actual_status": 200},
                        )["status"],
                        "FAIL",
                    )
        strict = self.phase4_event(
            **base,
            actual_action="abort_connection",
            late_intervention_mode="strict",
            connection_aborted=True,
            transport_result="connection_aborted",
        )
        self.assertEqual(
            self.normalize_phase4("phase4_deny_after_commit_abort_strict", strict)["status"],
            "PASS",
        )

    def test_selection_is_capability_driven(self) -> None:
        payload = manifest(executable={"request_headers", "phase1", "deny", "request_body_buffered", "phase2"})
        payload["capabilities"]["request_body_buffered"]["state"] = "implemented_not_asserted"  # type: ignore[index]
        payload["capabilities"]["phase2"]["state"] = "configured_not_exercised"  # type: ignore[index]
        plan = no_crs.select_cases("envoy", payload, no_crs.load_catalog())
        by_id = {item["case_id"]: item for item in plan["cases"]}
        self.assertEqual(by_id["deny_request_body_marker_403"]["selection_status"], "SELECTED")
        self.assertEqual(by_id["deny_response_header_marker_403"]["selection_status"], "UNSUPPORTED")
        self.assertEqual(no_crs.capability_cell({
            "capabilities_verified": [], "capability_states": {"phase4": "not_implemented"},
        }, "phase4"), "NOT IMPLEMENTED")
        self.assertEqual(no_crs.capability_cell({
            "capabilities_verified": [], "capability_states": {"phase3": "implemented_not_asserted"},
        }, "phase3"), "IMPLEMENTED, NOT ASSERTED")

    def test_full_lifecycle_cases_stay_not_executed_without_the_new_host_capability(self) -> None:
        catalog = no_crs.load_catalog()
        case = next(
            item for item in no_crs.catalog_cases(catalog)
            if item["case_id"] == "phase4_first_byte_before_response_end"
        )
        payload = manifest(executable=set(case["required_capabilities"]))
        payload["capabilities"]["first_byte_before_response_end"]["state"] = "not_implemented"  # type: ignore[index]
        payload["capabilities"]["first_byte_before_response_end"]["reason"] = "unit-test no host barrier driver"  # type: ignore[index]
        plan = no_crs.select_cases("envoy", payload, catalog)
        by_id = {item["case_id"]: item for item in plan["cases"]}
        self.assertEqual(
            by_id["phase4_first_byte_before_response_end"]["selection_status"],
            "NOT_EXECUTED",
        )

    def test_phase4_selection_keeps_not_implemented_distinct_from_host_unsupported(self) -> None:
        executable = {
            "response_body_buffered", "phase4", "phase4_rule_evaluation", "event_jsonl",
            "phase4_pre_commit_deny", "deny", "late_intervention_status_metadata",
        }
        lighttpd = manifest("lighttpd", executable=executable)
        lighttpd["capabilities"]["phase4_pre_commit_deny"]["state"] = "not_implemented"  # type: ignore[index]
        lighttpd["capabilities"]["phase4_pre_commit_deny"]["reason"] = "unit-test missing implementation"  # type: ignore[index]
        plan = no_crs.select_cases("lighttpd", lighttpd, no_crs.load_catalog())
        by_id = {item["case_id"]: item for item in plan["cases"]}
        self.assertEqual(by_id["phase4_deny_before_commit"]["selection_status"], "NOT_EXECUTED")

        envoy = manifest("envoy", executable=executable)
        envoy["capabilities"]["phase4"]["state"] = "unsupported_by_host_model"  # type: ignore[index]
        envoy["capabilities"]["phase4"]["reason"] = "unit-test host boundary"  # type: ignore[index]
        plan = no_crs.select_cases("envoy", envoy, no_crs.load_catalog())
        by_id = {item["case_id"]: item for item in plan["cases"]}
        self.assertEqual(by_id["phase4_rule_observed"]["selection_status"], "UNSUPPORTED")

    def test_incremental_phase4_rule_observation_keeps_buffering_and_enforcement_separate(self) -> None:
        capabilities = manifest("apache", executable={
            "phase4", "phase4_rule_evaluation", "event_jsonl",
            "phase4_pre_commit_deny", "deny", "late_intervention_status_metadata",
        })
        capabilities["capabilities"]["response_body_buffered"] = {
            "state": "not_implemented",
            "reason": "incremental host does not buffer the complete response",
        }
        catalog = no_crs.load_catalog()
        self.assertEqual(no_crs.validate_catalog(catalog), [])
        plan = no_crs.select_cases("apache", capabilities, catalog)
        selected = {case["case_id"]: case for case in plan["cases"]}
        observation = selected["phase4_rule_observed"]
        self.assertEqual(observation["selection_status"], "SELECTED")
        self.assertEqual(
            set(observation["required_capabilities"]),
            {"phase4", "phase4_rule_evaluation", "event_jsonl"},
        )
        self.assertEqual(
            selected["phase4_deny_before_commit"]["selection_status"], "NOT_EXECUTED"
        )
        self.assertIn(
            "response_body_buffered",
            selected["phase4_deny_before_commit"]["required_capabilities"],
        )
        record = self.normalize_phase4(
            "phase4_rule_observed",
            self.phase4_event(),
            raw={"actual_status": 200},
        )
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(
            no_crs.pass_case_capability_errors([record], capabilities["capabilities"]), []
        )
        self.assertFalse(
            no_crs.response_body_enforcement_verified({"phase4_rule_observed"})
        )
        blocked_record = dict(record, required_capabilities=["response_body_buffered"])
        self.assertTrue(
            no_crs.pass_case_capability_errors([blocked_record], capabilities["capabilities"])
        )

    def test_phase4_normalizer_observes_rule_without_rewriting_a_visible_200(self) -> None:
        record = self.normalize_phase4(
            "phase4_rule_observed",
            self.phase4_event(
                visible_http_status=200,
                original_http_status=200,
                response_started=True,
                body_truncated=False,
            ),
            raw={"actual_status": 200},
        )
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["actual_status"], 200)
        self.assertEqual(record["visible_http_status"], 200)
        self.assertTrue(record["response_started"])
        self.assertFalse(record["body_truncated"])

    def test_phase4_log_extraction_projects_only_runtime_metadata(self) -> None:
        evidence = phase4_runtime_evidence({
            "wanted_action": "deny",
            "actual_action": "connection_abort",
            "waf_status": 403,
            "upstream_status": 200,
            "client_status": 200,
            "intervention": True,
            "header_sent": True,
            "response_started": True,
            "response_body_seen": True,
            "response_body_truncated": False,
            "strict_abort": True,
            "observed_transport_result": "aborted",
            "response_body": "must-not-be-projected",
        })
        self.assertEqual(evidence["requested_action"], "deny")
        self.assertEqual(evidence["actual_action"], "abort_connection")
        self.assertEqual(evidence["http_status"], 403)
        self.assertEqual(evidence["original_http_status"], 200)
        self.assertEqual(evidence["visible_http_status"], 200)
        self.assertTrue(evidence["late_intervention"])
        self.assertTrue(evidence["headers_sent"])
        self.assertTrue(evidence["response_started"])
        self.assertTrue(evidence["body_started"])
        self.assertFalse(evidence["body_truncated"])
        self.assertTrue(evidence["connection_aborted"])
        self.assertEqual(evidence["transport_result"], "connection_aborted")
        self.assertNotIn("response_committed", evidence)
        self.assertNotIn("response_body", evidence)

    def test_unexecuted_apache_off_rows_need_no_run_or_source_binding(self) -> None:
        for case_id, expected in (("apache_phase4_off_sentinel", "apache_off_sentinel"),
                                  ("apache_phase4_off_deny", "apache_off_deny")):
            for status in ("NOT_EXECUTED", "BLOCKED", "UNSUPPORTED", "NOT_APPLICABLE"):
                with self.subTest(case_id=case_id, status=status):
                    record = {"case_id": case_id, "connector": "apache", "expected_result": expected,
                              "status": status, "live_executed": False}
                    result, _ = no_crs.status_record_facts([record])
                    result.update(run_id="canonical-run", connector_commit="a" * 40)
                    self.assertEqual(no_crs.status_record_consistency_errors(result, [record])[0], [])

    def test_claimed_apache_off_evidence_requires_canonical_run_and_source(self) -> None:
        message = "Apache off proof differs from the canonical run or source revision"
        for case_id, expected in (("apache_phase4_off_sentinel", "apache_off_sentinel"),
                                  ("apache_phase4_off_deny", "apache_off_deny")):
            for claim in ({"status": "PASS"}, {"live_executed": True}, {"apache_off_proof": {}}):
                for binding in ({}, {"run_id": "foreign-run", "source_revision": "a" * 40},
                                {"run_id": "canonical-run", "source_revision": "b" * 40}):
                    with self.subTest(case_id=case_id, claim=claim, binding=binding):
                        record = {"case_id": case_id, "connector": "apache", "expected_result": expected,
                                  "status": "NOT_EXECUTED", "live_executed": False, **claim, **binding}
                        result, _ = no_crs.status_record_facts([record])
                        result.update(run_id="canonical-run", connector_commit="a" * 40)
                        errors, _ = no_crs.status_record_consistency_errors(result, [record])
                        self.assertIn(message, errors)

    def test_explicit_off_mode_survives_phase4_metadata_projection(self) -> None:
        for field in ("late_intervention_mode", "phase4_mode"):
            with self.subTest(field=field):
                self.assertEqual(phase4_runtime_evidence({field: "off"}),
                                 {"late_intervention_mode": "off"})
                self.assertNotIn("late_intervention_mode",
                                 phase4_runtime_evidence({field: "invalid-mode"}))

    def test_explicit_off_mode_survives_canonical_case_normalization(self) -> None:
        for mode, expected in (("off", "off"), ("invalid-mode", None)):
            with self.subTest(mode=mode):
                self.assertEqual(no_crs.normalize_late_intervention_mode(mode), expected)
                event = self.phase4_event(late_intervention_mode=mode)
                record = self.normalize_phase4("phase4_rule_observed", event)
                self.assertEqual(record["late_intervention_mode"], expected)

    def test_explicit_off_mode_is_valid_at_all_canonical_evidence_boundaries(self) -> None:
        schemas = ROOT / "tests/schemas/no-crs-baseline"
        event_schema = no_crs.load_json(schemas / "event.schema.json")
        case_schema = no_crs.load_json(schemas / "case-result.schema.json")
        result_schema = no_crs.load_json(schemas / "result.schema.json")
        mode_schemas = (
            event_schema["properties"]["late_intervention_mode"],
            case_schema["properties"]["late_intervention_mode"],
            result_schema["$defs"]["phase4_case_result"]["properties"]["late_intervention_mode"],
        )
        for schema in mode_schemas:
            for mode in ("off", "minimal", "safe", "strict"):
                with self.subTest(schema=schema, mode=mode):
                    self.assertEqual(no_crs.json_schema_errors(mode, schema), [])
            self.assertTrue(no_crs.json_schema_errors("invalid-mode", schema))
        event = {"connector": "apache", "transaction_id": "off-target", "phase": 4,
                 "event": "phase4_intervention", "message_id": "MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
                 "rule_id": 1100301,
                 "requested_action": "deny", "actual_action": "deny",
                 "response_committed": True, "eos_seen": True,
                 "late_intervention_mode": "off"}
        self.assertEqual(no_crs.canonical_event_errors(event, connector="apache"), [])
        event["late_intervention_mode"] = "invalid-mode"
        self.assertTrue(no_crs.canonical_event_errors(event, connector="apache"))

    def test_phase4_log_extraction_projects_full_lifecycle_metadata_without_payload(self) -> None:
        evidence = phase4_runtime_evidence({
            "late_intervention_mode": "safe",
            "content_type_scope": "out-of-scope",
            "body_limit_outcome": "process-partial",
            "marker_split_across_chunks": True,
            "end_of_stream_evaluation": True,
            "no_full_response_buffering": True,
            "first_byte_before_response_end": True,
            "client_first_byte_received": True,
            "first_chunk_size": 17,
            "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False,
            "transport_protocol": "HTTP/1.1",
            "transfer_encoding": "Content-Length",
            "connection_reused": True,
            "client_aborted": False,
            "upstream_aborted": False,
            "response_body": "must-not-be-projected",
        })
        self.assertEqual(evidence["late_intervention_mode"], "safe")
        self.assertEqual(evidence["content_type_scope"], "out_of_scope")
        self.assertEqual(evidence["body_limit_outcome"], "process_partial")
        self.assertTrue(evidence["marker_split_across_chunks"])
        self.assertTrue(evidence["end_of_stream_evaluation"])
        self.assertTrue(evidence["no_full_response_buffering"])
        self.assertTrue(evidence["first_byte_before_response_end"])
        self.assertTrue(evidence["client_first_byte_received"])
        self.assertEqual(evidence["first_chunk_size"], 17)
        self.assertTrue(evidence["upstream_paused"])
        self.assertFalse(evidence["upstream_eos_sent_at_first_byte"])
        self.assertFalse(evidence["upstream_response_finished_at_first_byte"])
        self.assertEqual(evidence["transport_protocol"], "http1")
        self.assertEqual(evidence["transfer_encoding"], "content_length")
        self.assertNotIn("response_body", evidence)

    def test_phase4_log_extraction_projects_bounded_protocol_provenance(self) -> None:
        evidence = phase4_runtime_evidence({
            "actual_action": "stream_reset",
            "observed_transport_result": "stream-reset",
            "requested_protocol": "HTTP/3",
            "downstream_protocol": "h3",
            "upstream_protocol": "HTTP/1.1",
            "negotiated_protocol": "HTTP/3",
            "network_transport": "QUIC/UDP",
            "negotiated_alpn": "h3",
            "http3_stream_id": "0",
            "quic_connection_id_present": True,
            "quic_version": "v1",
            "fallback_used": False,
            "stream_reset_observed": True,
            "stream_reset_code": "H3_REQUEST_CANCELLED",
            # A raw QUIC CID is deliberately never projected into a canonical
            # result.  A non-reversible bounded digest is permitted.
            "connection_id": "raw-quic-connection-id",
            "response_body": "must-not-be-projected",
        })
        self.assertEqual(evidence["actual_action"], "stream_reset")
        self.assertEqual(evidence["transport_result"], "stream_reset")
        self.assertEqual(evidence["requested_protocol"], "h3")
        self.assertEqual(evidence["negotiated_protocol"], "h3")
        self.assertEqual(evidence["transport"], "quic_udp")
        self.assertEqual(evidence["alpn"], "h3")
        self.assertEqual(evidence["stream_id"], 0)
        self.assertTrue(evidence["quic_connection_id_present"])
        self.assertFalse(evidence["fallback_used"])
        self.assertTrue(evidence["stream_reset"])
        self.assertNotIn("connection_id", evidence)
        self.assertNotIn("response_body", evidence)

    def test_phase4_pre_commit_deny_requires_uncommitted_headers(self) -> None:
        event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        record = self.normalize_phase4(
            "phase4_deny_before_commit", event, raw={"actual_status": 403},
        )
        self.assertEqual(record["status"], "PASS")
        record = self.normalize_phase4(
            "phase4_deny_before_commit", {**event, "headers_sent": True},
            raw={"actual_status": 403},
        )
        self.assertEqual(record["status"], "FAIL")

    def test_phase4_log_only_requires_late_runtime_evidence(self) -> None:
        event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="log_only",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            headers_sent=True,
            connection_aborted=False,
        )
        record = self.normalize_phase4(
            "phase4_deny_after_commit_log_only", event, raw={"actual_status": 200},
        )
        self.assertEqual(record["status"], "PASS")
        without_late = dict(event)
        without_late.pop("late_intervention")
        record = self.normalize_phase4(
            "phase4_deny_after_commit_log_only", without_late, raw={"actual_status": 200},
        )
        self.assertEqual(record["status"], "FAIL")
        missing_rule = dict(event)
        missing_rule["rule_id"] = 1100302
        record = self.normalize_phase4(
            "phase4_deny_after_commit_log_only", missing_rule, raw={"actual_status": 200},
        )
        self.assertEqual(record["status"], "FAIL")

    def test_phase4_normalizer_binds_multiple_events_by_transaction_id(self) -> None:
        pre_commit = self.phase4_event(
            transaction_id="tx-pre",
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        log_only = self.phase4_event(
            transaction_id="tx-safe",
            http_status=403,
            requested_action="deny",
            actual_action="log_only",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            headers_sent=True,
            connection_aborted=False,
        )
        catalog = no_crs.load_catalog()
        record = no_crs.normalize_case_record(
            {
                "case_id": "phase4_deny_after_commit_log_only",
                "status": "PASS",
                "live_executed": True,
                "observed_rule_ids": [1100301],
                "transaction_id": "tx-safe",
                "actual_status": 200,
            },
            "apache",
            {case["case_id"]: case for case in no_crs.catalog_cases(catalog)},
            [pre_commit, log_only],
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "PASS")
        self.assertEqual(record["visible_http_status"], 200)

    def test_phase4_abort_requires_a_real_abort_action(self) -> None:
        event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="abort_connection",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            headers_sent=True,
            connection_aborted=True,
        )
        record = self.normalize_phase4("phase4_deny_after_commit_abort", event)
        self.assertEqual(record["status"], "PASS")
        record = self.normalize_phase4(
            "phase4_deny_after_commit_abort", {**event, "connection_aborted": False},
        )
        self.assertEqual(record["status"], "FAIL")
        record = self.normalize_phase4(
            "phase4_deny_after_commit_abort", {**event, "actual_action": "log_only"},
        )
        self.assertEqual(record["status"], "FAIL")

    def test_phase4_client_status_matches_visible_status_when_observable(self) -> None:
        pre_commit = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        self.assertEqual(
            self.normalize_phase4(
                "phase4_deny_before_commit", pre_commit, raw={"actual_status": 200},
            )["status"],
            "FAIL",
        )
        log_only = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="log_only",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            headers_sent=True,
            connection_aborted=False,
        )
        self.assertEqual(
            self.normalize_phase4(
                "phase4_deny_after_commit_log_only", log_only, raw={"actual_status": 403},
            )["status"],
            "FAIL",
        )

        abort = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="abort_connection",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            headers_sent=True,
            connection_aborted=True,
        )
        # A connection-reset transport has no observable final HTTP response,
        # so a supplied status is not compared to the already-visible status.
        self.assertEqual(
            self.normalize_phase4(
                "phase4_deny_after_commit_abort",
                abort,
                raw={"actual_status": 418, "transport_result": "connection_aborted"},
            )["status"],
            "PASS",
        )
        self.assertEqual(
            self.normalize_phase4(
                "phase4_deny_after_commit_abort",
                abort,
                raw={"actual_status": 418, "transport_result": "http_status"},
            )["status"],
            "FAIL",
        )

    def test_phase4_pass_rejects_an_event_from_a_different_integration_mode(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        event = self.phase4_event(
            integration_mode="compatibility-mode",
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        record = no_crs.normalize_case_record(
            {
                "case_id": "phase4_deny_before_commit",
                "status": "PASS",
                "live_executed": True,
                "actual_status": 403,
                "observed_rule_ids": [1100301],
            },
            "apache",
            case_by_id,
            [event],
            "native-mode",
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")
        self.assertIn("integration_mode", record["reason"])

    def test_response_body_verification_requires_an_enforcement_outcome(self) -> None:
        self.assertFalse(no_crs.response_body_enforcement_verified({"phase4_rule_observed"}))
        self.assertFalse(
            no_crs.response_body_enforcement_verified(
                {"phase4_deny_after_commit_log_only"}
            )
        )
        self.assertTrue(
            no_crs.response_body_enforcement_verified({"phase4_deny_before_commit"})
        )
        self.assertTrue(
            no_crs.response_body_enforcement_verified(
                {"phase4_deny_after_commit_abort"}
            )
        )

    def test_phase4_content_type_pass_requires_the_catalog_expected_status(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        event = self.phase4_event(
            http_status=500,
            original_http_status=500,
            visible_http_status=500,
            content_type="image/png",
            content_type_scope="out_of_scope",
            transport_result="http_status",
        )
        record = no_crs.normalize_case_record(
            {
                "case_id": "phase4_out_of_scope_content_type",
                "status": "PASS",
                "live_executed": True,
                "actual_status": 500,
            },
            "apache",
            case_by_id,
            [event],
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")
        self.assertIn("expected status", record["reason"])

    def test_phase4_metadata_cases_require_actions_and_statuses_from_the_event(self) -> None:
        pre_commit = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            late_intervention=False,
            headers_sent=False,
            connection_aborted=False,
        )
        self.assertEqual(
            self.normalize_phase4("phase4_event_contains_original_status", pre_commit)["status"],
            "PASS",
        )
        self.assertEqual(
            self.normalize_phase4("phase4_event_contains_late_intervention_action", pre_commit)["status"],
            "PASS",
        )
        for field in ("requested_action", "actual_action", "original_http_status", "visible_http_status"):
            with self.subTest(field=field):
                event = dict(pre_commit)
                event.pop(field)
                case_id = (
                    "phase4_event_contains_late_intervention_action"
                    if field in {"requested_action", "actual_action"}
                    else "phase4_event_contains_original_status"
                )
                self.assertEqual(self.normalize_phase4(case_id, event)["status"], "FAIL")

    def test_phase4_normalizer_rejects_unknown_or_payload_event_fields(self) -> None:
        event = self.phase4_event(visible_http_status=200, original_http_status=200)
        for field, value in (
            ("unreviewed_field", "unexpected"),
            ("response_body", "no-crs-response-body-marker"),
            ("matched_value", "sensitive match"),
        ):
            with self.subTest(field=field):
                self.assertEqual(
                    self.normalize_phase4("phase4_rule_observed", {**event, field: value})["status"],
                    "FAIL",
                )
        for field in ("event", "message_id"):
            with self.subTest(missing_phase4_identity=field):
                missing = dict(event)
                missing.pop(field)
                self.assertTrue(any(
                    f"{field}: phase-4 events require a non-empty string" in error
                    for error in no_crs.canonical_event_errors(missing)
                ))
                self.assertEqual(
                    self.normalize_phase4("phase4_rule_observed", missing)["status"],
                    "FAIL",
                )

    def test_common_bounded_event_metadata_is_accepted_without_payload(self) -> None:
        event = {
            "timestamp": "2026-07-11T00:00:00Z",
            "level": "warn",
            "message_id": "MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
            "message": "Phase 4 intervention occurred after response output started.",
            "event": "phase4_intervention",
            "connector": "apache",
            "transaction_id": "tx-common-event",
            "phase": "response_body",
            "status": "blocked",
            "action": "log_only",
            "requested_action": "deny",
            "actual_action": "log_only",
            "http_status": 403,
            "original_http_status": 200,
            "visible_http_status": 200,
            "transport_result": "log_only",
            "http_reason_phrase": "Forbidden",
            "http_default_message": "Forbidden",
            "rule_id": "1100301",
            "reason": "late_intervention",
            "method": "GET",
            "uri": "/no-crs/response",
            "client_ip": "127.0.0.1",
            "content_type": "text/plain",
            "body_bytes_seen": 12,
            "body_bytes_inspected": 12,
            "late_intervention": True,
            "response_started": True,
            "response_committed": True,
            "headers_sent": True,
            "body_started": True,
            "body_truncated": False,
            "connection_aborted": False,
            "redacted": True,
            "truncated": False,
            "sequence": 1,
            "previous_event_hash": 0,
            "event_hash": 1,
        }
        self.assertEqual(no_crs.canonical_event_errors(event, connector="apache"), [])
        initialized_common_event = {
            **event,
            "timestamp": "",
            "level": "info",
            "message_id": "",
            "message": "",
            "event": "",
            "transaction_id": "",
            "phase": "connection",
            "status": "ok",
            "action": "",
            "requested_action": "",
            "actual_action": "",
            "transport_result": "",
            "http_reason_phrase": "",
            "http_default_message": "",
            "rule_id": "",
            "reason": "",
            "method": "",
            "uri": "",
            "client_ip": "",
            "content_type": "",
            "body_bytes_seen": 0,
            "body_bytes_inspected": 0,
            "late_intervention": False,
            "response_started": False,
            "response_committed": False,
            "headers_sent": False,
            "body_started": False,
            "body_truncated": False,
            "connection_aborted": False,
            "redacted": False,
            "truncated": False,
            "sequence": 0,
            "previous_event_hash": 0,
            "event_hash": 0,
        }
        self.assertEqual(no_crs.canonical_event_errors(
            initialized_common_event, connector="apache",
        ), [])
        self.assertTrue(no_crs.canonical_event_errors({
            **event,
            "response_body": "no-crs-response-body-marker",
        }, connector="apache"))

    def test_common_phase_labels_normalize_to_closed_canonical_phase_values(self) -> None:
        expected = {
            "connection": 0,
            "uri": 1,
            "request_headers": 1,
            "request_body": 2,
            "response_headers": 3,
            "response_body": 4,
            "logging": 5,
        }
        for label, phase in expected.items():
            with self.subTest(label=label):
                self.assertEqual(phase, no_crs.normalize_canonical_phase(label))
                self.assertEqual(phase, no_crs.canonicalize_event_phase({"phase": label})["phase"])
        for value in (True, -1, 6, "6", "response-body", "unknown"):
            with self.subTest(value=value):
                self.assertIsNone(no_crs.normalize_canonical_phase(value))
        self.assertTrue(any(
            "unsupported Common/canonical phase" in error
            for error in no_crs.canonical_event_errors({
                "connector": "apache", "phase": "response-body",
            })
        ))

    def test_common_response_body_label_matches_phase4_evidence(self) -> None:
        event = self.phase4_event(
            phase="response_body",
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        self.assertTrue(no_crs.phase4_event_matches_outcome(event, "deny_before_commit"))
        self.assertEqual(
            self.normalize_phase4(
                "phase4_deny_before_commit", event, raw={"actual_status": 403},
            )["status"],
            "PASS",
        )

    def test_phase4_statuses_and_legacy_alias_are_never_promoted_without_evidence(self) -> None:
        event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="deny",
            original_http_status=200,
            visible_http_status=403,
            headers_sent=False,
            connection_aborted=False,
        )
        for status in ("UNSUPPORTED", "NOT_EXECUTED"):
            with self.subTest(status=status):
                record = self.normalize_phase4(
                    "phase4_deny_before_commit", event, raw={"status": status},
                )
                self.assertEqual(status, record["status"])

        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        alias = self.normalize_phase4(
            "deny_response_body_marker_403", event, raw={"actual_status": 403},
        )
        self.assertEqual(alias["status"], "PASS")
        failed_target = dict(alias)
        failed_target.update({"case_id": "phase4_deny_before_commit", "status": "FAIL"})
        records = [alias, failed_target]
        no_crs.resolve_deprecated_aliases(records, case_by_id)
        self.assertEqual(records[0]["status"], "FAIL")

        target = self.normalize_phase4(
            "phase4_deny_before_commit", event, raw={"actual_status": 403},
        )
        records = [dict(alias, status="NOT_EXECUTED"), target]
        no_crs.resolve_deprecated_aliases(records, case_by_id)
        self.assertEqual(records[0]["status"], "PASS")
        self.assertEqual(records[0]["expected_result"], "legacy_phase4_deny_before_commit")

    def test_valid_phase4_outcomes_derive_only_their_narrower_facts(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        plan = no_crs.select_cases(
            "apache", manifest("apache", executable=set(no_crs.CAPABILITIES)), catalog,
        )
        outcomes = (
            (
                "phase4_deny_before_commit",
                self.phase4_event(
                    http_status=403,
                    requested_action="deny",
                    actual_action="deny",
                    original_http_status=200,
                    visible_http_status=403,
                    late_intervention=False,
                    headers_sent=False,
                    connection_aborted=False,
                ),
                {"actual_status": 403},
                {"phase4_deny_after_commit_log_only", "phase4_deny_after_commit_abort"},
            ),
            (
                "phase4_deny_after_commit_log_only",
                self.phase4_event(
                    http_status=403,
                    requested_action="deny",
                    actual_action="log_only",
                    original_http_status=200,
                    visible_http_status=200,
                    late_intervention=True,
                    headers_sent=True,
                    connection_aborted=False,
                ),
                {"actual_status": 200},
                {"phase4_deny_before_commit", "phase4_deny_after_commit_abort"},
            ),
            (
                "phase4_deny_after_commit_abort",
                self.phase4_event(
                    http_status=403,
                    requested_action="deny",
                    actual_action="abort_connection",
                    original_http_status=200,
                    visible_http_status=200,
                    late_intervention=True,
                    headers_sent=True,
                    connection_aborted=True,
                ),
                {"transport_result": "connection_aborted"},
                {"phase4_deny_before_commit", "phase4_deny_after_commit_log_only"},
            ),
        )
        for base_case_id, event, raw, absent_outcomes in outcomes:
            with self.subTest(base_case_id=base_case_id):
                base = self.normalize_phase4(base_case_id, event, raw=raw)
                self.assertEqual(base["status"], "PASS")
                records = [base]
                no_crs.append_derived_phase4_records(records, plan, case_by_id, [event])
                by_id = {record["case_id"]: record for record in records}
                self.assertEqual(by_id["phase4_rule_observed"]["status"], "PASS")
                self.assertEqual(by_id["phase4_event_contains_original_status"]["status"], "PASS")
                self.assertEqual(by_id["phase4_event_contains_late_intervention_action"]["status"], "PASS")
                self.assertTrue(absent_outcomes.isdisjoint(by_id))

    def test_valid_safe_and_legacy_phase4_host_evidence_derives_narrower_facts(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        plan = no_crs.select_cases(
            "apache", manifest("apache", executable=set(no_crs.CAPABILITIES)), catalog,
        )
        for base_case_id, mode in (
            ("phase4_deny_after_commit_log_only_minimal", "safe"),
            ("phase4_deny_after_commit_log_only_safe", "safe"),
        ):
            with self.subTest(base_case_id=base_case_id):
                event = self.phase4_event(
                    http_status=403,
                    requested_action="deny",
                    actual_action="log_only",
                    original_http_status=200,
                    visible_http_status=200,
                    late_intervention=True,
                    late_intervention_mode=mode,
                    headers_sent=True,
                    body_started=True,
                    response_committed=True,
                    connection_aborted=False,
                    transport_result="log_only",
                )
                base = self.normalize_phase4(
                    base_case_id, event, raw={"actual_status": 200},
                )
                self.assertEqual(base["status"], "PASS")
                self.assertIs(base["live_executed"], True)
                records = [base]
                no_crs.append_derived_phase4_records(records, plan, case_by_id, [event])
                by_id = {record["case_id"]: record for record in records}
                self.assertEqual(by_id["phase4_rule_observed"]["status"], "PASS")
                self.assertEqual(by_id["phase4_event_contains_original_status"]["status"], "PASS")
                self.assertEqual(by_id["phase4_event_contains_late_intervention_action"]["status"], "PASS")

    def test_phase4_derivation_does_not_promote_unexecuted_or_strict_outcomes(self) -> None:
        catalog = no_crs.load_catalog()
        case_by_id = {case["case_id"]: case for case in no_crs.catalog_cases(catalog)}
        plan = no_crs.select_cases(
            "apache", manifest("apache", executable=set(no_crs.CAPABILITIES)), catalog,
        )
        safe_event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="log_only",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            late_intervention_mode="safe",
            headers_sent=True,
            body_started=True,
            response_committed=True,
            connection_aborted=False,
            transport_result="log_only",
        )
        safe = self.normalize_phase4(
            "phase4_deny_after_commit_log_only_safe", safe_event, raw={"actual_status": 200},
        )
        self.assertEqual(safe["status"], "PASS")
        unexecuted = dict(safe, status="NOT_EXECUTED", live_executed=False)
        records = [unexecuted]
        no_crs.append_derived_phase4_records(records, plan, case_by_id, [safe_event])
        self.assertNotIn(
            "phase4_rule_observed", {record["case_id"] for record in records},
        )

        strict_event = self.phase4_event(
            http_status=403,
            requested_action="deny",
            actual_action="abort_connection",
            original_http_status=200,
            visible_http_status=200,
            late_intervention=True,
            late_intervention_mode="strict",
            headers_sent=True,
            body_started=True,
            response_committed=True,
            connection_aborted=True,
            transport_result="connection_aborted",
        )
        strict = self.normalize_phase4("phase4_deny_after_commit_abort_strict", strict_event)
        self.assertEqual(strict["status"], "PASS")
        records = [strict]
        no_crs.append_derived_phase4_records(records, plan, case_by_id, [strict_event])
        self.assertNotIn(
            "phase4_rule_observed", {record["case_id"] for record in records},
        )

    def test_phase1_deny_remains_strict(self) -> None:
        catalog = no_crs.load_catalog()
        record = no_crs.normalize_case_record(
            {
                "case_id": "deny_header_marker_403",
                "status": "PASS",
                "live_executed": True,
                "actual_status": 200,
                "observed_rule_ids": [1100001],
            },
            "apache",
            {case["case_id"]: case for case in no_crs.catalog_cases(catalog)},
            [{
                "connector": "apache", "transaction_id": "tx-phase1", "rule_id": 1100001,
                "phase": 1, "status": "blocked",
            }],
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["status"], "FAIL")

    def test_protocol_contract_normalizes_h3_without_rewriting_legacy_transport_protocol(self) -> None:
        self.assertEqual(no_crs.normalize_semantic_value("negotiated_protocol", "HTTP/3"), "h3")
        self.assertEqual(no_crs.normalize_semantic_value("transport", "QUIC/UDP"), "quic_udp")
        self.assertEqual(no_crs.normalize_semantic_value("transport_protocol", "HTTP/2"), "http2")
        self.assertIsNone(no_crs.normalize_semantic_value("transport_protocol", "HTTP/3"))

        event = no_crs.canonicalize_event_protocol_provenance({
            "connector": "envoy",
            "requested_protocol": "HTTP/3",
            "downstream_protocol": "HTTP/3",
            "negotiated_protocol": "HTTP/3",
            "transport": "QUIC/UDP",
            "alpn": "h3",
            "stream_id": "0",
            "transport_case_id": "case-h3-normalization",
            "fallback_used": False,
            "quic_connection_id_present": True,
            "quic_version": "v1",
            # Empty Common defaults remain explicitly non-promoting.
            "connection_id": "",
            "upstream_protocol": "",
        })
        self.assertEqual(event["requested_protocol"], "h3")
        self.assertEqual(event["negotiated_protocol"], "h3")
        self.assertEqual(event["transport"], "quic_udp")
        self.assertEqual(event["stream_id"], 0)
        self.assertEqual(event["transport_case_id"], "case-h3-normalization")
        self.assertEqual(event["connection_id"], "")
        with self.assertRaises(no_crs.ContractError):
            no_crs.canonicalize_event_protocol_provenance({
                "transport_case_id": "contains a request payload",
            })

    def test_h3_protocol_pass_requires_event_provenance_and_no_fallback(self) -> None:
        event = {
            "connector": "envoy",
            "run_id": "h3-run",
            "integration_mode": "envoy_ext_proc",
            "event": "phase4_intervention",
            "message_id": "h3-reset",
            "transaction_id": "tx-h3",
            "rule_id": 1100301,
            "phase": 4,
            "status": "intervened",
            "requested_action": "deny",
            "actual_action": "stream_reset",
            "requested_protocol": "h3",
            "downstream_protocol": "h3",
            "upstream_protocol": "http1",
            "negotiated_protocol": "h3",
            "transport": "quic_udp",
            "alpn": "h3",
            "stream_id": 0,
            "transport_case_id": "case-h3-provenance",
            "quic_connection_id_present": True,
            "quic_version": "v1",
            "fallback_used": False,
            "stream_reset": True,
            "stream_reset_code": "H3_REQUEST_CANCELLED",
            "connection_aborted": False,
            "transport_result": "stream_reset",
        }
        record = {
            "connector": "envoy",
            "run_id": "h3-run",
            "integration_mode": "envoy_ext_proc",
            "phase": 4,
            "transaction_ids": ["tx-h3"],
            "expected_rule_id": 1100301,
            "observed_rule_ids": [1100301],
            "expected_result": "connection_aborted_strict",
            "requested_action": "deny",
            "actual_action": "stream_reset",
            "requested_protocol": "h3",
            "downstream_protocol": "h3",
            "upstream_protocol": "http1",
            "negotiated_protocol": "h3",
            "transport": "quic_udp",
            "alpn": "h3",
            "stream_id": 0,
            "transport_case_id": "case-h3-provenance",
            "connection_id": None,
            "connection_reused": None,
            "quic_connection_id_present": True,
            "quic_version": "v1",
            "fallback_used": False,
            "stream_reset": True,
            "stream_reset_code": "H3_REQUEST_CANCELLED",
            "connection_aborted": False,
            "transport_result": "stream_reset",
        }
        self.assertEqual(
            no_crs.protocol_pass_errors(
                record,
                event,
                expected_run_id="h3-run",
                expected_integration_mode="envoy_ext_proc",
                required_protocol="h3",
            ),
            [],
        )

        h2_event = dict(event)
        h2_event.update({
            "requested_protocol": "h2",
            "downstream_protocol": "h2",
            "negotiated_protocol": "h2",
            "transport": "tls_tcp",
            "alpn": "h2",
            "stream_id": 1,
            "transport_case_id": "case-h2-provenance",
        })
        h2_event.pop("quic_connection_id_present")
        h2_event.pop("quic_version")
        h2_record = dict(record)
        h2_record.update({
            "requested_protocol": "h2",
            "downstream_protocol": "h2",
            "negotiated_protocol": "h2",
            "transport": "tls_tcp",
            "alpn": "h2",
            "stream_id": 1,
            "transport_case_id": "case-h2-provenance",
            "quic_connection_id_present": None,
            "quic_version": None,
        })
        self.assertEqual(
            no_crs.protocol_pass_errors(
                h2_record,
                h2_event,
                expected_run_id="h3-run",
                expected_integration_mode="envoy_ext_proc",
                required_protocol="h2",
            ),
            [],
        )

        fallback_record = dict(record)
        fallback_event = dict(event)
        fallback_record["fallback_used"] = True
        fallback_event["fallback_used"] = True
        errors = no_crs.protocol_pass_errors(
            fallback_record,
            fallback_event,
            expected_run_id="h3-run",
            expected_integration_mode="envoy_ext_proc",
            required_protocol="h3",
        )
        self.assertTrue(any("fallback_used=false" in error for error in errors))

        # A catalog protocol profile alone is non-promoting: it cannot pass
        # merely because a source record has a rule/status outcome.
        missing = no_crs.protocol_pass_errors(
            {**record, **dict.fromkeys(no_crs.PROTOCOL_CLAIM_FIELDS)},
            event,
            required_protocol="h3",
        )
        self.assertTrue(any("protocol_profile" in error for error in missing))

    def test_quic_protocol_events_reject_raw_connection_ids(self) -> None:
        event = {
            "connector": "envoy",
            "downstream_protocol": "h3",
            "negotiated_protocol": "h3",
            "transport": "quic_udp",
            "connection_id": "raw-quic-connection-id",
        }
        self.assertTrue(any(
            "raw QUIC connection identifiers" in error
            for error in no_crs.canonical_event_errors(event)
        ))
        event["connection_id"] = "sha256:" + ("a" * 32)
        self.assertEqual(no_crs.canonical_event_errors(event), [])

    def test_zero_exit_without_case_evidence_is_not_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/run-1"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-1", "--host-version", "1.0",
            ]), 0)
            self.assertFalse((run_dir / "result.json").exists())
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stage-rc", "0", "--host-version", "1.0",
            ]), 0)
            result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "NOT_EXECUTED")
            self.assertEqual(result["cases_passed"], 0)
            self.assertFalse(result["requests_sent"])
            tampered = dict(result)
            tampered.pop("status_counts")
            no_crs.write_json(run_dir / "result.json", tampered)
            schema_errors = no_crs.schema_errors(run_dir, "envoy", no_crs.load_capability_manifest(capability_path, "envoy"))
            self.assertTrue(any("missing required property status_counts" in error for error in schema_errors))
            self.assertEqual(no_crs.main([
                "validate", "--evidence-root", str(run_dir), "--connector", "envoy",
                "--capabilities", str(capability_path), "--check", "schema",
            ]), 1)
            tampered = json.loads(json.dumps(result))
            tampered.pop("evidence_stages")
            no_crs.write_json(run_dir / "result.json", tampered)
            schema_errors = no_crs.schema_errors(
                run_dir, "envoy", no_crs.load_capability_manifest(capability_path, "envoy")
            )
            self.assertTrue(any("missing required property evidence_stages" in error for error in schema_errors))
            no_crs.write_json(run_dir / "result.json", result)
            manifest_payload = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            original_manifest = dict(manifest_payload)
            fake_commit = "f" * 40
            result["connector_commit"] = fake_commit
            manifest_payload["connector_commit"] = fake_commit
            no_crs.write_json(run_dir / "result.json", result)
            no_crs.write_json(run_dir / "manifest.json", manifest_payload)
            self.assertTrue(any("result/inventory connector_commit mismatch" in error for error in no_crs.status_errors(run_dir)))
            result["connector_commit"] = original_manifest["connector_commit"]
            no_crs.write_json(run_dir / "result.json", result)
            no_crs.write_json(run_dir / "manifest.json", original_manifest)
            (run_dir / "raw").mkdir()
            (run_dir / "raw/untracked.log").write_text("untracked\n", encoding="utf-8")
            self.assertTrue(any("unmanifested artifact" in error for error in no_crs.layout_errors(run_dir)))

    def test_schemas_reject_unreviewed_result_and_case_fields(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/strict-schema"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "strict-schema", "--host-version", "1.0",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stage-rc", "0", "--host-version", "1.0",
            ]), 0)
            capabilities = no_crs.load_capability_manifest(capability_path, "envoy")
            result = no_crs.load_json(run_dir / "result.json")
            self.assertIsInstance(result, dict)
            result["unreviewed_result_field"] = "must be rejected"  # type: ignore[index]
            no_crs.write_json(run_dir / "result.json", result)
            self.assertTrue(any(
                "result.json schema: $: unexpected property unreviewed_result_field" in error
                for error in no_crs.schema_errors(run_dir, "envoy", capabilities)
            ))

            result.pop("unreviewed_result_field")  # type: ignore[union-attr]
            no_crs.write_json(run_dir / "result.json", result)
            records = no_crs.read_jsonl(run_dir / "results.jsonl")
            self.assertTrue(records)
            records[0]["unreviewed_case_field"] = "must be rejected"
            no_crs.write_jsonl(run_dir / "results.jsonl", records)
            self.assertTrue(any(
                "results.jsonl[0] schema: $: unexpected property unreviewed_case_field" in error
                for error in no_crs.schema_errors(run_dir, "envoy", capabilities)
            ))

    def test_init_requires_fresh_run_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "already-created"
            run_dir.mkdir()
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-existing",
            ]), 1)

    def test_validator_rejects_evidence_from_other_current_commits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/stale-commit"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "stale-commit",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stage-rc", "0", "--host-version", "1.0",
            ]), 0)
            fake_commit = "f" * 40
            for name in ("result.json", "manifest.json", "inventory/run.json"):
                path = run_dir / name
                payload = json.loads(path.read_text(encoding="utf-8"))
                payload["connector_commit"] = fake_commit
                payload["framework_commit"] = fake_commit
                no_crs.write_json(path, payload)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = no_crs.main([
                    "validate", "--evidence-root", str(run_dir), "--connector", "envoy",
                    "--connector-root", str(ROOT.parents[1]),
                    "--capabilities", str(capability_path), "--check", "status",
                ])
            self.assertEqual(rc, 1)
            self.assertIn("does not match current", stderr.getvalue())

    def test_init_rejects_symlink_in_run_parent_chain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            real_parent = root / "real-parent"
            real_parent.mkdir()
            linked_parent = root / "linked-parent"
            linked_parent.symlink_to(real_parent, target_is_directory=True)
            run_dir = linked_parent / "envoy/run-parent-link"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-parent-link",
            ]), 1)
            self.assertFalse((real_parent / "envoy/run-parent-link").exists())

    def test_run_directory_parent_must_be_private(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-run-parent-") as temporary:
            root = Path(temporary)
            private_parent = root / "private"
            private_parent.mkdir(mode=0o700)
            no_crs.safe_run_dir(private_parent / "legitimate-run")

            public_parent = root / "public"
            public_parent.mkdir(mode=0o777)
            public_parent.chmod(0o777)
            with self.assertRaisesRegex(
                no_crs.ContractError,
                "run-dir parent must not be publicly writable",
            ):
                no_crs.safe_run_dir(public_parent / "rejected-run")

    def test_run_directory_rejects_shared_tmp_root(self) -> None:
        shared_tmp_root = Path("/").joinpath("tmp")
        with self.assertRaisesRegex(no_crs.ContractError, "unsafe run-dir: /tmp"):
            no_crs.safe_run_dir(shared_tmp_root)

    def test_init_rejects_tampered_same_connector_plan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_payload = manifest()
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(capability_payload), encoding="utf-8")
            plan = no_crs.select_cases("envoy", capability_payload, no_crs.load_catalog())
            plan["cases"][0]["selection_status"] = "UNSUPPORTED"
            plan_path = root / "tampered-plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            run_dir = root / "evidence/envoy/tampered"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--plan", str(plan_path), "--run-dir", str(run_dir), "--run-id", "tampered",
            ]), 1)
            self.assertFalse(run_dir.exists())

    def test_finalize_refuses_symlink_log_destination_without_touching_victim(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/run-symlink"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-symlink",
            ]), 0)
            victim = root / "victim.txt"
            victim.write_text("do-not-overwrite\n", encoding="utf-8")
            source_log = root / "source.log"
            source_log.write_text("observed stdout\n", encoding="utf-8")
            (run_dir / "logs/stdout.log").symlink_to(victim)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--stdout-log", str(source_log), "--stage-rc", "0",
            ]), 1)
            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-overwrite\n")
            self.assertTrue((run_dir / "logs/stdout.log").is_symlink())
            self.assertTrue(any("symlink" in error for error in no_crs.layout_errors(run_dir)))

    def test_finalize_rejects_raw_forbidden_event_fields(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/run-payload"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-payload",
            ]), 0)
            events = root / "raw-events.jsonl"
            events.write_text(json.dumps({"connector": "envoy", "request_body": "sensitive"}) + "\n", encoding="utf-8")
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--source-events", str(events), "--stage-rc", "0",
            ]), 1)
            self.assertFalse((run_dir / "events.jsonl").exists())

    def test_finalize_rejects_unreviewed_or_nested_event_metadata(self) -> None:
        base_event = {
            "connector": "envoy", "transaction_id": "tx-event-contract",
            "rule_id": 1100001, "phase": "request_headers", "status": "blocked",
        }
        self.assertEqual(no_crs.canonical_event_errors(base_event), [])
        for suffix, extra in (
            ("unknown", {"data": "arbitrary unreviewed payload"}),
            ("nested", {"metadata": {"snippet": "arbitrary unreviewed payload"}}),
            ("container", {"status": {"value": "blocked"}}),
            ("wrong-connector", {"connector": "apache"}),
        ):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
                root = Path(temporary)
                capability_path = root / "capabilities.json"
                capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
                run_dir = root / f"evidence/envoy/{suffix}"
                self.assertEqual(no_crs.main([
                    "init", "--connector", "envoy", "--capabilities", str(capability_path),
                    "--run-dir", str(run_dir), "--run-id", suffix,
                ]), 0)
                events = root / "events.jsonl"
                events.write_text(json.dumps({**base_event, **extra}) + "\n", encoding="utf-8")
                self.assertTrue(no_crs.canonical_event_errors(
                    {**base_event, **extra}, connector="envoy",
                ))
                self.assertEqual(no_crs.main([
                    "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                    "--source-events", str(events), "--stage-rc", "0",
                ]), 1)
                self.assertFalse((run_dir / "events.jsonl").exists())

    def test_event_schema_detects_post_finalize_tampering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/tampered-event"
            source = root / "source.json"
            source.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "started": True,
                "requests_sent": True, "allowed_request_status": 200,
                "blocked_request_status": 403, "observed_rule_ids": [1100001],
            }), encoding="utf-8")
            events = root / "events.jsonl"
            events.write_text(json.dumps({
                "connector": "envoy", "transaction_id": "tx-tampered", "rule_id": 1100001,
                "phase": 1, "status": 403,
            }) + "\n", encoding="utf-8")
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--evidence-stage", "minimal_runtime_smoke", "--run-dir", str(run_dir),
                "--run-id", "tampered-event", "--host-version", "1.0",
                "--libmodsecurity-version", "3.0.15",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--source-result", str(source), "--source-events", str(events),
                "--stage-rc", "0", "--host-version", "1.0",
                "--libmodsecurity-version", "3.0.15",
            ]), 0)
            (run_dir / "events.jsonl").write_text(json.dumps({
                "connector": "envoy", "transaction_id": "tx-tampered", "rule_id": 1100001,
                "phase": 1, "status": 403, "metadata": {"payload": "unreviewed"},
            }) + "\n", encoding="utf-8")
            capabilities = no_crs.load_capability_manifest(capability_path, "envoy")
            self.assertTrue(any("unexpected property metadata" in error for error in no_crs.schema_errors(
                run_dir, "envoy", capabilities,
            )))
            self.assertTrue(any("unexpected property metadata" in error for error in no_crs.body_payload_errors(run_dir)))
            self.assertEqual(no_crs.canonical_core_event_contract(
                no_crs.read_jsonl(run_dir / "events.jsonl"), "envoy",
            ), (False, False))

    def test_http_403_without_observed_rule_id_is_not_deny_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/run-2"
            source = root / "source-result.json"
            source.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "runtime_verified": True,
                "started": True, "requests_sent": True,
                "allowed_request_status": 200, "blocked_request_status": 403,
                "observed_rule_ids": [],
            }), encoding="utf-8")
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--run-dir", str(run_dir), "--run-id", "run-2", "--host-version", "1.0",
            ]), 0)
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--source-result", str(source), "--stage-rc", "0", "--host-version", "1.0",
            ]), 1)
            records = {record["case_id"]: record for record in no_crs.read_jsonl(run_dir / "results.jsonl")}
            result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(records["allow_without_marker"]["status"], "PASS")
            self.assertEqual(records["deny_header_marker_403"]["status"], "FAIL")
            self.assertEqual(records["deny_header_marker_403"]["observed_rule_ids"], [])
            partitions = [
                set(result["capabilities_verified"]), set(result["capabilities_unsupported"]),
                set(result["capabilities_not_exercised"]),
            ]
            self.assertFalse(partitions[0] & partitions[1])
            self.assertFalse(partitions[0] & partitions[2])
            self.assertFalse(partitions[1] & partitions[2])
            self.assertEqual(set(no_crs.CAPABILITIES), set.union(*partitions))

    def test_minimal_runtime_stage_uses_same_schema_with_only_two_core_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            plan_path = root / "minimal-plan.json"
            self.assertEqual(no_crs.main([
                "select", "--connector", "envoy", "--capabilities", str(capability_path),
                "--evidence-stage", "minimal_runtime_smoke", "--output", str(plan_path),
            ]), 0)
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(len(plan["cases"]), 2)
            run_dir = root / "evidence/envoy/minimal"
            self.assertEqual(no_crs.main([
                "init", "--connector", "envoy", "--capabilities", str(capability_path),
                "--evidence-stage", "minimal_runtime_smoke", "--plan", str(plan_path),
                "--run-dir", str(run_dir), "--run-id", "minimal", "--host-version", "1.0",
                "--libmodsecurity-version", "3.0.15",
            ]), 0)
            source = root / "source.json"
            source.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "started": True,
                "requests_sent": True, "allowed_request_status": 200,
                "blocked_request_status": 403, "observed_rule_ids": [1100001],
            }), encoding="utf-8")
            events = root / "events.jsonl"
            events.write_text(json.dumps({
                "connector": "envoy", "transaction_id": "tx-minimal", "rule_id": 1100001,
                "phase": "request_headers", "status": 403,
            }) + "\n", encoding="utf-8")
            self.assertEqual(no_crs.main([
                "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                "--source-result", str(source), "--source-events", str(events),
                "--stage-rc", "0", "--host-version", "1.0",
                "--libmodsecurity-version", "3.0.15",
            ]), 0)
            result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["evidence_stage"], "minimal_runtime_smoke")
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["cases_total"], 2)
            self.assertEqual(result["cases_passed"], 2)
            self.assertTrue(result["event_metadata_verified"])
            self.assertTrue(result["body_payload_absent_from_events"])
            self.assertEqual(no_crs.read_jsonl(run_dir / "events.jsonl")[0]["phase"], 1)
            self.assertEqual(no_crs.result_cell(result, "minimal_runtime_smoke"), "PASS")
            self.assertEqual(no_crs.result_cell(result, "no_crs_baseline"), "NOT EXECUTED")

            tampered = json.loads(json.dumps(result))
            tampered["status_counts"]["PASS"] = 999
            no_crs.write_json(run_dir / "result.json", tampered)
            self.assertTrue(any(
                "status_counts=" in error for error in no_crs.status_errors(run_dir)
            ))

            tampered = json.loads(json.dumps(result))
            tampered["allowed_request_status"] = None
            tampered["blocked_request_status"] = None
            no_crs.write_json(run_dir / "result.json", tampered)
            core_code_errors = no_crs.status_errors(run_dir)
            self.assertTrue(any("allowed_request_status" in error for error in core_code_errors))
            self.assertTrue(any("blocked_request_status" in error for error in core_code_errors))

            for field in (
                "request_headers_verified", "request_body_verified",
                "response_headers_verified", "response_body_verified",
                "late_intervention_verified",
            ):
                tampered = json.loads(json.dumps(result))
                tampered[field] = not tampered[field]
                no_crs.write_json(run_dir / "result.json", tampered)
                self.assertTrue(any(
                    field in error for error in no_crs.status_errors(run_dir)
                ), field)
            no_crs.write_json(run_dir / "result.json", result)

            inventory = json.loads((run_dir / "inventory/run.json").read_text(encoding="utf-8"))
            self.assertEqual(inventory["evidence_stage"], "minimal_runtime_smoke")
            self.assertEqual(inventory["ruleset"], "no-crs-baseline")
            inventory["evidence_stage"] = "no_crs_baseline"
            no_crs.write_json(run_dir / "inventory/run.json", inventory)
            self.assertTrue(any(
                "result/inventory evidence_stage mismatch" in error
                for error in no_crs.status_errors(run_dir)
            ))

    def test_minimal_runtime_pass_requires_event_and_concrete_versions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            source = root / "source.json"
            source.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "started": True,
                "requests_sent": True, "allowed_request_status": 200,
                "blocked_request_status": 403, "observed_rule_ids": [1100001],
            }), encoding="utf-8")
            for run_id, with_event, lib_version in (
                ("missing-event", False, "3.0.15"),
                ("missing-lib-version", True, "not_provisioned"),
            ):
                run_dir = root / "evidence/envoy" / run_id
                init_args = [
                    "init", "--connector", "envoy", "--capabilities", str(capability_path),
                    "--evidence-stage", "minimal_runtime_smoke", "--run-dir", str(run_dir),
                    "--run-id", run_id, "--host-version", "1.0",
                    "--libmodsecurity-version", lib_version,
                ]
                self.assertEqual(no_crs.main(init_args), 0)
                finalize_args = [
                    "finalize", "--run-dir", str(run_dir), "--capabilities", str(capability_path),
                    "--source-result", str(source), "--stage-rc", "0", "--host-version", "1.0",
                    "--libmodsecurity-version", lib_version,
                ]
                if with_event:
                    events = root / f"{run_id}-events.jsonl"
                    events.write_text(json.dumps({
                        "connector": "envoy", "transaction_id": run_id, "rule_id": 1100001,
                        "phase": "request_headers", "status": "blocked",
                    }) + "\n", encoding="utf-8")
                    finalize_args.extend(["--source-events", str(events)])
                self.assertEqual(no_crs.main(finalize_args), 1)
                result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
                self.assertEqual(result["status"], "FAIL")
                if with_event:
                    self.assertTrue(result["pass_gate_failures"])
                else:
                    self.assertFalse(result["event_metadata_verified"])
                    self.assertGreater(result["cases_failed"], 0)

    def test_finalize_rechecks_worktrees_and_commits_before_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            connector_root = root / "connector-checkout"
            connector_root.mkdir()
            capability_path = root / "capabilities.json"
            capability_path.write_text(json.dumps(manifest()), encoding="utf-8")
            run_dir = root / "evidence/envoy/provenance-race"
            source = root / "source.json"
            source.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "started": True,
                "requests_sent": True, "allowed_request_status": 200,
                "blocked_request_status": 403, "observed_rule_ids": [1100001],
            }), encoding="utf-8")
            events = root / "events.jsonl"
            events.write_text(json.dumps({
                "connector": "envoy", "transaction_id": "tx-provenance",
                "rule_id": 1100001, "phase": 1, "status": 403,
            }) + "\n", encoding="utf-8")

            connector_commit = "c" * 40
            framework_commit = "f" * 40
            state = {
                "connector_commit": connector_commit,
                "framework_commit": framework_commit,
                "connector_clean": True,
                "framework_clean": True,
            }

            def fake_git_value(checkout: Path, *arguments: str) -> str:
                self.assertEqual(arguments, ("rev-parse", "HEAD"))
                if Path(checkout).resolve() == connector_root.resolve():
                    return str(state["connector_commit"])
                if Path(checkout).resolve() == no_crs.FRAMEWORK_ROOT.resolve():
                    return str(state["framework_commit"])
                return "unknown"

            def fake_git_worktree_clean(checkout: Path | None) -> bool:
                if checkout is not None and Path(checkout).resolve() == connector_root.resolve():
                    return bool(state["connector_clean"])
                if checkout is not None and Path(checkout).resolve() == no_crs.FRAMEWORK_ROOT.resolve():
                    return bool(state["framework_clean"])
                return True

            with (
                mock.patch.object(no_crs, "git_value", side_effect=fake_git_value),
                mock.patch.object(
                    no_crs, "git_worktree_clean", side_effect=fake_git_worktree_clean,
                ),
            ):
                self.assertEqual(no_crs.main([
                    "init", "--connector", "envoy", "--capabilities", str(capability_path),
                    "--evidence-stage", "minimal_runtime_smoke", "--run-dir", str(run_dir),
                    "--run-id", "provenance-race", "--connector-root", str(connector_root),
                    "--host-version", "1.0", "--libmodsecurity-version", "3.0.15",
                ]), 0)
                state.update({
                    "connector_commit": "d" * 40,
                    "framework_commit": "e" * 40,
                    "connector_clean": False,
                    "framework_clean": False,
                })
                self.assertEqual(no_crs.main([
                    "finalize", "--run-dir", str(run_dir),
                    "--connector-root", str(connector_root),
                    "--capabilities", str(capability_path), "--source-result", str(source),
                    "--source-events", str(events), "--stage-rc", "0",
                    "--host-version", "1.0", "--libmodsecurity-version", "3.0.15",
                ]), 1)

            result = json.loads((run_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "FAIL")
            self.assertFalse(result["connector_worktree_clean"])
            self.assertFalse(result["framework_worktree_clean"])
            self.assertEqual("d" * 40, result["connector_commit_at_finalize"])
            self.assertEqual("e" * 40, result["framework_commit_at_finalize"])
            self.assertIn("PASS requires a clean connector worktree", result["pass_gate_failures"])
            self.assertIn("PASS requires a clean framework worktree", result["pass_gate_failures"])
            self.assertIn(
                "PASS requires an unchanged connector commit through finalize",
                result["pass_gate_failures"],
            )
            self.assertIn(
                "PASS requires an unchanged framework commit through finalize",
                result["pass_gate_failures"],
            )
            self.assertEqual(no_crs.status_errors(run_dir), [])

    def test_body_payload_scanner_rejects_body_and_secret_fields(self) -> None:
        errors = no_crs.forbidden_payload_errors({
            "request_body": "redacted?", "nested": {"authorization": "Bearer example"},
        })
        self.assertEqual(len(errors), 2)
        self.assertEqual(no_crs.forbidden_payload_errors({
            "request_body_size": 32, "body_bytes_inspected": 32, "truncated": False,
        }), [])

    def test_summary_never_promotes_missing_results(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            output_json = root / "summary.json"
            output_md = root / "summary.md"
            output_de = root / "summary.de.md"
            self.assertEqual(no_crs.main([
                "summarize", "--evidence-root", str(root / "missing"),
                "--run-id", "missing-run", "--output-json", str(output_json),
                "--output-md", str(output_md), "--output-md-de", str(output_de),
            ]), 0)
            payload = json.loads(output_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["status_counts"], {"NOT_EXECUTED": 6})
            english = output_md.read_text(encoding="utf-8")
            german = output_de.read_text(encoding="utf-8")
            self.assertNotIn("| PASS |", english)
            self.assertIn("**Language:** English | [Deutsch]", english)
            self.assertIn("Overall canonical status: `NOT EXECUTED`", english)
            self.assertIn("**Sprache:** [English]", german)
            self.assertIn("Kanonischer Gesamtstatus: `NOT EXECUTED`", german)
            connector_report = no_crs.render_connector_report("envoy", None)
            self.assertIn("| Phase 1 | NOT EXECUTED |", connector_report)
            self.assertIn("| Events | NOT EXECUTED |", connector_report)

    def test_summary_rejects_partial_or_claim_bearing_result(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-crs-test-") as temporary:
            root = Path(temporary)
            result_path = root / "envoy/run/result.json"
            result_path.parent.mkdir(parents=True)
            result_path.write_text(json.dumps({
                "connector": "envoy", "status": "PASS", "production_ready": True,
            }), encoding="utf-8")
            output_json = root / "summary.json"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(no_crs.main([
                    "summarize", "--evidence-root", str(root), "--run-id", "run",
                    "--output-json", str(output_json), "--output-md", str(root / "summary.md"),
                    "--output-md-de", str(root / "summary.de.md"),
                ]), 1)
            self.assertFalse(output_json.exists())
            self.assertIn("refusing to summarize invalid canonical result", stderr.getvalue())


class SeparatedNginxFirstByteTest(unittest.TestCase):
    IDS = ("phase4_first_byte_before_response_end", "phase4_no_full_response_buffering")
    MODE = "native-nginx-http-module"

    def test_pair_resolver_delegates_legacy_candidate(self) -> None:
        source = inspect.getsource(no_crs.first_byte_case_event_pair)
        self.assertIn("first_byte_has_legacy_candidate(", source)
        self.assertNotIn("event_for_case(", source)

    def test_pass_error_helper_parameter_limit(self) -> None:
        self.assertLessEqual(len(inspect.signature(no_crs.normalized_case_pass_errors).parameters), 13)

    @staticmethod
    def fixture(case_id: str) -> tuple[dict[str, object], list[dict[str, object]]]:
        common = {
            "connector": "nginx", "phase": 4, "transaction_id": "nginx-first-byte-tx",
            "integration_mode": "native-nginx-http-module", "headers_sent": True,
            "response_committed": True, "body_started": True,
        }
        barrier = {
            **common, "event": "phase4_append", "message_id": "MSCONN_PHASE4_APPEND", "status": "ok",
            "body_bytes_seen": 17, "body_bytes_inspected": 17, "eos_seen": False,
            "client_first_byte_received": True, "first_byte_before_response_end": True,
            "first_chunk_size": 17, "upstream_paused": True,
            "upstream_eos_sent_at_first_byte": False, "upstream_response_finished_at_first_byte": False,
            "no_full_response_buffering": True,
        }
        witness = {
            **common, "event": "phase4_intervention", "message_id": "MSCONN_EVENT_PHASE4_LATE_INTERVENTION",
            "status": "blocked", "rule_id": 1100301, "body_bytes_seen": 44, "body_bytes_inspected": 44,
            "eos_seen": True, "http_status": 403, "original_http_status": 200, "visible_http_status": 200,
            "requested_action": "deny", "actual_action": "log_only", "late_intervention": True,
            "late_intervention_mode": "safe", "transport_result": "log_only",
        }
        raw = {
            "case_id": case_id, "status": "PASS", "live_executed": True, "actual_status": 200,
            "transaction_ids": ["nginx-first-byte-tx"], "observed_rule_ids": [1100301],
            "run_id": "paired-run", "integration_mode": "native-nginx-http-module",
            "body_bytes_seen": 17, "body_bytes_inspected": 17,
        }
        return raw, [barrier, witness]

    def normalize(self, raw: dict[str, object], events: list[dict[str, object]]) -> dict[str, object]:
        catalog = {case["case_id"]: case for case in no_crs.catalog_cases(no_crs.load_catalog())}
        record = no_crs.normalize_case_record(raw, "nginx", catalog, events, self.MODE)
        self.assertIsNotNone(record)
        return record  # type: ignore[return-value]

    def test_separate_original_observations_are_schema_valid_and_revalidated(self) -> None:
        for case_id in self.IDS:
            with self.subTest(case_id=case_id):
                raw, events = self.fixture(case_id)
                before = json.dumps(events, sort_keys=True)
                record = self.normalize(raw, events)
                self.assertEqual(record["status"], "PASS", record["reason"])
                self.assertIs(record["eos_seen"], True)
                self.assertEqual((record["http_status"], record["actual_action"], record["first_chunk_size"]),
                                 (403, "log_only", 17))
                self.assertNotIn("body_bytes_seen", record)
                self.assertNotIn("body_bytes_inspected", record)
                self.assertNotIn("rule_id", events[0])
                self.assertNotIn("first_chunk_size", events[1])
                self.assertEqual(json.dumps(events, sort_keys=True), before)
                schema = no_crs.load_json(ROOT / "tests/schemas/no-crs-baseline/case-result.schema.json")
                self.assertEqual(no_crs.json_schema_errors(record, schema), [])
                self.assertEqual(no_crs.generic_pass_case_completeness_errors(record, events, "nginx", self.MODE), [])

    def test_identity_profile_phase_rule_and_measurement_mismatches_fail_closed(self) -> None:
        controls = (
            (1, "transaction_id", "other-invocation", "expected-rule witness"),
            (0, "run_id", "stale-run", "run_id"),
            (1, "run_id", "foreign-run", "run_id"),
            (0, "integration_mode", "compatibility-path", "profile"),
            (1, "integration_mode", "compatibility-path", "profile"),
            (0, "phase", 3, "phase"), (1, "phase", 3, "phase"),
            (1, "rule_id", 1100999, "expected-rule witness"),
            (0, "rule_id", 1100301, "must not claim"),
            (0, "upstream_response_finished_at_first_byte", True, "causal"),
            (0, "body_bytes_seen", None, "cumulative"),
            (0, "body_bytes_seen", "17", "cumulative"),
            (0, "body_bytes_inspected", True, "cumulative"),
            (1, "body_bytes_seen", 10, "cumulative"),
            (1, "body_bytes_seen", None, "cumulative"),
            (1, "body_bytes_inspected", False, "cumulative"),
            (1, "body_bytes_inspected", 45, "exceed seen"),
        )
        for case_id in self.IDS:
            for index, field, value, diagnostic in controls:
                with self.subTest(case_id=case_id, event=index, field=field):
                    raw, events = self.fixture(case_id)
                    events[index][field] = value
                    record = self.normalize(raw, events)
                    self.assertEqual(record["status"], "FAIL")
                    self.assertIn(diagnostic, record["reason"])
            raw, events = self.fixture(case_id)
            raw["body_bytes_seen"] = 18
            self.assertIn("raw body_bytes_seen", self.normalize(raw, events)["reason"])

    def test_missing_ambiguous_and_reversed_members_fail_closed(self) -> None:
        for case_id in self.IDS:
            for role in ("barrier", "witness", "both"):
                with self.subTest(case_id=case_id, missing=role):
                    raw, events = self.fixture(case_id)
                    events = [] if role == "both" else events[1:] if role == "barrier" else events[:1]
                    self.assertEqual(self.normalize(raw, events)["status"], "FAIL")
            for index in (0, 1):
                raw, events = self.fixture(case_id)
                events.append(dict(events[index]))
                self.assertIn("unambiguous", self.normalize(raw, events)["reason"])
            raw, events = self.fixture(case_id)
            self.assertIn("must follow", self.normalize(raw, list(reversed(events)))["reason"])
            raw["transaction_ids"] = []
            self.assertIn("supplied invocation transaction", self.normalize(raw, events)["reason"])

    def test_standalone_pass_record_tampering_cannot_disable_the_catalog_contract(self) -> None:
        controls = {
            "expected_result": "rule_observed", "expected_rule_id": None, "phase": 3,
            "case_id": "phase4_rule_observed", "expected_event_fields": [],
            "observed_event_fields": [], "http_status": 404, "actual_action": "deny",
            "observed_rule_ids": [1100301, 999999],
            "eos_seen": False, "first_chunk_size": 18,
        }
        for case_id in self.IDS:
            raw, events = self.fixture(case_id)
            positive = self.normalize(raw, events)
            self.assertEqual(positive["status"], "PASS")
            for field, value in controls.items():
                with self.subTest(case_id=case_id, field=field):
                    record = dict(positive)
                    record[field] = value
                    errors = no_crs.generic_pass_case_completeness_errors(record, events, "nginx", self.MODE)
                    self.assertTrue(errors, field)
                    if field in {"expected_result", "expected_rule_id", "phase", "case_id", "expected_event_fields"}:
                        self.assertTrue(any("catalog contract" in error for error in errors), errors)
                    elif field == "observed_event_fields":
                        self.assertTrue(any("expected event fields" in error for error in errors), errors)
                    elif field == "observed_rule_ids":
                        self.assertTrue(any("original rule witness" in error for error in errors), errors)
                    else:
                        self.assertTrue(any(field in error for error in errors), errors)
            record = dict(positive)
            record["observed_event_fields"] = [*positive["observed_event_fields"], "invented_field"]
            self.assertTrue(any("original event union" in error for error in
                                no_crs.generic_pass_case_completeness_errors(record, events, "nginx", self.MODE)))

    def test_legacy_combined_event_path_and_other_case_selection_stay_unchanged(self) -> None:
        for case_id in self.IDS:
            raw, events = self.fixture(case_id)
            combined = {**events[1], **events[0], "event": "phase4_intervention", "rule_id": 1100301}
            self.assertEqual(self.normalize(raw, [combined])["status"], "PASS")
            foreign_barrier = {**events[0], "transaction_id": "independent-invocation"}
            mixed_events = [foreign_barrier, combined]
            record = self.normalize(raw, mixed_events)
            self.assertEqual(record["status"], "PASS", record["reason"])
            self.assertEqual(no_crs.generic_pass_case_completeness_errors(
                record, mixed_events, "nginx", self.MODE), [])
        raw, events = self.fixture("phase4_rule_observed")
        record = self.normalize(raw, events)
        self.assertEqual(record["status"], "PASS")
        self.assertNotIn("first_chunk_size", record["observed_event_fields"])


    def test_standalone_original_pair_mutations_and_prior_eos_are_rejected(self) -> None:
        controls = (
            (0, "transaction_id", "foreign-tx", "matching barrier transaction"),
            (1, "transaction_id", "foreign-tx", "expected-rule witness"),
            (0, "run_id", "stale-run", "run_id"), (1, "run_id", "stale-run", "run_id"),
            (0, "integration_mode", "compatibility", "profile"),
            (1, "integration_mode", "compatibility", "profile"),
            (0, "phase", 3, "phase"), (1, "phase", 3, "phase"),
            (1, "rule_id", 1100999, "expected-rule witness"),
            (0, "first_chunk_size", 18, "first_chunk_size"),
            (0, "upstream_response_finished_at_first_byte", True, "causal"),
            (1, "actual_action", "deny", "actual_action"),
        )
        for case_id in self.IDS:
            raw, original = self.fixture(case_id)
            positive = self.normalize(raw, original)
            self.assertEqual(positive["status"], "PASS")
            for index, field, value, diagnostic in controls:
                with self.subTest(case_id=case_id, event=index, field=field):
                    events = [dict(event) for event in original]
                    events[index][field] = value
                    errors = no_crs.generic_pass_case_completeness_errors(positive, events, "nginx", self.MODE)
                    self.assertTrue(any(diagnostic in error for error in errors), errors)
            for index in (0, 1):
                for value in (None, "17", True, -1):
                    with self.subTest(case_id=case_id, event=index, counter=value):
                        events = [dict(event) for event in original]
                        events[index]["body_bytes_seen"] = value
                        errors = no_crs.generic_pass_case_completeness_errors(positive, events, "nginx", self.MODE)
                        self.assertTrue(any("causal" in error or "cumulative" in error for error in errors), errors)
            for field in ("eos_seen", "end_of_stream_evaluation"):
                prior = dict(original[0])
                for key in no_crs.FIRST_BYTE_BARRIER_FIELDS - {"response_committed"}:
                    prior.pop(key, None)
                prior[field] = True
                events = [prior, *original]
                record = self.normalize(raw, events)
                self.assertEqual(record["status"], "FAIL")
                self.assertIn("prior same-transaction EOS", record["reason"])
                errors = no_crs.generic_pass_case_completeness_errors(positive, events, "nginx", self.MODE)
                self.assertTrue(any("prior same-transaction EOS" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()
