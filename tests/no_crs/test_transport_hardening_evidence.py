from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
NO_CRS_SPEC = importlib.util.spec_from_file_location(
    "no_crs_baseline_transport_tests", ROOT / "ci/checks/catalog/no_crs_baseline.py"
)
assert NO_CRS_SPEC is not None
assert NO_CRS_SPEC.loader is not None
no_crs = importlib.util.module_from_spec(NO_CRS_SPEC)
NO_CRS_SPEC.loader.exec_module(no_crs)
CHECK_SPEC = importlib.util.spec_from_file_location(
    "check_transport_hardening_evidence", ROOT / "ci/checks/evidence/check_transport_hardening_evidence.py"
)
assert CHECK_SPEC is not None
assert CHECK_SPEC.loader is not None
transport_check = importlib.util.module_from_spec(CHECK_SPEC)
CHECK_SPEC.loader.exec_module(transport_check)


class TransportHardeningEvidenceTest(unittest.TestCase):
    connector = "envoy"
    integration_mode = "unit-test-host"
    run_id = "transport-unit-1"
    case_id = "phase4_strict_http1_client_abort"
    transaction_id = "tx-transport-1"

    def _write_json(self, path: Path, payload: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")

    def _write_jsonl(self, path: Path, records: list[dict[str, object]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
            encoding="utf-8",
        )

    def _artifact(self, run_dir: Path, relative: str) -> dict[str, str]:
        path = run_dir / relative
        return {
            "path": relative,
            "state": "produced",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    def _build_run(self, root: Path, *, passed: bool = True) -> Path:
        run_dir = root / "run"
        observation = {
            "protocol": "http1",
            "case_id": self.case_id,
            "transport_case_id": self.case_id,
            "transaction_id": self.transaction_id,
            "rule_id": 1100301,
            "phase": 4,
            "event": "phase4_transport",
            "message_id": "msg-transport-1",
            "requested_action": "deny",
            "actual_action": "abort_connection",
            "connection_id": "conn-transport-1",
            "stream_id": None,
            "barrier_id": None,
            "connection_reused": False,
            "response_committed": True,
            "first_byte_received": True,
            "eos_received": False,
            "eos_seen": False,
            "client_result": "premature_eof",
            "transport_result": "connection_aborted",
            "host_survived": True,
            "followup_request_result": "completed",
            "client_disconnected": None,
            "upstream_disconnected": None,
            "cancelled": None,
            "stream_reset": False,
            "reset_by": "strict_intervention",
            "reset_code": None,
            "stream_reset_code": None,
            "timeout_stage": None,
            "write_result": "completed",
            "cleanup_reason": "strict_abort",
        }
        lifecycle = {
            "transaction_id": self.transaction_id,
            "transport_case_id": self.case_id,
            "protocol": "http1",
            "connection_id": "conn-transport-1",
            "stream_id": None,
            "connection_reused": False,
            "transaction_started": 1,
            "transaction_finished": 1,
            "transaction_destroyed": 1,
            "request_body_finished": 1,
            "response_body_finished": 1,
            "eos_seen": 0,
            "intentional_abort": 1,
            "client_disconnect": 0,
            "upstream_disconnect": 0,
            "stream_reset": 0,
            "timeout": 0,
            "short_writes": 0,
            "write_would_block": 0,
            "cleanup_reason": "strict_abort",
        }
        self._write_json(run_dir / "inventory/transport-observations.json", {
            "schema_version": 1,
            "connector": self.connector,
            "integration_mode": self.integration_mode,
            "run_id": self.run_id,
            "observations": [observation],
        })
        self._write_json(run_dir / "inventory/connection-lifecycle.json", {
            "schema_version": 1,
            "connector": self.connector,
            "integration_mode": self.integration_mode,
            "run_id": self.run_id,
            "records": [lifecycle],
        })
        self._write_json(run_dir / "effective-config/manifest.json", {
            "schema_version": 1,
            "connector": self.connector,
            "integration_mode": self.integration_mode,
            "run_id": self.run_id,
            "files": [{"path": "host/config.conf", "sha256": "a" * 64}],
        })
        self._write_jsonl(run_dir / "inventory/barrier-events.jsonl", [])
        self._write_json(run_dir / "transaction-counts.json", {
            "schema_version": 1,
            "connector": self.connector,
            "transactions_observed": 1,
            "transaction_ids": [self.transaction_id],
        })
        self._write_json(run_dir / "lifecycle-counters.json", {
            "schema_version": 1,
            "connector": self.connector,
            "transactions_started": 1,
            "transactions_finished": 1,
            "transactions_destroyed": 1,
            "request_body_finishes": 1,
            "response_body_finishes": 1,
            "interventions_seen": 1,
            "intentional_aborts": 1,
            "unexpected_engine_errors": 0,
            "transport_counters_bound": True,
            "client_disconnects": 0,
            "upstream_disconnects": 0,
            "stream_resets": 0,
            "timeouts": 0,
            "short_writes": 0,
            "write_would_block": 0,
            "cleanup_normal": 0,
            "cleanup_cancel": 0,
            "cleanup_abort": 1,
        })
        for relative in ("logs/client.log", "logs/upstream.log", "logs/transport.log", "logs/cleanup.log"):
            path = run_dir / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("metadata-only\n", encoding="utf-8")
        event = {
            "connector": self.connector,
            "run_id": self.run_id,
            "integration_mode": self.integration_mode,
            "transaction_id": self.transaction_id,
            "transport_case_id": self.case_id,
            "rule_id": 1100301,
            "phase": 4,
            "event": "phase4_transport",
            "message_id": "msg-transport-1",
            "requested_action": "deny",
            "actual_action": "abort_connection",
            "transport_result": "connection_aborted",
            "connection_id": "conn-transport-1",
        }
        self._write_jsonl(run_dir / "events.jsonl", [event])
        record = {
            "connector": self.connector,
            "run_id": self.run_id,
            "integration_mode": self.integration_mode,
            "case_id": self.case_id,
            "status": "PASS" if passed else "NOT_EXECUTED",
            "live_executed": passed,
            "group": "full-lifecycle-transport-hardening",
            "expected_result": "connection_aborted_strict",
            "phase": 4,
            "transaction_ids": [self.transaction_id],
            "observed_rule_ids": [1100301],
            "expected_rule_id": 1100301,
            "requested_action": "deny",
            "actual_action": "abort_connection",
            "transport_result": "connection_aborted",
            "connection_id": "conn-transport-1",
            "stream_id": None,
            "barrier_id": None,
            "negotiated_protocol": "http1",
            "downstream_protocol": "http1",
            "transport_case_id": self.case_id,
            "actual_status": None,
            "visible_http_status": None,
        }
        self._write_jsonl(run_dir / "results.jsonl", [record])
        self._write_json(run_dir / "result.json", {"connector": self.connector})
        artifact_paths = {
            **no_crs.TRANSPORT_HARDENING_ARTIFACT_PATHS,
            "transaction_counts": "transaction-counts.json",
            "lifecycle_counters": "lifecycle-counters.json",
        }
        manifest = {
            "connector": self.connector,
            "integration_mode": self.integration_mode,
            "run_id": self.run_id,
            "artifact_profile": "full_lifecycle",
            "artifacts": {
                name: self._artifact(run_dir, path)
                for name, path in artifact_paths.items()
            },
        }
        self._write_json(run_dir / "manifest.json", manifest)
        return run_dir

    def _errors(self, run_dir: Path) -> list[str]:
        with mock.patch.object(transport_check, "_canonical_base_errors", return_value=[]):
            return transport_check.transport_hardening_errors(run_dir)

    def test_accepts_causally_bound_strict_transport_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            self.assertEqual(self._errors(self._build_run(Path(temporary))), [])

    def test_bound_upstream_disconnect_is_cancel_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary))
            lifecycle = no_crs.load_json(run_dir / "inventory/connection-lifecycle.json")
            counters = no_crs.load_json(run_dir / "lifecycle-counters.json")
            record = lifecycle["records"][0]
            record.update({
                "intentional_abort": 0,
                "upstream_disconnect": 1,
                "cleanup_reason": "upstream_disconnected",
            })
            counters.update({
                "intentional_aborts": 0,
                "upstream_disconnects": 1,
                "cleanup_abort": 0,
                "cleanup_cancel": 1,
            })
            self.assertEqual(
                transport_check._counter_errors(
                    counters, lifecycle["records"], require_bound_counts=True,
                ),
                [],
            )

    def test_normalizes_bounded_transport_metadata_without_payload(self) -> None:
        event = {
            "connector": self.connector,
            "transport_result": "completed",
            "client_disconnected": "true",
            "upstream_disconnected": "false",
            "cancelled": "true",
            "reset_by": "strict-intervention",
            "reset_code": "NO_ERROR",
            "timeout_stage": "client-idle",
            "write_result": "write-would-block",
            "eos_seen": "false",
            "cleanup_reason": "client-disconnected",
            "barrier_id": "barrier-1",
        }
        normalized = no_crs.canonicalize_event_protocol_provenance(event)
        self.assertEqual(normalized["transport_result"], "completed")
        self.assertIs(normalized["client_disconnected"], True)
        self.assertEqual(normalized["reset_by"], "strict_intervention")
        self.assertEqual(normalized["write_result"], "write_would_block")
        self.assertEqual(no_crs.canonical_event_errors(normalized, connector=self.connector), [])
        invalid = dict(normalized, cleanup_reason="no-crs-response-body-marker")
        self.assertTrue(any(
            "cleanup_reason" in error or "body payload" in error
            for error in no_crs.canonical_event_errors(invalid, connector=self.connector)
        ))

    def test_finalizer_copies_all_allowlisted_transport_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-artifact-copy-") as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            logs = {
                "client_log": source / "client.log",
                "upstream_log": source / "upstream.log",
                "transport_log": source / "transport.log",
                "cleanup_log": source / "cleanup.log",
            }
            for name, path in logs.items():
                path.write_text(f"{name}-metadata\n", encoding="utf-8")
            observations = source / "transport-observations.json"
            lifecycle = source / "connection-lifecycle.json"
            config_dir = source / "effective-config"
            config_dir.mkdir()
            config = config_dir / "manifest.json"
            self._write_json(observations, {
                "schema_version": 1, "connector": self.connector,
                "integration_mode": self.integration_mode, "run_id": self.run_id,
                "observations": [],
            })
            self._write_json(lifecycle, {
                "schema_version": 1, "connector": self.connector,
                "integration_mode": self.integration_mode, "run_id": self.run_id,
                "records": [],
            })
            self._write_json(config, {
                "schema_version": 1, "connector": self.connector,
                "integration_mode": self.integration_mode, "run_id": self.run_id,
                "files": [],
            })
            barriers = source / "barrier-events.jsonl"
            barriers.write_text("", encoding="utf-8")
            run_dir = root / "run"
            manifest: dict[str, object] = {"artifacts": {}}
            no_crs.copy_engine_lifecycle_artifacts(
                run_dir,
                [
                    *(f"{name}={path}" for name, path in logs.items()),
                    f"transport_observations={observations}",
                    f"connection_lifecycle={lifecycle}",
                    f"barrier_events={barriers}",
                    f"effective_config={config_dir}",
                ],
                self.connector,
                "full_lifecycle",
                manifest,
                run_id=self.run_id,
                integration_mode=self.integration_mode,
            )
            artifacts = manifest["artifacts"]  # type: ignore[index]
            self.assertEqual(set(no_crs.TRANSPORT_HARDENING_ARTIFACT_PATHS), set(artifacts))
            for name, relative in no_crs.TRANSPORT_HARDENING_ARTIFACT_PATHS.items():
                self.assertTrue((run_dir / relative).is_file(), name)
            self.assertEqual(
                logs["transport_log"].read_text(encoding="utf-8"),
                (run_dir / no_crs.TRANSPORT_HARDENING_ARTIFACT_PATHS["transport_log"]).read_text(encoding="utf-8"),
            )

    def test_diagnostic_abort_sidecars_do_not_promote_a_not_executed_case(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary), passed=False)
            observations = no_crs.load_json(run_dir / "inventory/transport-observations.json")
            lifecycle = no_crs.load_json(run_dir / "inventory/connection-lifecycle.json")
            self.assertEqual(len(observations["observations"]), 1)
            self.assertEqual(lifecycle["records"][0]["intentional_abort"], 1)
            self.assertEqual(self._errors(run_dir), [])
            record = no_crs.read_jsonl(run_dir / "results.jsonl")[0]
            self.assertEqual(record["status"], "NOT_EXECUTED")
            self.assertEqual(transport_check._transport_passes([record], transport_check._catalog_by_id()), [])

    def test_diagnostic_stream_reset_without_transport_pass_is_non_promoting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary), passed=False)
            observations_path = run_dir / "inventory/transport-observations.json"
            lifecycle_path = run_dir / "inventory/connection-lifecycle.json"
            counters_path = run_dir / "lifecycle-counters.json"
            observations = no_crs.load_json(observations_path)
            lifecycle = no_crs.load_json(lifecycle_path)
            counters = no_crs.load_json(counters_path)
            observation = observations["observations"][0]
            observation.update({
                "protocol": "h2",
                "actual_action": "stream_reset",
                "stream_id": 1,
                "client_result": "not_observable",
                "transport_result": "stream_reset",
                "stream_reset": True,
                "reset_by": "host",
                "reset_code": "CANCEL",
                "stream_reset_code": "CANCEL",
                "cleanup_reason": "stream_reset",
            })
            lifecycle_record = lifecycle["records"][0]
            lifecycle_record.update({
                "protocol": "h2",
                "stream_id": 1,
                "intentional_abort": 0,
                "stream_reset": 1,
                "cleanup_reason": "stream_reset",
            })
            counters["intentional_aborts"] = 0
            counters["stream_resets"] = 1
            self._write_json(observations_path, observations)
            self._write_json(lifecycle_path, lifecycle)
            self._write_json(counters_path, counters)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            for name, relative in (
                ("transport_observations", "inventory/transport-observations.json"),
                ("connection_lifecycle", "inventory/connection-lifecycle.json"),
                ("lifecycle_counters", "lifecycle-counters.json"),
            ):
                manifest["artifacts"][name] = self._artifact(run_dir, relative)
            self._write_json(run_dir / "manifest.json", manifest)
            self.assertEqual(self._errors(run_dir), [])
            record = no_crs.read_jsonl(run_dir / "results.jsonl")[0]
            self.assertEqual(record["status"], "NOT_EXECUTED")
            self.assertEqual(transport_check._transport_passes([record], transport_check._catalog_by_id()), [])

    def test_rejects_payload_in_diagnostic_transport_observation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary), passed=False)
            path = run_dir / "inventory/transport-observations.json"
            payload = no_crs.load_json(path)
            payload["observations"][0]["response_body"] = "no-crs-response-body-marker"
            self._write_json(path, payload)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            manifest["artifacts"]["transport_observations"] = self._artifact(
                run_dir, "inventory/transport-observations.json"
            )
            self._write_json(run_dir / "manifest.json", manifest)
            errors = self._errors(run_dir)
            self.assertTrue(any("transport-observations" in error for error in errors), errors)

    def test_rejects_raw_h3_connection_identifier_in_observation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary))
            path = run_dir / "inventory/transport-observations.json"
            payload = no_crs.load_json(path)
            payload["observations"][0]["protocol"] = "h3"
            payload["observations"][0]["connection_id"] = "raw-quic-connection-id"
            self._write_json(path, payload)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            manifest["artifacts"]["transport_observations"] = self._artifact(
                run_dir, "inventory/transport-observations.json"
            )
            self._write_json(run_dir / "manifest.json", manifest)
            errors = self._errors(run_dir)
            self.assertTrue(any("raw H3 connection identifiers" in error for error in errors), errors)

    def test_rejects_cross_transaction_observation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary))
            path = run_dir / "inventory/transport-observations.json"
            payload = no_crs.load_json(path)
            payload["observations"][0]["transaction_id"] = "tx-other"
            self._write_json(path, payload)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            manifest["artifacts"]["transport_observations"] = self._artifact(
                run_dir, "inventory/transport-observations.json"
            )
            self._write_json(run_dir / "manifest.json", manifest)
            errors = self._errors(run_dir)
            self.assertTrue(any("matching transport observation" in error for error in errors), errors)

    def test_rejects_duplicate_lifecycle_finish_in_diagnostic_sidecar(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary), passed=False)
            path = run_dir / "inventory/connection-lifecycle.json"
            payload = no_crs.load_json(path)
            payload["records"][0]["response_body_finished"] = 2
            self._write_json(path, payload)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            manifest["artifacts"]["connection_lifecycle"] = self._artifact(
                run_dir, "inventory/connection-lifecycle.json"
            )
            self._write_json(run_dir / "manifest.json", manifest)
            errors = self._errors(run_dir)
            self.assertTrue(any("response_body_finished" in error for error in errors), errors)

    def test_rejects_unbound_stream_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="transport-hardening-") as temporary:
            run_dir = self._build_run(Path(temporary))
            path = run_dir / "inventory/connection-lifecycle.json"
            payload = no_crs.load_json(path)
            payload["records"][0]["stream_reset"] = 1
            self._write_json(path, payload)
            manifest = no_crs.load_json(run_dir / "manifest.json")
            manifest["artifacts"]["connection_lifecycle"] = self._artifact(
                run_dir, "inventory/connection-lifecycle.json"
            )
            self._write_json(run_dir / "manifest.json", manifest)
            errors = self._errors(run_dir)
            self.assertTrue(any("stream_reset lacks a matching transport case" in error for error in errors), errors)

    def test_event_error_groups_preserve_canonical_order(self) -> None:
        record = {
            "case_id": "case-order",
            "transport_case_id": "case-order",
            "phase": 4,
            "observed_rule_ids": [1101],
            "expected_rule_id": 1101,
            "requested_action": "deny",
            "actual_action": "abort_connection",
            "transport_result": "connection_aborted",
        }
        event = {
            "connector": "wrong-connector",
            "integration_mode": "wrong-mode",
            "run_id": "wrong-run",
            "transaction_id": "wrong-transaction",
            "transport_case_id": "wrong-case",
            "phase": 3,
            "event": "",
            "message_id": "",
        }
        manifest = {"connector": self.connector, "integration_mode": self.integration_mode, "run_id": self.run_id}

        errors = transport_check._event_errors(record, event, manifest, transaction_id=self.transaction_id)

        self.assertEqual(
            errors[:8],
            [
                "case-order: event connector does not match canonical run",
                "case-order: event integration_mode does not match canonical run",
                "case-order: event run_id does not match canonical run",
                "case-order: event transaction_id does not match case result",
                "case-order: event transport_case_id does not match case result",
                "case-order: event phase does not match case result",
                "case-order: event requires a non-empty event",
                "case-order: event requires a non-empty message_id",
            ],
        )

    def test_invalid_required_counter_still_short_circuits_bound_checks(self) -> None:
        errors = transport_check._counter_errors({}, [], require_bound_counts=True)

        self.assertEqual(
            [
                f"lifecycle_counters.{field} must be a non-negative integer"
                for field in transport_check.REQUIRED_LIFECYCLE_COUNTERS
            ],
            errors,
        )


class NativeH2AllowReadbackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.case = {"case_id": "transport_http2_if_supported"}
        self.manifest = {"connector": "nginx", "integration_mode": "native-nginx-http-module", "run_id": "h2-readback"}
        self.transactions = ["allow-control", "allow-target"]
        self.record = dict(self.case, **self.manifest, actual_action="allow", requested_action="allow",
                           transaction_ids=self.transactions, protocol_bundle="inventory/native-protocol/h2-allow")
        self.events = []
        for transaction in self.transactions:
            identity = dict(self.manifest, transaction_id=transaction, transport_case_id=self.case["case_id"])
            self.events.extend([
                dict(identity, event="phase4_completion", eos_seen=True, response_committed=True),
                dict(identity, event="transaction_cleanup", cleanup_reason="normal"),
            ])
        self.counters = dict.fromkeys(("transactions_started", "transactions_finished", "transactions_destroyed",
                                       "response_body_finishes", "cleanup_normal"), 2)
        self.transaction_counts = {"transaction_ids": self.transactions, "transactions_observed": 2}
        self.proof = {"matching_events": [{"actual_action": "allow", "requested_action": "allow"}],
                      "transaction_ids": self.transactions}

    def readback(self, *, record=None, events=None, counts=None, counters=None):
        with mock.patch.object(transport_check.no_crs, "verified_protocol_record_proof", return_value=self.proof):
            return transport_check._native_h2_allow_errors(
                Path("/sealed/run"), self.manifest, self.record if record is None else record, self.case,
                self.events if events is None else events, self.counters if counters is None else counters,
                self.transaction_counts if counts is None else counts,
            )

    def test_native_allow_action_and_counters_are_bound(self) -> None:
        self.assertEqual(self.readback(), [])
        self.assertTrue(transport_check._uses_native_h2_allow_receipt(self.record))
        self.assertFalse(transport_check._uses_native_h2_allow_receipt(dict(self.record, connector="envoy")))
        for action in (None, "deny"):
            self.assertIn("action differs", " ".join(self.readback(record=dict(self.record, actual_action=action))))
        for ids in (("foreign", "allow-target"), ("allow-target", "allow-target")):
            with self.subTest(ids=ids):
                counts = {"transaction_ids": list(ids), "transactions_observed": 2}
                self.assertIn("absent from aggregate", " ".join(self.readback(counts=counts)))
        self.assertIn("below native H2", " ".join(self.readback(counters=dict(self.counters, cleanup_normal=1))))

    def test_native_allow_requires_original_and_unique_canonical_cleanup(self) -> None:
        self.assertIn("cleanup differs", " ".join(self.readback(events=self.events + [self.events[-1]])))
        foreign = dict(self.events[0], transport_case_id="foreign")
        self.assertIn("foreign case or transaction", " ".join(self.readback(events=[foreign] + self.events[1:])))
        with mock.patch.object(transport_check.no_crs, "verified_protocol_record_proof", side_effect=ValueError("bad receipt")):
            errors = transport_check._native_h2_allow_errors(
                Path("/sealed/run"), self.manifest, self.record, self.case, self.events,
                self.counters, self.transaction_counts,
            )
        self.assertIn("native H2 transport readback failed: bad receipt", " ".join(errors))

    def test_missing_counters_preserve_prior_action_and_cleanup_failures(self) -> None:
        with mock.patch.object(transport_check.no_crs, "verified_protocol_record_proof", return_value=self.proof):
            errors = transport_check._native_h2_allow_errors(
                Path("/sealed/run"), self.manifest, dict(self.record, actual_action="deny"), self.case,
                self.events[:-1], None, None,
            )
        case_id = self.case["case_id"]
        self.assertEqual(errors, [
            f"{case_id}: action differs from original native response completion",
            f"{case_id}: canonical completion or cleanup differs for transaction allow-target",
            f"{case_id}: native H2 action requires transaction and lifecycle counter inventories",
        ])


class NativeTransportReadbackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.case = {"case_id": "upstream_timeout"}
        self.record = {"case_id": "upstream_timeout", "native_operation_receipt": {},
                       "connector": "nginx", "integration_mode": "native", "run_id": "readback",
                       "transaction_ids": ["target"]}
        self.manifest = {"connector": "nginx", "integration_mode": "native", "run_id": "readback"}
        self.event = {"event": "phase4_append", "transaction_id": "target"}
        self.facts = {"operation": "native_h1_transport", "transaction_ids": ["target"],
                      "native_events": [{"transaction_id": "target", "event": "transaction_cleanup"},
                                        {"transaction_id": "control", "event": "transaction_cleanup"}],
                      "cleanup_native_events": [{"transaction_id": "target", "event": "transaction_cleanup"},
                                                {"transaction_id": "control", "event": "transaction_cleanup"}],
                      "semanticValues": {"native_release_count": 1}, "native_protocol_event": self.event}

    def readback(self, *, failures=None, events=None):
        with (mock.patch.object(transport_check.no_crs, "native_authority_expected_tuple", return_value={}),
              mock.patch.object(transport_check.no_crs, "retained_native_operation_authority", return_value={}) as authority,
              mock.patch.object(transport_check.no_crs, "native_operation_record_errors", return_value=failures or []),
              mock.patch.object(transport_check.no_crs, "native_operation_projection", return_value=self.facts)):
            outcome = transport_check._native_transport_readback(
                Path("/sealed/run"), {}, self.manifest, [(self.record, self.case)],
                [self.event] if events is None else events,
            )
            return outcome, authority.call_count

    def test_closed_native_contract_is_independently_reopened(self) -> None:
        (remaining, native_ids, errors), calls = self.readback()
        self.assertEqual((remaining, native_ids, errors, calls), ([], {"upstream_timeout"}, [], 1))

    def test_canonical_null_protocol_fields_reopen_as_absent_invocation_fields(self) -> None:
        record = {**self.record, "protocol": None, "downstream_protocol": None,
                  "requested_protocol": "http1"}
        with (mock.patch.object(transport_check.no_crs, "native_operation_record_errors", return_value=[]) as verify,
              mock.patch.object(transport_check.no_crs, "native_operation_projection", return_value=self.facts) as reopen):
            actual = transport_check._reopen_native_case(record, self.case, {})
        verify.assert_called_once_with(record, {}, self.case)
        reopen.assert_called_once_with({**self.record, "requested_protocol": "http1"}, self.case, {})
        self.assertEqual(actual, self.facts)
        self.assertIsNone(record["protocol"])

    def test_claimed_receipt_does_not_hide_reopened_contract_failure(self) -> None:
        (_, _, errors), _ = self.readback(failures=["original wire checksum mismatch"])
        self.assertIn("original wire checksum mismatch", " ".join(errors))

    def test_authority_failure_is_not_an_exemption(self) -> None:
        for exception in (ValueError, transport_check.no_crs.ContractError):
            with self.subTest(exception=exception.__name__), mock.patch.object(
                transport_check.no_crs, "native_authority_expected_tuple", side_effect=exception("revision mismatch"),
            ):
                _, _, errors = transport_check._native_transport_readback(
                    Path("/sealed/run"), {}, self.manifest, [(self.record, self.case)], [self.event],
                )
            self.assertEqual(errors, ["upstream_timeout: native transport readback failed: revision mismatch"])

    def test_nonclosed_case_keeps_generic_checks(self) -> None:
        self.record["case_id"] = "phase4_strict_http1_client_abort"
        (remaining, native_ids, errors), calls = self.readback()
        self.assertEqual((remaining, native_ids, errors, calls), ([(self.record, self.case)], set(), [], 0))

    def test_wrong_operation_and_missing_or_duplicate_release_fail(self) -> None:
        for field, value in (("operation", "claimed_transport"),
                             ("cleanup_native_events", [{"transaction_id": "target"}]),
                             ("cleanup_native_events", [{"transaction_id": "target"}] * 2)):
            with self.subTest(field=field, value=value):
                original = self.facts[field]
                self.facts[field] = value
                self.assertTrue(self.readback()[0][2])
                self.facts[field] = original

    def test_foreign_original_event_is_rejected(self) -> None:
        self.facts["native_events"].append({"transaction_id": "foreign"})
        self.assertTrue(self.readback()[0][2])

    def test_missing_duplicate_or_modified_canonical_target_is_rejected(self) -> None:
        for events in ([], [self.event, self.event], [{**self.event, "event": "changed"}]):
            with self.subTest(events=events):
                self.assertTrue(self.readback(events=events)[0][2])

    def test_receipt_only_case_needs_no_synthetic_global_event(self) -> None:
        self.facts["native_protocol_event"] = None
        self.assertEqual(self.readback(events=[])[0][2], [])
        self.assertTrue(self.readback()[0][2])
        self.case["request"] = {"protocol_profile": "http1"}
        self.assertTrue(self.readback(events=[])[0][2])

    def test_native_event_after_cleanup_is_rejected(self) -> None:
        self.facts["native_events"].append({"transaction_id": "target", "event": "phase4_append"})
        self.assertTrue(self.readback()[0][2])

    def test_competing_native_sidecar_claim_is_rejected(self) -> None:
        errors = transport_check._native_sidecar_claim_errors(
            {"upstream_timeout"}, {"observations": [{"case_id": "upstream_timeout"}]},
            {"records": [{"transport_case_id": "upstream_timeout"}]},
        )
        self.assertEqual(len(errors), 2)
        self.assertEqual(transport_check._native_sidecar_claim_errors(
            {"upstream_timeout"}, {"observations": [{"case_id": "legacy"}]}, None), [])


class NativeSequenceReadbackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.case = {"case_id": "response_short_write_resume"}
        self.record = {"case_id": self.case["case_id"], "native_operation_receipt": {},
                       "connector": "nginx", "integration_mode": "native-nginx-http-module",
                       "run_id": "readback", "transaction_ids": ["first", "second"]}
        self.manifest = {key: self.record[key] for key in ("connector", "integration_mode", "run_id")}
        events = [{"transaction_id": tx, "event": "transaction_cleanup"} for tx in self.record["transaction_ids"]]
        self.facts = {"operation": "request_sequence", "transaction_ids": ["first", "second"],
                      "native_events": events, "cleanup_native_events": list(events),
                      "native_protocol_event": None,
                      "mappingEvidenceFacts": {"actual_request_measurements": [{"observed_status": 200}] * 2,
                          "actual_statuses": [200, 200],
                          "observation_fields": {"native_access": [{"transaction_id": tx}
                              for tx in self.record["transaction_ids"]]}}}

    def readback(self, *, failures=None, events=()):
        with (mock.patch.object(transport_check.no_crs, "native_authority_expected_tuple", return_value={}),
              mock.patch.object(transport_check.no_crs, "retained_native_operation_authority", return_value={}) as authority,
              mock.patch.object(transport_check.no_crs, "native_operation_record_errors", return_value=failures or []),
              mock.patch.object(transport_check.no_crs, "native_operation_projection", return_value=self.facts)):
            outcome = transport_check._native_sequence_readback(
                Path("/sealed/run"), {}, self.manifest, [(self.record, self.case)], list(events),
            )
            return outcome, authority.call_count

    def test_existing_sequence_contract_is_independently_reopened(self) -> None:
        (remaining, native_ids, errors), calls = self.readback()
        self.assertEqual((remaining, native_ids, errors, calls),
                         ([], {"response_short_write_resume"}, [], 1))

    def test_reopened_rule_or_fault_contract_failure_is_preserved(self) -> None:
        self.assertIn("actual native write fault mismatch", " ".join(
            self.readback(failures=["actual native write fault mismatch"])[0][2]))

    def test_authority_failure_is_preserved(self) -> None:
        for exception in (ValueError, transport_check.no_crs.ContractError):
            with self.subTest(exception=exception.__name__), mock.patch.object(
                transport_check.no_crs, "native_authority_expected_tuple", side_effect=exception("revision mismatch"),
            ):
                _, _, errors = transport_check._native_sequence_readback(
                    Path("/sealed/run"), {}, self.manifest, [(self.record, self.case)], [],
                )
            self.assertEqual(errors, ["response_short_write_resume: native sequence readback failed: revision mismatch"])

    def test_exact_scope_leaves_strict_controls_and_prefix_matches_on_generic_path(self) -> None:
        self.assertEqual(len(transport_check.NATIVE_SEQUENCE_TRANSPORT_CASES), 20)
        for case_id in ("phase4_strict_http1_client_abort_other", "response_short_write_resume_other"):
            with self.subTest(case_id=case_id):
                self.record["case_id"] = case_id
                (remaining, native_ids, errors), calls = self.readback()
                self.assertEqual((remaining, native_ids, errors, calls),
                                 ([(self.record, self.case)], set(), [], 0))

    def test_wrong_connector_mode_and_operation_are_rejected(self) -> None:
        for field, value in (("connector", "envoy"), ("integration_mode", "claimed-native")):
            with self.subTest(field=field):
                original = self.manifest[field]
                self.manifest[field] = value
                self.assertTrue(self.readback()[0][2])
                self.manifest[field] = original
        self.facts["operation"] = "native_h1_transport"
        self.assertTrue(self.readback()[0][2])

    def test_foreign_duplicate_or_nonterminal_cleanup_is_rejected(self) -> None:
        original = self.facts["cleanup_native_events"]
        self.facts["cleanup_native_events"] = [original[0]] * 2
        self.assertTrue(self.readback()[0][2])
        self.facts["cleanup_native_events"] = original
        self.facts["native_events"].append({"transaction_id": "first", "event": "phase4_append"})
        self.assertTrue(self.readback()[0][2])
        self.facts["native_events"][-1]["transaction_id"] = "foreign"
        self.assertTrue(self.readback()[0][2])

    def test_non_numeric_status_and_access_mismatch_are_rejected(self) -> None:
        measurements = self.facts["mappingEvidenceFacts"]
        measurements["actual_request_measurements"] = [{"observed_status": True}, {"observed_status": 200}]
        self.assertTrue(self.readback()[0][2])
        measurements["actual_request_measurements"] = [{"observed_status": 200}] * 2
        measurements["observation_fields"]["native_access"][0]["transaction_id"] = "foreign"
        self.assertTrue(self.readback()[0][2])

    def test_canonical_event_must_match_only_when_contract_projects_it(self) -> None:
        event = {"transaction_id": "first", "event": "phase4_intervention"}
        self.assertTrue(self.readback(events=[event])[0][2])
        self.case["request"] = {"protocol_profile": "http1"}
        self.assertTrue(self.readback()[0][2])
        self.facts["native_protocol_event"] = event
        self.assertEqual(self.readback(events=[event])[0][2], [])
        self.assertTrue(self.readback(events=[event, event])[0][2])

    def test_direct_legacy_strict_record_keeps_generic_checks(self) -> None:
        self.record["case_id"] = "phase4_strict_http1_client_abort"
        self.record.pop("native_operation_receipt")
        (remaining, native_ids, errors), calls = self.readback()
        self.assertEqual((remaining, native_ids, errors, calls),
                         ([(self.record, self.case)], set(), [], 0))

    def test_canonical_null_protocol_placeholders_are_removed_only_after_revalidation(self) -> None:
        record = {**self.record, "protocol": None, "requested_protocol": None, "downstream_protocol": None,
                  "negotiated_protocol": "http1"}
        with (mock.patch.object(transport_check.no_crs, "native_operation_record_errors", return_value=[]) as validate,
              mock.patch.object(transport_check.no_crs, "native_operation_projection", return_value=self.facts) as project):
            self.assertEqual(transport_check._reopen_native_case(record, self.case, {}), self.facts)
            self.assertIs(validate.call_args.args[0], record)
            invocation = project.call_args.args[0]
            self.assertNotIn("protocol", invocation)
            self.assertNotIn("requested_protocol", invocation)
            self.assertNotIn("downstream_protocol", invocation)
            self.assertEqual(invocation["negotiated_protocol"], "http1")
            self.assertIn("protocol", record)
        with (mock.patch.object(transport_check.no_crs, "native_operation_record_errors", return_value=["invalid claim"]),
              mock.patch.object(transport_check.no_crs, "native_operation_projection") as project):
            with self.assertRaisesRegex(ValueError, "invalid claim"):
                transport_check._reopen_native_case(record, self.case, {})
            project.assert_not_called()

    def test_post_strict_keepalive_requires_exact_complete_original_followup(self) -> None:
        self.record["case_id"] = self.case["case_id"] = "keepalive_after_strict_new_connection"
        self.assertTrue(self.readback()[0][2])
        body = b"owned-followup\n"
        followup = {"observed_status": 200, "http_version": 11, "transport_result": "completed",
                    "client_error": None, "framing": "content_length", "declared_length": len(body),
                    "bytes_received": len(body), "body_sha256": hashlib.sha256(body).hexdigest()}
        self.facts["mappingEvidenceFacts"]["actual_request_measurements"][1] = followup
        self.assertEqual(self.readback()[0][2], [])
        for field, value in (("client_error", "incomplete_read"), ("transport_result", "connection_aborted"),
                             ("bytes_received", 1), ("body_sha256", "0" * 64)):
            with self.subTest(field=field):
                original = followup[field]
                followup[field] = value
                self.assertTrue(self.readback()[0][2])
                followup[field] = original


class StrictNativeReadbackTest(unittest.TestCase):
    def setUp(self) -> None:
        paths = ["/no-crs/sequence/readback/0", "/no-crs/sequence/readback/1"]
        prefix, body = b"prefix", b"owned-followup\n"
        first_wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nprefix\r\n"
        followup_wire = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n" + body
        requests, accesses, events = [], [], []
        for index, (payload, response) in enumerate(((prefix, first_wire), (body, followup_wire))):
            transaction = "target" if index == 0 else "followup"
            requests.append({"observed_status": 200, "http_version": 11,
                "framing": "chunked" if index == 0 else "content_length",
                "declared_length": None if index == 0 else len(body), "bytes_received": len(payload),
                "body_sha256": hashlib.sha256(payload).hexdigest(),
                "client_error": "incomplete_read" if index == 0 else None,
                "transport_result": "connection_aborted" if index == 0 else "completed",
                "client_port": 60000 + index, "start_ns": 1 + index * 2, "end_ns": 2 + index * 2,
                "request_hex": f"GET {paths[index]} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode().hex(),
                "response_hex": response.hex()})
            accesses.append({"transaction_id": transaction, "uri": paths[index], "connection": str(index + 1),
                             "remote_port": 60000 + index, "pid": 2})
            events.append({"event": "transaction_cleanup", "transaction_id": transaction, "uri": paths[index]})
        events.insert(0, {"event": "phase4_intervention", "transaction_id": "target", "uri": paths[0],
            "connector": "nginx", "integration_mode": "native-nginx-http-module", "phase": "response_body",
            "rule_id": "1100301", "requested_action": "deny", "actual_action": "abort_connection",
            "response_committed": True, "eos_seen": True})
        self.facts = {"native_events": events, "mappingEvidenceFacts": {
            "actual_request_measurements": requests, "observation_fields": {
                "roles": {"worker_pid": 2}, "native_access": accesses}}}

    def test_reopens_original_prefix_and_complete_independent_followup(self) -> None:
        self.assertEqual(transport_check._strict_native_sequence_errors(self.facts), [])

    def test_missing_or_partial_followup_is_rejected(self) -> None:
        requests = self.facts["mappingEvidenceFacts"]["actual_request_measurements"]
        followup = requests.pop()
        self.assertTrue(transport_check._strict_native_sequence_errors(self.facts))
        requests.append(followup)
        followup["response_hex"] = bytes.fromhex(followup["response_hex"])[:-1].hex()
        self.assertTrue(transport_check._strict_native_sequence_errors(self.facts))

    def test_native_eos_cannot_make_client_abort_complete(self) -> None:
        request = self.facts["mappingEvidenceFacts"]["actual_request_measurements"][0]
        request["transport_result"] = "completed"
        self.assertTrue(transport_check._strict_native_sequence_errors(self.facts))

    def test_wrong_rule_or_reused_socket_is_rejected(self) -> None:
        self.facts["native_events"][0]["rule_id"] = "1100302"
        self.assertTrue(transport_check._strict_native_sequence_errors(self.facts))
        self.facts["native_events"][0]["rule_id"] = "1100301"
        accesses = self.facts["mappingEvidenceFacts"]["observation_fields"]["native_access"]
        accesses[1]["remote_port"] = accesses[0]["remote_port"]
        self.assertTrue(transport_check._strict_native_sequence_errors(self.facts))


if __name__ == "__main__":
    unittest.main()
