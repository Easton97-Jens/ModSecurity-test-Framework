from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "chat07_closure", ROOT / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/chat07_closure.py",
)
assert SPEC is not None
assert SPEC.loader is not None
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)


class Chat07ClosureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="chat07-closure-", dir=os.environ.get("RUNNER_TEMP"),
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        authority = mock.patch.dict(os.environ, {
            "BUILD_ROOT": str(self.root), "RUNNER_TEMP": str(self.root.parent),
        })
        authority.start()
        self.addCleanup(authority.stop)
        self.identity = dict(zip(closure.IDENTITY_FIELDS, (
            "pc_traefik_native_uds_p1_allow", "traefik-native-uds", "native-uds",
            "host", "off", "http1", "no-crs",
        )))
        self.pins = {name: digit * 40 for name, digit in zip(closure.PIN_FIELDS, "abc")}
        self.obligation = {**self.identity, "mapping_state": "reviewed",
                           "producer_case_id": "allow_without_marker",
                           "required_proofs": ["host", "client", "upstream", "collector", "cleanup"],
                           "structural_condition": "complete_match_before_original_commit_unavailable"}
        self.registry = {"schema_version": 1, "scope": "chat07-full-closure",
                         "identity_fields": list(closure.IDENTITY_FIELDS),
                         "obligations": [self.obligation]}
        self.row = {"identity": self.identity, "pins": self.pins, "run_id": "closure-run",
                    "ruleset_sha256": "d" * 64, "status": "PASS", "proofs": {}, "disposition": None}
        self.write_proofs(self.obligation["required_proofs"])
        self.bundle = {"schema_version": 1, "scope": "chat07-full-closure", "pins": self.pins,
                       "registry_sha256": self.registry_digest(), "rows": [self.row]}

    def registry_digest(self) -> str:
        return hashlib.sha256(json.dumps(self.registry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def write_proofs(self, kinds: list[str], **changes: object) -> None:
        self.row["proofs"] = {}
        for kind in kinds:
            receipt = {"schema_version": 1, "identity": self.identity, "pins": self.pins,
                       "run_id": self.row["run_id"], "ruleset_sha256": self.row["ruleset_sha256"],
                       "producer_case_id": self.obligation["producer_case_id"], "kind": kind,
                       "status": "PASS", "observed": True, "validated": True,
                       "condition": self.row["disposition"]["condition"] if self.row["disposition"] else None,
                       **changes}
            data = json.dumps(receipt).encode()
            (self.root / (kind + ".json")).write_bytes(data)
            self.row["proofs"][kind] = {"path": kind + ".json", "sha256": hashlib.sha256(data).hexdigest()}

    def result(self) -> dict:
        return closure.validate_bundle(self.bundle, self.root, self.registry, self.pins)

    def test_complete_reviewed_self_certified_fixture_cannot_promote(self) -> None:
        result = self.result()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertTrue(any("independent artifact validation is unavailable" in error for error in result["errors"]))
        self.assertFalse(result["artifact_adapters_ready"])
        self.assertEqual(result["not_executed"], 0)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["full_matrix_ready"])

    def test_missing_duplicate_unexpected_and_stale_rows_block(self) -> None:
        for variant in ("missing", "duplicate", "unexpected", "stale"):
            with self.subTest(variant=variant):
                bundle = copy.deepcopy(self.bundle)
                if variant == "missing":
                    bundle["rows"] = []
                elif variant == "duplicate":
                    bundle["rows"].append(copy.deepcopy(bundle["rows"][0]))
                elif variant == "unexpected":
                    bundle["rows"][0]["identity"]["implementation_variant"] = "msc2-composite"
                else:
                    bundle["rows"][0]["pins"]["parent_sha"] = "e" * 40
                if variant == "stale":
                    with self.assertRaises(closure.ClosureError):
                        closure.validate_bundle(bundle, self.root, self.registry, self.pins)
                else:
                    self.assertEqual(closure.validate_bundle(bundle, self.root, self.registry, self.pins)["status"], "BLOCKED")

    def test_required_failure_statuses_never_promote(self) -> None:
        for status in ("NOT_EXECUTED", "FAIL", "BLOCKED", "UNATTESTED", "UNSUPPORTED"):
            with self.subTest(status=status):
                self.row["status"] = status
                self.assertEqual(self.result()["status"], "BLOCKED")
        self.assertEqual(self.result()["not_executed"], 0)

    def test_unresolved_mapping_blocks_even_with_pass_receipts(self) -> None:
        self.obligation["mapping_state"] = "unresolved"
        self.obligation["producer_case_id"] = None
        self.bundle["registry_sha256"] = self.registry_digest()
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_missing_client_and_false_cleanup_proof_block(self) -> None:
        del self.row["proofs"]["client"]
        self.assertEqual(self.result()["status"], "BLOCKED")
        self.write_proofs(self.obligation["required_proofs"], observed=False)
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_artifact_tampering_and_cross_run_receipts_block(self) -> None:
        (self.root / "host.json").write_text("{}")
        self.assertTrue(any("SHA-256" in error for error in self.result()["errors"]))
        self.write_proofs(self.obligation["required_proofs"], run_id="another-run")
        self.assertTrue(any("receipt run_id differs" in error for error in self.result()["errors"]))

    def test_artifact_traversal_and_symlinks_are_rejected(self) -> None:
        reference = self.row["proofs"]["host"]
        reference["path"] = "../host.json"
        self.assertTrue(any("path is unsafe" in error for error in self.result()["errors"]))
        reference["path"] = "host-link.json"
        (self.root / "host-link.json").symlink_to(self.root / "host.json")
        self.assertTrue(any("bounded root" in error for error in self.result()["errors"]))

    def test_byte_reader_preserves_actual_non_json_producer_bytes(self) -> None:
        raw = b"producer-output\x00\xff\nexit=2\n"
        (self.root / "admission.log").write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(closure.read_artifact_bytes(self.root, "admission.log", digest), raw)
        with self.assertRaisesRegex(closure.ClosureError, "strict UTF-8 JSON"):
            closure.read_artifact(self.root, "admission.log", digest)

    def test_byte_reader_rejects_tampering_oversize_and_symlink(self) -> None:
        raw = b"actual producer output\n"
        path = self.root / "producer.log"
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        alias = self.root / "producer-link.log"
        alias.symlink_to(path)
        with self.assertRaisesRegex(closure.ClosureError, "bounded root"):
            closure.read_artifact_bytes(self.root, alias.name, digest)
        path.write_bytes(raw + b"tampered")
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            closure.read_artifact_bytes(self.root, path.name, digest)
        oversized = b"x" * (closure.MAX_ARTIFACT_BYTES + 1)
        path.write_bytes(oversized)
        oversized_digest = hashlib.sha256(oversized).hexdigest()
        with self.assertRaisesRegex(closure.ClosureError, "size or SHA-256"):
            closure.read_artifact_bytes(self.root, path.name, oversized_digest)

    def test_json_artifact_rejects_duplicate_properties_and_nonfinite_constants(self) -> None:
        for raw in (b'{"exit":0,"exit":2}', b'{"exit":NaN}',
                    b'{"exit":Infinity}', b'{"exit":-Infinity}'):
            with self.subTest(raw=raw):
                (self.root / "invalid.json").write_bytes(raw)
                digest = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(closure.ClosureError):
                    closure.read_artifact(self.root, "invalid.json", digest)

    def cleanup_events(self) -> list[dict]:
        common = {"connector": "traefik", "integration_mode": "native-traefik-middleware",
                  "run_id": self.row["run_id"], "transaction_id": "native-allow",
                  "cancelled": False, "client_disconnected": False,
                  "connection_aborted": False, "upstream_disconnected": False,
                  "stream_reset": False, "truncated": False}
        phases = [
            {**common, "event": "phase_complete", "phase": phase, "status": "ok",
             "message_id": "MSCONN_EVENT_TRANSACTION_PHASE"}
            for phase in (1, 2, 3, 4)
        ]
        return phases + [
            {**common, "event": "transaction_cleanup", "phase": 5, "status": "ok",
             "message_id": "MSCONN_EVENT_TRANSACTION_CLEANUP", "cleanup_reason": "normal"},
        ]

    def write_cleanup_events(self, events: list[dict]) -> dict:
        raw = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        (self.root / "native-events.jsonl").write_bytes(raw)
        return {"path": "native-events.jsonl", "sha256": hashlib.sha256(raw).hexdigest()}

    def write_client_artifacts(self, source: dict | None = None,
                               manifest_changes: dict | None = None,
                               events: list[dict] | None = None) -> dict:
        self.identity["mode"] = "safe"
        run_id = self.row["run_id"]
        observation = {
            "case_id": "allow_without_marker", "actual_status": 200,
            "status": "PASS", "live_executed": True, "run_id": run_id,
            "source_revision": self.pins["parent_sha"],
            "integration_mode": "native-traefik-middleware",
            "evidence_type": "traefik_http_client_probe",
            "request_id": "native-allow", "transaction_id": "native-allow",
        }
        if source is None:
            source = {
                "schema_version": 1, "connector": "traefik", "run_id": run_id,
                "connector_commit": self.pins["parent_sha"], "status": "PASS",
                "stage_exit_code": 0, "started": True, "requests_sent": True,
                "executed_request_count": 1,
                "executed_request_observations": [observation],
                "cases": [{
                    **copy.deepcopy(observation), "expected_status": 200,
                    "http_status": 200, "visible_http_status": 200, "original_http_status": 200,
                    "transport_result": "http_status", "source_status": "PASS",
                    "promotion_allowed": True, "response_committed": True,
                    "headers_sent": True, "body_started": True, "late_intervention": False,
                    "connection_aborted": False,
                }],
                "hostruntime_observations": {
                    "run_id": run_id, "source_revision": self.pins["parent_sha"],
                    "framework_revision": self.pins["framework_sha"],
                    "integration_mode": "native-traefik-middleware",
                    "host_profile": "native-middleware",
                    "selection_profile": "traefik_native_h1_v1", "phase4_mode": "safe",
                    "transport_protocol": "http1", "artifact_profile": "full_lifecycle",
                },
            }
        raw = json.dumps(source).encode()
        (self.root / "source.json").write_bytes(raw)
        source_ref = {"path": "source.json", "sha256": hashlib.sha256(raw).hexdigest(),
                      "state": "produced"}
        if events is None:
            events = self.cleanup_events()
            for record in events[:-1]:
                phase = record["phase"]
                record.update({
                    "original_http_status": 200 if phase >= 3 else 0,
                    "visible_http_status": 200 if phase >= 3 else 0,
                    "http_status": 0, "late_intervention": False,
                    "response_committed": phase == 4, "headers_sent": phase == 4,
                    "body_started": phase == 4, "eos_seen": phase in (2, 4),
                })
            events[-1].update({
                "visible_http_status": 200, "original_http_status": 200, "http_status": 0,
                "response_committed": True, "headers_sent": True, "body_started": True,
                "eos_seen": True, "late_intervention": False, "fallback_used": False,
            })
        event_ref = {**self.write_cleanup_events(events), "state": "produced"}
        rules = b"SecRuleEngine On\n"
        (self.root / "rules.conf").write_bytes(rules)
        self.row["ruleset_sha256"] = hashlib.sha256(rules).hexdigest()
        manifest = {
            "schema_version": 1, "connector": "traefik", "run_id": run_id,
            "status": "PASS", "artifact_profile": "full_lifecycle",
            "host_profile": "native-middleware",
            "integration_mode": "native-traefik-middleware",
            "selection_profile": "traefik_native_h1_v1", "ruleset": "no-crs-baseline",
            "connector_commit": self.pins["parent_sha"],
            "connector_commit_at_finalize": self.pins["parent_sha"],
            "framework_commit": self.pins["framework_sha"],
            "framework_commit_at_finalize": self.pins["framework_sha"],
            "connector_worktree_clean": True, "framework_worktree_clean": True,
            "provenance_required": True, "cases": ["allow_without_marker"],
            "rules": ["rules.conf"],
            "executed_targets": ["full-lifecycle-traefik-native"],
            "artifacts": {
                "source_result_0": source_ref, "events": event_ref,
                "rules": {"path": "rules.conf", "sha256": self.row["ruleset_sha256"],
                          "state": "produced"},
            },
            **(manifest_changes or {}),
        }
        raw = json.dumps(manifest).encode()
        (self.root / "manifest.json").write_bytes(raw)
        return {
            "schema_version": 2, "identity": self.identity, "pins": self.pins,
            "run_id": run_id, "ruleset_sha256": self.row["ruleset_sha256"],
            "producer_case_id": "allow_without_marker", "kind": "client", "status": "PASS",
            "observed": True, "validated": True, "condition": None,
            "artifacts": {"manifest": {"path": "manifest.json",
                                       "sha256": hashlib.sha256(raw).hexdigest()}},
        }

    def validate_client_receipt(self, receipt: dict) -> None:
        closure.validate_receipt(receipt, self.row, receipt["kind"], self.pins,
                                 self.obligation, self.root)

    def test_native_allow_client_checks_producer_artifacts_without_closing_other_proofs(self) -> None:
        receipt = self.write_client_artifacts()
        self.validate_client_receipt(receipt)
        # Other proof dimensions and the real unresolved registry are unaffected.
        self.assertEqual(self.result()["status"], "BLOCKED")
        (self.root / "source.json").write_bytes(b"{}")
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_stale_dirty_and_wrong_profile_manifest(self) -> None:
        for name, value in (
                ("connector_commit_at_finalize", "e" * 40),
                ("framework_commit", "e" * 40), ("connector_worktree_clean", False),
                ("framework_worktree_clean", 1), ("run_id", "foreign-run"),
                ("selection_profile", "traefik_mrc1_h1_v1"),
                ("executed_targets", ["full-lifecycle-traefik-mrc1"]),
                ("ruleset", "crs")):
            with self.subTest(field=name):
                receipt = self.write_client_artifacts(manifest_changes={name: value})
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_wrong_outcomes_duplicate_and_cross_transaction(self) -> None:
        for variant in ("http_error", "boolean_status", "foreign_run", "foreign_revision",
                        "not_live", "duplicate", "count", "boolean_count", "case_mismatch",
                        "foreign_transaction", "wrong_mode", "wrong_protocol", "failed_stage"):
            with self.subTest(variant=variant):
                self.write_client_artifacts()
                source = json.loads((self.root / "source.json").read_bytes())
                observation = source["executed_request_observations"][0]
                if variant == "http_error":
                    observation["actual_status"] = 403
                elif variant == "boolean_status":
                    observation["actual_status"] = True
                elif variant == "foreign_run":
                    observation["run_id"] = "foreign-run"
                elif variant == "foreign_revision":
                    observation["source_revision"] = "e" * 40
                elif variant == "not_live":
                    observation["live_executed"] = False
                elif variant == "duplicate":
                    source["executed_request_observations"].append(copy.deepcopy(observation))
                    source["executed_request_count"] = 2
                elif variant == "count":
                    source["executed_request_count"] = 2
                elif variant == "boolean_count":
                    source["executed_request_count"] = True
                elif variant == "case_mismatch":
                    source["cases"][0]["actual_status"] = 403
                elif variant == "foreign_transaction":
                    observation["transaction_id"] = observation["request_id"] = "foreign-tx"
                    source["cases"][0]["transaction_id"] = "foreign-tx"
                    source["cases"][0]["request_id"] = "foreign-tx"
                elif variant == "wrong_mode":
                    source["hostruntime_observations"]["phase4_mode"] = "off"
                elif variant == "wrong_protocol":
                    source["hostruntime_observations"]["transport_protocol"] = "h2"
                else:
                    source["stage_exit_code"] = 2
                receipt = self.write_client_artifacts(source=source)
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_missing_or_inconsistent_manifest_scope(self) -> None:
        for name, value in (
                ("cases", []), ("cases", ["deny_header_marker_403"]),
                ("cases", ["allow_without_marker", "allow_without_marker"]),
                ("cases", ["allow_without_marker", {}]),
                ("rules", []), ("rules", ["different-rules.conf"]),
                ("rules", ["rules.conf", "extra-rules.conf"]),
                ("provenance_required", False), ("provenance_required", 1)):
            with self.subTest(field=name, value=value):
                receipt = self.write_client_artifacts(manifest_changes={name: value})
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_case_outcome_contradictions_with_rebound_hashes(self) -> None:
        mutations = {
            "visible_http_status": 403, "http_status": 403, "original_http_status": 403,
            "transport_result": "stream_reset", "source_status": "FAIL",
            "promotion_allowed": False, "response_committed": False, "headers_sent": False,
            "body_started": False, "late_intervention": True, "connection_aborted": True,
            "expected_status": 403,
        }
        for name, value in mutations.items():
            with self.subTest(field=name):
                self.write_client_artifacts()
                source = json.loads((self.root / "source.json").read_bytes())
                source["cases"][0][name] = value
                receipt = self.write_client_artifacts(source=source)
                with self.assertRaisesRegex(closure.ClosureError, "contradictory outcome"):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_cross_case_request_and_transaction_aliases(self) -> None:
        for field in ("request_id", "transaction_id"):
            with self.subTest(field=field):
                self.write_client_artifacts()
                source = json.loads((self.root / "source.json").read_bytes())
                alias = copy.deepcopy(source["executed_request_observations"][0])
                alias.update(case_id="deny_header_marker_403", actual_status=403,
                             request_id="deny-request", transaction_id="deny-transaction")
                alias[field] = "native-allow"
                source["executed_request_observations"].append(alias)
                source["executed_request_count"] = 2
                receipt = self.write_client_artifacts(source=source)
                with self.assertRaisesRegex(closure.ClosureError, "identity is reused"):
                    self.validate_client_receipt(receipt)
        self.write_client_artifacts()
        source = json.loads((self.root / "source.json").read_bytes())
        alias = copy.deepcopy(source["cases"][0])
        alias["case_id"] = "deny_header_marker_403"
        source["cases"].append(alias)
        receipt = self.write_client_artifacts(source=source)
        with self.assertRaisesRegex(closure.ClosureError, "identity is reused"):
            self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_terminal_outcome_contradictions_with_rebound_hashes(self) -> None:
        mutations = {
            "visible_http_status": 403, "original_http_status": 403, "http_status": 403,
            "response_committed": False, "headers_sent": False, "body_started": False,
            "eos_seen": False, "late_intervention": True, "fallback_used": True,
            "transport_result": "stream_reset",
        }
        for name, value in mutations.items():
            with self.subTest(field=name):
                self.write_client_artifacts()
                events = [json.loads(line) for line in
                          (self.root / "native-events.jsonl").read_bytes().splitlines()]
                events[-1][name] = value
                receipt = self.write_client_artifacts(events=events)
                with self.assertRaisesRegex(closure.ClosureError, "terminal"):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_rejects_phase_only_outcome_contradictions_with_rebound_hashes(self) -> None:
        for phase in (1, 2, 3, 4):
            for field in ("visible_http_status", "original_http_status", "http_status",
                          "late_intervention", "response_committed", "headers_sent",
                          "body_started", "eos_seen", "transport_result"):
                with self.subTest(phase=phase, field=field):
                    self.write_client_artifacts()
                    events = [json.loads(line) for line in
                              (self.root / "native-events.jsonl").read_bytes().splitlines()]
                    record = events[phase - 1]
                    if field.endswith("http_status"):
                        record[field] = 403
                    elif field == "transport_result":
                        record[field] = "stream_reset"
                    else:
                        record[field] = not record[field]
                    receipt = self.write_client_artifacts(events=events)
                    with self.assertRaisesRegex(closure.ClosureError, "phase"):
                        self.validate_client_receipt(receipt)

    def test_native_allow_client_requires_bound_rules_and_complete_engine_transaction(self) -> None:
        receipt = self.write_client_artifacts()
        self.row["ruleset_sha256"] = receipt["ruleset_sha256"] = "e" * 64
        with self.assertRaisesRegex(closure.ClosureError, "ruleset differs"):
            self.validate_client_receipt(receipt)
        for variant in ("missing_phase", "missing_cleanup", "early_deny"):
            with self.subTest(variant=variant):
                events = self.cleanup_events()
                if variant == "missing_phase":
                    del events[1]
                elif variant == "missing_cleanup":
                    events.pop()
                else:
                    events[1]["event"] = "intervention"
                receipt = self.write_client_artifacts(events=events)
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)

    def test_native_allow_client_adapter_cannot_be_reused_for_other_obligations_or_kinds(self) -> None:
        for name, value in (("mode", "off"), ("downstream_protocol", "http2"),
                            ("fixture_variant", "crs"), ("obligation_id", "p2-deny")):
            with self.subTest(field=name):
                receipt = self.write_client_artifacts()
                original = self.identity[name]
                self.identity[name] = value
                with self.assertRaisesRegex(closure.ClosureError, "does not cover"):
                    self.validate_client_receipt(receipt)
                self.identity[name] = original
        receipt = self.write_client_artifacts()
        receipt["kind"] = "cleanup"
        with self.assertRaisesRegex(closure.ClosureError, "independent artifact validation"):
            self.validate_client_receipt(receipt)

    def collector_fixture(self) -> dict:
        receipt = self.write_client_artifacts()
        receipt["kind"] = "collector"
        source = json.loads((self.root / "source.json").read_bytes())
        source.update(event_records=5, transaction_ids=["native-allow"],
                      event_metadata_verified=True, event_validation_errors=[], forbidden_event_keys=[])
        self.rebind_collector(receipt, source)
        return receipt

    def rebind_collector(self, receipt: dict, source: dict, *, observation_digest: bool = True) -> None:
        if observation_digest:
            source["executed_request_observations_sha256"] = hashlib.sha256(json.dumps(
                source["executed_request_observations"], sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
        raw = json.dumps(source).encode()
        (self.root / "source.json").write_bytes(raw)
        manifest = json.loads((self.root / "manifest.json").read_bytes())
        manifest["artifacts"]["source_result_0"]["sha256"] = hashlib.sha256(raw).hexdigest()
        events = (self.root / "native-events.jsonl").read_bytes()
        manifest["artifacts"]["events"]["sha256"] = hashlib.sha256(events).hexdigest()
        raw = json.dumps(manifest).encode()
        (self.root / "manifest.json").write_bytes(raw)
        receipt["artifacts"]["manifest"]["sha256"] = hashlib.sha256(raw).hexdigest()

    def test_collector_checks_actual_bytes_without_promoting_full_bundle(self) -> None:
        receipt = self.collector_fixture()
        self.validate_client_receipt(receipt)
        self.assertEqual(self.result()["status"], "BLOCKED")
        (self.root / "source.json").write_bytes(b"{}")
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            self.validate_client_receipt(receipt)

    def test_collector_rejects_rebound_source_inventory_contradictions(self) -> None:
        changes = (
            ("event_records", 4), ("event_records", True),
            ("transaction_ids", []), ("transaction_ids", ["foreign"]),
            ("transaction_ids", ["native-allow", "native-allow"]),
            ("event_metadata_verified", 1), ("event_validation_errors", ["bad"]),
            ("forbidden_event_keys", ["body"]),
        )
        for name, value in changes:
            with self.subTest(field=name, value=value):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                source[name] = value
                self.rebind_collector(receipt, source)
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)
        receipt = self.collector_fixture()
        source = json.loads((self.root / "source.json").read_bytes())
        source["executed_request_observations_sha256"] = "e" * 64
        self.rebind_collector(receipt, source, observation_digest=False)
        with self.assertRaisesRegex(closure.ClosureError, "observation digest"):
            self.validate_client_receipt(receipt)

    def assert_collector_client_chain_valid(self, receipt: dict) -> None:
        closure.validate_native_h1_allow_client(
            self.root, receipt["artifacts"], self.row, self.pins, self.obligation,
        )

    def collected_client_events(self) -> list[dict]:
        # Preserve the selected client's complete phase/terminal outcome fields.
        return [json.loads(line) for line in (self.root / "native-events.jsonl").read_bytes().splitlines()]

    def test_collector_rejects_cross_run_and_duplicate_unselected_observations(self) -> None:
        expected_errors = {
            "cross_run": "collector observation provenance differs",
            "cross_revision": "collector observation provenance differs",
            "duplicate_case": "collector observation case is missing or duplicated",
            "unselected_case": "collector selected case inventory differs",
            "no_events": "collector observation transaction has no events",
        }
        for variant, error in expected_errors.items():
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                events = self.collected_client_events()
                source = json.loads((self.root / "source.json").read_bytes())
                extra = copy.deepcopy(source["executed_request_observations"][0])
                extra.update(case_id="another-case", request_id="extra", transaction_id="extra")
                if variant == "cross_run":
                    extra["run_id"] = "other-run"
                elif variant == "cross_revision":
                    extra["source_revision"] = "e" * 40
                elif variant == "no_events":
                    extra["transaction_id"] = "missing"
                source["executed_request_observations"].append(extra)
                source["cases"].append({
                    **copy.deepcopy(extra), "promotion_allowed": True,
                    "run_id": self.row["run_id"], "source_revision": self.pins["parent_sha"],
                })
                manifest = json.loads((self.root / "manifest.json").read_bytes())
                if variant != "unselected_case":
                    manifest["cases"].append("another-case")
                (self.root / "manifest.json").write_text(json.dumps(manifest))
                events += [{**event, "transaction_id": "extra"} for event in copy.deepcopy(events)]
                transactions = ["native-allow", "extra"]
                if variant == "duplicate_case":
                    duplicate = {**extra, "request_id": "extra2", "transaction_id": "extra2"}
                    source["executed_request_observations"].append(duplicate)
                    events += [{**event, "transaction_id": "extra2"} for event in events[:5]]
                    transactions.append("extra2")
                self.write_cleanup_events(events)
                source.update(executed_request_count=len(source["executed_request_observations"]),
                              event_records=len(events), transaction_ids=transactions)
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, error):
                    self.validate_client_receipt(receipt)

    def test_collector_rejects_rebound_unselected_case_contradictions(self) -> None:
        expected_errors = {
            "missing": "collector observation has no source case",
            "duplicate": "collector source case identity is missing or duplicated",
            "cross_transaction": "collector source case contradicts its observation",
            "http_status": "collector source case contradicts its observation",
            "failed": "collector source case contains a failed or unexecuted outcome",
        }
        for variant, error in expected_errors.items():
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                events = self.collected_client_events()
                source = json.loads((self.root / "source.json").read_bytes())
                extra = copy.deepcopy(source["executed_request_observations"][0])
                extra.update(case_id="another-case", request_id="extra", transaction_id="extra")
                source["executed_request_observations"].append(extra)
                source["executed_request_count"] = 2
                case = {**copy.deepcopy(extra), "promotion_allowed": True}
                if variant == "cross_transaction":
                    case["transaction_id"] = "foreign"
                elif variant == "http_status":
                    case["actual_status"] = 403
                elif variant == "failed":
                    case["status"] = "FAIL"
                if variant != "missing":
                    source["cases"].append(case)
                if variant == "duplicate":
                    source["cases"].append(copy.deepcopy(case))
                events += [{**event, "transaction_id": "extra"} for event in copy.deepcopy(events)]
                self.write_cleanup_events(events)
                source.update(event_records=len(events), transaction_ids=["native-allow", "extra"])
                manifest = json.loads((self.root / "manifest.json").read_bytes())
                manifest["cases"].append("another-case")
                (self.root / "manifest.json").write_text(json.dumps(manifest))
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, error):
                    self.validate_client_receipt(receipt)

    def test_collector_rejects_duplicate_and_cross_run_events_after_rebinding(self) -> None:
        expected_errors = {
            "duplicate": "collector contains a duplicate event",
            "cross_run": "cleanup event run or Native integration differs",
            "missing_terminal": "collector transaction terminal inventory differs",
        }
        for variant, error in expected_errors.items():
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                events = self.collected_client_events()
                source = json.loads((self.root / "source.json").read_bytes())
                extra = {**events[-1], "transaction_id": "extra"}
                events.append(extra)
                if variant == "duplicate":
                    events.append(copy.deepcopy(extra))
                elif variant == "cross_run":
                    extra["run_id"] = "foreign-run"
                else:
                    extra["event"] = "phase_complete"
                    extra["phase"] = 1
                self.write_cleanup_events(events)
                source.update(event_records=len(events), transaction_ids=["native-allow", "extra"])
                self.rebind_collector(receipt, source)
                # Cross-run events intentionally fail the shared identity gate.
                # Other mutations must pass client validation and reach collector.
                if variant != "cross_run":
                    self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, error):
                    self.validate_client_receipt(receipt)

    def test_collector_rejects_failed_unobserved_source_case(self) -> None:
        receipt = self.collector_fixture()
        source = json.loads((self.root / "source.json").read_bytes())
        source["cases"].append({"case_id": "unobserved-failure", "status": "FAIL", "live_executed": True})
        self.rebind_collector(receipt, source)
        self.assert_collector_client_chain_valid(receipt)
        with self.assertRaisesRegex(closure.ClosureError, "collector source case contains a failed"):
            self.validate_client_receipt(receipt)

    def test_collector_rejects_optional_revision_contradictions(self) -> None:
        for variant in ("source", "event"):
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                if variant == "source":
                    source["framework_commit"] = "e" * 40
                else:
                    events = self.collected_client_events()
                    events[0]["source_revision"] = "e" * 40
                    self.write_cleanup_events(events)
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, "collector optional source revision"):
                    self.validate_client_receipt(receipt)

    def test_collector_rechecks_producer_event_privacy(self) -> None:
        for variant in ("unapproved_body", "forbidden_nested", "normalized_forbidden"):
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                events = self.collected_client_events()
                if variant == "unapproved_body":
                    events[0]["body"] = "payload"
                elif variant == "forbidden_nested":
                    events[0]["decision"] = {"response_body": "payload"}
                else:
                    events[0][" Body-Payload "] = "payload"
                self.write_cleanup_events(events)
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, "collector event violates producer privacy"):
                    self.validate_client_receipt(receipt)

    def test_collector_rejects_unobserved_http_source_row_with_rebound_hashes(self) -> None:
        receipt = self.collector_fixture()
        source = json.loads((self.root / "source.json").read_bytes())
        extra = {**copy.deepcopy(source["cases"][0]), "case_id": "unobserved-http",
                 "request_id": "unobserved-http", "transaction_id": "unobserved-http"}
        source["cases"].append(extra)
        self.rebind_collector(receipt, source)
        self.assert_collector_client_chain_valid(receipt)
        with self.assertRaisesRegex(closure.ClosureError, "collector HTTP source case has no unique observation"):
            self.validate_client_receipt(receipt)

    def test_collector_accepts_nonpromoted_derived_summaries_and_rejects_http_disguise(self) -> None:
        derived_ids = ("phase4_rule_observed", "phase4_end_of_stream_evaluation",
                       "phase4_first_byte_before_response_end", "phase4_no_full_response_buffering")
        for variant in ("valid", "promoted", "request_only", "transaction_only", "unknown"):
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                summaries = [{"case_id": name, "status": "PASS", "live_executed": True,
                              "actual_status": 200, "promotion_allowed": False,
                              "observed_rule_ids": [1100301]} for name in derived_ids]
                if variant == "promoted":
                    summaries[0]["promotion_allowed"] = True
                elif variant == "request_only":
                    summaries[0]["request_id"] = "disguised-http"
                elif variant == "transaction_only":
                    summaries[0]["transaction_id"] = "disguised-http"
                elif variant == "unknown":
                    summaries[0]["case_id"] = "unreviewed-summary"
                source["cases"].extend(summaries)
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                if variant == "valid":
                    self.validate_client_receipt(receipt)
                else:
                    with self.assertRaisesRegex(closure.ClosureError, "collector (?:HTTP|derived) source case"):
                        self.validate_client_receipt(receipt)

    def test_collector_requires_exact_canonical_event_projection(self) -> None:
        for variant in ("message", "uri", "nested_message", "coerced_scalar"):
            with self.subTest(variant=variant):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                events = self.collected_client_events()
                extra = {**events[-1], "transaction_id": "extra"}
                if variant == "message":
                    extra["message"] = "payload"
                elif variant == "uri":
                    extra["uri"] = "/private-payload"
                elif variant == "nested_message":
                    extra["decision"] = {"message": "payload"}
                else:
                    extra["body_bytes_seen"] = "0"
                events.append(extra)
                self.write_cleanup_events(events)
                source.update(event_records=len(events), transaction_ids=["native-allow", "extra"])
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, "canonical sanitized projection"):
                    self.validate_client_receipt(receipt)

    def test_collector_checks_optional_identity_on_derived_source_rows(self) -> None:
        for name, value in (("run_id", "foreign-run"), ("source_revision", "e" * 40),
                            ("framework_revision", "e" * 40)):
            with self.subTest(field=name):
                receipt = self.collector_fixture()
                source = json.loads((self.root / "source.json").read_bytes())
                source["cases"].append({"case_id": "phase4_rule_observed", "status": "PASS",
                                        "live_executed": True, "promotion_allowed": False,
                                        "actual_status": 200, name: value})
                self.rebind_collector(receipt, source)
                self.assert_collector_client_chain_valid(receipt)
                with self.assertRaisesRegex(closure.ClosureError, "collector (?:optional source revision|source case run identity)"):
                    self.validate_client_receipt(receipt)

    def test_normal_native_transaction_cleanup_checks_actual_event_bytes(self) -> None:
        reference = self.write_cleanup_events(self.cleanup_events())
        closure.validate_native_h1_normal_transaction_cleanup(
            self.root, reference, self.row["run_id"], ["native-allow"],
        )
        # A terminal event check does not attest the complete cleanup dimension.
        self.assertEqual(self.result()["status"], "BLOCKED")
        (self.root / "native-events.jsonl").write_bytes(b"{}\n")
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            closure.validate_native_h1_normal_transaction_cleanup(
                self.root, reference, self.row["run_id"], ["native-allow"],
            )

    def test_normal_native_transaction_cleanup_rejects_missing_stale_and_reused(self) -> None:
        for variant in ("missing", "duplicate", "after_cleanup", "foreign_run",
                        "foreign_integration", "abort", "no_phase", "boolean_phase"):
            with self.subTest(variant=variant):
                events = self.cleanup_events()
                if variant == "missing":
                    events.pop()
                elif variant == "duplicate":
                    events.append(copy.deepcopy(events[-1]))
                elif variant == "after_cleanup":
                    events.append(copy.deepcopy(events[0]))
                elif variant == "foreign_run":
                    events[-1]["run_id"] = "foreign-run"
                elif variant == "foreign_integration":
                    events[-1]["integration_mode"] = "msc2-composite"
                elif variant == "abort":
                    events[-1]["cleanup_reason"] = "abort"
                elif variant == "no_phase":
                    events.pop(0)
                else:
                    events[0]["phase"] = True
                reference = self.write_cleanup_events(events)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_normal_cleanup_rejects_contradictory_failure_and_phase_order(self) -> None:
        for variant in ("cancelled", "client_disconnected", "connection_aborted",
                        "upstream_disconnected", "stream_reset", "truncated",
                        "missing_flag", "numeric_false", "duplicate_phase", "reverse_phase"):
            with self.subTest(variant=variant):
                events = self.cleanup_events()
                if variant in ("duplicate_phase", "reverse_phase"):
                    phase = copy.deepcopy(events[0])
                    if variant == "reverse_phase":
                        events[0]["phase"] = 2
                    events.insert(1, phase)
                elif variant == "missing_flag":
                    del events[-1]["cancelled"]
                elif variant == "numeric_false":
                    events[-1]["cancelled"] = 0
                else:
                    events[0][variant] = True
                reference = self.write_cleanup_events(events)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_normal_cleanup_tracks_interleaved_transactions_independently(self) -> None:
        first = self.cleanup_events()
        second = copy.deepcopy(first)
        for event in second:
            event["transaction_id"] = "native-peer"
        events = [event for pair in zip(first, second) for event in pair]
        reference = self.write_cleanup_events(events)
        closure.validate_native_h1_normal_transaction_cleanup(
            self.root, reference, self.row["run_id"], ["native-allow", "native-peer"],
        )
        # The peer's terminal event cannot close an unfinished target.
        reference = self.write_cleanup_events(events[:-2] + [second[-1]])
        with self.assertRaisesRegex(closure.ClosureError, "terminal cleanup is missing"):
            closure.validate_native_h1_normal_transaction_cleanup(
                self.root, reference, self.row["run_id"], ["native-allow", "native-peer"],
            )

    def test_normal_cleanup_accepts_bound_actual_native_allow_trace(self) -> None:
        # Exact payload-free producer bytes retained from candidate e. The host
        # observation is appended after engine cleanup by the normalizer.
        raw = (
            b'{"body_bytes_inspected": 0, "body_bytes_seen": 0, "body_started": false, "cancelled": false, "client_disconnected": false, "connection_aborted": false, "connector": "traefik", "eos_seen": false, "event": "phase_complete", "headers_sent": false, "http_status": 0, "integration_mode": "native-traefik-middleware", "late_intervention": false, "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "original_http_status": 0, "phase": 1, "response_committed": false, "run_id": "t07nativeh1safe20261211e", "status": "ok", "transaction_id": "traefik-native-p1-allow", "truncated": false, "upstream_disconnected": false, "visible_http_status": 0}\n'
            b'{"body_bytes_inspected": 0, "body_bytes_seen": 27, "body_started": false, "cancelled": false, "client_disconnected": false, "connection_aborted": false, "connector": "traefik", "eos_seen": true, "event": "phase_complete", "headers_sent": false, "http_status": 0, "integration_mode": "native-traefik-middleware", "late_intervention": false, "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "original_http_status": 0, "phase": 2, "response_committed": false, "run_id": "t07nativeh1safe20261211e", "status": "ok", "transaction_id": "traefik-native-p1-allow", "truncated": false, "upstream_disconnected": false, "visible_http_status": 0}\n'
            b'{"body_bytes_inspected": 0, "body_bytes_seen": 0, "body_started": false, "cancelled": false, "client_disconnected": false, "connection_aborted": false, "connector": "traefik", "content_type": "text/plain", "eos_seen": false, "event": "phase_complete", "headers_sent": false, "http_status": 0, "integration_mode": "native-traefik-middleware", "late_intervention": false, "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "original_http_status": 200, "phase": 3, "response_committed": false, "run_id": "t07nativeh1safe20261211e", "status": "ok", "transaction_id": "traefik-native-p1-allow", "truncated": false, "upstream_disconnected": false, "visible_http_status": 200}\n'
            b'{"body_bytes_inspected": 54, "body_bytes_seen": 54, "body_started": true, "cancelled": false, "client_disconnected": false, "connection_aborted": false, "connector": "traefik", "content_type": "text/plain", "eos_seen": true, "event": "phase_complete", "headers_sent": true, "http_status": 0, "integration_mode": "native-traefik-middleware", "late_intervention": false, "message_id": "MSCONN_EVENT_TRANSACTION_PHASE", "original_http_status": 200, "phase": 4, "response_committed": true, "run_id": "t07nativeh1safe20261211e", "status": "ok", "transaction_id": "traefik-native-p1-allow", "truncated": false, "upstream_disconnected": false, "visible_http_status": 200}\n'
            b'{"body_bytes_inspected": 0, "body_bytes_seen": 0, "body_started": true, "cancelled": false, "cleanup_reason": "normal", "client_disconnected": false, "connection_aborted": false, "connection_reused": false, "connector": "traefik", "eos_seen": true, "event": "transaction_cleanup", "fallback_used": false, "headers_sent": true, "http_status": 0, "integration_mode": "native-traefik-middleware", "late_intervention": false, "message_id": "MSCONN_EVENT_TRANSACTION_CLEANUP", "original_http_status": 200, "phase": 5, "quic_connection_id_present": false, "response_committed": true, "run_id": "t07nativeh1safe20261211e", "status": "ok", "stream_reset": false, "transaction_id": "traefik-native-p1-allow", "truncated": false, "upstream_disconnected": false, "visible_http_status": 200}\n'
            b'{"connection_aborted": false, "connector": "traefik", "event": "native_traefik_host_forward", "headers_sent": true, "http_status": 200, "integration_mode": "native-traefik-middleware", "message_id": "TRAEFIK_NATIVE_P1_ALLOW", "phase": 1, "response_committed": true, "run_id": "t07nativeh1safe20261211e", "status": "allowed", "transaction_id": "traefik-native-p1-allow", "transport_result": "http_status", "visible_http_status": 200}\n'
        )
        (self.root / "native-events.jsonl").write_bytes(raw)
        reference = {"path": "native-events.jsonl", "sha256": hashlib.sha256(raw).hexdigest()}
        closure.validate_native_h1_normal_transaction_cleanup(
            self.root, reference, "t07nativeh1safe20261211e", ["traefik-native-p1-allow"],
        )
        with self.assertRaisesRegex(closure.ClosureError, "run or Native integration differs"):
            closure.validate_native_h1_normal_transaction_cleanup(
                self.root, reference, "different-run", ["traefik-native-p1-allow"],
            )

    def test_normal_cleanup_rejects_unknown_and_spoofed_supplemental_events(self) -> None:
        for variant in ("unknown", "spoofed_host", "spoofed_engine", "late_engine"):
            with self.subTest(variant=variant):
                events = self.cleanup_events()
                extra = copy.deepcopy(events[-1])
                if variant == "unknown":
                    extra.update(event="unreviewed_event", message_id="UNREVIEWED_EVENT")
                elif variant == "spoofed_host":
                    extra.update(event="native_traefik_host_forward", message_id="FOREIGN_SUMMARY")
                elif variant == "spoofed_engine":
                    extra.update(event="engine_decision", message_id="FOREIGN_SUMMARY")
                else:
                    extra.update(event="engine_decision", message_id="MSCONN_EVENT_ENGINE_DECISION")
                events.append(extra)
                reference = self.write_cleanup_events(events)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_normal_cleanup_rejects_non_string_event_before_lookup(self) -> None:
        for event in ([], {}, None, True, 1, "", "x" * 257):
            with self.subTest(event=event):
                events = self.cleanup_events()
                events[0]["event"] = event
                reference = self.write_cleanup_events(events)
                with self.assertRaisesRegex(closure.ClosureError, "event kind must be a bounded token"):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_json_resource_limits_report_closure_errors(self) -> None:
        previous_limit = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, previous_limit)
        sys.set_int_max_str_digits(640)
        for raw, error in (
                (b'{"value":' + b'[' * closure.MAX_JSON_DEPTH + b'0'
                 + b']' * closure.MAX_JSON_DEPTH + b'}', "maximum JSON nesting depth"),
                (b'{"value":' + b'9' * 1000 + b'}', "artifact is not strict JSON")):
            with self.subTest(prefix=raw[:20]):
                (self.root / "limited.json").write_bytes(raw)
                reference = {"path": "limited.json", "sha256": hashlib.sha256(raw).hexdigest()}
                with self.assertRaisesRegex(closure.ClosureError, error):
                    closure.read_artifact(self.root, reference["path"], reference["sha256"])
                # Both strict JSON readers must normalize parser resource limits.
                jsonl_error = "maximum JSON nesting depth" if "nesting" in error else "stream is not strict JSONL"
                with self.assertRaisesRegex(closure.ClosureError, jsonl_error):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_normal_cleanup_rejects_engine_decisions_and_interventions(self) -> None:
        for event, message in (
            ("engine_decision", "MSCONN_EVENT_ENGINE_DECISION"),
            ("phase1_intervention", "MSCONN_EVENT_REQUEST_BLOCKED"),
            ("phase2_intervention", "MSCONN_EVENT_REQUEST_BLOCKED"),
            ("phase3_intervention", "MSCONN_EVENT_RESPONSE_BLOCKED"),
            ("phase4_intervention", "MSCONN_EVENT_PHASE4_LATE_INTERVENTION"),
        ):
            for status, action in (("blocked", "deny"), ("ok", "allow"), ("invalid", "invalid")):
                with self.subTest(event=event, status=status, action=action):
                    events = self.cleanup_events()
                    decision = copy.deepcopy(events[0])
                    decision.update(event=event, message_id=message,
                                    status=status, actual_action=action)
                    events.insert(1, decision)
                    reference = self.write_cleanup_events(events)
                    with self.assertRaisesRegex(closure.ClosureError, "unsupported transaction event kind"):
                        closure.validate_native_h1_normal_transaction_cleanup(
                            self.root, reference, self.row["run_id"], ["native-allow"],
                        )

    def test_json_nesting_limit_ignores_escaped_string_delimiters(self) -> None:
        value = {"text": ('[{' + chr(34) + chr(92)) * 100}
        raw = json.dumps(value).encode()
        (self.root / "quoted.json").write_bytes(raw)
        self.assertEqual(
            closure.read_artifact(self.root, "quoted.json", hashlib.sha256(raw).hexdigest()),
            value,
        )
        # Exactly the configured number of containers is accepted.
        raw = b'{"value":' + b'[' * (closure.MAX_JSON_DEPTH - 1) + b'0' + b']' * (closure.MAX_JSON_DEPTH - 1) + b'}'
        (self.root / "at-limit.json").write_bytes(raw)
        self.assertIn("value", closure.read_artifact(
            self.root, "at-limit.json", hashlib.sha256(raw).hexdigest(),
        ))

    def test_json_artifacts_require_utf8_without_bom(self) -> None:
        document = '{"value":"reviewed"}'
        samples = [document.encode(encoding) for encoding in (
            "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be",
        )]
        samples.extend((b'\xff{"value":0}', b'\xef\xbb\xbf{"value":0}', b'{"value":"\xc0\xaf"}'))
        for raw in samples:
            with self.subTest(prefix=raw[:12]):
                (self.root / "encoded.json").write_bytes(raw)
                reference = {"path": "encoded.json", "sha256": hashlib.sha256(raw).hexdigest()}
                with self.assertRaisesRegex(closure.ClosureError, "strict UTF-8 JSON"):
                    closure.read_artifact(self.root, reference["path"], reference["sha256"])
                with self.assertRaisesRegex(closure.ClosureError, "strict UTF-8 JSON"):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )
        # Integrity is checked over original bytes before encoding is considered.
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            closure.read_artifact(self.root, "encoded.json", "0" * 64)

    def test_normal_cleanup_requires_exact_false_for_present_event_failure_flags(self) -> None:
        fields = ("cancelled", "client_disconnected", "connection_aborted",
                  "upstream_disconnected", "stream_reset", "truncated")
        for field in fields:
            for value in (1, 0, "true", "false", None, [], {}):
                for supplemental in (False, True):
                    with self.subTest(field=field, value=value, supplemental=supplemental):
                        events = self.cleanup_events()
                        selected = events[0]
                        if supplemental:
                            selected = {**events[0], "event": "native_traefik_host_forward",
                                        "message_id": "TRAEFIK_NATIVE_P1_ALLOW"}
                            events.append(selected)
                        selected[field] = value
                        reference = self.write_cleanup_events(events)
                        with self.assertRaisesRegex(closure.ClosureError, "contradicts a transaction failure"):
                            closure.validate_native_h1_normal_transaction_cleanup(
                                self.root, reference, self.row["run_id"], ["native-allow"],
                            )
        # Real supplemental observations may omit failure dimensions entirely.
        events = self.cleanup_events()
        events.append({"connector": "traefik", "integration_mode": "native-traefik-middleware",
                       "run_id": self.row["run_id"], "transaction_id": "native-allow",
                       "event": "native_traefik_host_forward", "message_id": "TRAEFIK_NATIVE_P1_ALLOW"})
        reference = self.write_cleanup_events(events)
        closure.validate_native_h1_normal_transaction_cleanup(
            self.root, reference, self.row["run_id"], ["native-allow"],
        )

    def test_normal_cleanup_requires_every_successful_phase_before_terminal_event(self) -> None:
        for phase in (1, 2, 3, 4):
            with self.subTest(phase=phase):
                events = self.cleanup_events()
                events = [event for event in events if event["phase"] != phase]
                reference = self.write_cleanup_events(events)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_native_h1_normal_transaction_cleanup(
                        self.root, reference, self.row["run_id"], ["native-allow"],
                    )

    def test_artifact_path_rejects_nul_before_open(self) -> None:
        for relative in ("bad\x00name.json", "bad\x00directory/events.jsonl"):
            with self.subTest(relative=relative), mock.patch.object(
                closure, "open_artifact_root",
            ) as open_root:
                with self.assertRaisesRegex(closure.ClosureError, "artifact path is unsafe"):
                    closure.read_artifact_bytes(self.root, relative, "a" * 64)
                open_root.assert_not_called()

    def test_artifact_root_preserves_valid_posix_component_names(self) -> None:
        root = self.root / r"artifact roots Prüfung \ literal"
        root.mkdir()
        raw = b'{"proof":"retained"}'
        (root / "proof.json").write_bytes(raw)
        self.assertEqual(
            closure.read_artifact(root, "proof.json", hashlib.sha256(raw).hexdigest()),
            {"proof": "retained"},
        )

    def test_artifact_root_rejects_traversal_and_symlink_components(self) -> None:
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for root in (Path("relative"), self.root / "..", alias, alias / "child"):
            with self.subTest(root=root), self.assertRaises(closure.ClosureError):
                closure.open_artifact_root(root)

    def test_artifact_root_requires_independent_build_root(self) -> None:
        with mock.patch.dict(os.environ), mock.patch.object(closure.os, "open") as open_directory:
            del os.environ["BUILD_ROOT"]
            with self.assertRaisesRegex(closure.ClosureError, "BUILD_ROOT is required"):
                closure.open_artifact_root(self.root)
        open_directory.assert_not_called()

    def test_artifact_root_rejects_outside_and_sibling_prefix(self) -> None:
        for prefix in ("outside-chat07-", self.root.name + "-sibling-"):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory(
                prefix=prefix, dir=self.root.parent,
            ) as outside, mock.patch.object(closure.os, "open") as open_directory:
                with self.assertRaisesRegex(closure.ClosureError, "outside BUILD_ROOT"):
                    closure.open_artifact_root(Path(outside))
                open_directory.assert_not_called()

    def test_artifact_root_rejects_symlinked_build_root(self) -> None:
        alias = self.root / "authority-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with mock.patch.dict(os.environ, BUILD_ROOT=str(alias)):
            with mock.patch.object(closure.os, "open") as open_directory:
                with self.assertRaisesRegex(closure.ClosureError, "BUILD_ROOT is unsafe"):
                    closure.open_artifact_root(self.root)
        open_directory.assert_not_called()

    def test_artifact_root_rejects_nul_before_open(self) -> None:
        with mock.patch.object(closure.os, "open") as open_directory:
            with self.assertRaisesRegex(closure.ClosureError, "unsafe"):
                closure.open_artifact_root(self.root / "bad\x00name")
        open_directory.assert_not_called()

    def assert_artifact_root_failure_closes_descriptors(self, error: Exception) -> None:
        open_directory = os.open
        descriptors = []

        def track_open(path, *args, **kwargs):
            if path == self.root.name:
                raise error
            descriptor = open_directory(path, *args, **kwargs)
            descriptors.append(descriptor)
            return descriptor

        with mock.patch.object(closure.os, "open", side_effect=track_open):
            with self.assertRaisesRegex(closure.ClosureError, "unsafe component"):
                closure.open_artifact_root(self.root)
        self.assertTrue(descriptors)
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_artifact_root_failure_closes_opened_descriptors(self) -> None:
        for error in (OSError("open failed"), ValueError("invalid component")):
            with self.subTest(error=type(error).__name__):
                self.assert_artifact_root_failure_closes_descriptors(error)

    def test_structural_disposition_needs_registered_condition_and_receipts(self) -> None:
        self.row["status"] = "NOT_APPLICABLE"
        self.row["disposition"] = {"condition": self.obligation["structural_condition"], "verified": True}
        self.write_proofs(["source", "admission"])
        result = self.result()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertTrue(any("independent artifact validation is unavailable" in error for error in result["errors"]))
        self.write_proofs(["source", "admission"], condition="foreign-condition")
        self.assertEqual(self.result()["status"], "BLOCKED")
        self.row["disposition"]["condition"] = "missing-producer"
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_checked_registry_has_closed_unique_set_and_explicit_gaps(self) -> None:
        registry = json.loads(closure.REGISTRY.read_text())
        obligations = closure.registry_obligations(registry)
        self.assertEqual(len(obligations), 456)
        self.assertEqual(len(obligations), len(registry["obligations"]))
        self.assertTrue(all(row["mapping_state"] == "unresolved" for row in obligations.values()))
        variants = {row["implementation_variant"] for row in obligations.values()}
        self.assertLessEqual({"native-uds", "classic-mrc1-response-observer", "msc2-composite"}, variants)
        self.assertTrue(all(row["downstream_protocol"] != "h3" for row in obligations.values()))

    def test_c_api_invariants_require_contract_evidence(self) -> None:
        registry = json.loads(closure.REGISTRY.read_text())
        cases = {"body_size_nonzero_with_null_data", "header_count_nonzero_with_null_headers"}
        rows = [row for row in registry["obligations"] if row.get("source_catalog_case_id") in cases]
        self.assertEqual(len(rows), 4)
        for row in rows:
            with self.subTest(case=row["source_catalog_case_id"], variant=row["implementation_variant"]):
                self.assertEqual(row["evidence_layer"], "contract-c-api")
                self.assertEqual(set(row["required_proofs"]), {"contract", "c_api", "collector"})
                self.assertEqual(row["mapping_state"], "unresolved")


if __name__ == "__main__":
    unittest.main()
