from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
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

    def apache_structural_fixture(self, case_id="apache_phase4_off_sentinel", *, classic=False):
        profile, variant, selection = (
            ("traefik-forwardauth", "classic-mrc1-response-observer", "traefik_mrc1_h1_v1")
            if classic else ("traefik-native-uds", "native-uds", "traefik_native_h1_v1")
        )
        self.identity.update(obligation_id="catalog:" + case_id, logical_profile=profile,
                             implementation_variant=variant, evidence_layer="catalog-host", mode="safe")
        self.obligation.update(self.identity, producer_case_id=case_id, source_catalog_case_id=case_id,
                               structural_condition="catalog_case_outside_selected_host_contract")
        self.row.update(status="NOT_APPLICABLE", disposition={
            "condition": "catalog_case_outside_selected_host_contract", "verified": True,
        })
        raw = closure.current_apache_catalog_bytes()
        (self.root / "catalog.json").write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        case = next(case for case in json.loads(raw)["cases"] if case["case_id"] == case_id)
        caps = {name: "supported_and_verified" for name in case["required_capabilities"]}
        admission = {"schema_version": 1, "identity": copy.deepcopy(self.identity), "pins": self.pins,
                     "run_id": self.row["run_id"], "ruleset_sha256": self.row["ruleset_sha256"],
                     "catalog_sha256": digest, "connector": "traefik", "selection_profile": selection,
                     "artifact_profile": "full_lifecycle", "evidence_stage": "no_crs_baseline",
                     "downstream_protocol": "http1", "capabilities": caps,
                     "selection": closure.apache_catalog_selection(case, caps, selection)}
        receipt = {"schema_version": 2, "identity": self.identity, "pins": self.pins,
                   "run_id": self.row["run_id"], "ruleset_sha256": self.row["ruleset_sha256"],
                   "producer_case_id": case_id, "kind": "admission", "status": "PASS",
                   "observed": True, "validated": True,
                   "condition": self.row["disposition"]["condition"],
                   "artifacts": {"catalog": {"path": "catalog.json", "sha256": digest}}}
        self.rebind_apache_admission(receipt, admission)
        self.bundle["registry_sha256"] = self.registry_digest()
        return receipt, admission

    def rebind_apache_admission(self, receipt, admission):
        raw = json.dumps(admission).encode()
        (self.root / "admission-artifact.json").write_bytes(raw)
        receipt["artifacts"]["admission"] = {
            "path": "admission-artifact.json", "sha256": hashlib.sha256(raw).hexdigest(),
        }

    def validate_apache_receipt(self, receipt):
        closure.validate_receipt(receipt, self.row, receipt["kind"], self.pins, self.obligation, self.root)

    def test_apache_only_source_and_admission_replay_all_four_structural_cases(self):
        for classic in (False, True):
            for case_id in ("apache_phase4_off_sentinel", "apache_phase4_off_deny"):
                with self.subTest(classic=classic, case=case_id):
                    receipt, _ = self.apache_structural_fixture(case_id, classic=classic)
                    for kind in ("source", "admission"):
                        receipt["kind"] = kind
                        self.validate_apache_receipt(receipt)
        # Unrelated proof kinds and missing required rows remain blocked.
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_apache_structural_rejects_rebound_foreign_context_and_selection(self):
        for name, value in (("run_id", "foreign"), ("connector", "apache"),
                            ("selection_profile", "traefik_native_h2"),
                            ("downstream_protocol", "http2"), ("artifact_profile", "minimal"),
                            ("schema_version", True), ("pins", {**self.pins, "framework_sha": "e" * 40})):
            with self.subTest(field=name):
                receipt, admission = self.apache_structural_fixture()
                admission[name] = value
                self.rebind_apache_admission(receipt, admission)
                with self.assertRaisesRegex(closure.ClosureError, "admission context"):
                    self.validate_apache_receipt(receipt)
        for name, value in (("case_id", "allow_without_marker"), ("selection_status", "SELECTED"),
                            ("selection_reason", "unsupported"),
                            ("named_selection_case_ids", ["apache_phase4_off_sentinel"])):
            with self.subTest(selection_field=name):
                receipt, admission = self.apache_structural_fixture()
                admission["selection"][name] = value
                self.rebind_apache_admission(receipt, admission)
                with self.assertRaisesRegex(closure.ClosureError, "actual selector rejection"):
                    self.validate_apache_receipt(receipt)

    def test_apache_structural_rejects_rehashed_catalog_and_unknown_conditions(self):
        receipt, admission = self.apache_structural_fixture()
        raw = (self.root / "catalog.json").read_bytes() + b" "
        (self.root / "catalog.json").write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        receipt["artifacts"]["catalog"]["sha256"] = digest
        admission["catalog_sha256"] = digest
        self.rebind_apache_admission(receipt, admission)
        with self.assertRaisesRegex(closure.ClosureError, "current checkout bytes"):
            self.validate_apache_receipt(receipt)
        for name, value in (("mode", "off"), ("downstream_protocol", "http2"),
                            ("obligation_id", "catalog:allow_without_marker")):
            with self.subTest(identity=name):
                receipt, _ = self.apache_structural_fixture()
                self.identity[name] = value
                with self.assertRaisesRegex(closure.ClosureError, "unsupported Apache"):
                    self.validate_apache_receipt(receipt)
                self.identity[name] = "safe" if name == "mode" else "http1" if name == "downstream_protocol" else "catalog:apache_phase4_off_sentinel"
        receipt, _ = self.apache_structural_fixture()
        self.obligation["structural_condition"] = "complete_match_before_original_commit_unavailable"
        with self.assertRaisesRegex(closure.ClosureError, "unsupported Apache"):
            self.validate_apache_receipt(receipt)

    def test_apache_structural_metadata_only_missing_capabilities_and_symlink_fail(self):
        receipt, admission = self.apache_structural_fixture()
        receipt.pop("artifacts")
        receipt["schema_version"] = 1
        with self.assertRaisesRegex(closure.ClosureError, "independent artifact validation"):
            self.validate_apache_receipt(receipt)
        receipt, admission = self.apache_structural_fixture()
        admission["capabilities"] = {}
        self.rebind_apache_admission(receipt, admission)
        with self.assertRaisesRegex(closure.ClosureError, "capability inputs"):
            self.validate_apache_receipt(receipt)
        receipt, _ = self.apache_structural_fixture()
        (self.root / "catalog-link.json").symlink_to(self.root / "catalog.json")
        receipt["artifacts"]["catalog"]["path"] = "catalog-link.json"
        with self.assertRaisesRegex(closure.ClosureError, "bounded root"):
            self.validate_apache_receipt(receipt)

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
        with self.assertRaisesRegex(closure.ClosureError, "manifest artifact"):
            self.validate_client_receipt(receipt)

    def actual_native_upstream_artifacts(self):
        import http.client
        import threading
        from connector_suite.adapters.traefik.scripts import runtime_native_smoke as producer
        directory = self.root / "upstream-producer"
        directory.mkdir()
        receipts = producer.NativeUpstreamReceipts(directory, self.row["run_id"],
                                                  self.pins["parent_sha"], self.pins["framework_sha"])
        state = producer.UpstreamState(upstream_receipts=receipts)
        server = producer.ReceiptThreadingHTTPServer(("127.0.0.1", 0), producer.upstream_handler(state), receipts)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        receipts.register("native-allow", "allow_without_marker", True)
        receipts.register("native-blocked", "deny_at_phase1", False)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.request("GET", "/", headers={"X-Request-Id": "native-allow"})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            connection.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            complete = receipts.finalize(server, thread)
        self.assertTrue(complete)
        events = [json.loads(line) for line in (directory / producer.UPSTREAM_RECEIPTS_NAME).read_bytes().splitlines()]
        terminal = json.loads((directory / producer.UPSTREAM_TERMINAL_NAME).read_bytes())
        return events, terminal

    def write_native_upstream_artifacts(self, events, terminal):
        raw = b"".join(json.dumps(record).encode() + b"\n" for record in events)
        (self.root / "upstream.jsonl").write_bytes(raw)
        event_ref = {"path": "upstream.jsonl", "sha256": hashlib.sha256(raw).hexdigest()}
        terminal["events_sha256"] = event_ref["sha256"]
        terminal_raw = json.dumps(terminal).encode()
        (self.root / "upstream-terminal.json").write_bytes(terminal_raw)
        terminal_ref = {"path": "upstream-terminal.json", "sha256": hashlib.sha256(terminal_raw).hexdigest()}
        return event_ref, terminal_ref

    def validate_native_upstream(self, events, terminal):
        references = self.write_native_upstream_artifacts(events, terminal)
        return closure.validate_native_upstream_receipts(self.root, *references, self.row["run_id"], self.pins)

    def test_native_upstream_replays_actual_fixture_and_normal_terminal(self):
        events, terminal = self.actual_native_upstream_artifacts()
        checked = self.validate_native_upstream(events, terminal)
        self.assertEqual(checked["observed_request_ids"], ["native-allow"])
        self.assertFalse(checked["canonical_evidence"])
        self.assertTrue(checked["cleanup_verified"])

    def test_native_upstream_rejects_rehashed_terminal_contradictions(self):
        events, original = self.actual_native_upstream_artifacts()
        changes = (("run_id", "foreign"), ("source_revision", "e" * 40),
                   ("framework_revision", "e" * 40), ("schema_version", True),
                   ("status", "FAIL"), ("server_thread_stopped", False),
                   ("listener_socket_closed", False), ("cleanup_verified", 1),
                   ("identity_inventory_verified", False), ("canonical_evidence", True),
                   ("capability_promotion", "permitted"), ("events_records", True),
                   ("events_records", len(events) - 1), ("observed_request_ids", []),
                   ("errors", ["connection_required_forced_close"]), ("connections", []))
        for field, value in changes:
            with self.subTest(field=field, value=value):
                terminal = copy.deepcopy(original)
                terminal[field] = value
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_upstream(events, terminal)
        for field, value in (("forced_close", True), ("handler_thread_stopped", False),
                             ("socket_closed", False), ("connection_id", "foreign"),
                             ("socket_identity", {"device": 9999, "inode": 9999})):
            with self.subTest(connection_field=field):
                terminal = copy.deepcopy(original)
                terminal["connections"][0][field] = value
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_upstream(events, terminal)

    def test_native_upstream_rejects_rehashed_event_lifecycle_and_payload_changes(self):
        original, original_terminal = self.actual_native_upstream_artifacts()
        mutations = (
            ("foreign_run", lambda events, terminal: events[1].update(run_id="foreign")),
            ("wrong_revision", lambda events, terminal: events[1].update(framework_revision="e" * 40)),
            ("duplicate_sequence", lambda events, terminal: events[1].update(sequence=events[0]["sequence"])),
            ("backwards_time", lambda events, terminal: events[1].update(
                observed_monotonic_ns=events[0]["observed_monotonic_ns"] - 1)),
            ("unknown_event", lambda events, terminal: events[1].update(event="unrecognized")),
            ("payload_field", lambda events, terminal: events[1].update(request_body="must-not-be-retained")),
            ("missing_start", lambda events, terminal: events.pop(1)),
            ("duplicate_open", lambda events, terminal: events.__setitem__(1, copy.deepcopy(events[0]))),
            ("foreign_connection", lambda events, terminal: events[2].update(connection_id="foreign")),
            ("closed_before_finish", lambda events, terminal: events.insert(3, events.pop())),
            ("false_body", lambda events, terminal: events[2].update(body_complete=False)),
            ("short_body", lambda events, terminal: events[2].update(declared_body_bytes=1)),
            ("failed_write", lambda events, terminal: events[3].update(response_write_complete=False)),
            ("failure_reason", lambda events, terminal: events[3].update(terminal_reason="short_write")),
            ("false_finish", lambda events, terminal: events[4].update(handler_returned=False)),
            ("forced_close", lambda events, terminal: events[-1].update(forced_close=True)),
            ("blocked_request", lambda events, terminal: terminal["expected_requests"][0].update(upstream_allowed=False)),
            ("duplicate_expected", lambda events, terminal: terminal["expected_requests"].append(
                copy.deepcopy(terminal["expected_requests"][0]))),
            ("missing_allowed", lambda events, terminal: terminal["expected_requests"].append(
                {"transaction_id": "missing", "case_id": "allow", "upstream_allowed": True})),
        )
        for variant, mutate in mutations:
            with self.subTest(variant=variant):
                events, terminal = copy.deepcopy(original), copy.deepcopy(original_terminal)
                mutate(events, terminal)
                if variant not in ("duplicate_sequence", "backwards_time"):
                    for number, record in enumerate(events, 1):
                        record.update(sequence=number, observed_monotonic_ns=number)
                terminal["events_records"] = len(events)
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_upstream(events, terminal)

    def test_native_upstream_rejects_unsafe_paths_changed_bytes_and_duplicate_json_fields(self):
        events, terminal = self.actual_native_upstream_artifacts()
        event_ref, terminal_ref = self.write_native_upstream_artifacts(events, terminal)
        (self.root / "upstream-link.jsonl").symlink_to(self.root / event_ref["path"])
        with self.assertRaises(closure.ClosureError):
            closure.validate_native_upstream_receipts(self.root, {**event_ref, "path": "upstream-link.jsonl"},
                                                     terminal_ref, self.row["run_id"], self.pins)
        (self.root / event_ref["path"]).write_bytes(b"{}")
        with self.assertRaises(closure.ClosureError):
            closure.validate_native_upstream_receipts(self.root, event_ref, terminal_ref, self.row["run_id"], self.pins)
        raw = b'{"event":"connection_opened","event":"connection_closed"}\n'
        (self.root / event_ref["path"]).write_bytes(raw)
        terminal["events_records"] = 1
        terminal["events_sha256"] = hashlib.sha256(raw).hexdigest()
        terminal_raw = json.dumps(terminal).encode()
        (self.root / terminal_ref["path"]).write_bytes(terminal_raw)
        altered_event_ref = {**event_ref, "sha256": hashlib.sha256(raw).hexdigest()}
        altered_terminal_ref = {**terminal_ref, "sha256": hashlib.sha256(terminal_raw).hexdigest()}
        with self.assertRaises(closure.ClosureError):
            closure.validate_native_upstream_receipts(self.root, altered_event_ref,
                altered_terminal_ref, self.row["run_id"], self.pins)

    def add_manifest_artifact(self, receipt, name, relative, raw):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        manifest = json.loads((self.root / "manifest.json").read_bytes())
        manifest["artifacts"][name] = {"path": relative, "sha256": hashlib.sha256(raw).hexdigest(), "state": "produced"}
        manifest_raw = json.dumps(manifest).encode()
        (self.root / "manifest.json").write_bytes(manifest_raw)
        receipt["artifacts"]["manifest"]["sha256"] = hashlib.sha256(manifest_raw).hexdigest()

    def native_upstream_receipt_fixture(self):
        receipt = self.collector_fixture()
        receipt["kind"] = "upstream"
        events, terminal = self.actual_native_upstream_artifacts()
        event_ref, terminal_ref = self.write_native_upstream_artifacts(events, terminal)
        self.add_manifest_artifact(receipt, "native_upstream_receipts", "inventory/native-upstream-receipts.jsonl",
                                   (self.root / event_ref["path"]).read_bytes())
        self.add_manifest_artifact(receipt, "native_upstream_terminal", "inventory/native-upstream-terminal.json",
                                   (self.root / terminal_ref["path"]).read_bytes())
        return receipt

    def test_native_allow_upstream_receipt_requires_actual_bound_request_and_all_artifacts(self):
        receipt = self.native_upstream_receipt_fixture()
        self.validate_client_receipt(receipt)
        self.assertEqual(self.result()["status"], "BLOCKED")
        source = json.loads((self.root / "source.json").read_bytes())
        source["executed_request_observations"][0]["transaction_id"] = "foreign"
        source["executed_request_observations"][0]["request_id"] = "foreign"
        self.rebind_collector(receipt, source)
        with self.assertRaises(closure.ClosureError):
            self.validate_client_receipt(receipt)

    def native_cleanup_receipt_fixture(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as config_producer
        receipt = self.native_upstream_receipt_fixture()
        receipt["kind"] = "cleanup"
        filesystem, runtime, socket = self.actual_native_filesystem_cleanup()
        processes, observed = self.actual_native_child_terminals()
        snapshot, lifecycle = self.actual_native_generated_snapshot()
        context = snapshot["context"]
        context.update(runtime_root=runtime, engine_socket=socket,
                       rules_file=str(Path(runtime) / "effective-config/phase4-probe-rules.conf"),
                       event_path=str(Path(runtime) / "logs/events.jsonl"),
                       paths={role: str(Path(runtime) / "effective-config" / leaf)
                              for role, leaf in config_producer.FILES.items()})
        context["spawn_config_paths"] = {"engine": context["paths"]["engine"], "host": context["paths"]["static"]}
        snapshot["configs"] = {role: {"text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                               for role, text in config_producer.rendered_configs(context).items()}
        snapshot_ref = self.write_native_generated_snapshot(snapshot, lifecycle)
        self.add_manifest_artifact(receipt, "native_config_snapshot", snapshot_ref["path"],
                                   (self.root / snapshot_ref["path"]).read_bytes())
        source = json.loads((self.root / "source.json").read_bytes())
        source["hostruntime_observations"].update(config=lifecycle, process=observed)
        self.rebind_collector(receipt, source)
        self.add_manifest_artifact(receipt, "native_process_terminal", "inventory/native-process-terminal.json",
                                   json.dumps(processes).encode())
        self.add_manifest_artifact(receipt, "native_filesystem_cleanup", "inventory/native-filesystem-cleanup.json",
                                   json.dumps(filesystem).encode())
        return receipt

    def test_native_cleanup_receipt_replays_all_bound_dimensions_without_full_closure_promotion(self):
        receipt = self.native_cleanup_receipt_fixture()
        self.validate_client_receipt(receipt)
        self.assertEqual(self.result()["status"], "BLOCKED")
        for kind in ("engine", "effective_config", "host"):
            with self.subTest(kind=kind):
                receipt["kind"] = kind
                with self.assertRaisesRegex(closure.ClosureError, "independent artifact validation"):
                    self.validate_client_receipt(receipt)

    def test_native_cleanup_receipt_rejects_rebound_resource_process_and_upstream_changes(self):
        receipt = self.native_cleanup_receipt_fixture()
        original_manifest = (self.root / "manifest.json").read_bytes()
        original_digest = receipt["artifacts"]["manifest"]["sha256"]
        for name, path, mutate in (
                ("native_process_terminal", "inventory/native-process-terminal.json",
                 lambda value: value["processes"]["engine"].update(forced_kill=True)),
                ("native_filesystem_cleanup", "inventory/native-filesystem-cleanup.json",
                 lambda value: value["removal_results"].update(workspaces=False)),
                ("native_upstream_terminal", "inventory/native-upstream-terminal.json",
                 lambda value: value.update(server_thread_stopped=False))):
            with self.subTest(artifact=name):
                original = (self.root / path).read_bytes()
                changed = json.loads(original)
                mutate(changed)
                self.add_manifest_artifact(receipt, name, path, json.dumps(changed).encode())
                with self.assertRaises(closure.ClosureError):
                    self.validate_client_receipt(receipt)
                (self.root / path).write_bytes(original)
                (self.root / "manifest.json").write_bytes(original_manifest)
                receipt["artifacts"]["manifest"]["sha256"] = original_digest

    def actual_native_filesystem_cleanup(self, socket_mode=0o600):
        import socket
        from types import SimpleNamespace
        from connector_suite.adapters.traefik.scripts import runtime_native_smoke as producer
        short_root = Path(os.environ["TMPDIR"]).parent
        temporary = tempfile.TemporaryDirectory(prefix="", dir=short_root)
        self.addCleanup(temporary.cleanup)
        parent = Path(temporary.name)
        runtime = parent / "r"
        runtime.mkdir(mode=0o700)
        for name in producer.NATIVE_CLEANUP_WORKSPACES:
            workspace = runtime / name
            workspace.mkdir(mode=0o700)
            (workspace / "actual-input").write_bytes(b"fixture")
        socket_parent = producer.EngineSocketParent(
            parent, producer.private_directory_identity(parent, "fixture parent"))
        directory = producer.create_private_engine_socket_dir(socket_parent)
        socket_path = directory.path / "engine.sock"
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.bind(str(socket_path))
            socket_path.chmod(socket_mode)
            inputs = SimpleNamespace(runtime_root=runtime, engine_socket_parent=socket_parent,
                                     run_id=self.row["run_id"])
            setup = SimpleNamespace(engine_socket=socket_path, engine_socket_dir=directory)
            processes = producer.NativeProcesses()
            artifacts = SimpleNamespace(result_path=runtime / "result.json")
            with mock.patch.dict(os.environ, {"CONNECTOR_REVISION": self.pins["parent_sha"],
                    "FRAMEWORK_REVISION": self.pins["framework_sha"]}):
                producer.capture_native_cleanup_allocation(inputs, setup, processes)
            listener.close()
            socket_path.unlink()
            self.assertTrue(producer.begin_native_cleanup_observation(inputs, setup, processes))
            socket_ok = producer.remove_private_engine_socket_dir(directory, socket_parent)
            workspace_ok = producer.cleanup_staged_runtime_workspaces(inputs, artifacts)
            self.assertTrue(producer.finish_native_cleanup_observation(
                inputs, artifacts, setup, processes, socket_ok, workspace_ok))
            artifact = json.loads((runtime / producer.NATIVE_CLEANUP_OBSERVATION_NAME).read_bytes())
            return artifact, str(runtime), str(socket_path)
        finally:
            listener.close()

    def validate_filesystem_cleanup(self, artifact, runtime, socket):
        raw = json.dumps(artifact).encode()
        (self.root / "filesystem-cleanup.json").write_bytes(raw)
        reference = {"path": "filesystem-cleanup.json", "sha256": hashlib.sha256(raw).hexdigest()}
        return closure.validate_native_filesystem_cleanup(
            self.root, reference, self.row["run_id"], self.pins, runtime, socket)

    def test_native_filesystem_cleanup_replays_actual_owned_removals_without_promotion(self):
        for socket_mode in (0o600, 0o700):
            with self.subTest(socket_mode=oct(socket_mode)):
                artifact, runtime, socket = self.actual_native_filesystem_cleanup(socket_mode)
                checked = self.validate_filesystem_cleanup(artifact, runtime, socket)
                self.assertFalse(checked["canonical_evidence"])
                self.assertFalse(checked["complete_cleanup_attested"])
                self.assertTrue(Path(runtime).is_dir())
                self.assertFalse(Path(socket).parent.exists())
                self.assertTrue(all(not (Path(runtime) / name).exists()
                                    for name in closure.NATIVE_CLEANUP_PATH_ROLES[4:]))
        receipt = self.write_client_artifacts()
        receipt["kind"] = "cleanup"
        with self.assertRaisesRegex(closure.ClosureError, "manifest artifact"):
            self.validate_client_receipt(receipt)

    def test_native_filesystem_cleanup_rejects_rehashed_identity_and_removal_errors(self):
        original, runtime, socket = self.actual_native_filesystem_cleanup()
        for variant in ("stale_run", "stale_revision", "socket_retained", "socket_unknown",
                        "parent_replaced", "workspace_replaced", "workspace_retained",
                        "not_private", "socket_other_access", "wrong_uid", "wrong_path", "out_of_order",
                        "failed_removal", "missing_workspace", "self_promotion"):
            with self.subTest(variant=variant):
                artifact = copy.deepcopy(original)
                if variant == "stale_run":
                    artifact["run_id"] = "foreign"
                elif variant == "stale_revision":
                    artifact["source_revision"] = "f" * 40
                elif variant == "socket_retained":
                    artifact["before_removal"]["socket"] = dict(artifact["allocation"]["socket"])
                elif variant == "socket_unknown":
                    artifact["allocation"]["socket"] = {"path": socket, "observed_ns": 1, "state": "absent"}
                elif variant == "parent_replaced":
                    artifact["after_removal"]["socket_parent"]["inode"] += 1
                elif variant == "workspace_replaced":
                    artifact["before_removal"]["plugins-local"]["inode"] += 1
                elif variant == "workspace_retained":
                    artifact["after_removal"]["engine-build"] = dict(artifact["before_removal"]["engine-build"])
                elif variant == "not_private":
                    artifact["allocation"]["socket_directory"]["mode"] = 0o777
                elif variant == "socket_other_access":
                    artifact["allocation"]["socket"]["mode"] = 0o701
                elif variant == "wrong_uid":
                    artifact["allocation"]["effective-config"]["uid"] += 1
                elif variant == "wrong_path":
                    artifact["allocation"]["plugins-local"]["path"] += "-foreign"
                elif variant == "out_of_order":
                    artifact["after_removal"]["socket"]["observed_ns"] = 1
                elif variant == "failed_removal":
                    artifact["removal_results"]["workspaces"] = False
                elif variant == "missing_workspace":
                    del artifact["before_removal"]["engine-build"]
                else:
                    artifact["complete_cleanup_attested"] = True
                with self.assertRaises(closure.ClosureError):
                    self.validate_filesystem_cleanup(artifact, runtime, socket)

    def write_native_terminal_artifact(self, artifact):
        raw = json.dumps(artifact).encode()
        (self.root / "process-terminal.json").write_bytes(raw)
        return {"path": "process-terminal.json", "sha256": hashlib.sha256(raw).hexdigest()}

    def actual_native_child_terminals(self):
        # Exercise the fixed current producer against actual owned children.
        # No Traefik host, sockets, or connector process is started by this unit test.
        from connector_suite.adapters.traefik.scripts import runtime_native_smoke as producer
        children = []
        starts = {}
        terminals = {}
        with mock.patch.dict(os.environ, {
                "NO_CRS_RUN_ID": self.row["run_id"], "MSCONNECTOR_CRS_RUNTIME": "0",
                "CONNECTOR_REVISION": self.pins["parent_sha"],
                "FRAMEWORK_REVISION": self.pins["framework_sha"]}):
            try:
                for role in ("engine", "traefik"):
                    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                    children.append(child)
                    starts[role] = producer.native_process_start(child)
                for role, child in zip(("engine", "traefik"), children):
                    terminals[role] = producer.stop_process(child, starts[role])
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=5)
        artifact = {"schema_version": 1, "evidence_type": "native_child_process_terminal",
                    "expected_processes": ["engine", "traefik"],
                    "processes": terminals, "verified": True}
        return artifact, {"engine": starts["engine"], "host": starts["traefik"]}

    def validate_native_terminals(self, artifact, observed):
        reference = self.write_native_terminal_artifact(artifact)
        return closure.validate_native_h1_process_terminals(
            self.root, reference, self.row["run_id"], self.pins, observed,
        )

    def test_native_terminal_subvalidator_checks_actual_owned_children_without_cleanup_promotion(self):
        artifact, observed = self.actual_native_child_terminals()
        checked = self.validate_native_terminals(artifact, observed)
        self.assertEqual(set(checked), {"engine", "traefik"})
        self.assertTrue(all(item["returncode"] in (0, -15) for item in checked.values()))
        # This subcheck cannot replace the independent socket/upstream proof.
        receipt = self.write_client_artifacts()
        receipt["kind"] = "cleanup"
        with self.assertRaisesRegex(closure.ClosureError, "manifest artifact"):
            self.validate_client_receipt(receipt)

    def test_native_terminal_subvalidator_rejects_rehashed_crash_kill_timeout_and_identity_changes(self):
        artifact, observed = self.actual_native_child_terminals()
        changes = (("returncode", 1), ("returncode", -9), ("returncode", True),
                   ("premature_exit", True), ("forced_kill", True), ("timed_out", True),
                   ("wait_completed", False), ("identity_verified", 1),
                   ("termination_requested", False), ("identity_absent_after_wait", False),
                   ("verified", False), ("stop_method", "SIGKILL"), ("pid", True))
        for field, value in changes:
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(artifact)
                changed["processes"]["engine"][field] = value
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_terminals(changed, observed)
        for field, value in (("run_id", "foreign"), ("source_revision", "e" * 40),
                             ("framework_revision", "e" * 40), ("observed_alive", 1),
                             ("observed_start_ns", True)):
            with self.subTest(start_field=field):
                changed = copy.deepcopy(artifact)
                changed["processes"]["engine"]["start"][field] = value
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_terminals(changed, observed)
        changed = copy.deepcopy(artifact)
        changed["processes"]["engine"]["start"]["process_identity"]["inode"] += 1
        with self.assertRaisesRegex(closure.ClosureError, "original host observation"):
            self.validate_native_terminals(changed, observed)

    def test_native_terminal_subvalidator_rejects_missing_roles_aliases_and_unsafe_artifacts(self):
        artifact, observed = self.actual_native_child_terminals()
        for variant in ("missing", "extra", "duplicate_role", "boolean_schema", "duplicate_start"):
            with self.subTest(variant=variant):
                changed = copy.deepcopy(artifact)
                starts = copy.deepcopy(observed)
                if variant == "missing":
                    del changed["processes"]["engine"]
                elif variant == "extra":
                    changed["processes"]["other"] = changed["processes"]["engine"]
                elif variant == "duplicate_role":
                    changed["expected_processes"] = ["engine", "engine"]
                elif variant == "boolean_schema":
                    changed["schema_version"] = True
                else:
                    changed["processes"]["traefik"] = copy.deepcopy(changed["processes"]["engine"])
                    starts["host"] = copy.deepcopy(starts["engine"])
                with self.assertRaises(closure.ClosureError):
                    self.validate_native_terminals(changed, starts)
        reference = self.write_native_terminal_artifact(artifact)
        (self.root / "terminal-link.json").symlink_to(self.root / reference["path"])
        reference["path"] = "terminal-link.json"
        with self.assertRaisesRegex(closure.ClosureError, "bounded root"):
            closure.validate_native_h1_process_terminals(
                self.root, reference, self.row["run_id"], self.pins, observed,
            )
        reference = self.write_native_terminal_artifact(artifact)
        (self.root / reference["path"]).write_text("{}")
        with self.assertRaisesRegex(closure.ClosureError, "SHA-256"):
            closure.validate_native_h1_process_terminals(
                self.root, reference, self.row["run_id"], self.pins, observed,
            )

    def actual_native_generated_snapshot(self):
        from modsecurity_test_framework import traefik_native_config_snapshot as producer
        runtime = self.root / "native-runtime"
        configs = runtime / "effective-config"
        configs.mkdir(parents=True, exist_ok=True)
        context = {
            "run_id": self.row["run_id"], "source_revision": self.pins["parent_sha"],
            "framework_revision": self.pins["framework_sha"], "runtime_root": str(runtime),
            "phase4_mode": "safe", "module_name": "example/native_middleware",
            "host_port": 18080, "upstream_port": 18081,
            "engine_socket": str(self.root / "engine.sock"),
            "rules_file": str(configs / "phase4-probe-rules.conf"),
            "event_path": str(runtime / "logs/events.jsonl"),
            "paths": {role: str(configs / leaf) for role, leaf in producer.FILES.items()},
        }
        context["spawn_config_paths"] = {"engine": context["paths"]["engine"],
                                         "host": context["paths"]["static"]}
        for role, text in producer.rendered_configs(context).items():
            Path(context["paths"][role]).write_text(text)
        snapshot = producer.make_snapshot(context)
        lifecycle = {"plugin_loaded": True,
                     "native_config_snapshot": {"path": str(runtime / producer.LEAF), "sha256": ""},
                     "effective_config_sha256": {}}
        return snapshot, lifecycle

    def write_native_generated_snapshot(self, snapshot, lifecycle):
        raw = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        destination = self.root / "inventory/native-config-snapshot.json"
        destination.parent.mkdir(exist_ok=True)
        destination.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        lifecycle["native_config_snapshot"]["sha256"] = digest
        lifecycle["effective_config_sha256"] = {
            role: record["sha256"] for role, record in snapshot["configs"].items()
        }
        return {"path": "inventory/native-config-snapshot.json", "sha256": digest}

    def validate_generated_snapshot(self, reference, lifecycle):
        return closure.validate_native_generated_config_snapshot(
            self.root, reference, self.row["run_id"], self.pins, lifecycle,
        )

    def test_native_snapshot_subvalidator_checks_actual_generated_bytes_without_configload_promotion(self):
        snapshot, lifecycle = self.actual_native_generated_snapshot()
        reference = self.write_native_generated_snapshot(snapshot, lifecycle)
        checked = self.validate_generated_snapshot(reference, lifecycle)
        self.assertEqual(checked, snapshot)
        self.assertIs(checked["config_loaded_attested"], False)
        receipt = self.write_client_artifacts()
        receipt["kind"] = "effective_config"
        with self.assertRaisesRegex(closure.ClosureError, "independent artifact validation"):
            self.validate_client_receipt(receipt)

    def test_native_snapshot_subvalidator_rejects_rehashed_templates_and_context(self):
        snapshot, lifecycle = self.actual_native_generated_snapshot()
        for variant in ("extra_directive", "missing_role", "foreign_run", "foreign_parent",
                        "foreign_framework", "strict_mode", "self_attested_load"):
            with self.subTest(variant=variant):
                changed = copy.deepcopy(snapshot)
                original = copy.deepcopy(lifecycle)
                if variant == "extra_directive":
                    changed["configs"]["dynamic"]["text"] += "unsupported: true\n"
                    changed["configs"]["dynamic"]["sha256"] = hashlib.sha256(
                        changed["configs"]["dynamic"]["text"].encode()).hexdigest()
                elif variant == "missing_role":
                    del changed["configs"]["engine"]
                elif variant == "foreign_run":
                    changed["context"]["run_id"] = "foreign"
                elif variant == "foreign_parent":
                    changed["context"]["source_revision"] = "e" * 40
                elif variant == "foreign_framework":
                    changed["context"]["framework_revision"] = "e" * 40
                elif variant == "strict_mode":
                    from modsecurity_test_framework import traefik_native_config_snapshot as producer
                    changed["context"]["phase4_mode"] = "strict"
                    for role, text in producer.rendered_configs(changed["context"]).items():
                        changed["configs"][role] = {"text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                else:
                    changed["config_loaded_attested"] = True
                reference = self.write_native_generated_snapshot(changed, original)
                with self.assertRaises(closure.ClosureError):
                    self.validate_generated_snapshot(reference, original)

    def test_native_snapshot_subvalidator_rejects_lifecycle_rebinding_and_unsafe_canonical_path(self):
        snapshot, lifecycle = self.actual_native_generated_snapshot()
        mutations = (
            ("plugin_loaded", 1), ("effective_config_sha256", {"static": "e" * 64}),
            ("native_config_snapshot", {"path": "relative/native-config-snapshot.json", "sha256": None}),
            ("native_config_snapshot", {"path": "/fixed/wrong.json", "sha256": None}),
        )
        for field, value in mutations:
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(lifecycle)
                reference = self.write_native_generated_snapshot(snapshot, changed)
                changed[field] = copy.deepcopy(value)
                if field == "native_config_snapshot":
                    changed[field]["sha256"] = reference["sha256"]
                with self.assertRaises(closure.ClosureError):
                    self.validate_generated_snapshot(reference, changed)
        reference = self.write_native_generated_snapshot(snapshot, lifecycle)
        lifecycle["native_config_snapshot"]["sha256"] = "e" * 64
        with self.assertRaisesRegex(closure.ClosureError, "original lifecycle digest"):
            self.validate_generated_snapshot(reference, lifecycle)
        reference = self.write_native_generated_snapshot(snapshot, lifecycle)
        reference["path"] = "native-config-snapshot.json"
        with self.assertRaisesRegex(closure.ClosureError, "fixed canonical"):
            self.validate_generated_snapshot(reference, lifecycle)
        reference = self.write_native_generated_snapshot(snapshot, lifecycle)
        destination = self.root / reference["path"]
        other = self.root / "snapshot-original.json"
        destination.rename(other)
        destination.symlink_to(other)
        with self.assertRaisesRegex(closure.ClosureError, "bounded root"):
            self.validate_generated_snapshot(reference, lifecycle)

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
        self.assertEqual(len(obligations), 458)
        self.assertEqual(len(obligations), len(registry["obligations"]))
        reviewed = [row for row in obligations.values() if row["mapping_state"] == "reviewed"]
        expected = {(case, profile, variant)
                    for case in ({"apache_phase4_off_sentinel", "apache_phase4_off_deny"}
                                 | closure.NGINX_ONLY_ADMISSION_CASE_IDS)
                    for profile, variant in (("traefik-native-uds", "native-uds"),
                                             ("traefik-forwardauth", "classic-mrc1-response-observer"))}
        self.assertEqual({(row["producer_case_id"], row["logical_profile"], row["implementation_variant"])
                          for row in reviewed}, expected)
        self.assertEqual(len(reviewed), 22)
        unresolved = [row for row in obligations.values() if row["mapping_state"] == "unresolved"]
        self.assertEqual(len(unresolved), 436)
        self.assertTrue(all(row["producer_case_id"] is None for row in unresolved))
        off_rows = [row for row in unresolved if row.get("source_catalog_case_id") ==
                    "traefik_phase4_off_log_only"]
        self.assertEqual({(row["logical_profile"], row["implementation_variant"])
                          for row in off_rows}, {
            ("traefik-native-uds", "native-uds"),
            ("traefik-forwardauth", "classic-mrc1-response-observer"),
        })
        for row in off_rows:
            self.assertEqual((row["mode"], row["downstream_protocol"], row["fixture_variant"]),
                             ("off", "http1", "no-crs"))
            self.assertEqual(set(row["required_proofs"]), {
                "host", "client", "upstream", "collector", "cleanup", "effective_config", "engine",
            })
            self.assertIsNone(row["structural_condition"])
        for row in reviewed:
            self.assertEqual(row["producer_case_id"], row["source_catalog_case_id"])
            self.assertEqual(row["obligation_id"], "catalog:" + row["producer_case_id"])
            layer = ("catalog-admission" if row["producer_case_id"] in closure.NGINX_ONLY_ADMISSION_CASE_IDS
                     else "catalog-host")
            self.assertEqual((row["evidence_layer"], row["mode"], row["downstream_protocol"],
                              row["fixture_variant"]), (layer, "safe", "http1", "no-crs"))
            self.assertEqual(row["structural_condition"], "catalog_case_outside_selected_host_contract")
            proofs = ({"source", "admission", "collector", "cleanup"} if layer == "catalog-admission"
                      else {"host", "client", "upstream", "collector", "cleanup", "effective_config", "engine"})
            self.assertEqual(set(row["required_proofs"]), proofs)
        variants = {row["implementation_variant"] for row in obligations.values()}
        self.assertLessEqual({"native-uds", "classic-mrc1-response-observer", "msc2-composite"}, variants)
        self.assertTrue(all(row["downstream_protocol"] != "h3" for row in obligations.values()))

    def checked_apache_rows(self):
        registry = json.loads(closure.REGISTRY.read_text())
        return registry, [row for row in registry["obligations"]
                          if row["mapping_state"] == "reviewed" and row["evidence_layer"] == "catalog-host"]

    def test_checked_apache_mappings_produce_validated_structural_rows(self):
        registry, reviewed = self.checked_apache_rows()
        rows = [closure.produce_apache_catalog_structural(
            self.root, obligation, self.pins, "apache-source-review", "d" * 64)
                for obligation in reviewed]
        self.assertEqual(len(rows), 4)
        for row, obligation in zip(rows, reviewed):
            closure.validate_row(row, obligation, self.root, self.pins)
            self.assertEqual(row["status"], "NOT_APPLICABLE")
            self.assertEqual(set(row["proofs"]), {"source", "admission"})
        bundle = {"schema_version": 1, "scope": "chat07-full-closure", "pins": self.pins,
                  "registry_sha256": hashlib.sha256(json.dumps(
                      registry, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), "rows": rows}
        result = closure.validate_bundle(bundle, self.root, registry, self.pins)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["missing_obligations"], 454)
        self.assertEqual(result["errors"], ["missing required obligations: 454"])
        with self.assertRaises(FileExistsError):
            closure.produce_apache_catalog_structural(
                self.root, reviewed[0], self.pins, "apache-source-review", "d" * 64)

    def test_apache_producer_rejects_foreign_context_before_output(self):
        _, reviewed = self.checked_apache_rows()
        for field, value in (("mapping_state", "unresolved"),
                             ("producer_case_id", "foreign"), ("mode", "strict"),
                             ("structural_condition", "foreign")):
            with self.subTest(field=field):
                obligation = {**reviewed[0], field: value}
                with self.assertRaises(closure.ClosureError):
                    closure.produce_apache_catalog_structural(
                        self.root, obligation, self.pins, "apache-source-review", "d" * 64)
        for run_id, digest in (("../foreign", "d" * 64), ("review", "bad")):
            with self.subTest(run=run_id, digest=digest), self.assertRaises(closure.ClosureError):
                closure.produce_apache_catalog_structural(self.root, reviewed[0], self.pins, run_id, digest)
        self.assertEqual(set(self.root.iterdir()), {self.root / (kind + ".json")
                                                for kind in self.obligation["required_proofs"]})

    def nginx_admission_fixture(self):
        registry = json.loads(closure.REGISTRY.read_text())
        obligation = copy.deepcopy(next(row for row in registry["obligations"]
                                        if row["evidence_layer"] == "catalog-admission"))
        row = closure.produce_nginx_admission_structural(
            self.root, obligation, self.pins, "nginx-admission-review", "d" * 64)
        receipt_ref = row["proofs"]["admission"]
        receipt = closure.read_artifact(self.root, receipt_ref["path"], receipt_ref["sha256"])
        reference = receipt["artifacts"]["admission"]
        admission = closure.read_artifact(self.root, reference["path"], reference["sha256"])
        return row, obligation, receipt, admission

    def test_checked_nginx_admission_mappings_replay_exactly_eighteen_rows(self):
        registry = json.loads(closure.REGISTRY.read_text())
        obligations = [row for row in registry["obligations"]
                       if row["evidence_layer"] == "catalog-admission"]
        self.assertEqual(len(obligations), 18)
        self.assertEqual({row["source_catalog_case_id"] for row in obligations},
                         closure.NGINX_ONLY_ADMISSION_CASE_IDS)
        rows = [closure.produce_nginx_admission_structural(
            self.root, obligation, self.pins, "nginx-admission-review", "d" * 64)
                for obligation in obligations]
        for row, obligation in zip(rows, obligations, strict=True):
            closure.validate_row(row, obligation, self.root, self.pins)
            self.assertEqual(row["status"], "NOT_APPLICABLE")
            self.assertEqual(set(row["proofs"]), {"source", "admission"})
            admission_ref = row["proofs"]["admission"]
            receipt = closure.read_artifact(self.root, admission_ref["path"], admission_ref["sha256"])
            source_ref = receipt["artifacts"]["admission"]
            admission = closure.read_artifact(self.root, source_ref["path"], source_ref["sha256"])
            expected_connectors = (["envoy", "nginx"] if obligation["source_catalog_case_id"] == "unsafe_event_path"
                                   else ["nginx"])
            self.assertEqual(admission["selection"]["config_contract_connectors"], expected_connectors)
        _, apache = self.checked_apache_rows()
        rows.extend(closure.produce_apache_catalog_structural(
            self.root, obligation, self.pins, "nginx-admission-review", "d" * 64)
                    for obligation in apache)
        bundle = {"schema_version": 1, "scope": "chat07-full-closure", "pins": self.pins,
                  "registry_sha256": hashlib.sha256(json.dumps(
                      registry, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), "rows": rows}
        result = closure.validate_bundle(bundle, self.root, registry, self.pins)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["missing_obligations"], 436)
        self.assertEqual(result["errors"], ["missing required obligations: 436"])

    def test_nginx_admission_rejects_rehashed_context_and_capability_claims(self):
        row, obligation, receipt, original = self.nginx_admission_fixture()
        mutations = {"run_id": "foreign", "connector": "nginx", "selection_profile": "all",
                     "downstream_protocol": "http2", "pins": {**self.pins, "parent_sha": "e" * 40},
                     "catalog_sha256": "0" * 64,
                     "capabilities": {key: "supported_and_verified" for key in original["capabilities"]}}
        for field, value in mutations.items():
            with self.subTest(field=field):
                admission = copy.deepcopy(original)
                admission[field] = value
                self.rebind_apache_admission(receipt, admission)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_receipt(receipt, row, "admission", self.pins, obligation, self.root)
        for field, value in {"named_selection_case_ids": [obligation["source_catalog_case_id"]],
                             "config_contract_connectors": ["nginx", "traefik"],
                             "config_contract_validated": False,
                             "traefik_config_invocation_available": True,
                             "selection_status": "NOT_APPLICABLE"}.items():
            with self.subTest(selection=field):
                admission = copy.deepcopy(original)
                admission["selection"][field] = value
                self.rebind_apache_admission(receipt, admission)
                with self.assertRaises(closure.ClosureError):
                    closure.validate_receipt(receipt, row, "admission", self.pins, obligation, self.root)

    def test_nginx_admission_rejects_rehashed_catalog_and_unknown_identity(self):
        row, obligation, receipt, admission = self.nginx_admission_fixture()
        reference = receipt["artifacts"]["catalog"]
        raw = closure.read_artifact_bytes(self.root, reference["path"], reference["sha256"])
        catalog = json.loads(raw)
        target = next(case for case in catalog["cases"] if case["case_id"] == obligation["source_catalog_case_id"])
        target["config_invocations"]["traefik"] = target["config_invocations"]["nginx"]
        changed = json.dumps(catalog).encode()
        (self.root / reference["path"]).write_bytes(changed)
        reference["sha256"] = hashlib.sha256(changed).hexdigest()
        admission["catalog_sha256"] = reference["sha256"]
        self.rebind_apache_admission(receipt, admission)
        with self.assertRaisesRegex(closure.ClosureError, "current checkout bytes"):
            closure.validate_receipt(receipt, row, "admission", self.pins, obligation, self.root)
        for field, value in (("mode", "off"), ("evidence_layer", "catalog-host"),
                             ("downstream_protocol", "http2"), ("fixture_variant", "crs")):
            with self.subTest(field=field):
                mutated = copy.deepcopy(row)
                mutated["identity"][field] = value
                with self.assertRaises(closure.ClosureError):
                    closure.nginx_admission_contract(mutated, obligation)

    def test_nginx_admission_rejects_invocation_drift_and_new_named_selection(self):
        row, obligation, receipt, admission = self.nginx_admission_fixture()
        catalog = json.loads(closure.current_apache_catalog_bytes())
        case = next(case for case in catalog["cases"] if case["case_id"] == obligation["source_catalog_case_id"])
        profile = admission["selection_profile"]
        capabilities = admission["capabilities"]
        invocations = [None, {}, {"traefik": case["config_invocations"]["nginx"]},
                       {**case["config_invocations"], "traefik": case["config_invocations"]["nginx"]}]
        for value in invocations:
            with self.subTest(invocations=value):
                changed = {**case, "config_invocations": value}
                with self.assertRaises(closure.ClosureError):
                    closure.nginx_admission_selection(changed, capabilities, profile)
        changed = copy.deepcopy(case)
        changed["config_invocations"]["nginx"]["expected_exit_code"] = 0
        with self.assertRaises(closure.ClosureError):
            closure.nginx_admission_selection(changed, capabilities, profile)
        selector = ROOT / "ci/checks/catalog/no_crs_baseline.py"
        module = closure.runpy.run_path(str(selector), run_name="nginx_admission_mutation")
        module["selected_catalog_cases"] = lambda *_args: [case]
        with mock.patch.object(closure.runpy, "run_path", return_value=module), self.assertRaisesRegex(
                closure.ClosureError, "entered the named Traefik selection"):
            closure.nginx_admission_selection(case, capabilities, profile)

    def test_nginx_admission_producer_rejects_unreviewed_or_foreign_mappings(self):
        registry = json.loads(closure.REGISTRY.read_text())
        obligation = next(row for row in registry["obligations"] if row["evidence_layer"] == "catalog-admission")
        for field, value in (("mapping_state", "unresolved"), ("producer_case_id", "foreign"),
                             ("source_catalog_case_id", "allow_without_marker"),
                             ("structural_condition", "foreign")):
            with self.subTest(field=field):
                changed = {**obligation, field: value}
                with self.assertRaises(closure.ClosureError):
                    closure.produce_nginx_admission_structural(
                        self.root, changed, self.pins, "nginx-admission-review", "d" * 64)
        self.assertEqual(set(self.root.iterdir()), {self.root / (kind + ".json")
                                                 for kind in self.obligation["required_proofs"]})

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
