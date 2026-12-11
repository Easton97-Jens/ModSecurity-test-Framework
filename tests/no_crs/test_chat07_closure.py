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
        with self.assertRaisesRegex(closure.ClosureError, "size or SHA-256"):
            closure.read_artifact_bytes(self.root, path.name, hashlib.sha256(oversized).hexdigest())

    def test_json_artifact_rejects_duplicate_properties_and_nonfinite_constants(self) -> None:
        for raw in (b'{"exit":0,"exit":2}', b'{"exit":NaN}',
                    b'{"exit":Infinity}', b'{"exit":-Infinity}'):
            with self.subTest(raw=raw):
                (self.root / "invalid.json").write_bytes(raw)
                with self.assertRaises(closure.ClosureError):
                    closure.read_artifact(self.root, "invalid.json", hashlib.sha256(raw).hexdigest())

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
