"""Check incomplete and inconsistent Envoy P2 chunk evidence."""

from hashlib import sha256
import json
import unittest

from connector_suite.adapters.envoy.harness import envoy_h1_phase2_lifecycle as phase2


RUN_ID = "p2-reader-test"
RUNTIME_ROOT = "/run/envoy-p2"
TRANSACTION_ID = RUN_ID + "-target"
COMPLETION_FILE = phase2.native.COMPLETION_LOG
POSITIVE_CHUNKS = "request_body_nonempty_chunks"


def encoded(value):
    return (json.dumps(value) + "\n").encode()


def observations(mode="STREAMED"):
    parts = (b"no-crs-request-", b"body-marker")
    wire = {
        "run_id": RUN_ID, "transaction_id": TRANSACTION_ID,
        "method": "POST", "path": "/no-crs/full-lifecycle/request-chunks",
        "content_type": "text/plain", "alpn": "http/1.1",
        "request_body_bytes": 26, "request_body_sha256": sha256(b"".join(parts)).hexdigest(),
        "sent_parts": [
            {"bytes": 15, "sha256": sha256(parts[0]).hexdigest(),
             "started_monotonic_ns": 1, "finished_monotonic_ns": 2},
            {"bytes": 11, "sha256": sha256(parts[1]).hexdigest(),
             "started_monotonic_ns": 200_000_002, "finished_monotonic_ns": 200_000_003},
        ],
        "finished_monotonic_ns": 200_000_004, "connection": ["127.0.0.1", 18080],
        "response": {"status": 403, "terminal": "end_of_message"},
    }
    event = {
        "event": "phase2_intervention", "transaction_id": TRANSACTION_ID,
        "rule_id": "1100101", "phase": "request_body", "uri": wire["path"],
        "requested_action": "deny", "actual_action": "deny",
        "visible_http_status": 403, "response_committed": False, "body_bytes_inspected": 0,
    }
    completion = {
        "event": "ext_proc_stream_complete", "transaction_id": TRANSACTION_ID,
        "integration_mode": "ext_proc", "rule_evaluation": "libmodsecurity",
        "close_reason": "request_immediate_response", "late_action": "none",
        "request_body_bytes": 26,
        "request_body_chunks": 1 if mode == "BUFFERED" else 3,
        POSITIVE_CHUNKS: 1 if mode == "BUFFERED" else 2,
    }
    return {
        phase2.WIRE_FILE: encoded(wire), phase2.COMMON_FILE: encoded(event),
        COMPLETION_FILE: encoded(completion),
        "host.yaml": encoded({"typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
            "processing_mode": {"request_body_mode": mode},
        }}),
        phase2.RULES_FILE: ("SecRuleEngine On\nSecRequestBodyAccess On\n" + phase2.EXPECTED_RULE + "\n").encode(),
        "common.conf": (
            "request_body_mode=streaming\ntransaction_id_header=x-acceptance-id\n"
            f"rules_file={RUNTIME_ROOT}/{phase2.RULES_FILE}\n"
            f"event_path={RUNTIME_ROOT}/{phase2.COMMON_FILE}\n"
        ).encode(),
    }, event, completion


class EnvoyH1Phase2LifecycleTests(unittest.TestCase):
    def test_valid_split_keeps_original_event(self):
        raws, original, _ = observations()
        original_raws = dict(raws)
        event, wire = phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)
        self.assertEqual(event, original)
        self.assertEqual(event["body_bytes_inspected"], 0)
        self.assertEqual(wire["request_body_bytes"], 26)
        self.assertEqual(raws, original_raws)

    def test_buffered_split_accepts_one_complete_native_callback(self):
        raws, original, _ = observations("BUFFERED")
        original_raws = dict(raws)
        event, wire = phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)
        self.assertEqual(event, original)
        self.assertEqual(wire["request_body_bytes"], 26)
        self.assertEqual(wire["response"]["status"], 403)
        self.assertEqual(raws, original_raws)

    def test_buffered_mode_rejects_multiple_or_invalid_native_callbacks(self):
        for positive, total in ((0, 1), (2, 2), (True, 1), (1, 0), (1, False)):
            with self.subTest(positive=positive, total=total):
                raws, _, completion = observations("BUFFERED")
                completion[POSITIVE_CHUNKS] = positive
                completion["request_body_chunks"] = total
                raws[COMPLETION_FILE] = encoded(completion)
                with self.assertRaisesRegex(ValueError, "one complete nonempty callback"):
                    phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_buffered_mode_still_requires_split_client_writes(self):
        raws, _, _ = observations("BUFFERED")
        wire = json.loads(raws[phase2.WIRE_FILE])
        wire["sent_parts"] = wire["sent_parts"][:1]
        raws[phase2.WIRE_FILE] = encoded(wire)
        with self.assertRaisesRegex(ValueError, "chunk observations are incomplete"):
            phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_buffered_mode_still_requires_exact_native_body_and_deny(self):
        for mutation in ("body", "verdict"):
            with self.subTest(mutation=mutation):
                raws, event, completion = observations("BUFFERED")
                if mutation == "body":
                    completion["request_body_bytes"] = 25
                    raws[COMPLETION_FILE] = encoded(completion)
                else:
                    event["actual_action"] = "allow"
                    raws[phase2.COMMON_FILE] = encoded(event)
                with self.assertRaisesRegex(ValueError, "native completion|native rule or local response"):
                    phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_request_body_mode_must_be_explicit_and_unambiguous(self):
        for config in ({}, {"typed_config": {"@type": "other"}},
                       {"a": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
                              "processing_mode": {"request_body_mode": "BUFFERED_PARTIAL"}}},
                       [{"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
                         "processing_mode": {"request_body_mode": mode}} for mode in ("BUFFERED", "STREAMED")]):
            with self.subTest(config=config):
                raws, _, _ = observations()
                raws["host.yaml"] = encoded(config)
                with self.assertRaisesRegex(ValueError, "P2 host"):
                    phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_absent_counter_is_an_evidence_failure(self):
        raws, _, completion = observations()
        del completion[POSITIVE_CHUNKS]
        raws[COMPLETION_FILE] = encoded(completion)
        with self.assertRaisesRegex(ValueError, "missing request_body_nonempty_chunks"):
            phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_present_invalid_counter_is_evidence_failure(self):
        for value in (False, None, -1, 0, 1, 4, 27):
            with self.subTest(value=value):
                raws, _, completion = observations()
                completion[POSITIVE_CHUNKS] = value
                raws[COMPLETION_FILE] = encoded(completion)
                with self.assertRaisesRegex(ValueError, "multiple nonempty callbacks"):
                    phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_missing_counter_does_not_hide_wrong_native_body_size(self):
        raws, _, completion = observations()
        del completion[POSITIVE_CHUNKS]
        completion["request_body_bytes"] = 25
        raws[COMPLETION_FILE] = encoded(completion)
        with self.assertRaisesRegex(ValueError, "native completion"):
            phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_shorter_predicate_cannot_attest_inspection(self):
        raws, _, _ = observations()
        rules = raws[phase2.RULES_FILE].replace(b"@contains no-crs-request-body-marker", b"@contains body-marker")
        with self.assertRaisesRegex(ValueError, "complete marker contract"):
            phase2.validate_rules(rules)

    def test_rules_from_a_different_runtime_are_rejected(self):
        raws, _, _ = observations()
        raws["common.conf"] = raws["common.conf"].replace(
            f"rules_file={RUNTIME_ROOT}/".encode(), b"rules_file=/run/envoy-other/",
        )
        with self.assertRaisesRegex(ValueError, "rules_file binding differs"):
            phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)

    def test_duplicate_completion_is_rejected(self):
        raws, _, _ = observations()
        raws[COMPLETION_FILE] *= 2
        with self.assertRaises(ValueError):
            phase2.validate_observations(raws, RUN_ID, RUNTIME_ROOT)
