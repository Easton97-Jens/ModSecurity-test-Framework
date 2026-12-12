"""Regression for accepting a metadata-boundary receipt as a JSON writer proof."""

import json
import unittest

from connector_suite.adapters.envoy.harness import envoy_h1_event_json_budget as budget


def native_line(phase):
    return json.dumps({"event": "phase_complete", "phase": phase, "response_committed": False}).encode() + b"\n"


def example_samples():
    prefix = native_line("request_body")
    response_headers = native_line("response_headers")
    full = prefix + response_headers
    limits = budget.limits_for(full)
    return {
        role: {
            "common.conf": f"max_event_json_bytes={limits[role]}\n".encode(),
            "common.jsonl": prefix if role == "over" else full,
            "envoy.log": budget.RESPONSE_ERROR if role == "over" else b"",
            "service.log": budget.SERVICE_ERROR if role == "over" else b"",
        } for role in budget.ROLES
    }


class EnvoyEventJsonBudgetTests(unittest.TestCase):
    def test_native_receipt_requires_adjacent_byte_boundaries(self):
        samples = example_samples()
        validated = budget.validate_size_boundary(samples)
        self.assertEqual(validated["at"], len(native_line("response_headers")))
        self.assertEqual(validated["below"], validated["at"] + 1)
        self.assertEqual(validated["over"], validated["at"] - 1)

    def test_previous_generous_budget_cannot_prove_exact_boundary(self):
        samples = example_samples()
        for role in budget.ROLES:
            samples[role]["common.conf"] = b"max_event_json_bytes=4096\n"
        with self.assertRaisesRegex(ValueError, "do not exercise the adjacent byte limits"):
            budget.validate_size_boundary(samples)

    def test_oversize_must_be_rejected_at_the_witnessed_native_event(self):
        samples = example_samples()
        samples["over"]["common.jsonl"] = samples["control"]["common.jsonl"]
        with self.assertRaisesRegex(ValueError, "oversized event was written"):
            budget.validate_size_boundary(samples)

    def test_rejection_requires_the_native_writer_error(self):
        samples = example_samples()
        samples["over"]["service.log"] = b"unrelated shutdown"
        with self.assertRaisesRegex(ValueError, "missing native service event-size diagnostic"):
            budget.validate_size_boundary(samples)

    def test_fatal_service_exit_can_precede_the_grpc_error_trailer(self):
        samples = example_samples()
        samples["over"]["envoy.log"] = budget.SERVICE_TERMINATION
        budget.validate_size_boundary(samples)
        samples["over"]["envoy.log"] = b"unrelated transport reset"
        with self.assertRaisesRegex(ValueError, "Envoy did not observe"):
            budget.validate_size_boundary(samples)
