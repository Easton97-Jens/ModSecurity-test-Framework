"""Functional guards for the separate real Wasm/MSE1 lane; no host claim."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from connector_native_tests import traefik_wasm as sdk
from connector_native_tests import traefik_wasm_mse1 as lane
from connector_native_tests import traefik_wasm_mse1_fixture as fixture
from modsecurity_test_framework.event_integrity import event_integrity_hash


def rows():
    result = []
    for phase in (
        "request_headers",
        "request_body",
        "response_headers",
        "response_body",
        "logging",
    ):
        value = {
            key: ""
            for key in (
                "timestamp",
                "level",
                "message_id",
                "message",
                "event",
                "connector",
                "integration_mode",
                "transaction_id",
                "action",
                "requested_action",
                "actual_action",
                "rule_id",
                "reason",
                "transport_result",
                "http_reason_phrase",
                "http_default_message",
                "method",
                "uri",
                "client_ip",
                "content_type",
            )
        }
        value.update(
            run_id="unit",
            connector="traefik",
            integration_mode="native-traefik-middleware",
            transaction_id="traefik-1",
            phase=phase,
            status="ok",
            event="transaction_cleanup" if phase == "logging" else "phase_complete",
        )
        for key in (
            "http_status",
            "original_http_status",
            "visible_http_status",
            "body_bytes_seen",
            "body_bytes_inspected",
        ):
            value[key] = 0
        for key in (
            "late_intervention",
            "response_started",
            "response_committed",
            "headers_sent",
            "body_started",
            "body_truncated",
            "connection_aborted",
            "client_disconnected",
            "upstream_disconnected",
            "cancelled",
            "eos_seen",
            "redacted",
            "truncated",
        ):
            value[key] = False
        if phase == "logging":
            value.update(cleanup_reason="normal", eos_seen=True)
        result.append(value)
    return rechain(result)


def rechain(values):
    previous = 0
    for index, value in enumerate(values, 1):
        value.update(sequence=index, previous_event_hash=previous)
        value["event_hash"] = event_integrity_hash(value, previous)
        previous = value["event_hash"]
    return values


def receipt():
    return {
        "evidence_kind": lane.EVIDENCE_KIND,
        "status": "OBSERVATIONS_PASS",
        "native": {"transactions": 1, "normal_cleanup": 1},
        "source_run_inference": {
            "kind": "source_plus_run",
            "native_connection_quota": 1,
            "successful_connections": 1,
            "begin_count": 1,
        },
        "cleanup_host": {"exit_code": 0, "forced": False, "group_gone": True},
        "cleanup_engine": {"exit_code": 0, "forced": False, "group_gone": True},
        "fixture_threads_gone": True,
        "socket_removed": True,
        "errors": [],
        "client": {"status": 200, "framing_complete": True},
        "original_expectations_pass": True,
        "engine_live_maps_verified": True,
        "host_native_free": True,
    }


def action_rows(phase, action="deny", status=403, rule_id="3323"):
    values = rows()
    decision = copy.deepcopy(values[phase - 1])
    decision.update(
        event="engine_decision",
        status="blocked",
        rule_id=rule_id,
        action=action,
        requested_action=action,
        http_status=status,
    )
    report = copy.deepcopy(decision)
    report.update(
        event=f"phase{phase}_intervention",
        actual_action=action,
        visible_http_status=status,
        transport_result="http_status",
    )
    cleanup = values[-1]
    cleanup["eos_seen"] = phase in (2, 4)
    return rechain(values[: phase - 1] + [decision, report, cleanup])


class ActionGuards(unittest.TestCase):
    def test_completed_deny_uses_actual_client_and_separate_host_outcome_report(self):
        value = receipt()
        expected = {"phase": 1, "action": "deny", "status": 403, "rule_id": "3323"}
        value.update(
            action_case=expected,
            physical_action_proven=True,
            functional_expectations_pass=True,
            expected_location=None,
        )
        value["client"]["status"] = 403
        value["client"]["location"] = None
        value["native"]["host_outcome_report"] = expected
        lane.settle_case(value)
        self.assertEqual(value["status"], "PASS")

    def test_precommit_p4_redirect_keeps_original_decision_and_distinct_api_report(
        self,
    ):
        expected = {
            "phase": 4,
            "action": "redirect",
            "status": 307,
            "rule_id": "992524",
        }
        result = fixture.validate_action_native(
            action_rows(4, "redirect", 307, "992524"), "unit", expected
        )
        self.assertEqual(result["events"], 6)
        self.assertEqual(result["host_outcome_report"], expected)

    def test_request_deny_requires_its_original_native_phase_prefix(self):
        expected = {"phase": 2, "action": "deny", "status": 403, "rule_id": "3323"}
        result = fixture.validate_action_native(action_rows(2), "unit", expected)
        self.assertEqual(
            result["phases"],
            ["request_headers", "request_body", "request_body", "logging"],
        )

    def test_engine_decision_cannot_replace_the_phase_specific_host_report(self):
        expected = {"phase": 1, "action": "deny", "status": 403, "rule_id": "3323"}
        values = action_rows(1)
        values[1]["event"] = "engine_decision"
        with self.assertRaises(lane.NativeLaneError):
            fixture.validate_action_native(rechain(values), "unit", expected)

    def test_missing_api_report_cannot_satisfy_completed_action(self):
        expected = {"phase": 1, "action": "deny", "status": 403, "rule_id": "3323"}
        with self.assertRaises(lane.NativeLaneError):
            fixture.validate_action_native(action_rows(1)[1:], "unit", expected)

    def test_original_commit_is_ineligible_for_buffered_precommit_action(self):
        values = action_rows(4)
        values[3]["headers_sent"] = True
        expected = {"phase": 4, "action": "deny", "status": 403, "rule_id": "3323"}
        with self.assertRaises(lane.NativeLaneError):
            fixture.validate_action_native(rechain(values), "unit", expected)

    def test_native_report_does_not_replace_actual_client_status(self):
        value = receipt()
        expected = {"phase": 1, "action": "deny", "status": 403, "rule_id": "3323"}
        value.update(
            action_case=expected,
            physical_action_proven=True,
            functional_expectations_pass=True,
            expected_location=None,
        )
        value["native"]["host_outcome_report"] = expected
        value["client"]["location"] = None
        lane.settle_case(value)
        self.assertEqual(value["status"], "FAIL")


class Guards(unittest.TestCase):
    def test_mode_preserves_distinct_sdk_only_profile(self):
        self.assertNotEqual(lane.PROFILE, sdk.PROFILE)
        self.assertNotEqual(lane.EVIDENCE_KIND, "sdk_host_api_investigation")

    def test_explicit_on_demand_required(self):
        args = SimpleNamespace(traefik_version="3.8.3", traefik_sha256="a" * 64)
        with patch.dict(os.environ, {"ON_DEMAND_TESTS": "0"}):
            with self.assertRaises(lane.NativeLaneError):
                lane.validate_selection(args)

    def test_exact_host_selection_required(self):
        with patch.dict(os.environ, {"ON_DEMAND_TESTS": "1"}):
            for version, digest in (("3.8.4", "a" * 64), ("3.8.3", "not-a-hash")):
                with (
                    self.subTest(version=version, digest=digest),
                    self.assertRaises(lane.NativeLaneError),
                ):
                    lane.validate_selection(
                        SimpleNamespace(traefik_version=version, traefik_sha256=digest)
                    )

    def test_original_yaml_selection_is_fixed_and_not_a_marker_alias(self):
        self.assertEqual(
            lane.ORIGINAL_CASE,
            "tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml",
        )
        self.assertNotIn("native-state-marker", lane.ORIGINAL_CASE)

    def test_published_guest_source_set_is_closed(self):
        expected = {
            "Cargo.toml",
            "Cargo.lock",
            *(
                f"src/{name}.rs"
                for name in (
                    "budget",
                    "config",
                    "context",
                    "guest",
                    "lib",
                    "main",
                    "metadata",
                    "session",
                    "tests",
                    "transport",
                )
            ),
        }
        self.assertEqual(set(lane.GUEST_FILES), expected)
        with tempfile.TemporaryDirectory(
            dir=os.environ.get("RUNNER_TEMP")
        ) as temporary:
            root = Path(temporary)
            for name in expected:
                path = root / name
                path.parent.mkdir(exist_ok=True)
                path.write_text("unit-only source-set fixture\n")
            self.assertEqual(set(lane.guest_inputs(root)), expected)
            (root / "unexpected.rs").write_text("extra\n")
            with self.assertRaises(lane.NativeLaneError):
                lane.guest_inputs(root)

    def test_marker_checks_existence_and_value_in_both_response_phases(self):
        rules = lane.marker_rules()
        self.assertIn("phase:1", rules)
        self.assertIn("setvar:tx.wasm_mse1_owner=47", rules)
        for phase in (3, 4):
            matching = [line for line in rules.splitlines() if f"phase:{phase}" in line]
            self.assertTrue(
                any(
                    "&TX:wasm_mse1_owner" in line and "@eq 0" in line
                    for line in matching
                )
            )
            self.assertTrue(
                any(
                    "TX:wasm_mse1_owner" in line and "!@eq 47" in line
                    for line in matching
                )
            )

    def test_original_native_id_and_common_hashes_are_preserved(self):
        result = lane.validate_native(rows(), "unit")
        self.assertEqual(result["transaction_id"], "traefik-1")
        self.assertEqual(result["transactions"], 1)
        self.assertEqual(result["normal_cleanup"], 1)

    def test_existing_projection_detects_changed_field(self):
        values = rows()
        values[2]["uri"] = "/changed"
        with self.assertRaises(lane.NativeLaneError):
            lane.validate_native(values, "unit")

    def test_second_transaction_cannot_satisfy_one_begin_proof(self):
        values = rows()
        values[2]["transaction_id"] = "traefik-2"
        with self.assertRaises(lane.NativeLaneError):
            lane.validate_native(rechain(values), "unit")

    def test_missing_phase_or_duplicate_cleanup_rejects(self):
        for values in (rows()[:3] + rows()[4:], rows() + [copy.deepcopy(rows()[-1])]):
            with (
                self.subTest(count=len(values)),
                self.assertRaises(lane.NativeLaneError),
            ):
                lane.validate_native(rechain(values), "unit")

    def test_only_complete_unforced_resources_settle_pass(self):
        value = receipt()
        lane.settle_case(value)
        self.assertEqual(value["status"], "PASS")
        for key in ("cleanup_host", "cleanup_engine"):
            value = receipt()
            value[key]["forced"] = True
            lane.settle_case(value)
            self.assertEqual(value["status"], "FAIL")

    def test_sdk_scope_and_unbound_engine_cannot_promote(self):
        for field, value in (
            ("evidence_kind", "sdk_host_api_investigation"),
            ("engine_live_maps_verified", False),
            ("host_native_free", False),
        ):
            candidate = receipt()
            candidate[field] = value
            lane.settle_case(candidate)
            self.assertEqual(candidate["status"], "FAIL")

    def test_connection_count_is_labelled_inference_not_syscall_observation(self):
        candidate = receipt()
        candidate["source_run_inference"]["kind"] = "syscall_count"
        lane.settle_case(candidate)
        self.assertEqual(candidate["status"], "FAIL")

    def test_sdk_mutations_cannot_claim_physical_actions(self):
        candidate = receipt()
        candidate["physical_action_proven"] = True
        lane.settle_case(candidate)
        self.assertEqual(candidate["status"], "FAIL")


if os.environ.get("ON_DEMAND_TESTS") != "1":

    def load_tests(loader, tests, pattern):
        return unittest.TestSuite()


if __name__ == "__main__":
    unittest.main()
