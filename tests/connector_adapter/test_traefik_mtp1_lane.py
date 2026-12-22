"""Receipt rejection guards; these synthetic rows are not native run evidence."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from connector_native_tests.traefik_mtp1 import Lane, NativeLaneError, _artifact, locked_packages, rust_invoke, verify_outcomes


def example_groups():
    groups = {}
    for index, (case, phases) in enumerate({
        "allow": ["request_headers", "request_body", "response_headers", "response_body", "logging"],
        "p1": ["request_headers", "logging"],
        "p2": ["request_headers", "request_body", "logging"],
        "p4": ["request_headers", "request_body", "response_headers", "response_body", "response_body", "logging"],
    }.items(), 1):
        rows = [{"phase": phase, "transport_case_id": case, "connection_id": "a" * 64,
                 "connection_reused": False, "event": "phase_complete"} for phase in phases]
        if case != "allow":
            position = {"p1": 0, "p2": 1, "p4": 3}[case]
            rows[position].update(event="engine_decision", rule_id={"p1": "992001", "p2": "992002", "p4": "992004"}[case],
                                  action="deny", requested_action="deny", http_status=403)
        if case == "p4":
            rows[4].update(event="phase4_intervention", rule_id="992004", requested_action="deny", actual_action="log_only",
                           visible_http_status=200, response_committed=True, eos_seen=True, late_intervention_mode="safe",
                           body_bytes_seen=13, body_bytes_inspected=13)
        groups[f"mtp-123-{index}"] = rows
    return groups


class PeerReceiptGuards(unittest.TestCase):
    def test_complete_component_contract(self):
        result = verify_outcomes(example_groups(), 123)
        self.assertEqual((result["transactions"], result["events"], result["normal_cleanups"]), (4, 16, 4))

    def test_incomplete_or_downgraded_safe_outcome_rejected(self):
        for field, value in [("actual_action", "allow"), ("requested_action", "allow"),
                             ("visible_http_status", 403), ("response_committed", False),
                             ("eos_seen", False), ("late_intervention_mode", "off"),
                             ("body_bytes_seen", 0), ("body_bytes_inspected", 0), ("rule_id", "992003")]:
            with self.subTest(field=field):
                groups = example_groups()
                groups["mtp-123-4"][4][field] = value
                with self.assertRaises(NativeLaneError):
                    verify_outcomes(groups, 123)

    def test_private_metadata_and_phase_order_required(self):
        for field, value in [("transport_case_id", "other"), ("connection_id", None),
                             ("connection_id", "invalid"), ("connection_reused", True), ("phase", "response_headers")]:
            with self.subTest(field=field, value=value):
                groups = example_groups()
                groups["mtp-123-1"][0][field] = value
                with self.assertRaises(NativeLaneError):
                    verify_outcomes(groups, 123)

    def test_native_decision_and_owner_cannot_be_substituted(self):
        groups = example_groups()
        groups["mtp-123-2"][0]["rule_id"] = "992000"
        with self.assertRaises(NativeLaneError):
            verify_outcomes(groups, 123)
        with self.assertRaises(NativeLaneError):
            verify_outcomes(example_groups(), 124)
        with self.assertRaises(NativeLaneError):
            verify_outcomes(example_groups(), True)

    def test_missing_and_extra_transactions_rejected(self):
        for extra in [False, True]:
            groups = example_groups()
            if extra:
                groups["mtp-123-5"] = deepcopy(groups["mtp-123-1"])
            else:
                groups.pop("mtp-123-1")
            with self.assertRaises(NativeLaneError):
                verify_outcomes(groups, 123)

    def test_projection_cannot_upgrade_or_change_resolved_sources(self):
        selected = {"name": "existing", "version": "1.0.0", "source": "registry+fixture", "checksum": "a" * 64}
        original = {"package": [selected]}
        self.assertEqual(locked_packages(original, original), 1)
        for field, value in [("version", "1.1.0"), ("source", "git+different"), ("checksum", "b" * 64)]:
            changed = dict(selected)
            changed[field] = value
            with self.assertRaises(NativeLaneError):
                locked_packages(original, {"package": [changed]})

    def test_materialized_build_input_change_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="mtp1-input-guard-") as temporary:
            path = Path(temporary) / "source.rs"
            path.write_text("original fixture source")
            lane = Lane.__new__(Lane)
            lane.projections = {path: rust_invoke._source_digest(path)}
            lane.verify_projection()
            path.write_text("changed before execution")
            with self.assertRaises(NativeLaneError):
                lane.verify_projection()

    def test_artifact_change_after_execution_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="mtp1-artifact-guard-") as temporary:
            path = Path(temporary) / "peer"
            path.write_text("compiled fixture")
            lane = Lane.__new__(Lane)
            lane.bindings = lambda: None
            lane.projections = {}
            lane.worker_root = Path(temporary) / "removed-projection"
            lane.receipt = {"status": "PASS", "artifacts": {"peer": _artifact(path)}}
            lane.verify_final()
            path.write_text("different artifact")
            with self.assertRaises(NativeLaneError):
                lane.verify_final()


if __name__ == "__main__":
    unittest.main()
