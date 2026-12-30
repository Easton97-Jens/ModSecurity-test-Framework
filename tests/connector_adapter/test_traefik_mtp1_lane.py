"""Receipt rejection guards; these synthetic rows are not native run evidence."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from connector_native_tests import traefik_mtp1 as lane_module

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
                                  action="deny", requested_action="deny", http_status=403,
                                  reason="ModSecurity rule requested an intervention")
        if case == "p4":
            rows[4].update(event="phase4_intervention", rule_id="992004", requested_action="deny", actual_action="log_only",
                           visible_http_status=200, response_committed=True, eos_seen=True, late_intervention_mode="safe",
                           body_bytes_seen=13, body_bytes_inspected=13)
        groups[f"mtp-123-{index}"] = rows
    return groups


class ServiceReceiptGuards(unittest.TestCase):
    def test_complete_product_admission_frame_and_drain_receipt(self):
        from connector_native_tests.traefik_mtp1 import verify_service_report
        line = "connector=traefik integration_mode=forwardAuth status=stopped accepted=4 completed=4 failed=0 observers=2 observer_frames=13 observer_errors=2 forced_shutdown=0"
        self.assertEqual(verify_service_report(line)["observer_frames"], 13)
        for changed in ("", line + "\n" + line, line.replace("completed=4", "completed=3"),
                        line.replace("observer_frames=13", "observer_frames=12"),
                        line.replace("forced_shutdown=0", "forced_shutdown=1")):
            with self.assertRaises(NativeLaneError):
                verify_service_report(changed)

    def test_local_forced_cleanup_requires_original_owner_and_native_event_chain(self):
        from connector_native_tests.traefik_service_lifecycle import verify_forced_cleanup
        from modsecurity_test_framework.event_integrity import event_integrity_hash
        fixture = Path(__file__).resolve().parents[2] / "connector_native_tests/fixtures/traefik_mtp1/forced-events.synthetic.json"
        rows = json.loads(fixture.read_text())
        self.assertTrue(verify_forced_cleanup(rows, 123)["native_cleanup"])
        for owner in (124, True):
            with self.assertRaises(NativeLaneError):
                verify_forced_cleanup(rows, owner)
        for field, value in (("cleanup_reason", "normal"), ("cancelled", True),
                             ("client_disconnected", True), ("status", "ok")):
            changed = deepcopy(rows)
            changed[-1][field] = value
            changed[-1]["event_hash"] = event_integrity_hash(changed[-1], changed[-1]["previous_event_hash"])
            with self.assertRaises(NativeLaneError):
                verify_forced_cleanup(changed, 123)
        changed = deepcopy(rows)
        changed[0]["event_hash"] ^= 1
        with self.assertRaises(NativeLaneError):
            verify_forced_cleanup(changed, 123)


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
        for identity, position in (("mtp-123-2", 0), ("mtp-123-3", 1), ("mtp-123-4", 3)):
            for value in (None, "", "unreviewed native details"):
                groups = example_groups()
                groups[identity][position]["reason"] = value
                with self.assertRaises(NativeLaneError):
                    verify_outcomes(groups, 123)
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


class PreparationCheckpoint(Exception):
    """The first external-process stage is observed and never executed."""


class RustPeerPreparation(unittest.TestCase):
    def prepare(self, service):
        temporary = tempfile.TemporaryDirectory(prefix="mtp1-rust-preparation-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        parent, tests, output = base / "parent", base / "framework", base / "output"
        output.mkdir(mode=0o700)
        for member in [*lane_module.MEMBERS, "modsecurity-connectors/build-support"]:
            path = parent / member
            path.mkdir(mode=0o700, parents=True)
            (path / "lib.rs").write_text("// synthetic preparation input\n")
        (parent / "Cargo.toml").write_text("[workspace]\nmembers = " + repr(list(lane_module.MEMBERS)).replace("'", '"') + "\n")
        (parent / "Cargo.lock").write_text("version = 4\n")
        fixtures = tests / "connector_native_tests/fixtures/traefik_mtp1"
        fixtures.mkdir(mode=0o700, parents=True)
        source = Path(lane_module.__file__).parent / "fixtures/traefik_mtp1"
        (fixtures / "Cargo.toml").write_bytes((source / "Cargo.toml").read_bytes())
        (fixtures / "host.rs").write_bytes((source / "host.rs").read_bytes())
        (fixtures / "client.rs").write_text("fn main() {} // synthetic client preparation source\n")
        (fixtures / "rust_peer_test.go").write_text("package response_observer\n")
        observer = parent / "connectors/traefik/response_observer"
        observer.mkdir(mode=0o700, parents=True)
        for name in ("go.mod", "observer.go", "provenance.go", "peercred_linux.go", "peercred_other.go"):
            (observer / name).write_text("// synthetic former Go preparation input\n")
        target_parent = base / "external-target"
        target_parent.mkdir(mode=0o700)
        lane = lane_module.Lane.__new__(lane_module.Lane)
        lane.context = SimpleNamespace(connector=parent, tests=tests)
        lane.directory = output
        lane.service_mode = service
        lane.inputs, lane.projections, lane.environment = {}, {}, {}
        lane.receipt = {}
        observed = []

        def stop_before_process(name, argv, *args, **kwargs):
            observed.append((name, argv))
            raise PreparationCheckpoint()

        lane.stage = stop_before_process
        with patch.dict(os.environ, {"CARGO_TARGET_DIR": str(target_parent / "target")}):
            with self.assertRaises(PreparationCheckpoint):
                lane.execute()
        return lane, observed, fixtures

    def test_component_preparation_first_process_is_rust_not_go(self):
        lane, observed, _ = self.prepare(False)
        self.assertEqual(observed, [("rust-version", ["rustc", "--version", "--verbose"])])
        self.assertNotIn("GOTOOLCHAIN", lane.environment)
        self.assertFalse((lane.directory / "go").exists())

    def test_service_preparation_stages_actual_rust_client_input(self):
        lane, _, fixtures = self.prepare(True)
        client = lane.directory / "workspace/mtp1-peer-fixture/src/client.rs"
        self.assertTrue(client.is_file(), "service lane requires a Rust client projection")
        self.assertEqual(client.read_bytes(), (fixtures / "client.rs").read_bytes())
        self.assertIn(fixtures / "client.rs", lane.inputs)
        self.assertIn(client, lane.projections)

    def test_client_projection_is_bound_and_detects_changes(self):
        lane, _, _ = self.prepare(False)
        client = lane.directory / "workspace/mtp1-peer-fixture/src/client.rs"
        self.assertIn(client, lane.projections, "the Rust peer must be a bound build input")
        lane.verify_projection()
        client.write_text("changed after projection\n")
        with self.assertRaises(lane_module.NativeLaneError):
            lane.verify_projection()


if __name__ == "__main__":
    unittest.main()
