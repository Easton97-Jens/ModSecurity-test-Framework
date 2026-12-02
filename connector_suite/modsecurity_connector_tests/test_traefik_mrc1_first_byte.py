"""MRC1 first-byte producer contracts; fixtures do not qualify a real host."""
import copy
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from modsecurity_test_framework.connector_context import load_source, test_root
from modsecurity_connector_tests.test_traefik_canonical_collection import sentinel_fixture

runner = load_source(test_root() / "connector_suite/adapters/traefik/scripts/runtime_smoke.py")
barrier_schema = load_source(test_root() / "tests/runners/synchronized_upstream.py")


class MRC1FirstByteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.output = self.root / "first-byte-evidence.json"
        self.env = mock.patch.dict(os.environ, {
            "FULL_LIFECYCLE_EVIDENCE_OUTPUT": str(self.output),
            "TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT": str(self.root)})
        self.env.start()
        self.addCleanup(self.env.stop)
        logs = self.root / "logs"
        logs.mkdir()
        self.row = {"run_id": "mrc1-first-byte", "source_revision": "a" * 40,
                    "request_id": "mrc1-safe-p4-allow", "transaction_id": "mrc1-safe-p4-allow",
                    "case_id": "traefik_phase4_allow_sentinel", "actual_status": 200,
                    "integration_mode": "forwardAuth"}
        self.events = sentinel_fixture(logs, self.row)
        self.events[0].update(body_bytes_seen=24, body_bytes_inspected=24,
                              headers_sent=True, response_committed=True)
        self.event_path = logs / "events.jsonl"
        self.probes = self.root / "probe-observations.jsonl"
        self.context = {"run_id": self.row["run_id"], "source_revision": self.row["source_revision"],
                        "probe_observations_path": str(self.probes), "decision_log_path": str(self.event_path)}
        self.barriers = {self.row["transaction_id"]: {
            "run_id": self.row["run_id"], "transaction_id": self.row["transaction_id"],
            "client_first_byte_received": True, "first_chunk_size": 17,
            "upstream_paused": True, "upstream_eos_sent_at_first_byte": False,
            "upstream_response_finished_at_first_byte": False}}
        self.payload = {"status": "PASS", "cleanup": {
            "processes": True, "upstream": True, "socket": True, "provenance_socket": True}}

    def write_fixture(self):
        self.event_path.write_text("".join(json.dumps(event) + "\n" for event in self.events))
        self.probes.write_text(json.dumps(self.row) + "\n")

    def produce(self):
        self.write_fixture()
        runner.write_mrc1_first_byte_evidence(self.context, self.payload, self.barriers, self.output)

    def test_completed_native_sentinel_publishes_closed_real_host_record(self):
        self.assertEqual(runner.resolve_mrc1_first_byte_output(self.context), self.output)
        self.produce()
        self.assertEqual(self.payload["status"], "PASS")
        evidence = json.loads(self.output.read_text())
        self.assertEqual(barrier_schema.first_byte_evidence_errors(
            evidence, require_real_host=True, require_complete_proof=True), [])
        self.assertEqual(evidence["first_chunk_size"], 17)
        self.assertLess(evidence["first_chunk_size"], evidence["body_bytes_seen"])
        self.assertEqual(evidence["body_bytes_seen"], 24)
        self.assertEqual(evidence["body_bytes_inspected"], 24)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("body_sha256", evidence)
        self.assertNotIn("transaction_id", evidence)

    def test_barrier_snapshot_precedes_release_and_keeps_closed_wire_result(self):
        response = mock.Mock()
        response.read.side_effect = [b"x", b"tail"]
        reached, release = threading.Event(), threading.Event()
        reached.set()
        identity = self.row["transaction_id"]
        state = {identity: {"barrier_reached": True, "eos_released": False,
                            "response_finished": False, "first_chunk_size": 17}}
        observations = {}
        data = runner.read_diagnostic_response(response, "/p4-allow", identity,
            reached, release, state, observations, self.row["run_id"])
        self.assertEqual(data, b"xtail")
        self.assertEqual(observations, self.barriers)
        self.assertTrue(release.is_set())
        self.assertNotIn("first_byte_observation", self.row["diagnostic_wire_observation"])

    def test_missing_empty_late_or_foreign_client_barrier_fails_before_release(self):
        identity = self.row["transaction_id"]
        cases = ((b"", {identity: {"barrier_reached": True, "eos_released": False, "response_finished": False}}),
                 (b"x", {}), (b"x", {"other": {"barrier_reached": True}}),
                 (b"x", {identity: {"barrier_reached": True, "eos_released": True, "response_finished": False}}),
                 (b"x", {identity: {"barrier_reached": True, "eos_released": False, "response_finished": True}}))
        cases += ((b"x", {identity: {"barrier_reached": True, "eos_released": False,
                                     "response_finished": False}}),
                  (b"x", {identity: {"barrier_reached": True, "eos_released": False,
                                     "response_finished": False, "first_chunk_size": 0}}))
        for first, state in cases:
            with self.subTest(first=first, state=state):
                response = mock.Mock()
                response.read.return_value = first
                reached, release = threading.Event(), threading.Event()
                reached.set()
                observed = {}
                with self.assertRaises(RuntimeError):
                    runner.read_diagnostic_response(response, "/p4-allow", identity,
                        reached, release, state, observed, self.row["run_id"])
                self.assertEqual(observed, {})
                self.assertFalse(release.is_set())

    def test_changed_barrier_identity_or_causal_state_never_publishes(self):
        mutations = {"run_id": "foreign", "transaction_id": "foreign",
                     "client_first_byte_received": False, "first_chunk_size": 0,
                     "upstream_paused": False, "upstream_eos_sent_at_first_byte": True,
                     "upstream_response_finished_at_first_byte": True}
        original = copy.deepcopy(self.barriers)
        for field, value in mutations.items():
            with self.subTest(field=field):
                self.payload["status"] = "PASS"
                self.barriers = copy.deepcopy(original)
                self.barriers[self.row["transaction_id"]][field] = value
                self.produce()
                self.assertEqual(self.payload["status"], "FAIL")
                self.assertFalse(self.output.exists())
        self.payload["status"] = "PASS"
        self.barriers.clear()
        self.produce()
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertFalse(self.output.exists())

    def test_native_sentinel_cleanup_counter_or_identity_conflict_never_publishes(self):
        mutations = (
            lambda: self.row.pop("native_sentinel_proof"),
            lambda: self.events.pop(),
            lambda: self.events[-1].update(cleanup_reason="transaction_error"),
            lambda: self.events[0].update(body_bytes_seen=25),
            lambda: self.events[0].update(body_bytes_inspected=True),
            lambda: self.barriers[self.row["transaction_id"]].update(first_chunk_size=24),
            lambda: self.barriers[self.row["transaction_id"]].update(first_chunk_size=25),
            lambda: self.events[0].update(response_committed=False),
            lambda: self.events[0].update(run_id="foreign"),
            lambda: self.row.update(transaction_id="foreign"),
            lambda: self.row.update(source_revision="b" * 40),
            lambda: self.payload["cleanup"].update(processes=False),
        )
        original_row, original_events = copy.deepcopy(self.row), copy.deepcopy(self.events)
        original_barriers = copy.deepcopy(self.barriers)
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.row, self.events = copy.deepcopy(original_row), copy.deepcopy(original_events)
                self.barriers = copy.deepcopy(original_barriers)
                self.payload = {"status": "PASS", "cleanup": dict.fromkeys(
                    ("processes", "upstream", "socket", "provenance_socket"), True)}
                mutation()
                self.produce()
                self.assertEqual(self.payload["status"], "FAIL")
                self.assertFalse(self.output.exists())

    def test_missing_native_audit_match_cannot_be_replaced_by_client_barrier(self):
        from modsecurity_test_framework.traefik_sentinel_proof import digest
        proof = self.row["native_sentinel_proof"]
        audit = Path(proof["files"]["audit"])
        audit.write_text('[id "1100399"] [unique_id "foreign"]\n')
        proof["hashes"]["audit"] = digest(audit.read_bytes())
        self.produce()
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertIn("transaction-bound audit match", self.payload["error"])
        self.assertFalse(self.output.exists())

    def test_missing_canonical_output_fails_completed_producer(self):
        self.write_fixture()
        runner.write_mrc1_first_byte_evidence(self.context, self.payload, self.barriers, None)
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertFalse(self.output.exists())

    def test_output_requires_explicit_private_root_and_fixed_absent_leaf(self):
        for key in ("FULL_LIFECYCLE_EVIDENCE_OUTPUT", "TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT"):
            with mock.patch.dict(os.environ, {key: ""}):
                with self.assertRaises(runner.MissingDependency):
                    runner.resolve_mrc1_first_byte_output(self.context)
        for path in (str(self.root / "wrong.json"), "first-byte-evidence.json",
                     str(self.root / ".." / "first-byte-evidence.json")):
            with mock.patch.dict(os.environ, {"FULL_LIFECYCLE_EVIDENCE_OUTPUT": path}):
                with self.assertRaises(runner.MissingDependency):
                    runner.resolve_mrc1_first_byte_output(self.context)
        self.root.chmod(0o755)
        with self.assertRaises(runner.MissingDependency):
            runner.resolve_mrc1_first_byte_output(self.context)
        self.root.chmod(0o700)

    def test_reused_or_symlink_leaf_cannot_replace_existing_file(self):
        self.output.write_text("existing")
        self.produce()
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertEqual(self.output.read_text(), "existing")
        self.output.unlink()
        outside = self.root / "outside.json"
        outside.write_text("untouched")
        self.output.symlink_to(outside)
        self.payload["status"] = "PASS"
        self.produce()
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertEqual(outside.read_text(), "untouched")

    def test_symlink_parent_is_rejected(self):
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        with mock.patch.dict(os.environ, {"TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT": str(link),
                "FULL_LIFECYCLE_EVIDENCE_OUTPUT": str(link / self.output.name)}):
            with self.assertRaises(runner.MissingDependency):
                runner.resolve_mrc1_first_byte_output(self.context)

    def test_output_created_after_validation_is_not_overwritten(self):
        self.write_fixture()
        def race(_context):
            self.output.write_text("raced")
            return self.output
        with mock.patch.object(runner, "resolve_mrc1_first_byte_output", side_effect=race):
            runner.write_mrc1_first_byte_evidence(self.context, self.payload, self.barriers, self.output)
        self.assertEqual(self.payload["status"], "FAIL")
        self.assertEqual(self.output.read_text(), "raced")

    def test_noncanonical_or_failed_diagnostics_emit_no_record(self):
        self.assertIsNone(runner.resolve_mrc1_first_byte_output({}))
        runner.write_mrc1_first_byte_evidence({}, self.payload, self.barriers, self.output)
        self.assertFalse(self.output.exists())
        self.payload["status"] = "FAIL"
        self.produce()
        self.assertFalse(self.output.exists())
