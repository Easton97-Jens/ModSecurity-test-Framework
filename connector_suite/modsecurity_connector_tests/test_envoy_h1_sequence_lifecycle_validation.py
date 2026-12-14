"""Contract tests for the untested Envoy H1 sequence lifecycle validator.

The harness module binds an offline HTTP/1.1 allow/deny sequence and its
shutdown receipt to native processor and upstream logs.  These tests pin the
pure validation semantics offline: per-request metadata, monotonic observation
times, allow versus deny completion witnesses and the sealed bundle checks.
"""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from connector_suite.adapters.envoy.harness import envoy_h1_sequence_lifecycle as sequence


PARENT_REVISION = "a" * 40
FRAMEWORK_REVISION = "b" * 40
RUN_ID = "sequence-run"
TRANSACTIONS = tuple(f"{RUN_ID}-{index}" for index in range(3))
BODY_BYTES = 10
EXPECTED_DIGEST = sequence.EXPECTED_BODY_SHA256
STARTED = (1000, 3000, 5000)
ENDED = (2000, 4000, 6000)
SHUTDOWN_TIME = 7000
CLIENT_PORT = 40000
H1_ALPN = "http/1.1"
SINGLE = "single"
SEQUENCE = "sequence"
DENIED_INDEX = 1
UNIT_ERROR = "sequence transaction has no unique completion"
INVENTORY_ERROR = "sequence evidence file inventory changed"
DIGEST_ERROR = "retained sequence bundle changed"
ARTIFACT_ERROR = "unsafe or oversized sequence artifact"
LIVE_RESOURCES_ERROR = "sequence cleanup has live or unobserved resources"
WIRE_FILE = "wire.json"
COMMON_FILE = "common.jsonl"
REPORT_FILE = "report.json"
RELEASED = "released"
HELD = "held"
LOOPBACK_HOST = "127.0.0.1"


def artifacts_root() -> Path:
    """Return the run-scoped offline artifact parent for this test module."""

    root = Path("/var/tmp/codex/ModSecurity-conector/runs/"
                "claude-fw-lightenv-20261214-a1/sequence-lifecycle")
    root.mkdir(parents=True, exist_ok=True)
    return root


def jsonl_bytes(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def wire_request(index, status, **overrides):
    request = {
        "transaction_id": TRANSACTIONS[index],
        "path": sequence.ALLOW_PATH,
        "status": status,
        "terminal": "end_of_message",
        "alpn": H1_ALPN,
        "started_monotonic_ns": STARTED[index],
        "ended_monotonic_ns": ENDED[index],
        "connection": [LOOPBACK_HOST, CLIENT_PORT],
        "body_bytes": BODY_BYTES,
        "sha256": EXPECTED_DIGEST,
    }
    request.update(overrides)
    return request


def completion_row(index, status, **overrides):
    row = {
        "transaction_id": TRANSACTIONS[index],
        "event": "ext_proc_stream_complete",
        "integration_mode": "ext_proc",
        "rule_evaluation": "libmodsecurity",
        "late_action": "none",
        "close_reason": ("response_end_of_stream" if status == 200
                         else "request_immediate_response"),
    }
    row.update(overrides)
    return row


def upstream_request(index):
    return {
        "transaction_id": TRANSACTIONS[index],
        "event": "upstream_request",
        "request_body_bytes": 0,
    }


def upstream_eos(index):
    return {
        "transaction_id": TRANSACTIONS[index],
        "event": "upstream_eos",
        "eos_sent": True,
    }


def intervention_row(**overrides):
    row = {
        "transaction_id": TRANSACTIONS[DENIED_INDEX],
        "event": "phase1_intervention",
        "rule_id": "1100001",
        "requested_action": "deny",
        "actual_action": "deny",
        "visible_http_status": 403,
        "response_committed": False,
    }
    row.update(overrides)
    return row


def cleanup_evidence(evidence_overrides=None):
    evidence = {
        "process_returncodes": {"service": 0, "envoy": 0},
        "ports": {"listen": RELEASED, "service": RELEASED,
                  "admin": RELEASED, "fixture": RELEASED},
        "active_upstream_handlers": 0,
        "private_tls_removed": True,
    }
    if evidence_overrides:
        evidence.update(evidence_overrides)
    return evidence


def report_document(scenario, *, common_log_present, evidence_digests=None,
                    **overrides):
    report = {
        "profile": "envoy-ext-proc-h1-sequence",
        "status": "PASS",
        "cleanup": "PASS",
        "run_id": RUN_ID,
        "scenario": scenario,
        "common_event_log_present": common_log_present,
        "source_revisions": {"parent": PARENT_REVISION, "framework": FRAMEWORK_REVISION},
        "cleanup_evidence": cleanup_evidence(),
        "evidence_sha256": dict(evidence_digests or {}),
    }
    report.update(overrides)
    return report


def shutdown_receipt_document(scenario, evidence, **overrides):
    receipt = {
        "run_id": RUN_ID,
        "scenario": scenario,
        "operation_exit_code": 0,
        "finished_monotonic_ns": SHUTDOWN_TIME,
        "cleanup_evidence": evidence,
    }
    receipt.update(overrides)
    return receipt


def bundle_bytes(scenario, *, statuses=None, with_common_log=True):
    """Build every encoded document required by one scenario's sealed bundle."""

    statuses = statuses if statuses is not None else sequence.SCENARIOS[scenario]
    documents = {
        WIRE_FILE: {
            "run_id": RUN_ID, "scenario": scenario,
            "requests": [wire_request(index, status)
                         for index, status in enumerate(statuses)],
        },
        "completion.jsonl": [completion_row(index, status)
                             for index, status in enumerate(statuses)],
        "upstream.jsonl": [upstream_request(index)
                           for index, status in enumerate(statuses)
                           if status == 200]
        + [upstream_eos(index) for index, status in enumerate(statuses)
           if status == 200],
        "host.yaml": {},
        "common.conf": {},
        "service.json": {},
    }
    if with_common_log:
        documents[COMMON_FILE] = [intervention_row()]
    encoded = {}
    for leaf, value in documents.items():
        if isinstance(value, list):
            encoded[leaf] = jsonl_bytes(value)
        else:
            encoded[leaf] = json.dumps(value).encode()
    files = (*sequence.BASE_FILES, *(("common.jsonl",) if with_common_log else ()))
    digests = {leaf: hashlib.sha256(encoded[leaf]).hexdigest() for leaf in files}
    report = report_document(scenario, common_log_present=with_common_log,
                             evidence_digests=digests)
    encoded[REPORT_FILE] = json.dumps(report).encode()
    encoded["shutdown.json"] = json.dumps(shutdown_receipt_document(
        scenario, cleanup_evidence())).encode()
    return encoded


def write_bundle(root, scenario, *, with_common_log=True, statuses=None):
    """Write one complete valid bundle; return its encoded documents."""

    encoded = bundle_bytes(scenario, statuses=statuses,
                           with_common_log=with_common_log)
    for leaf, value in encoded.items():
        (root / leaf).write_bytes(value)
    return encoded


class EnvoyH1SequenceRequestTests(unittest.TestCase):
    def test_scenarios_and_expected_body_digest_are_pinned(self):
        self.assertEqual(sequence.SCENARIOS, {SINGLE: (200,), SEQUENCE: (200, 403, 200)})
        self.assertEqual(sequence.EXPECTED_BODY_SHA256,
                         hashlib.sha256(b"first\nend\n").hexdigest())

    def test_validate_client_request_accepts_complete_metadata(self):
        request = wire_request(0, 200)
        ended = sequence.validate_client_request(
            request, TRANSACTIONS[0], 200, previous_end=0)
        self.assertEqual(ended, ENDED[0])

    def test_validate_client_request_rejects_metadata_drift(self):
        mutations = (
            {"transaction_id": "other"},
            {"path": "/elsewhere"},
            {"status": 204},
            {"terminal": "incomplete_message"},
            {"alpn": "h2"},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                request = dict(wire_request(0, 200), **overrides)
                with self.assertRaisesRegex(ValueError, "sequence client"):
                    sequence.validate_client_request(
                        request, TRANSACTIONS[0], 200, previous_end=0)

    def test_validate_client_request_rejects_time_drift(self):
        mutations = (
            {"started_monotonic_ns": 0},
            {"ended_monotonic_ns": "later"},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                request = dict(wire_request(0, 200), **overrides)
                with self.assertRaisesRegex(
                        ValueError, "overlap or have invalid observation"):
                    sequence.validate_client_request(
                        request, TRANSACTIONS[0], 200, previous_end=0)

    def test_validate_client_request_rejects_connection_drift(self):
        mutations = (
            {"connection": [LOOPBACK_HOST, 0]},
            {"connection": [LOOPBACK_HOST, 65536]},
            {"connection": f"{LOOPBACK_HOST}:40000"},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                request = dict(wire_request(0, 200), **overrides)
                with self.assertRaisesRegex(
                        ValueError, "connection identity absent"):
                    sequence.validate_client_request(
                        request, TRANSACTIONS[0], 200, previous_end=0)

    def test_validate_client_request_rejects_overlapping_times(self):
        earlier = wire_request(0, 200)
        later = wire_request(1, 403)
        later["started_monotonic_ns"] = earlier["ended_monotonic_ns"]
        with self.assertRaisesRegex(
                ValueError, "overlap or have invalid observation"):
            sequence.validate_client_request(
                later, TRANSACTIONS[1], 403, previous_end=earlier["ended_monotonic_ns"])


class EnvoyH1SequenceCompletionTests(unittest.TestCase):
    def test_requires_a_unique_normal_completion(self):
        completion = completion_row(0, 200)
        found = sequence.validate_sequence_completion([completion], TRANSACTIONS[0])
        self.assertEqual(found["close_reason"], "response_end_of_stream")
        mutations = ([], [completion, completion])
        for rows in mutations:
            with self.subTest(rows=len(rows)):
                with self.assertRaisesRegex(ValueError, UNIT_ERROR):
                    sequence.validate_sequence_completion(rows, TRANSACTIONS[0])
        for overrides in ({"rule_evaluation": "builtin"}, {"late_action": "safe"}):
            with self.subTest(overrides=sorted(overrides)):
                drifted = [completion_row(0, 200, **overrides)]
                with self.assertRaisesRegex(
                        ValueError, "another runtime or late action"):
                    sequence.validate_sequence_completion(drifted, TRANSACTIONS[0])

    def test_allow_completion_binds_forwarding_and_upstream_eos(self):
        completion = completion_row(0, 200)
        received = [upstream_request(0)]
        upstream = [upstream_request(0), upstream_eos(0)]
        sequence.validate_allow_completion(
            wire_request(0, 200), completion, received, upstream, TRANSACTIONS[0])
        mutations = (
            {"body_bytes": 9},
            {"sha256": "0" * 64},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                request = dict(wire_request(0, 200), **overrides)
                with self.assertRaisesRegex(ValueError, "completely forwarded"):
                    sequence.validate_allow_completion(
                        request, completion, received, upstream, TRANSACTIONS[0])
        request = wire_request(0, 200)
        immediate = completion_row(0, 200,
                                   close_reason="request_immediate_response")
        without_eos = [upstream_request(0)]
        with self.assertRaisesRegex(ValueError, "completely forwarded"):
            sequence.validate_allow_completion(
                request, immediate, received, upstream, TRANSACTIONS[0])
        with self.assertRaisesRegex(ValueError, "did not reach EOS"):
            sequence.validate_allow_completion(
                request, completion, received, without_eos, TRANSACTIONS[0])

    def test_deny_completion_binds_local_response(self):
        completion = completion_row(DENIED_INDEX, 403)
        decision = sequence.validate_deny_completion(
            completion, [], [intervention_row()], TRANSACTIONS[DENIED_INDEX])
        self.assertEqual(decision["visible_http_status"], 403)
        forwarded = [upstream_request(DENIED_INDEX)]
        common = [intervention_row()]
        with self.assertRaisesRegex(ValueError, "denied request was forwarded"):
            sequence.validate_deny_completion(
                completion, forwarded, common, TRANSACTIONS[DENIED_INDEX])

    def test_deny_completion_requires_a_unique_witness(self):
        completion = completion_row(DENIED_INDEX, 403)
        with self.assertRaisesRegex(ValueError, "no unique native P1 intervention"):
            sequence.validate_deny_completion(
                completion, [], [], TRANSACTIONS[DENIED_INDEX])

    def test_deny_completion_requires_the_observed_local_response(self):
        completion = completion_row(DENIED_INDEX, 403)
        mutations = (
            {"requested_action": "log"},
            {"visible_http_status": 200},
            {"response_committed": True},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                common = [intervention_row(**overrides)]
                with self.assertRaisesRegex(
                        ValueError, "P1 denial did not produce the observed"):
                    sequence.validate_deny_completion(
                        completion, [], common, TRANSACTIONS[DENIED_INDEX])


class EnvoyH1SequenceObservationsTests(unittest.TestCase):
    def test_validate_observations_binds_the_single_sequence(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SINGLE, with_common_log=False)
            observations = sequence.validate_observations(root, RUN_ID, SINGLE)
            self.assertEqual(observations["transaction_id"], TRANSACTIONS[0])
            self.assertEqual(observations["actual_status"], 200)
            self.assertEqual(observations["requests"][0]["status"], 200)

    def test_validate_observations_binds_allow_deny_allow(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SEQUENCE)
            observations = sequence.validate_observations(root, RUN_ID, SEQUENCE)
            self.assertEqual(observations["transaction_id"], TRANSACTIONS[DENIED_INDEX])
            self.assertEqual(observations["event"]["event"], "phase1_intervention")

    def test_validate_observations_rejects_extra_client_requests(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SINGLE, with_common_log=False)
            wire = json.loads((root / WIRE_FILE).read_text(encoding="utf-8"))
            wire["requests"].append(wire_request(1, 200))
            (root / WIRE_FILE).write_text(json.dumps(wire), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing or extra client requests"):
                sequence.validate_observations(root, RUN_ID, SINGLE)

    def test_validate_observations_rejects_missing_completions(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SINGLE, with_common_log=False)
            (root / "completion.jsonl").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "missing or extra native completions"):
                sequence.validate_observations(root, RUN_ID, SINGLE)

    def test_validate_observations_rejects_a_missing_denial_witness(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SEQUENCE)
            (root / COMMON_FILE).write_bytes(b"")
            with self.assertRaisesRegex(
                    ValueError, "no unique native P1 intervention"):
                sequence.validate_observations(root, RUN_ID, SEQUENCE)


class EnvoyH1SequenceShutdownTests(unittest.TestCase):
    def assert_shutdown_rejected(self, report, receipt, message):
        with self.assertRaisesRegex(ValueError, message):
            sequence.validate_shutdown(report, receipt, RUN_ID, SINGLE)

    def test_validate_shutdown_accepts_the_resource_receipt(self):
        report = report_document(SINGLE, common_log_present=False)
        receipt = shutdown_receipt_document(SINGLE, report["cleanup_evidence"])
        cleanup = sequence.validate_shutdown(report, receipt, RUN_ID, SINGLE)
        self.assertEqual(cleanup["active_upstream_handlers"], 0)
        self.assertTrue(cleanup["private_tls_removed"])

    def test_validate_shutdown_rejects_drift(self):
        report = report_document(SINGLE, common_log_present=False)
        receipt = shutdown_receipt_document(SINGLE, report["cleanup_evidence"])
        self.assert_shutdown_rejected(
            dict(report, status="FAIL"), receipt, "sequence report did not complete")
        self.assert_shutdown_rejected(
            dict(report, cleanup="NOT_RUN"), receipt, "sequence report did not complete")
        self.assert_shutdown_rejected(
            dict(report, run_id="other"), receipt, "sequence report did not complete")

    def test_validate_shutdown_rejects_receipt_drift(self):
        report = report_document(SINGLE, common_log_present=False)
        mutations = (
            {"operation_exit_code": 3},
            {"cleanup_evidence": {}},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                self.assert_shutdown_rejected(
                    report, shutdown_receipt_document(
                        SINGLE, report["cleanup_evidence"], **overrides),
                    "no matching resource receipt")
        self.assert_shutdown_rejected(
            report, shutdown_receipt_document(
                SINGLE, report["cleanup_evidence"], finished_monotonic_ns="later"),
            "shutdown completion time absent")

    def test_validate_shutdown_rejects_live_resources(self):
        mutations = (
            {"process_returncodes": {"service": 0}},
            {"process_returncodes": {"service": "0", "envoy": 0}},
            {"ports": {"listen": HELD, "service": RELEASED,
                       "admin": RELEASED, "fixture": RELEASED}},
            {"ports": {"listen": RELEASED, "service": RELEASED,
                       "admin": RELEASED}},
            {"active_upstream_handlers": 1},
            {"private_tls_removed": False},
        )
        for overrides in mutations:
            with self.subTest(overrides=sorted(overrides)):
                mutated = report_document(
                    SINGLE, common_log_present=False,
                    cleanup_evidence=cleanup_evidence(overrides))
                receipt = shutdown_receipt_document(
                    SINGLE, mutated["cleanup_evidence"])
                self.assert_shutdown_rejected(mutated, receipt, LIVE_RESOURCES_ERROR)


class EnvoyH1SequenceBundleTests(unittest.TestCase):
    def validate(self, root, **overrides):
        arguments = {
            "run_id": RUN_ID,
            "parent_revision": PARENT_REVISION,
            "framework_revision": FRAMEWORK_REVISION,
        }
        arguments.update(overrides)
        return sequence.validate_bundle(root, **arguments)

    def test_accepts_the_sealed_single_bundle(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            encoded = write_bundle(root, SINGLE, with_common_log=False)
            proof = self.validate(root, expected_sha256={
                leaf: hashlib.sha256(value).hexdigest()
                for leaf, value in encoded.items()})
            self.assertEqual(proof["transaction_id"], TRANSACTIONS[0])
            self.assertEqual(proof["actual_status"], 200)
            self.assertEqual(proof["operation_exit_code"], 0)
            self.assertEqual(proof["facts"]["sequence_statuses"], [200])
            self.assertTrue(proof["facts"]["sequence_complete"])
            self.assertTrue(proof["facts"]["processes_stopped"])
            self.assertEqual(proof["raws"][WIRE_FILE], encoded[WIRE_FILE])

    def test_accepts_the_sealed_allow_deny_allow_bundle(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SEQUENCE)
            proof = self.validate(root, scenario=SEQUENCE)
            self.assertEqual(proof["transaction_id"], TRANSACTIONS[DENIED_INDEX])
            self.assertEqual(proof["facts"]["sequence_statuses"], [200, 403, 200])

    def test_rejects_an_unknown_scenario(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            with self.assertRaisesRegex(ValueError, "unknown sequence scenario"):
                self.validate(Path(work), scenario="pair")

    def test_rejects_inventory_or_digest_changes(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            encoded = write_bundle(root, SINGLE, with_common_log=False)
            report = json.loads(encoded[REPORT_FILE].decode())
            dropped = dict(report["evidence_sha256"])
            dropped.pop("host.yaml")
            (root / REPORT_FILE).write_bytes(
                json.dumps(dict(report, evidence_sha256=dropped)).encode())
            with self.assertRaisesRegex(ValueError, INVENTORY_ERROR):
                self.validate(root)
            wrong_digests = {leaf: "0" * 64 for leaf in sequence.BASE_FILES}
            (root / REPORT_FILE).write_bytes(
                json.dumps(dict(report, evidence_sha256=wrong_digests)).encode())
            with self.assertRaisesRegex(ValueError, "sequence artifact digest changed"):
                self.validate(root)
            (root / REPORT_FILE).write_bytes(encoded[REPORT_FILE])
            retained = {leaf: hashlib.sha256(value).hexdigest()
                        for leaf, value in encoded.items()}
            retained[WIRE_FILE] = "0" * 64
            with self.assertRaisesRegex(ValueError, DIGEST_ERROR):
                self.validate(root, expected_sha256=retained)

    def test_rejects_oversized_or_linked_artifacts(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SINGLE, with_common_log=False)
            (root / "host.yaml").write_bytes(b"x" * (sequence.BUNDLE_LIMIT + 1))
            with self.assertRaisesRegex(ValueError, ARTIFACT_ERROR):
                self.validate(root)
            (root / "host.yaml").unlink()
            (root / "host.yaml").symlink_to(root / WIRE_FILE)
            with self.assertRaisesRegex(ValueError, ARTIFACT_ERROR):
                self.validate(root)

    def test_rejects_a_shutdown_before_the_final_response(self):
        with tempfile.TemporaryDirectory(dir=artifacts_root()) as work:
            root = Path(work)
            write_bundle(root, SINGLE, with_common_log=False)
            receipt = shutdown_receipt_document(
                SINGLE, cleanup_evidence(), finished_monotonic_ns=ENDED[0])
            (root / "shutdown.json").write_bytes(json.dumps(receipt).encode())
            with self.assertRaisesRegex(
                    ValueError, "shutdown predates the final client response"):
                self.validate(root)


if __name__ == "__main__":
    unittest.main()
