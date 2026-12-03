"""Reject corrupted native Envoy H2 lifecycle bundles."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from connector_suite.adapters.envoy.harness import envoy_h2_lifecycle_evidence as evidence
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


class EnvoyH2LifecycleEvidenceTests(unittest.TestCase):
    def fixture(self, root, run_id="run"):
        ids = {role: native.transaction_identifier("phase1", role, run_id)
               for role in ("peer", "target", "followup")}
        access, completion, requests = [], [], []
        for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
            status = 403 if role == "target" else 200
            access.append({"transaction_id": ids[role], "protocol": "HTTP/2",
                           "connection_id": 7, "stream_id": str(stream), "status": status})
            completion.append({"transaction_id": ids[role], "rule_evaluation": "libmodsecurity",
                               "close_reason": "request_immediate_response" if role == "target"
                                               else "response_end_of_stream"})
            requests.append({"transaction_id": ids[role], "stream_id": stream,
                             "path": native.target_path("phase1", run_id) if role == "target"
                                     else f"/phase1/{role}",
                             "method": "GET", "body_bytes": 0})
        decision = {"transaction_id": ids["target"], "event": "engine_decision",
                    "phase": "request_headers", "rule_id": "1100001",
                    "http_status": 403, "requested_action": "deny"}
        wire = {"alpn": "h2", "tls_verified": True, "tls_version": "TLSv1.3",
                "requests": requests, "body_bytes": {"1": 10, "3": 0, "5": 10},
                "body_sha256": {key: hashlib.sha256(b"first\nend\n").hexdigest()
                                for key in ("1", "5")},
                "status": {"1": 200, "3": 403, "5": 200},
                "terminal": {key: {"type": 0, "flags": 1} for key in ("1", "3", "5")},
                "frames": [{"type": "native_completion_observed",
                            "transaction_id": ids["target"], "peer_held": True}]}
        result = native.validate_case("phase1", wire, access, completion, [decision], run_id)
        documents = {
            "access.jsonl": access, "completion.jsonl": completion,
            "common.jsonl": [decision], "upstream.jsonl": [],
        }
        for name, rows in documents.items():
            (root / name).write_text("".join(json.dumps(row) + "\n" for row in rows))
        (root / "wire-phase1.json").write_text(json.dumps(wire))
        for name in ("common.conf", "envoy.yaml"):
            (root / name).write_text("bounded fixture\n")
        report = {"profile": "envoy-ext-proc-h2", "status": "PASS", "cleanup": "PASS",
                  "lifecycle_run_id": run_id, "late_action_policy": "safe",
                  "source_revisions": {"parent": "a" * 40, "framework": "b" * 40},
                  "cleanup_evidence": {"process_returncodes": {"envoy": 0, "service": 0},
                                       "ports": {"12345": "released"}, "private_tls_removed": True,
                                       "active_upstream_handlers": 0},
                  "artifact_hashes": {str(root / name): hashlib.sha256((root / name).read_bytes()).hexdigest()
                                      for name in ("common.conf", "envoy.yaml")},
                  "results": [result]}
        (root / "report.json").write_text(json.dumps(report))
        return report

    def validate(self, root, **kwargs):
        return evidence.validate_bundle(
            root, case="phase1", parent_revision="a" * 40, framework_revision="b" * 40,
            run_id=kwargs.pop("run_id", "run"),
            expected_sha256=kwargs.pop("expected_sha256",
                                      evidence.digest_files(evidence.read_bundle(root, "phase1"))),
            **kwargs,
        )

    def test_scoped_run_reopens_native_join_and_returns_original_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            proof = self.validate(root)
            self.assertEqual(proof["actual_status"], 403)
            self.assertEqual(proof["transaction_id"], "run-envoy-h2-phase1-target")
            self.assertEqual(proof["wire"]["requests"][1]["path"], "/no-crs/deny")
            self.assertEqual(proof["facts"]["transport"], "tls_tcp")
            self.assertEqual(proof["raws"]["common.jsonl"], (root / "common.jsonl").read_bytes())

    def test_seal_rejects_mutation_and_wrong_run_or_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = self.fixture(root)
            seals = evidence.digest_files(evidence.read_bundle(root, "phase1"))
            (root / "common.jsonl").write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "digest"):
                self.validate(root, expected_sha256=seals)
            self.fixture(root)
            with self.assertRaisesRegex(ValueError, "run identity"):
                self.validate(root, run_id="other")
            report["source_revisions"]["parent"] = "c" * 40
            (root / "report.json").write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "source identity"):
                self.validate(root)

    def test_cleanup_and_duplicate_decision_fail_even_with_resealed_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = self.fixture(root)
            report["cleanup_evidence"]["ports"]["12345"] = "in_use"
            (root / "report.json").write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "cleanup"):
                self.validate(root)
            self.fixture(root)
            common = root / "common.jsonl"
            common.write_bytes(common.read_bytes() * 2)
            with self.assertRaisesRegex(ValueError, "decision correlation"):
                self.validate(root)

    def test_symlink_leaf_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.fixture(root)
            file = root / "common.jsonl"
            file.rename(root / "retained.jsonl")
            file.symlink_to(root / "retained.jsonl")
            with self.assertRaises(OSError):
                evidence.read_bundle(root, "phase1")


if __name__ == "__main__":
    unittest.main()
