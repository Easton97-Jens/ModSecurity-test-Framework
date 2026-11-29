"""Regression checks for Apache pre-release artifact binding."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "adapters/apache/harness/apache_sync_proof.py"
spec = importlib.util.spec_from_file_location("apache_sync_proof", HELPER)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ApacheSyncProofTest(unittest.TestCase):
    def test_sync_cli_selects_the_canonical_sentinel_payload(self):
        from tests.runners import synchronized_upstream as upstream
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parser = upstream._build_parser()
            for marker in ("no-crs-response-body-marker", "no-crs-phase4-exec-sentinel"):
                args = parser.parse_args(["--serve", "--control-root", str(root),
                                          "--ready-file", str(root / "ready"),
                                          "--release-file", str(root / "release"),
                                          "--body-marker", marker])
                with patch.object(upstream, "serve_with_control_files") as serve:
                    self.assertEqual(upstream._run_serve_mode(parser, args, root), 0)
                    self.assertEqual(serve.call_args.kwargs["body_marker"], marker)

    def fixture(self, root):
        paused = root / "paused.json"
        paused.write_text(json.dumps({"schema_version": 1, "evidence_type": "synchronized_upstream_paused", "upstream_paused": True, "upstream_eos_sent": False}))
        (root / "body").write_bytes(b"prefix")
        return argparse.Namespace(authority_root=str(root), log_dir=str(root), case_id="apache_phase4_off_deny", run_id="run", uri="/target", mode="off", paused=str(paused), body=str(root / "body"), release=str(root / "release"), expected_prefix="prefix", audit=str(root / "audit"), phase4=str(root / "phase4"), expected_followup=str(root / "expected-followup"))

    def complete(self, root, args):
        (root / "release").touch()
        (root / "body").write_bytes(b"prefix")
        for name, content in {"first-byte-status.txt": "200", "first-byte-client-exit.txt": "18", "off-followup-body.txt": "ready", "off-followup-status.txt": "200", "off-followup-headers.txt": "HTTP/1.1 200 OK", "audit": "audit", "phase4": "event", "expected-followup": "expected-entity"}.items():
            (root / name).write_text(content)

    def test_receipt_precedes_release_and_final_proof_hashes_originals(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            args = self.fixture(root)
            proof.capture(args)
            self.assertFalse((root / "release").exists())
            receipt = json.loads((root / "apache-off-paused.json").read_text())
            self.assertEqual(receipt["prefix_sha256"], hashlib.sha256(b"prefix").hexdigest())
            self.complete(root, args)
            proof.finalize(args)
            final = json.loads((root / "apache-off-proof.json").read_text())
            self.assertEqual(final["expected_followup_sha256"], hashlib.sha256(b"expected-entity").hexdigest())
            self.assertNotEqual(final["expected_followup_sha256"], final["hashes"]["followup_body"])
            for key, path in final["files"].items():
                self.assertEqual(final["hashes"][key], hashlib.sha256(Path(path).read_bytes()).hexdigest())

    def test_capture_rejects_release_eos_and_wrong_prefix(self):
        for mutation in ("release", "eos", "prefix"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                args = self.fixture(root)
                if mutation == "release":
                    (root / "release").touch()
                elif mutation == "eos":
                    value = json.loads((root / "paused.json").read_text())
                    value["upstream_eos_sent"] = True
                    (root / "paused.json").write_text(json.dumps(value))
                else:
                    (root / "body").write_bytes(b"wrong")
                with self.assertRaises(ValueError):
                    proof.capture(args)

    def test_finalize_rejects_changed_paused_receipt_identity_and_external_file(self):
        for mutation in ("paused", "identity", "external"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                args = self.fixture(root)
                proof.capture(args)
                self.complete(root, args)
                if mutation == "paused":
                    (root / "paused.json").write_text("{}")
                elif mutation == "identity":
                    args.run_id = "different-run"
                else:
                    args.audit = "/etc/hostname"
                with self.assertRaises(ValueError):
                    proof.finalize(args)
