"""Receipt admission reopens original H1 proof without lifecycle promotion."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework import haproxy_spop_h1_admission as admission
from modsecurity_test_framework.connector_context import test_root
from modsecurity_connector_tests import test_haproxy_spop_h1_observer as fixtures

PROOF = fixtures.PROOF
encoded = fixtures.encoded


class H1ReceiptAdmissionTests(unittest.TestCase):
    def make_originals(self, root):
        ids = {"parent_sha": "a" * 40, "framework_sha": "b" * 40}
        selected = {"producer_identity": "test_only_observer", "source_identities": ids,
                    "build_manifests": {name: {"path": str(root / (name + ".json")), "sha256": "0" * 64}
                                        for name in ("haproxy", "spoa")},
                    "binaries": {"haproxy": "/native/haproxy", "spoa": "/native/spoa"}}
        receipt = {"schema_version": 1, "profile": PROOF.PROFILE, "run_id": "unit-h1-observer",
                   "admission": selected, "source_sha256": PROOF.source_hashes(test_root()), "cases": {}}
        originals = {}
        fixture = fixtures.H1ObserverProofTests()
        for case in PROOF.CASES:
            case_root = root / case
            case_root.mkdir(mode=0o700)
            _, raw = fixture.fixture(case, case_root)
            originals[case] = raw
        self.seal(root, receipt, originals)
        return ids, selected, receipt, originals

    def seal(self, root, receipt, originals):
        for case, raw in originals.items():
            for name, value in raw.items():
                path = root / case / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(value)
            receipt["cases"][case] = {name: PROOF.digest(value) for name, value in raw.items()}
        (root / "h1-observer.json").write_bytes(encoded(receipt))
        return PROOF.PREPARED.digest(root / "h1-observer.json")

    def admit(self, root, ids, selected, sha, **overrides):
        kwargs = dict(parent=root, framework=test_root(), run_id="unit-h1-observer",
                      receipt_sha256=sha, selection_profile=admission.SELECTION_PROFILE)
        kwargs.update(overrides)
        with mock.patch.object(admission, "load_source", return_value=PROOF), \
                mock.patch.object(PROOF.PREPARED, "validate_observer_pair", return_value=selected), \
                mock.patch.object(PROOF.evidence, "source_identities", return_value=ids):
            return admission.admit_original_receipt(root, **kwargs)

    def test_valid_originals_preserve_measured_and_missing_obligations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, _, _ = self.make_originals(root)
            result = self.admit(root, ids, selected, PROOF.PREPARED.digest(root / "h1-observer.json"))
            self.assertEqual(result["status"], "NOT_EXECUTED")
            self.assertEqual(result["canonical_import"], "NOT_EXECUTED")
            self.assertEqual(result["producer_identity"], "test_only_observer")
            self.assertEqual(result["source_identities"], ids)
            self.assertEqual(set(result["measured_obligations"]), {
                "phase1_deny_with_legitimate_control", "phase2_deny_with_legitimate_control",
                "phase3_same_transaction_companion_join", "phase4_safe_same_transaction_companion_join",
                "phase4_off_same_transaction_companion_join"})
            self.assertEqual(set(result["pending_obligations"]), set(admission.PENDING_OBLIGATIONS))
            self.assertTrue(all(value == "NOT_EXECUTED" for value in result["pending_obligations"].values()))
            self.assertIs(result["measured_obligations"]["phase4_safe_same_transaction_companion_join"]
                          ["first_byte_before_eos"], True)
            self.assertNotIn("first_byte_before_eos", result["pending_obligations"])

    def test_resealed_off_terminal_host_action_cannot_be_admitted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            original = originals["phase4_off"]["native.log"]
            originals["phase4_off"]["native.log"] = original + b"response-companion phase-4 intervention; transaction_id=haproxy-htx-1 host_action=abort_connection\n"
            sha = self.seal(root, receipt, originals)
            with self.assertRaisesRegex(ValueError, "terminal host action"):
                self.admit(root, ids, selected, sha)

    def test_resealed_off_mode_cannot_borrow_safe_outcome_or_another_followup_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            raw = originals["phase4_off"]
            fixture = fixtures.H1ObserverProofTests()
            _, safe = fixture.fixture("phase4_safe", root / "phase4_safe")
            decisions = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
            decisions.append(next(json.loads(row) for row in safe["decision.jsonl"].splitlines()
                                  if json.loads(row).get("rule_id") == "1100301"))
            client = json.loads(raw["client.json"])
            access = [json.loads(row) for row in raw["access.log"].splitlines()]
            client["requests"][1]["client_port"] = 31002
            access[2]["client_port"] = 31002
            controls = [
                {"decision.jsonl": b"".join(encoded(row) for row in decisions)},
                {"client.json": encoded(client), "access.log": fixtures.jsonl(access)},
                {"agent.log": raw["agent.log"].replace(b"rule_id=1100301", b"rule_id=0")},
            ]
            for index, changes in enumerate(controls):
                sha = self.seal(root, receipt, {**originals, "phase4_off": {**raw, **changes}})
                with self.subTest(control=index), self.assertRaises(ValueError):
                    self.admit(root, ids, selected, sha)

    def test_resealed_request_denial_without_matching_engine_or_upstream_absence_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            for case in PROOF.REQUEST_CASES:
                raw = originals[case]
                decisions = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
                decisions[0]["rule_id"] = 1100999
                upstream = json.loads(raw["upstream.json"])
                path = f"/h1-observer/unit-h1-observer-{case}/target"
                upstream["requests"][path] = {"count": 1, "method": "POST", "status": 200,
                                               "body_sha256": PROOF.digest(PROOF.request_body(case, "target"))}
                for name, value in (("decision.jsonl", b"".join(encoded(row) for row in decisions)),
                                    ("upstream.json", encoded(upstream))):
                    changed = {**originals, case: {**raw, name: value}}
                    sha = self.seal(root, receipt, changed)
                    with self.subTest(case=case, changed=name), self.assertRaises(ValueError):
                        self.admit(root, ids, selected, sha)

    def test_resealed_first_byte_projection_cannot_replace_the_original_barrier(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            raw = originals["phase4_safe"]
            upstream = json.loads(raw["upstream.json"])
            upstream["first_byte"]["release_ns"] = 200
            upstream["first_byte"]["first_byte_before_eos"] = True
            changed = {**originals, "phase4_safe": {**raw, "upstream.json": encoded(upstream)}}
            sha = self.seal(root, receipt, changed)
            with self.assertRaises(ValueError):
                self.admit(root, ids, selected, sha)

    def test_explicit_profile_hash_and_framework_are_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, _, _ = self.make_originals(root)
            sha = PROOF.PREPARED.digest(root / "h1-observer.json")
            for kwargs in ({"selection_profile": "native-htx-filter"}, {"receipt_sha256": ""},
                           {"receipt_sha256": "A" * 64}, {"framework": root}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    self.admit(root, ids, selected, sha, **kwargs)

    def test_resealed_foreign_transaction_handle_lease_rule_and_cleanup_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            raw = originals["phase4_safe"]
            decisions = [json.loads(row) for row in raw["decision.jsonl"].splitlines()]
            decisions[1]["rule_id"] = "1100999"
            cleanup = json.loads(raw["cleanup.json"])
            cleanup["listeners_closed"] = False
            controls = [
                {"agent.log": raw["agent.log"].replace(b"00000001-0000", b"00000009-0000", 1)},
                {"agent.log": raw["agent.log"].replace(b"handle_sha256=" + b"1" * 64, b"handle_sha256=" + b"3" * 64, 1)},
                {"agent.log": raw["agent.log"].replace(b"lease=11", b"lease=12", 1)},
                {"decision.jsonl": b"".join(encoded(row) for row in decisions)},
                {"cleanup.json": encoded(cleanup)},
                {"response-0.bin": raw["response-0.bin"][:-1]},
            ]
            for index, changes in enumerate(controls):
                changed = {**originals, "phase4_safe": {**raw, **changes}}
                sha = self.seal(root, receipt, changed)
                with self.subTest(control=index), self.assertRaises(ValueError):
                    self.admit(root, ids, selected, sha)

    def test_resealed_source_mismatch_and_changed_original_hash_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ids, selected, receipt, originals = self.make_originals(root)
            source = copy.deepcopy(receipt)
            source["admission"]["source_identities"]["parent_sha"] = "c" * 40
            sha = self.seal(root, source, originals)
            with self.assertRaises(ValueError):
                self.admit(root, ids, selected, sha)
            sha = self.seal(root, receipt, originals)
            path = root / "phase3/native.log"
            path.write_bytes(path.read_bytes() + b"foreign\n")
            with self.assertRaises(ValueError):
                self.admit(root, ids, selected, sha)


if __name__ == "__main__":
    unittest.main()
