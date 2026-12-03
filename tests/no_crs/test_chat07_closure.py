from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "chat07_closure", ROOT / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/chat07_closure.py",
)
assert SPEC is not None
assert SPEC.loader is not None
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)


class Chat07ClosureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="chat07-closure-", dir=os.environ.get("RUNNER_TEMP"),
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        authority = mock.patch.dict(os.environ, {
            "BUILD_ROOT": str(self.root), "RUNNER_TEMP": str(self.root.parent),
        })
        authority.start()
        self.addCleanup(authority.stop)
        self.identity = dict(zip(closure.IDENTITY_FIELDS, (
            "pc_traefik_native_uds_p1_allow", "traefik-native-uds", "native-uds",
            "host", "off", "http1", "no-crs",
        )))
        self.pins = {name: digit * 40 for name, digit in zip(closure.PIN_FIELDS, "abc")}
        self.obligation = {**self.identity, "mapping_state": "reviewed",
                           "producer_case_id": "allow_without_marker",
                           "required_proofs": ["host", "client", "upstream", "collector", "cleanup"],
                           "structural_condition": "complete_match_before_original_commit_unavailable"}
        self.registry = {"schema_version": 1, "scope": "chat07-full-closure",
                         "identity_fields": list(closure.IDENTITY_FIELDS),
                         "obligations": [self.obligation]}
        self.row = {"identity": self.identity, "pins": self.pins, "run_id": "closure-run",
                    "ruleset_sha256": "d" * 64, "status": "PASS", "proofs": {}, "disposition": None}
        self.write_proofs(self.obligation["required_proofs"])
        self.bundle = {"schema_version": 1, "scope": "chat07-full-closure", "pins": self.pins,
                       "registry_sha256": self.registry_digest(), "rows": [self.row]}

    def registry_digest(self) -> str:
        return hashlib.sha256(json.dumps(self.registry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def write_proofs(self, kinds: list[str], **changes: object) -> None:
        self.row["proofs"] = {}
        for kind in kinds:
            receipt = {"schema_version": 1, "identity": self.identity, "pins": self.pins,
                       "run_id": self.row["run_id"], "ruleset_sha256": self.row["ruleset_sha256"],
                       "producer_case_id": self.obligation["producer_case_id"], "kind": kind,
                       "status": "PASS", "observed": True, "validated": True,
                       "condition": self.row["disposition"]["condition"] if self.row["disposition"] else None,
                       **changes}
            data = json.dumps(receipt).encode()
            (self.root / (kind + ".json")).write_bytes(data)
            self.row["proofs"][kind] = {"path": kind + ".json", "sha256": hashlib.sha256(data).hexdigest()}

    def result(self) -> dict:
        return closure.validate_bundle(self.bundle, self.root, self.registry, self.pins)

    def test_complete_reviewed_self_certified_fixture_cannot_promote(self) -> None:
        result = self.result()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertTrue(any("independent artifact validation is unavailable" in error for error in result["errors"]))
        self.assertFalse(result["artifact_adapters_ready"])
        self.assertEqual(result["not_executed"], 0)
        self.assertFalse(result["production_ready"])
        self.assertFalse(result["full_matrix_ready"])

    def test_missing_duplicate_unexpected_and_stale_rows_block(self) -> None:
        for variant in ("missing", "duplicate", "unexpected", "stale"):
            with self.subTest(variant=variant):
                bundle = copy.deepcopy(self.bundle)
                if variant == "missing":
                    bundle["rows"] = []
                elif variant == "duplicate":
                    bundle["rows"].append(copy.deepcopy(bundle["rows"][0]))
                elif variant == "unexpected":
                    bundle["rows"][0]["identity"]["implementation_variant"] = "msc2-composite"
                else:
                    bundle["rows"][0]["pins"]["parent_sha"] = "e" * 40
                if variant == "stale":
                    with self.assertRaises(closure.ClosureError):
                        closure.validate_bundle(bundle, self.root, self.registry, self.pins)
                else:
                    self.assertEqual(closure.validate_bundle(bundle, self.root, self.registry, self.pins)["status"], "BLOCKED")

    def test_required_failure_statuses_never_promote(self) -> None:
        for status in ("NOT_EXECUTED", "FAIL", "BLOCKED", "UNATTESTED", "UNSUPPORTED"):
            with self.subTest(status=status):
                self.row["status"] = status
                self.assertEqual(self.result()["status"], "BLOCKED")
        self.assertEqual(self.result()["not_executed"], 0)

    def test_unresolved_mapping_blocks_even_with_pass_receipts(self) -> None:
        self.obligation["mapping_state"] = "unresolved"
        self.obligation["producer_case_id"] = None
        self.bundle["registry_sha256"] = self.registry_digest()
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_missing_client_and_false_cleanup_proof_block(self) -> None:
        del self.row["proofs"]["client"]
        self.assertEqual(self.result()["status"], "BLOCKED")
        self.write_proofs(self.obligation["required_proofs"], observed=False)
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_artifact_tampering_and_cross_run_receipts_block(self) -> None:
        (self.root / "host.json").write_text("{}")
        self.assertTrue(any("SHA-256" in error for error in self.result()["errors"]))
        self.write_proofs(self.obligation["required_proofs"], run_id="another-run")
        self.assertTrue(any("receipt run_id differs" in error for error in self.result()["errors"]))

    def test_artifact_traversal_and_symlinks_are_rejected(self) -> None:
        reference = self.row["proofs"]["host"]
        reference["path"] = "../host.json"
        self.assertTrue(any("path is unsafe" in error for error in self.result()["errors"]))
        reference["path"] = "host-link.json"
        (self.root / "host-link.json").symlink_to(self.root / "host.json")
        self.assertTrue(any("bounded root" in error for error in self.result()["errors"]))

    def test_artifact_root_preserves_valid_posix_component_names(self) -> None:
        root = self.root / r"artifact roots Prüfung \ literal"
        root.mkdir()
        raw = b'{"proof":"retained"}'
        (root / "proof.json").write_bytes(raw)
        self.assertEqual(
            closure.read_artifact(root, "proof.json", hashlib.sha256(raw).hexdigest()),
            {"proof": "retained"},
        )

    def test_artifact_root_rejects_traversal_and_symlink_components(self) -> None:
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for root in (Path("relative"), self.root / "..", alias, alias / "child"):
            with self.subTest(root=root), self.assertRaises(closure.ClosureError):
                closure.open_artifact_root(root)

    def test_artifact_root_requires_independent_build_root(self) -> None:
        with mock.patch.dict(os.environ), mock.patch.object(closure.os, "open") as open_directory:
            del os.environ["BUILD_ROOT"]
            with self.assertRaisesRegex(closure.ClosureError, "BUILD_ROOT is required"):
                closure.open_artifact_root(self.root)
        open_directory.assert_not_called()

    def test_artifact_root_rejects_outside_and_sibling_prefix(self) -> None:
        for prefix in ("outside-chat07-", self.root.name + "-sibling-"):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory(
                prefix=prefix, dir=self.root.parent,
            ) as outside, mock.patch.object(closure.os, "open") as open_directory:
                with self.assertRaisesRegex(closure.ClosureError, "outside BUILD_ROOT"):
                    closure.open_artifact_root(Path(outside))
                open_directory.assert_not_called()

    def test_artifact_root_rejects_symlinked_build_root(self) -> None:
        alias = self.root / "authority-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with mock.patch.dict(os.environ, BUILD_ROOT=str(alias)):
            with mock.patch.object(closure.os, "open") as open_directory:
                with self.assertRaisesRegex(closure.ClosureError, "BUILD_ROOT is unsafe"):
                    closure.open_artifact_root(self.root)
        open_directory.assert_not_called()

    def test_artifact_root_rejects_nul_before_open(self) -> None:
        with mock.patch.object(closure.os, "open") as open_directory:
            with self.assertRaisesRegex(closure.ClosureError, "unsafe"):
                closure.open_artifact_root(self.root / "bad\x00name")
        open_directory.assert_not_called()

    def assert_artifact_root_failure_closes_descriptors(self, error: Exception) -> None:
        open_directory = os.open
        descriptors = []

        def track_open(path, *args, **kwargs):
            if path == self.root.name:
                raise error
            descriptor = open_directory(path, *args, **kwargs)
            descriptors.append(descriptor)
            return descriptor

        with mock.patch.object(closure.os, "open", side_effect=track_open):
            with self.assertRaisesRegex(closure.ClosureError, "unsafe component"):
                closure.open_artifact_root(self.root)
        self.assertTrue(descriptors)
        for descriptor in descriptors:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_artifact_root_failure_closes_opened_descriptors(self) -> None:
        for error in (OSError("open failed"), ValueError("invalid component")):
            with self.subTest(error=type(error).__name__):
                self.assert_artifact_root_failure_closes_descriptors(error)

    def test_structural_disposition_needs_registered_condition_and_receipts(self) -> None:
        self.row["status"] = "NOT_APPLICABLE"
        self.row["disposition"] = {"condition": self.obligation["structural_condition"], "verified": True}
        self.write_proofs(["source", "admission"])
        result = self.result()
        self.assertEqual(result["status"], "BLOCKED")
        self.assertTrue(any("independent artifact validation is unavailable" in error for error in result["errors"]))
        self.write_proofs(["source", "admission"], condition="foreign-condition")
        self.assertEqual(self.result()["status"], "BLOCKED")
        self.row["disposition"]["condition"] = "missing-producer"
        self.assertEqual(self.result()["status"], "BLOCKED")

    def test_checked_registry_has_closed_unique_set_and_explicit_gaps(self) -> None:
        registry = json.loads(closure.REGISTRY.read_text())
        obligations = closure.registry_obligations(registry)
        self.assertEqual(len(obligations), 456)
        self.assertEqual(len(obligations), len(registry["obligations"]))
        self.assertTrue(all(row["mapping_state"] == "unresolved" for row in obligations.values()))
        variants = {row["implementation_variant"] for row in obligations.values()}
        self.assertLessEqual({"native-uds", "classic-mrc1-response-observer", "msc2-composite"}, variants)
        self.assertTrue(all(row["downstream_protocol"] != "h3" for row in obligations.values()))

    def test_c_api_invariants_require_contract_evidence(self) -> None:
        registry = json.loads(closure.REGISTRY.read_text())
        cases = {"body_size_nonzero_with_null_data", "header_count_nonzero_with_null_headers"}
        rows = [row for row in registry["obligations"] if row.get("source_catalog_case_id") in cases]
        self.assertEqual(len(rows), 4)
        for row in rows:
            with self.subTest(case=row["source_catalog_case_id"], variant=row["implementation_variant"]):
                self.assertEqual(row["evidence_layer"], "contract-c-api")
                self.assertEqual(set(row["required_proofs"]), {"contract", "c_api", "collector"})
                self.assertEqual(row["mapping_state"], "unresolved")


if __name__ == "__main__":
    unittest.main()
