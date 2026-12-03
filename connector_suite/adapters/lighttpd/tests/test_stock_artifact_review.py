"""Artifact-only Stock review export, including stale and unsafe input rejection."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from connector_suite.adapters.lighttpd.build import prepare_stock_artifact_review as review


class StockArtifactReviewTest(unittest.TestCase):
    def setUp(self):
        temporary = os.environ.get("TMPDIR")
        self.temporary = tempfile.TemporaryDirectory(prefix="stock-review-test-", dir=temporary)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.binary = self.root / "host/bin/lighttpd"
        self.modules = self.root / "host/lib"
        self.sidecar = self.root / "sidecar/lighttpd-stock-sidecar"
        self.manifest = self.root / "tests/stock-sidecar-test-artifact.manifest"
        self.sdk = self.root / "sdk/libmodsecurity.so.3.0.17"
        for path in (self.binary, self.sidecar, self.sdk, self.modules / "mod_accesslog.so",
                     self.manifest.parent / "runtime-begin-smoke"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"not-executable-artifact:" + path.name.encode())
        self.revision = os.environ["CONNECTOR_REVISION"]
        self.framework = review.framework_revision()
        self.contract = review.stock.expected_stock_lighttpd_contract()
        self.metadata(self.binary.parent.parent / ".lighttpd-binary.provenance", {
            "lighttpd_version": self.contract["LIGHTTPD_VERSION"],
            "lighttpd_source_sha256": self.contract["LIGHTTPD_SHA256"],
            "lighttpd_binary_sha256": review.stock.file_sha256(self.binary, "host"),
        })
        self.metadata(self.binary.parent.parent / "src" /
                      f"lighttpd-{self.contract['LIGHTTPD_VERSION']}" / ".lighttpd-source-provenance", {
            "lighttpd_version": self.contract["LIGHTTPD_VERSION"],
            "lighttpd_source_url": self.contract["LIGHTTPD_SOURCE_URL"],
            "lighttpd_download_url": self.contract["LIGHTTPD_DOWNLOAD_URL"],
            "lighttpd_sha256": self.contract["LIGHTTPD_SHA256"],
        })
        self.product = {
            "schema_version": "2", "artifact_kind": "lighttpd_stock_sidecar",
            "connector_id": "lighttpd", "integration_mode": "stock-lighttpd-sidecar",
            "parent_commit_sha": self.revision, "parent_source_tree_state": "clean",
            "c_standard": "c17", "sidecar_path": str(self.sidecar),
            "sidecar_binary_sha256": review.stock.file_sha256(self.sidecar, "sidecar"),
            "sidecar_source_inputs_sha256": review.product_source_digest(review.connector_root()),
            "modsecurity_library_sha256": review.stock.file_sha256(self.sdk, "sdk"),
        }
        self.product_manifest = self.sidecar.parent / "stock-sidecar-artifact.manifest"
        self.metadata(self.product_manifest, self.product)
        self.test_values = {
            **self.product, "schema_version": "1",
            "artifact_kind": "lighttpd_stock_sidecar_test_artifacts",
            "framework_revision": self.framework,
            "product_manifest_sha256": review.stock.file_sha256(self.product_manifest, "product"),
            "runtime_begin_smoke_source_sha256": review.stock.file_sha256(
                review.stock.source_path("connectors/lighttpd/stock_sidecar/runtime_begin_smoke.c"), "source"),
            "runtime_begin_smoke_path": str(self.manifest.parent / "runtime-begin-smoke"),
            "runtime_begin_smoke_sha256": review.stock.file_sha256(self.manifest.parent / "runtime-begin-smoke", "smoke"),
        }
        self.metadata(self.manifest, self.test_values)
        pair = mock.patch.object(review, "verify_clean_pair", return_value=(self.revision, self.framework))
        pair.start()
        self.addCleanup(pair.stop)
        real_run = subprocess.run

        def artifact_commands(command, **kwargs):
            if command[:3] == ["nm", "-D", "--defined-only"]:
                return subprocess.CompletedProcess(command, 0, "000 T mod_staticfile_plugin_init\n", "")
            if command[0] == "git":
                return real_run(command, **kwargs)
            raise AssertionError(f"review attempted to execute an artifact: {command}")
        commands = mock.patch.object(review.subprocess, "run", side_effect=artifact_commands)
        commands.start()
        self.addCleanup(commands.stop)

    @staticmethod
    def metadata(path, values):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
        path.chmod(0o600)

    def collect(self):
        return review.collect_review(self.sidecar, self.binary, self.modules, self.manifest, self.sdk)

    def test_export_is_review_material_and_cannot_be_used_as_attestation(self):
        document = self.collect()
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        review.write_review(destination, document)
        self.assertEqual(set(path.name for path in destination.iterdir()), {
            "README.md", "review.json", "checksums.json", "complete.json"})
        self.assertFalse(document["canonical_qualification"])
        self.assertFalse(document["operator_attestation_supplied"])
        self.assertFalse(document["host_started"])
        self.assertEqual(len(document["expected_fields_after_independent_operator_review"]), 15)
        self.assertEqual(json.loads((destination / "review.json").read_text()), document)
        self.assertEqual(review.verify_review_package(destination), document)
        with self.assertRaises(RuntimeError):
            review.stock.metadata_values(destination / "review.json", "not an attestation")

    def test_stale_parent_manifest_is_rejected(self):
        self.metadata(self.product_manifest, {**self.product, "parent_commit_sha": "0" * 40})
        with self.assertRaisesRegex(RuntimeError, "artifact manifest is inconsistent"):
            self.collect()

    def test_stale_framework_manifest_is_rejected(self):
        self.metadata(self.manifest, {**self.test_values, "framework_revision": "0" * 40})
        with self.assertRaisesRegex(RuntimeError, "test artifact manifest is inconsistent"):
            self.collect()

    def test_sidecar_digest_tampering_is_rejected(self):
        self.sidecar.write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "artifact manifest is inconsistent"):
            self.collect()

    def test_sdk_digest_tampering_is_rejected(self):
        self.sdk.write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "SDK digest"):
            self.collect()

    def test_source_digest_tampering_is_rejected(self):
        with mock.patch.object(review, "product_source_digest", return_value="0" * 64):
            with self.assertRaisesRegex(RuntimeError, "source digest"):
                self.collect()

    def test_source_change_during_review_is_rejected(self):
        with mock.patch.object(review, "product_source_digest", side_effect=[
                self.product["sidecar_source_inputs_sha256"], "0" * 64]):
            with self.assertRaisesRegex(RuntimeError, "changed during artifact review"):
                self.collect()

    def test_clean_pair_change_during_review_is_rejected(self):
        with mock.patch.object(review, "verify_clean_pair", side_effect=[
                (self.revision, self.framework), ("0" * 40, self.framework)]):
            with self.assertRaisesRegex(RuntimeError, "source pair changed"):
                self.collect()

    def test_missing_manifest_field_is_rejected(self):
        values = {key: value for key, value in self.test_values.items() if key != "runtime_begin_smoke_sha256"}
        self.metadata(self.manifest, values)
        with self.assertRaisesRegex(RuntimeError, "test artifact manifest is inconsistent"):
            self.collect()

    def test_symlink_artifact_is_rejected(self):
        alias = self.sidecar.parent / "alias"
        alias.symlink_to(self.sidecar)
        with self.assertRaisesRegex(RuntimeError, "path chain is not trusted"):
            review.collect_review(alias, self.binary, self.modules, self.manifest, self.sdk)

    def test_writable_artifact_ancestry_is_rejected(self):
        self.sidecar.parent.chmod(0o777)
        with self.assertRaisesRegex(RuntimeError, "path chain is not trusted"):
            self.collect()

    def test_hardlinked_inputs_are_rejected(self):
        document = self.collect()
        for label, item in document["checksums"].items():
            with self.subTest(label=label):
                alias = self.root / "hardlink-alias"
                os.link(item["path"], alias)
                try:
                    with self.assertRaisesRegex(RuntimeError, "hardlink alias"):
                        self.collect()
                finally:
                    alias.unlink()

    def test_interrupted_export_is_incomplete_without_final_marker(self):
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        original = review.write_document
        selected = self.collect()

        def interrupted(directory_fd, name, content):
            if name == review.CHECKSUMS_NAME:
                raise OSError("simulated interrupted write")
            original(directory_fd, name, content)

        with mock.patch.object(review, "write_document", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "interrupted write"):
                review.write_review(destination, selected)
        self.assertTrue((destination / "review.json").exists())
        self.assertFalse((destination / "complete.json").exists())
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            review.verify_review_package(destination)

    def test_completed_package_tampering_is_rejected(self):
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        review.write_review(destination, self.collect())
        readme = destination / "README.md"
        readme.chmod(0o600)
        readme.write_text("altered instructions")
        with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
            review.verify_review_package(destination)

    def test_truncated_completion_marker_is_rejected(self):
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        review.write_review(destination, self.collect())
        marker = destination / "complete.json"
        marker.chmod(0o600)
        marker.write_text("{")
        with self.assertRaisesRegex(RuntimeError, "incomplete JSON"):
            review.verify_review_package(destination)

    def test_output_cannot_overlap_artifact_root(self):
        self.sidecar.parent.chmod(0o700)
        destination = self.sidecar.parent / review.REVIEW_DIRECTORY_NAME
        selected = self.collect()
        with self.assertRaisesRegex(RuntimeError, "outside source and artifact roots"):
            review.write_review(destination, selected)

    def test_host_provenance_tampering_is_rejected(self):
        self.binary.write_bytes(b"changed host")
        with self.assertRaisesRegex(RuntimeError, "provenance does not match"):
            self.collect()

    def test_sdk_symlink_is_rejected(self):
        alias = self.sdk.parent / "libmodsecurity.so"
        alias.symlink_to(self.sdk)
        with self.assertRaisesRegex(RuntimeError, "path chain is not trusted"):
            review.collect_review(self.sidecar, self.binary, self.modules, self.manifest, alias)

    def test_output_cannot_overwrite_existing_directory(self):
        selected = self.collect()
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        destination.mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, "new absolute directory"):
            review.write_review(destination, selected)

    def test_output_leaf_is_owned_by_the_exporter(self):
        selected = self.collect()
        destination = self.root / "caller-selected-name"
        with self.assertRaisesRegex(RuntimeError, "named stock-review"):
            review.write_review(destination, selected)
        self.assertFalse(destination.exists())
        self.assertFalse((self.root / review.REVIEW_DIRECTORY_NAME).exists())

    def test_output_traversal_and_unsafe_leaf_are_rejected(self):
        selected = self.collect()
        for output in (self.root / ".." / review.REVIEW_DIRECTORY_NAME, self.root / "bad name"):
            with self.subTest(output=output), self.assertRaisesRegex(RuntimeError, "new absolute directory"):
                review.write_review(output, selected)

    def test_output_parent_swap_is_rejected(self):
        selected = self.collect()
        destination = self.root / review.REVIEW_DIRECTORY_NAME
        other = self.root / "other"
        other.mkdir(mode=0o700)
        with mock.patch.object(review, "open_review_parent",
                               side_effect=lambda _: os.open(other, os.O_RDONLY | os.O_DIRECTORY)):
            with self.assertRaisesRegex(RuntimeError, "parent changed"):
                review.write_review(destination, selected)
        self.assertFalse(destination.exists())
        self.assertFalse((other / review.REVIEW_DIRECTORY_NAME).exists())


class CleanPairTest(unittest.TestCase):
    def test_dirty_and_mismatched_checkouts_are_rejected(self):
        parent, framework = Path("/selected/parent"), Path("/selected/framework")
        revision = "a" * 40
        for parent_state, parent_status, framework_status, gitlink, message in (
            ("dirty", "", "", revision, "clean Parent"),
            ("clean", "?? extra", "", revision, "clean Parent"),
            ("clean", "", " M test.py", revision, "clean Framework"),
            ("clean", "", "", "b" * 40, "Parent gitlink"),
        ):
            with self.subTest(message=message), \
                    mock.patch.object(review, "connector_root", return_value=parent), \
                    mock.patch.object(review, "test_root", return_value=framework), \
                    mock.patch.object(review.stock, "repository_revision", return_value=(revision, parent_state)), \
                    mock.patch.object(review, "framework_revision", return_value=revision):
                def output(root, *arguments):
                    if arguments[0] == "rev-parse":
                        return gitlink
                    return parent_status if root == parent else framework_status
                with mock.patch.object(review, "git_output", side_effect=output):
                    with self.assertRaisesRegex(RuntimeError, message):
                        review.verify_clean_pair()


if __name__ == "__main__":
    unittest.main()
