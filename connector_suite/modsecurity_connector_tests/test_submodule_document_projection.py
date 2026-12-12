"""Exercise the trusted Parent projection boundary using local data fixtures."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


HELPER_PATH = Path(os.environ["CONNECTOR_ROOT"]) / "ci/tools/submodule-document-projection.py"
SPEC = importlib.util.spec_from_file_location("submodule_document_projection", HELPER_PATH)
assert SPEC is not None
assert SPEC.loader is not None
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)
PARENT = "a" * 40
CANDIDATE = "b" * 40
RUN = "12345-2"


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.projection = self.root / "projection"
        self.repo = self.root / "repo"
        self.artifact = self.root / "artifact"
        self.documents = {
            HELPER.PATHS[0]: b"# Apache configuration\n",
            HELPER.PATHS[1]: "# Apache-Konfiguration\n".encode("utf-8"),
            HELPER.PATHS[2]: b'{"schema_version":1,"options":[]}\n',
        }
        for directory in (self.projection, self.repo):
            for relative, data in self.documents.items():
                destination = directory / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data if directory == self.projection else b"old content\n")

    def seal(self):
        HELPER.seal(self.projection, self.artifact, PARENT, CANDIDATE, RUN)

    def apply(self, **overrides):
        values = {"parent_sha": PARENT, "candidate_sha": CANDIDATE, "run_id": RUN}
        values.update(overrides)
        HELPER.apply(self.artifact, self.repo, **values)

    def mutate_manifest(self, change):
        path = self.artifact / HELPER.MANIFEST
        manifest = json.loads(path.read_text(encoding="utf-8"))
        change(manifest)
        path.write_text(json.dumps(manifest), encoding="utf-8")

    def assert_repo_original(self):
        for relative in HELPER.PATHS:
            self.assertEqual((self.repo / relative).read_bytes(), b"old content\n")

    def test_roundtrip_fixed_documents(self):
        self.seal()
        self.apply()
        for relative, data in self.documents.items():
            self.assertEqual((self.repo / relative).read_bytes(), data)
            self.assertEqual((self.projection / relative).read_bytes(), data)
        manifest = json.loads((self.artifact / HELPER.MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(manifest["run_id"], RUN)
        self.assertEqual({entry["path"] for entry in manifest["files"]}, set(HELPER.PATHS))

    def test_rejects_artifact_altered_bytes_before_any_write(self):
        self.seal()
        (self.artifact / HELPER.PATHS[0]).write_bytes(b"changed\n")
        with self.assertRaises(ValueError):
            self.apply()
        self.assert_repo_original()

    def test_rejects_wrong_revision_and_run(self):
        self.seal()
        for override in ({"parent_sha": "c" * 40}, {"candidate_sha": "d" * 40}, {"run_id": "12345-3"}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.apply(**override)
        self.assert_repo_original()

    def test_rejects_invalid_identities(self):
        for parent, candidate, run in (("abc", CANDIDATE, RUN), (PARENT, "B" * 40, RUN), (PARENT, CANDIDATE, "12345"), (PARENT, CANDIDATE, "0-1")):
            with self.subTest(identity=(parent, candidate, run)), self.assertRaises(ValueError):
                HELPER.seal(self.projection, self.artifact, parent, candidate, run)
        self.assertFalse(self.artifact.exists())

    def test_rejects_duplicate_and_unknown_manifest_paths(self):
        self.seal()
        original = (self.artifact / HELPER.MANIFEST).read_bytes()
        for replacement in (HELPER.PATHS[0], "../../outside", "/etc/passwd"):
            with self.subTest(path=replacement):
                (self.artifact / HELPER.MANIFEST).write_bytes(original)
                self.mutate_manifest(lambda payload: payload["files"][1].update(path=replacement))
                with self.assertRaises(ValueError):
                    self.apply()
        self.assert_repo_original()

    def test_rejects_manifest_digest_size_and_schema(self):
        self.seal()
        original = (self.artifact / HELPER.MANIFEST).read_bytes()
        mutations = (
            lambda payload: payload["files"][0].update(sha256="0" * 64),
            lambda payload: payload["files"][0].update(size=True),
            lambda payload: payload.update(schema_version=True),
            lambda payload: payload.update(unexpected="field"),
            lambda payload: payload["files"].pop(),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                (self.artifact / HELPER.MANIFEST).write_bytes(original)
                self.mutate_manifest(mutation)
                with self.assertRaises(ValueError):
                    self.apply()
        self.assert_repo_original()

    def test_rejects_duplicate_json_manifest_keys(self):
        self.seal()
        (self.artifact / HELPER.MANIFEST).write_bytes(b'{"schema_version":1,"schema_version":1}')
        with self.assertRaises(ValueError):
            self.apply()
        self.assert_repo_original()

    def test_rejects_extra_projection_path(self):
        (self.projection / "extra.py").write_bytes(b"pass\n")
        with self.assertRaises(ValueError):
            self.seal()
        self.assertFalse(self.artifact.exists())

    def test_rejects_extra_artifact_path(self):
        self.seal()
        (self.artifact / "extra.txt").write_bytes(b"extra")
        with self.assertRaises(ValueError):
            self.apply()
        self.assert_repo_original()

    def test_rejects_projection_symlink_hardlink_and_execute_mode(self):
        target = self.projection / HELPER.PATHS[0]
        original = target.read_bytes()
        outside = self.root / "outside"
        outside.write_bytes(original)
        target.unlink()
        target.symlink_to(outside)
        with self.assertRaises((ValueError, OSError)):
            self.seal()
        target.unlink()
        os.link(outside, target)
        with self.assertRaises(ValueError):
            self.seal()
        target.unlink()
        target.write_bytes(original)
        target.chmod(0o755)
        with self.assertRaises(ValueError):
            self.seal()
        self.assertFalse(self.artifact.exists())

    def test_rejects_symlink_directory_and_destination(self):
        moved = self.root / "moved-apache"
        (self.projection / "examples/apache").rename(moved)
        (self.projection / "examples/apache").symlink_to(moved, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.seal()
        (self.projection / "examples/apache").unlink()
        moved.rename(self.projection / "examples/apache")
        self.seal()
        destination = self.repo / HELPER.PATHS[0]
        destination.unlink()
        destination.symlink_to(self.root / "unwritten")
        with self.assertRaises((OSError, ValueError)):
            self.apply()
        self.assertFalse((self.root / "unwritten").exists())

    def test_rejects_invalid_utf8_and_inventory_json(self):
        for data in (b"\xff", b"{}", b'{"schema_version":true,"options":[]}', b'{"schema_version":1,"options":[],"schema_version":1}', b'{"schema_version":1,"options":[NaN]}'):
            with self.subTest(data=data):
                (self.projection / HELPER.PATHS[2]).write_bytes(data)
                with self.assertRaises((ValueError, UnicodeError)):
                    self.seal()
        self.assertFalse(self.artifact.exists())

    def test_rejects_oversized_document_and_existing_artifact(self):
        with mock.patch.object(HELPER, "MAX_FILE_SIZE", 8), self.assertRaises(ValueError):
            self.seal()
        self.seal()
        with self.assertRaises(FileExistsError):
            self.seal()

    def test_uses_admitted_bytes_after_artifact_swap(self):
        self.seal()
        original = HELPER.admitted_documents
        def swap_after_admission(*args):
            documents = original(*args)
            (self.artifact / HELPER.PATHS[0]).write_bytes(b"late replacement")
            return documents
        with mock.patch.object(HELPER, "admitted_documents", side_effect=swap_after_admission):
            self.apply()
        self.assertEqual((self.repo / HELPER.PATHS[0]).read_bytes(), self.documents[HELPER.PATHS[0]])


if __name__ == "__main__":
    unittest.main()
