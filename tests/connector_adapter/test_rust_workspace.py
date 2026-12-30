"""Root/legacy Rust workspace recognition and unchanged checkout boundaries."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from modsecurity_test_framework import connector_context
from modsecurity_test_framework.rust_workspace import WorkspaceError, discover, is_connector_workspace


class RustWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        connector_context._checkout.cache_clear()
        self.addCleanup(connector_context._checkout.cache_clear)

    def workspace(self, relative="", product=True):
        directory = self.root / relative
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
        (directory / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
        if product:
            for name in ("modsecurity-core", "modsecurity-rs", "modsecurity-connectors"):
                (directory / name).mkdir()
            for name in ("modsecurity-core", "modsecurity-rs"):
                (directory / name / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
        return directory

    def test_root_and_legacy_product_layouts_are_explicit(self):
        directory = self.workspace("rust")
        self.assertEqual(discover(self.root).manifest, directory / "Cargo.toml")
        self.assertTrue(is_connector_workspace(self.root))
        directory = self.workspace()
        self.assertEqual(discover(self.root).manifest, directory / "Cargo.toml")
        self.assertTrue(is_connector_workspace(self.root))

    def test_invalid_present_root_never_falls_back_to_valid_legacy(self):
        self.workspace("rust")
        for value in ("[invalid", "[package]\nname='standalone'\n"):
            (self.root / "Cargo.toml").write_text(value, encoding="utf-8")
            (self.root / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            with self.subTest(value=value), self.assertRaises(WorkspaceError):
                discover(self.root)
            self.assertFalse(is_connector_workspace(self.root))
        (self.root / "Cargo.toml").unlink()
        with self.assertRaises(WorkspaceError):
            discover(self.root)

    def test_manifest_and_lockfile_symlinks_are_rejected(self):
        self.workspace()
        for name in ("Cargo.toml", "Cargo.lock"):
            path = self.root / name
            data = path.read_bytes()
            outside = self.root / (name + ".outside")
            outside.write_bytes(data)
            path.unlink()
            path.symlink_to(outside)
            with self.subTest(name=name), self.assertRaises(WorkspaceError):
                discover(self.root)
            path.unlink()
            path.write_bytes(data)

    def test_dangling_root_marker_and_symlinked_legacy_directory_are_rejected(self):
        self.workspace("rust")
        root_marker = self.root / "Cargo.toml"
        root_marker.symlink_to(self.root / "missing")
        with self.assertRaises(WorkspaceError):
            discover(self.root)
        root_marker.unlink()
        directory = self.root / "rust"
        directory.rename(self.root / "outside")
        directory.symlink_to(self.root / "outside", target_is_directory=True)
        with self.assertRaises(WorkspaceError):
            discover(self.root)

    def test_arbitrary_workspace_is_not_a_connector_product(self):
        self.workspace(product=False)
        self.assertFalse(is_connector_workspace(self.root))

    def test_symlinked_product_crate_is_not_a_marker(self):
        self.workspace()
        crate = self.root / "modsecurity-core"
        crate.rename(self.root / "outside")
        crate.symlink_to(self.root / "outside", target_is_directory=True)
        self.assertFalse(is_connector_workspace(self.root))

    def test_manifest_input_is_bounded(self):
        self.workspace()
        (self.root / "Cargo.toml").write_bytes(b"#" * (1024 * 1024 + 1))
        with self.assertRaisesRegex(WorkspaceError, "input bound"):
            discover(self.root)

    def test_rust_layout_keeps_exact_git_root_and_revision_validation(self):
        self.workspace()
        revision = "a" * 40
        for actual_root, actual_revision, valid in (
            (str(self.root), revision, True),
            (str(self.root.parent), revision, False),
            (str(self.root), "b" * 40, False),
        ):
            connector_context._checkout.cache_clear()
            observed = subprocess.CompletedProcess([], 0, stdout=f"{actual_root}\n{actual_revision}\n")
            with patch.object(connector_context.subprocess, "run", return_value=observed):
                if valid:
                    self.assertEqual(connector_context._checkout(str(self.root), revision), self.root)
                else:
                    with self.assertRaises(connector_context.ContextError):
                        connector_context._checkout(str(self.root), revision)


if __name__ == "__main__":
    unittest.main()
