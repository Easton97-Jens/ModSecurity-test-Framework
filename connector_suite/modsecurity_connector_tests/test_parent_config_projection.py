"""Bounded Parent document generation for the official submodule validator."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


PARENT = Path(os.environ["CONNECTOR_ROOT"])
SPEC = importlib.util.spec_from_file_location(
    "parent_config_projection", PARENT / "ci/tools/generate-connector-config-reference.py"
)
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class ParentConfigProjectionTests(unittest.TestCase):
    def outputs(self, root: Path) -> dict[Path, str]:
        data = {root / relative: f"content: {relative}\n" for relative in GENERATOR.GENERATED_PATHS}
        data[root / "reports/connector-configuration-inventory.json"] = json.dumps({"schema_version": 1, "options": []}) + "\n"
        return data

    def write_source(self, outputs: dict[Path, str]) -> None:
        for path, content in outputs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def test_old_renderer_projects_identical_bytes_without_source_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "source"
            outputs = self.outputs(root)
            self.write_source(outputs)
            before = {path: path.read_bytes() for path in outputs}
            projection = base / "projection"
            self.assertEqual(GENERATOR.project_outputs(root, projection, outputs), 3)
            self.assertEqual(before, {path: path.read_bytes() for path in outputs})
            self.assertEqual({p.relative_to(projection).as_posix() for p in projection.rglob("*") if p.is_file()}, GENERATOR.PROJECTION_PATHS)
            for relative in GENERATOR.PROJECTION_PATHS:
                self.assertEqual((projection / relative).read_bytes(), before[root / relative])
                self.assertEqual((projection / relative).stat().st_mode & 0o777, 0o600)

    def test_new_renderer_projects_changed_bytes_without_source_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "source"
            outputs = self.outputs(root)
            self.write_source(outputs)
            before = {path: path.read_bytes() for path in outputs}
            outputs[root / "examples/apache/configuration-reference.md"] += "new Phase 4 semantics\n"
            outputs[root / "examples/apache/configuration-reference.de.md"] += "neue Phase-4-Semantik\n"
            outputs[root / "reports/connector-configuration-inventory.json"] = json.dumps({"schema_version": 1, "options": [{"description": "new"}]})
            projection = base / "projection"
            GENERATOR.project_outputs(root, projection, outputs)
            self.assertEqual(before, {path: path.read_bytes() for path in outputs})
            for relative in GENERATOR.PROJECTION_PATHS:
                self.assertEqual((projection / relative).read_text(encoding="utf-8"), outputs[root / relative])

    def test_retained_output_drift_rejects_before_projection_creation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "source"
            outputs = self.outputs(root)
            self.write_source(outputs)
            outputs[root / "examples/nginx/configuration-reference.md"] += "drift"
            with self.assertRaisesRegex(ValueError, "retained generated output is stale"):
                GENERATOR.project_outputs(root, base / "projection", outputs)
            self.assertFalse((base / "projection").exists())

    def test_renderer_output_registry_rejects_unexpected_missing_and_noncanonical_keys(self) -> None:
        root = Path("/source")
        for bad in (Path("/elsewhere/out.md"), root / "unregistered.md", root / "examples/apache/../apache/configuration-reference.md", "examples/apache/configuration-reference.md"):
            with self.subTest(path=bad):
                outputs = self.outputs(root)
                outputs[bad] = "unexpected"
                with self.assertRaises(ValueError):
                    GENERATOR.validated_outputs(root, outputs)
        outputs = self.outputs(root)
        outputs.pop(root / "examples/apache/configuration-reference.md")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            GENERATOR.validated_outputs(root, outputs)

    def test_renderer_output_rejects_nontext_oversized_and_invalid_unicode(self) -> None:
        root = Path("/source")
        for bad in (b"bytes", "x" * (GENERATOR.MAX_OUTPUT_BYTES + 1), "\ud800"):
            with self.subTest(kind=type(bad).__name__):
                outputs = self.outputs(root)
                outputs[root / "examples/apache/configuration-reference.md"] = bad
                with self.assertRaises(ValueError):
                    GENERATOR.validated_outputs(root, outputs)

    def test_renderer_inventory_rejects_invalid_json_schema_and_duplicates(self) -> None:
        root = Path("/source")
        for bad in ('{"schema_version":1,"options":[NaN]}', '{"schema_version":1,"options":[Infinity]}', "invalid", "[]", '{"schema_version":true,"options":[]}', '{"schema_version":2,"options":[]}', '{"schema_version":1,"options":{}}', '{"schema_version":1,"schema_version":1,"options":[]}'):
            with self.subTest(inventory=bad):
                outputs = self.outputs(root)
                outputs[root / "reports/connector-configuration-inventory.json"] = bad
                with self.assertRaises(ValueError):
                    GENERATOR.validated_outputs(root, outputs)

    def test_projection_root_requires_fresh_external_nonsymlink_location(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "source"
            outputs = self.outputs(root)
            self.write_source(outputs)
            existing = base / "existing"
            existing.mkdir()
            alias = base / "alias"
            alias.symlink_to(existing, target_is_directory=True)
            for projection in (root / "projection", existing, alias, alias / "projection"):
                with self.subTest(projection=projection), self.assertRaises((ValueError, OSError)):
                    GENERATOR.project_outputs(root, projection, outputs)

    def test_retained_source_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "source"
            outputs = self.outputs(root)
            self.write_source(outputs)
            target = root / "examples/nginx/configuration-reference.md"
            target.unlink()
            target.symlink_to(root / "examples/apache/configuration-reference.md")
            with self.assertRaises(OSError):
                GENERATOR.project_outputs(root, base / "projection", outputs)
            self.assertFalse((base / "projection").exists())

    def test_projection_context_requires_nonroot_check_and_exact_namespace(self) -> None:
        environment = {"VALIDATOR_EXTERNAL_ROOT": "/external", "GITHUB_WORKSPACE": "/source"}
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(Path, "cwd", return_value=Path("/source")), mock.patch.object(os, "geteuid", return_value=1001):
            GENERATOR.require_projection_context(Path("/source"), Path("/external/submodule-docs"), True)
            for root, projection, check in ((Path("/other"), Path("/external/submodule-docs"), True), (Path("/source"), Path("/external/other"), True), (Path("/source"), Path("/external/submodule-docs"), False)):
                with self.subTest(root=root, projection=projection, check=check), self.assertRaisesRegex(ValueError, "official non-root validator"):
                    GENERATOR.require_projection_context(root, projection, check)
            with mock.patch.object(os, "geteuid", return_value=0), self.assertRaises(ValueError):
                GENERATOR.require_projection_context(Path("/source"), Path("/external/submodule-docs"), True)
            with mock.patch.dict(os.environ, {"VALIDATOR_EXTERNAL_ROOT": "/elsewhere"}), self.assertRaises(ValueError):
                GENERATOR.require_projection_context(Path("/source"), Path("/external/submodule-docs"), True)
            with mock.patch.dict(os.environ, {"GITHUB_WORKSPACE": "/elsewhere"}), self.assertRaises(ValueError):
                GENERATOR.require_projection_context(Path("/source"), Path("/external/submodule-docs"), True)
            with mock.patch.object(Path, "cwd", return_value=Path("/elsewhere")), self.assertRaises(ValueError):
                GENERATOR.require_projection_context(Path("/source"), Path("/external/submodule-docs"), True)
