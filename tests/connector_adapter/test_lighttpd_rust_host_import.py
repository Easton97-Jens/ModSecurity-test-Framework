"""Synthetic import behavior only; no build, tool, host or profile qualification."""

from __future__ import annotations

import copy
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import sys
import unittest
from unittest import mock

from connector_native_tests import lighttpd_rust_host_review as reader
from connector_native_tests import native_common
from modsecurity_test_framework import connector_context
from modsecurity_test_framework.connector_context import connector_root
from tests.connector_adapter import _lighttpd_rust_host_review_fixture as fixture


TOOL = "modsecurity-connectors/lighttpd/tools/build-rust-host-abi2.py"


class RustHostImportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="rust-host-import-")
        self.addCleanup(temporary.cleanup)
        self.f = fixture.Fixture(Path(temporary.name))
        self.tool_path = self.f.parent / TOOL
        self.tool_path.write_bytes((connector_root() / TOOL).read_bytes())
        self.tool_path.chmod(0o600)
        self.f.inputs["builder"] = fixture.ref(self.tool_path)
        # Model distinct SDK/build input directories, as the real producer does.
        sdk_build = self.f.external / "sdk-build"
        configuration = self.f.write(
            sdk_build / "config.h",
            Path(self.f.inputs["configuration"]["path"]).read_bytes(),
        )
        native_sdk = self.f.write(
            sdk_build / "libmodsecurity.so",
            Path(self.f.native_sdk["path"]).read_bytes(),
        )
        self.f.inputs["configuration"] = fixture.ref(configuration)
        self.f.native_sdk = fixture.ref(native_sdk)
        self.f.review["sdk_configuration"] = self.f.inputs["configuration"]
        self.f.review["native_sdk"] = self.f.native_sdk
        source_manifest_path = Path(self.f.source_manifest["path"])
        source_manifest = json.loads(source_manifest_path.read_bytes())
        source_manifest["members"] = [
            fixture.ref(Path(reference["path"]))
            for reference in source_manifest["members"]
        ]
        self.f.source_manifest = self.f.json(source_manifest_path, source_manifest)
        # This is synthetic current-adapter setup, never old build restamping.
        for role in self.f.receipts:
            path = Path(self.f.receipts[role]["path"])
            document = json.loads(path.read_bytes())
            if role == "source_objects":
                document["outputs"]["source_manifest"] = self.f.source_manifest
            if role == "sdk":
                document["outputs"]["configuration"] = self.f.inputs["configuration"]
                document["details"]["native_sdk"] = self.f.native_sdk
            document["adapter"] = self.f.inputs["builder"]
            document["adapter_context_sha256"] = fixture.digest(
                fixture.encoded(self.f.inputs)
            )
            document["inputs"] = {
                key: self.f.receipts[key]
                for key in reader.CONTRACT["receipt_schemas"][role]["upstream_roles"]
            }
            self.f.receipts[role] = self.f.json(path, document)
        self.f.review["builder_sha256"] = self.f.inputs["builder"]["sha256"]
        self.f.review["sdk_build_info"] = self.f.receipts["sdk"]
        self.f.save()
        spec = importlib.util.spec_from_file_location(
            "synthetic_import", self.tool_path
        )
        self.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.api)
        self.allowed = self.f.external / "builds"
        self.allowed.mkdir(mode=0o700)
        self.output = self.allowed / "imported"
        self.manifest = self.f.external / "import-manifest.json"
        self.f.json(
            self.manifest,
            {
                "schema": "lighttpd-rust-host-import/v1",
                "review": fixture.ref(self.f.path),
            },
        )
        self.args = SimpleNamespace(
            import_manifest=self.manifest,
            import_manifest_sha256=fixture.ref(self.manifest)["sha256"],
            build_root=self.output,
        )
        self.current_binding = mock.Mock(return_value=copy.deepcopy(self.f.binding))
        self.runtime = SimpleNamespace(
            context=self.f.context,
            reader=reader,
            binding=self.current_binding,
        )
        self.environment = mock.patch.dict(
            os.environ, {"BUILD_ROOT": str(self.allowed)}
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def run_import(self):
        with mock.patch.object(self.api, "load_runtime", return_value=self.runtime):
            return self.api.import_review(self.args)

    def assert_rejected(self):
        with self.assertRaises((ValueError, OSError)):
            self.run_import()
        self.assertFalse((self.output / "build-review.json").exists())

    def update_manifest(self, change):
        document = json.loads(self.manifest.read_bytes())
        change(document)
        self.f.json(self.manifest, document)
        self.args.import_manifest_sha256 = fixture.ref(self.manifest)["sha256"]

    def test_import_preserves_every_review_and_historical_receipt_byte(self):
        before = self.f.path.read_bytes()
        references = [
            *self.f.receipts.values(),
            *[
                value
                for origin in self.f.stage_producers.values()
                for value in origin.values()
            ],
        ]
        old = {item["path"]: Path(item["path"]).read_bytes() for item in references}
        with mock.patch(
            "subprocess.Popen", side_effect=AssertionError("no tools or Host")
        ):
            result = self.run_import()
        self.assertEqual(
            result,
            {
                "build_review": str(self.output / "build-review.json"),
                "sha256": hashlib.sha256(before).hexdigest(),
                "imported": True,
                "fresh_build_performed": False,
                "http_executed": False,
            },
        )
        self.assertEqual((self.output / "build-review.json").read_bytes(), before)
        self.assertEqual(self.f.path.read_bytes(), before)
        self.assertEqual({name: Path(name).read_bytes() for name in old}, old)
        self.assertEqual(
            (self.output / "build-review.json").stat().st_mode & 0o777, 0o600
        )
        self.assertGreaterEqual(self.current_binding.call_count, 2)

    def test_manifest_digest_is_mandatory(self):
        self.args.import_manifest_sha256 = "0" * 64
        self.assert_rejected()

    def test_manifest_is_closed_and_exactly_typed(self):
        self.update_manifest(lambda value: value.update(extra=True))
        self.assert_rejected()

    def test_manifest_schema_is_explicit(self):
        self.update_manifest(lambda value: value.update(schema="other-import/v1"))
        self.assert_rejected()

    def test_private_regular_manifest_required(self):
        self.manifest.chmod(0o644)
        self.assert_rejected()

    def test_manifest_alias_is_rejected(self):
        alias = self.manifest.with_name("manifest-alias.json")
        alias.symlink_to(self.manifest)
        self.args.import_manifest = alias
        self.assert_rejected()

    def test_review_digest_is_not_rewritten(self):
        self.update_manifest(lambda value: value["review"].update(sha256="0" * 64))
        self.assert_rejected()

    def test_real_reader_rejects_missing_typed_stage(self):
        self.f.review["receipts"].pop("final_link")
        self.f.save()
        self.update_manifest(
            lambda value: value.update(review=fixture.ref(self.f.path))
        )
        self.assert_rejected()

    def test_current_adapter_path_and_digest_required(self):
        self.f.review["build_inputs"]["builder"] = fixture.ref(self.manifest)
        self.f.save()
        self.update_manifest(
            lambda value: value.update(review=fixture.ref(self.f.path))
        )
        self.assert_rejected()

    def test_output_must_be_fresh(self):
        self.output.mkdir(mode=0o700)
        self.assert_rejected()

    def test_output_must_be_inside_explicit_build_root(self):
        self.args.build_root = self.f.external / "outside-build-root"
        self.assert_rejected()

    def test_output_cannot_be_a_source_or_sdk_directory(self):
        self.args.build_root = self.f.sdk / "imported"
        with mock.patch.dict(os.environ, {"BUILD_ROOT": str(self.f.external)}):
            self.assert_rejected()

    def test_output_parent_alias_is_rejected(self):
        alias = self.f.external / "aliased-builds"
        alias.symlink_to(self.allowed, target_is_directory=True)
        self.args.build_root = alias / "imported"
        self.assert_rejected()

    def test_binding_drift_prevents_positive_publication(self):
        self.current_binding.side_effect = [
            self.f.binding,
            {"connector_rust_source_sha256": "b" * 64},
        ]
        self.assert_rejected()

    def test_receipt_drift_after_first_selection_prevents_publication(self):
        original = reader.select_artifacts
        count = 0

        def mutate_after_first(*arguments):
            nonlocal count
            selected = original(*arguments)
            count += 1
            if count == 1:
                Path(self.f.receipts["source_calls"]["path"]).write_bytes(b"{}\n")
            return selected

        with mock.patch.object(
            reader, "select_artifacts", side_effect=mutate_after_first
        ):
            self.assert_rejected()

    def test_manifest_drift_after_selection_prevents_publication(self):
        original = reader.select_artifacts

        def mutate_manifest(*arguments):
            selected = original(*arguments)
            self.manifest.write_bytes(b"{}\n")
            return selected

        with mock.patch.object(reader, "select_artifacts", side_effect=mutate_manifest):
            self.assert_rejected()

    def test_review_drift_after_selection_prevents_publication(self):
        original = reader.select_artifacts

        def mutate_review(*arguments):
            selected = original(*arguments)
            self.f.path.write_bytes(b"{}\n")
            return selected

        with mock.patch.object(reader, "select_artifacts", side_effect=mutate_review):
            self.assert_rejected()

    def selected_context(self):
        nested = self.f.parent / "modules/ModSecurity-test-Framework"
        nested.mkdir(mode=0o700, parents=True)
        return SimpleNamespace(
            connector=self.f.parent,
            tests=nested,
            profile="lighttpd-rust-patched-native",
        )

    def test_existing_context_and_identity_checks_are_invoked(self):
        selected = self.selected_context()
        with (
            mock.patch.object(sys, "path", list(sys.path)),
            mock.patch.object(
                connector_context.ConnectorContext,
                "from_environment",
                return_value=selected,
            ) as context_call,
            mock.patch.object(
                connector_context, "validate_framework_checkout"
            ) as frame_call,
            mock.patch.object(
                native_common, "_binding", return_value=self.f.binding
            ) as binding_call,
        ):
            runtime = self.api.load_runtime()
            self.assertIs(runtime.reader, reader)
            self.assertEqual(runtime.binding(), self.f.binding)
        self.assertEqual(context_call.call_count, 2)
        frame_call.assert_called_once_with()
        binding_call.assert_called_once_with(selected)

    def test_foreign_context_or_new_profile_is_rejected(self):
        selected = self.selected_context()
        for field, value in [
            ("connector", self.f.external),
            ("tests", self.f.framework),
            ("profile", "lighttpd-rust-host-abi2"),
        ]:
            with self.subTest(field=field):
                other = SimpleNamespace(**{**vars(selected), field: value})
                with (
                    mock.patch.object(sys, "path", list(sys.path)),
                    mock.patch.object(
                        connector_context.ConnectorContext,
                        "from_environment",
                        return_value=other,
                    ),
                    self.assertRaises(ValueError),
                ):
                    self.api.load_runtime()

    def test_context_drift_stops_before_binding(self):
        selected = self.selected_context()
        other = SimpleNamespace(**{**vars(selected), "profile": "different"})
        with (
            mock.patch.object(sys, "path", list(sys.path)),
            mock.patch.object(
                connector_context.ConnectorContext,
                "from_environment",
                side_effect=[selected, other],
            ),
            mock.patch.object(native_common, "_binding") as binding_call,
        ):
            runtime = self.api.load_runtime()
            with self.assertRaises(ValueError):
                runtime.binding()
        binding_call.assert_not_called()

    def test_cli_prints_only_import_result_after_real_reader_validation(self):
        output = io.StringIO()
        with (
            mock.patch.object(self.api, "load_runtime", return_value=self.runtime),
            mock.patch(
                "subprocess.Popen", side_effect=AssertionError("no tools or Host")
            ),
            contextlib.redirect_stdout(output),
        ):
            self.api.main(
                [
                    "--import-manifest",
                    str(self.manifest),
                    "--import-manifest-sha256",
                    self.args.import_manifest_sha256,
                    "--build-root",
                    str(self.output),
                ]
            )
        result = json.loads(output.getvalue())
        self.assertIs(result["imported"], True)
        self.assertIs(result["fresh_build_performed"], False)
        self.assertIs(result["http_executed"], False)
        self.assertEqual(
            Path(result["build_review"]).read_bytes(), self.f.path.read_bytes()
        )

    def test_cli_failure_has_no_positive_output(self):
        output = io.StringIO()
        with (
            mock.patch.object(self.api, "load_runtime", return_value=self.runtime),
            contextlib.redirect_stderr(output),
            self.assertRaises(SystemExit) as stopped,
        ):
            self.api.main(
                [
                    "--import-manifest",
                    str(self.manifest),
                    "--import-manifest-sha256",
                    "0" * 64,
                    "--build-root",
                    str(self.output),
                ]
            )
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn("Rust-host review import failed", output.getvalue())
        self.assertFalse((self.output / "build-review.json").exists())

    def test_publication_never_overwrites_a_competing_file(self):
        original = reader.select_artifacts
        calls = 0

        def place_competing_file(*arguments):
            nonlocal calls
            selected = original(*arguments)
            calls += 1
            if calls == 2:
                (self.output / "build-review.json").write_bytes(b"competing-file\n")
            return selected

        with (
            mock.patch.object(
                reader, "select_artifacts", side_effect=place_competing_file
            ),
            self.assertRaises(FileExistsError),
        ):
            self.run_import()
        self.assertEqual(
            (self.output / "build-review.json").read_bytes(), b"competing-file\n"
        )
        self.assertEqual(
            (self.output / ".build-review.pending").read_bytes(),
            self.f.path.read_bytes(),
        )


if __name__ == "__main__":
    unittest.main()
