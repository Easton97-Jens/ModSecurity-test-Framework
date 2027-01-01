"""On-demand source projection behavior; no compiler, build or host proof."""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

from modsecurity_test_framework.connector_context import (
    connector_root,
    load_source,
    source_path,
)


VERSION = "1.4.85"
TOOL = "modsecurity-connectors/lighttpd/host-abi/tools/project_sdk.py"
HEADERS = (
    "src/http_chunk.h",
    "src/plugin.h",
    "src/plugins.h",
    "src/request.h",
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class LighttpdRustSdkProjectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="lighttpd-sdk-projection-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.archive = self.root / "lighttpd-fixture.tar"
        self.patch = self.root / "declarations-only.patch"
        self.output = self.root / "projected-source"
        self.files = {
            "COPYING": b"Fixture license text.\n",
            "README": b"A complete small external source fixture.\n",
            "doc/notes.txt": b"Keep every original source member.\n",
            "src/http_chunk.c": b"int selected_external_fixture(void) { return 7; }\n",
            "src/other.h": b"/* Unchanged external header. */\n",
        }
        for name in HEADERS:
            stem = Path(name).stem
            self.files[name] = (
                f"/* External {stem} declarations. */\nint fixture_{stem}(void);\n"
            ).encode()
        self.projected = dict(self.files)
        for name in HEADERS:
            stem = Path(name).stem
            self.projected[name] += f"int fixture_sdk_{stem}(void);\n".encode()
        self.write_archive()
        self.write_patch()

    def api(self):
        parent = connector_root()
        return load_source(source_path(TOOL, root=parent))

    def write_archive(self, extra_members=()):
        prefix = f"lighttpd-{VERSION}"
        with tarfile.open(self.archive, "w", format=tarfile.PAX_FORMAT) as archive:
            for name in (prefix, prefix + "/src", prefix + "/doc", prefix + "/empty"):
                info = tarfile.TarInfo(name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            for name, data in [
                *(
                    (prefix + "/" + name, data)
                    for name, data in sorted(self.files.items())
                ),
                *extra_members,
            ]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(data))
        self.archive_sha256 = digest(self.archive.read_bytes())

    def write_patch(self, changes=None):
        changes = changes or {name: self.projected[name] for name in HEADERS}
        content = "".join(
            "".join(
                difflib.unified_diff(
                    self.files[name].decode().splitlines(keepends=True),
                    data.decode().splitlines(keepends=True),
                    fromfile="a/" + name,
                    tofile="b/" + name,
                )
            )
            for name, data in changes.items()
        )
        self.patch.write_text(content)

    def tree(self):
        result = {}
        for path in self.root.rglob("*"):
            name = path.relative_to(self.root).as_posix()
            result[name] = path.read_bytes() if path.is_file() else None
        return result

    def assert_rejected(self, *, output=None, expected_sha256=None):
        api = self.api()
        before = self.tree()
        with self.assertRaises(api.ProjectionError):
            api.project_sdk(
                self.archive,
                expected_sha256 or self.archive_sha256,
                self.patch,
                self.output if output is None else output,
                version=VERSION,
            )
        self.assertEqual(self.tree(), before)

    def test_complete_projection_preserves_every_original_member_except_four_headers(
        self,
    ):
        api = self.api()
        with mock.patch(
            "subprocess.Popen",
            side_effect=AssertionError("projection must not run tools"),
        ):
            receipt = api.project_sdk(
                self.archive,
                self.archive_sha256,
                self.patch,
                self.output,
                version=VERSION,
            )
        actual = {
            path.relative_to(self.output).as_posix(): path.read_bytes()
            for path in self.output.rglob("*")
            if path.is_file()
        }
        self.assertEqual(actual, self.projected)
        directories = {
            path.relative_to(self.output).as_posix()
            for path in self.output.rglob("*")
            if path.is_dir()
        }
        self.assertEqual(directories, {"src", "doc", "empty"})
        self.assertEqual(actual["src/http_chunk.c"], self.files["src/http_chunk.c"])
        self.assertEqual(receipt["schema"], "lighttpd-abi2-sdk-source-projection/v1")
        self.assertEqual(receipt["status"], "SOURCE_PROJECTION_VERIFIED")
        self.assertEqual(receipt["version"], VERSION)
        self.assertEqual(receipt["archive_sha256"], self.archive_sha256)
        self.assertEqual(
            receipt["declarations_patch_sha256"], digest(self.patch.read_bytes())
        )
        self.assertEqual(receipt["source_root"], str(self.output))
        self.assertEqual(receipt["changed_headers"], sorted(HEADERS))
        self.assertEqual(receipt["release_file_count"], len(self.files))
        self.assertEqual(
            receipt["release_file_sha256"],
            {name: digest(data) for name, data in self.files.items()},
        )
        self.assertEqual(
            receipt["projected_file_sha256"],
            {name: digest(data) for name, data in self.projected.items()},
        )
        self.assertIs(receipt["build_executed"], False)
        self.assertIs(receipt["host_executed"], False)

    def test_wrong_archive_hash_is_rejected_without_writing(self):
        self.assert_rejected(expected_sha256="0" * 64)

    def test_additional_header_change_is_rejected_without_writing(self):
        changes = {name: self.projected[name] for name in HEADERS}
        changes["src/other.h"] = b"/* A fifth header must stay unchanged. */\n"
        self.write_patch(changes)
        self.assert_rejected()

    def test_c_implementation_change_is_rejected_without_writing(self):
        changes = {name: self.projected[name] for name in HEADERS}
        changes["src/http_chunk.c"] = self.files["src/http_chunk.c"].replace(b"7", b"8")
        self.write_patch(changes)
        self.assert_rejected()

    def test_missing_one_required_header_change_is_rejected_without_writing(self):
        self.write_patch({name: self.projected[name] for name in HEADERS[:-1]})
        self.assert_rejected()

    def test_nonmatching_patch_context_is_rejected_without_writing(self):
        self.patch.write_text(
            self.patch.read_text().replace(
                "int fixture_http_chunk(void);",
                "int different_fixture_context(void);",
                1,
            )
        )
        self.assert_rejected()

    def test_existing_output_directory_is_preserved(self):
        self.output.mkdir()
        (self.output / "sentinel").write_bytes(b"Do not replace an existing output.\n")
        self.assert_rejected()

    def test_relative_output_is_rejected_without_writing(self):
        with contextlib.chdir(self.root):
            self.assert_rejected(output=Path("relative-source"))

    def test_parent_component_output_is_rejected_without_writing(self):
        self.assert_rejected(output=self.root / "uncreated" / ".." / "projected-source")

    def test_parent_component_archive_member_is_rejected_without_writing(self):
        self.write_archive(
            ((f"lighttpd-{VERSION}/../projection-escape.txt", b"fixture"),)
        )
        self.assert_rejected()
        self.assertFalse((self.root / "projection-escape.txt").exists())

    def test_absolute_archive_member_is_rejected_without_writing(self):
        escaped = self.root / "absolute-projection-member.txt"
        self.write_archive(((str(escaped), b"fixture"),))
        self.assert_rejected()
        self.assertFalse(escaped.exists())


if os.environ.get("ON_DEMAND_TESTS") != "1":
    LighttpdRustSdkProjectionTests = unittest.skip(
        "explicit source-projection selection requires ON_DEMAND_TESTS=1"
    )(LighttpdRustSdkProjectionTests)


if __name__ == "__main__":
    unittest.main()
