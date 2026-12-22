"""Keep native self-tests bound to the explicitly selected ModSecurity library."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def load_native_runner():
    spec = importlib.util.spec_from_file_location(
        "native_library_selection_runner", ROOT / "connector_native_tests/run.py"
    )
    if spec is None or spec.loader is None:
        raise AssertionError("native test runner is not loadable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUNNER = load_native_runner()


class NativeLibrarySelectionTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="native-library-selection-")
        self.addCleanup(temporary.cleanup)
        self.library_root = Path(temporary.name).resolve()

    def link_command(
        self, library: Path | None, target: str = "haproxy-spop-runtime"
    ) -> list[str]:
        args = argparse.Namespace(
            target=target, modsecurity_lib=str(library) if library else None
        )
        return RUNNER._native_link_command(
            args, "c++", [Path("a.o")], Path("native-test")
        )

    def test_incomplete_library_directories_are_rejected(self) -> None:
        for names in (
            (),
            ("libmodsecurity.so",),
            ("libmodsecurity.so.3",),
            ("libmodsecurity.so", "libmodsecurity.a"),
        ):
            with self.subTest(names=names):
                for entry in self.library_root.iterdir():
                    entry.unlink()
                for name in names:
                    (self.library_root / name).touch()
                with self.assertRaisesRegex(ValueError, "must contain libmodsecurity"):
                    self.link_command(self.library_root)

    def test_dangling_library_link_is_rejected(self) -> None:
        for name in ("libmodsecurity.so", "libmodsecurity.so.3"):
            (self.library_root / name).symlink_to("libmodsecurity.so.3.0.0")
        with self.assertRaisesRegex(ValueError, "must contain libmodsecurity"):
            self.link_command(self.library_root)

    def test_complete_shared_library_directory_is_selected(self) -> None:
        (self.library_root / "libmodsecurity.so.3.0.0").touch()
        for name in ("libmodsecurity.so", "libmodsecurity.so.3"):
            (self.library_root / name).symlink_to("libmodsecurity.so.3.0.0")
        root = str(self.library_root)
        self.assertEqual(
            self.link_command(self.library_root),
            ["c++", "a.o", "-pthread", "-L", root, "-Xlinker", "-rpath",
             "-Xlinker", root, "-lmodsecurity", "-o", "native-test"],
        )

    def test_static_library_directory_is_selected(self) -> None:
        (self.library_root / "libmodsecurity.a").touch()
        self.assertIn(str(self.library_root), self.link_command(self.library_root))

    def test_targets_without_the_library_ignore_the_directory(self) -> None:
        self.assertNotIn(
            "-lmodsecurity", self.link_command(self.library_root, "envoy-bridge")
        )


if __name__ == "__main__":
    unittest.main()
