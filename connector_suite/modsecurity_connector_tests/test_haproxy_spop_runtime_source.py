"""The SPOP runtime reader must reproduce one source text from every layout."""
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
import io
import os
import tempfile
import unittest

from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import (
    definition_index,
    expand_runtime_text,
    main,
    runtime_file_containing,
    runtime_part_paths,
    runtime_translation_units,
    runtime_unity_header,
    runtime_unity_includes,
    write_runtime_unity_header,
)

RUNTIME_NAME = "haproxy_spop_diagnostic_runtime.c"


class HaproxySpopRuntimeSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="haproxy-spop-runtime-source-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "src"
        self.directory.mkdir()
        self.runtime = self.directory / RUNTIME_NAME

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_unsplit_runtime_is_returned_unchanged(self) -> None:
        self.write(RUNTIME_NAME, "#include <stdio.h>\nstatic int a(void) { return 1; }\n")
        self.assertEqual(expand_runtime_text(self.runtime), self.runtime.read_text())
        self.assertEqual(runtime_part_paths(self.runtime), (self.runtime,))

    def test_parts_are_inlined_in_include_order(self) -> None:
        self.write("haproxy_spop_runtime_types.h", "typedef int t;\n")
        self.write("haproxy_spop_runtime_wire.h", "static t b(void) { return 2; }")
        self.write(RUNTIME_NAME, '#include <stdio.h>\n#include "haproxy_spop_runtime_types.h"\n'
                   '#include "haproxy_spop_runtime_wire.h"\nint main(void) { return b(); }\n')
        self.assertEqual(
            expand_runtime_text(self.runtime),
            "#include <stdio.h>\ntypedef int t;\nstatic t b(void) { return 2; }\n"
            "int main(void) { return b(); }\n",
        )
        self.assertEqual([path.name for path in runtime_part_paths(self.runtime)],
                         [RUNTIME_NAME, "haproxy_spop_runtime_types.h", "haproxy_spop_runtime_wire.h"])

    def test_other_includes_stay_in_place(self) -> None:
        self.write(RUNTIME_NAME, '#include "haproxy_modsecurity_binding.h"\n'
                   '#include "haproxy_spop_response_companion_backend.h"\n')
        self.assertEqual(expand_runtime_text(self.runtime), self.runtime.read_text())

    def test_missing_symlinked_or_repeated_parts_are_rejected(self) -> None:
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_types.h"\n')
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        outside = self.write("outside.h", "typedef int t;\n")
        os.symlink(outside, self.directory / "haproxy_spop_runtime_types.h")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        (self.directory / "haproxy_spop_runtime_types.h").unlink()
        self.write("haproxy_spop_runtime_types.h", "typedef int t;\n")
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_types.h"\n'
                   '#include "haproxy_spop_runtime_types.h"\n')
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)

    def test_empty_runtime_or_part_is_rejected(self) -> None:
        self.write(RUNTIME_NAME, "")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_types.h"\nint main(void) { return 0; }\n')
        self.write("haproxy_spop_runtime_types.h", "")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        self.write("haproxy_spop_runtime_types.h", "\n  \n")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        with self.assertRaises(ValueError):
            runtime_file_containing(self.runtime, "int main")

    def test_undecodable_part_is_rejected(self) -> None:
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_types.h"\n')
        (self.directory / "haproxy_spop_runtime_types.h").write_bytes(b"typedef int t; /* \xff */\n")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)

    def test_parts_cannot_include_parts(self) -> None:
        self.write("haproxy_spop_runtime_wire.h", "static int b(void) { return 2; }\n")
        self.write("haproxy_spop_runtime_types.h", '#include "haproxy_spop_runtime_wire.h"\n')
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_types.h"\n')
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)

    def write_makefile(self, *names: str) -> None:
        listed = " ".join(f"src/{name}" for name in names)
        (self.directory.parent / "Makefile").write_text(
            f"OTHER := x\nSPOP_RUNTIME_SOURCES := {listed}\n", encoding="utf-8")

    def write_module_layout(self) -> None:
        self.write("haproxy_spop_runtime_types.h", "typedef int t;\n")
        self.write("haproxy_spop_runtime_internal.h",
                   '#include "haproxy_spop_runtime_types.h"\nt b(void);\nt c(void);\n')
        self.write("haproxy_spop_runtime_wire.c",
                   '#include "haproxy_spop_runtime_internal.h"\nt b(void) { return 2; }\n')
        self.write("haproxy_spop_runtime_config.c",
                   '#include "haproxy_spop_runtime_internal.h"\nt c(void) { return b(); }')
        self.write(RUNTIME_NAME, '#include <stdio.h>\n#include "haproxy_spop_runtime_internal.h"\n'
                   "int main(void) { return c(); }\n")
        self.write_makefile(RUNTIME_NAME, "haproxy_spop_runtime_wire.c",
                            "haproxy_spop_runtime_config.c")

    def test_modules_take_the_place_of_parts_in_build_order(self) -> None:
        self.write_module_layout()
        self.assertEqual(
            expand_runtime_text(self.runtime),
            "#include <stdio.h>\ntypedef int t;\nt b(void);\nt c(void);\n"
            "t b(void) { return 2; }\n"
            "t c(void) { return b(); }\n"
            "int main(void) { return c(); }\n",
        )
        modules = ("haproxy_spop_runtime_wire.c", "haproxy_spop_runtime_config.c")
        self.assertEqual([path.name for path in runtime_part_paths(self.runtime)],
                         [RUNTIME_NAME, "haproxy_spop_runtime_internal.h",
                          "haproxy_spop_runtime_types.h", *modules])
        self.assertEqual([path.name for path in runtime_translation_units(self.runtime)],
                         [RUNTIME_NAME, *modules])
        self.assertEqual(runtime_unity_includes(self.runtime).splitlines(),
                         [f'#include "{self.directory / name}"' for name in (RUNTIME_NAME, *modules)])
        self.assertEqual(runtime_file_containing(self.runtime, "t b(void) {"),
                         self.directory / "haproxy_spop_runtime_wire.c")

    def test_definition_index_skips_prototypes_and_ignores_linkage(self) -> None:
        self.write_module_layout()
        source = expand_runtime_text(self.runtime)
        self.assertEqual(definition_index(source, "t c("), source.index("t c(void) {"))
        old = "static t c(void);\nstatic t c(void) { return 1; }\n"
        self.assertEqual(definition_index(old, "t c("), old.index("static t c(void) {"))
        self.assertEqual(definition_index(source + source, "t b(", source.index("int main")),
                         len(source) + source.index("t b(void) {"))
        with self.assertRaises(ValueError):
            definition_index(source, "t d(")

    def test_makefile_must_list_exactly_the_modules_on_disk(self) -> None:
        self.write_module_layout()
        for names in ((RUNTIME_NAME, "haproxy_spop_runtime_wire.c"),
                      ("haproxy_spop_runtime_wire.c", RUNTIME_NAME, "haproxy_spop_runtime_config.c"),
                      (RUNTIME_NAME, "haproxy_spop_runtime_wire.c", "haproxy_spop_runtime_config.c",
                       "haproxy_spop_runtime_wire.c")):
            self.write_makefile(*names)
            with self.subTest(names=names), self.assertRaises(ValueError):
                runtime_part_paths(self.runtime)
        (self.directory.parent / "Makefile").write_text("OTHER := x\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        (self.directory.parent / "Makefile").unlink()
        with self.assertRaises(ValueError):
            runtime_translation_units(self.runtime)

    def test_broken_module_layouts_are_rejected(self) -> None:
        self.write_module_layout()
        self.write("haproxy_spop_runtime_wire.c", "\n")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        (self.directory / "haproxy_spop_runtime_wire.c").unlink()
        outside = self.write("outside.c", "int b(void) { return 2; }\n")
        os.symlink(outside, self.directory / "haproxy_spop_runtime_wire.c")
        with self.assertRaises(ValueError):
            runtime_translation_units(self.runtime)
        (self.directory / "haproxy_spop_runtime_wire.c").unlink()
        self.write("haproxy_spop_runtime_wire.c",
                   '#include "haproxy_spop_runtime_internal.h"\n'
                   '#include "haproxy_spop_runtime_internal.h"\n')
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        self.write("haproxy_spop_runtime_wire.c", '#include "haproxy_spop_runtime_absent.h"\n')
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)
        self.write("haproxy_spop_runtime_wire.c", "int b(void) { return 2; }\n")
        self.write(RUNTIME_NAME, "int main(void) { return 0; }\n")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)

    def test_script_prints_the_unity_header_of_connector_root(self) -> None:
        root = self.directory.parent / "parent"
        self.directory = root / "connectors/haproxy/src"
        self.directory.mkdir(parents=True)
        self.runtime = self.directory / RUNTIME_NAME
        self.write_module_layout()
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": str(root)}), redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertEqual(output.getvalue(), runtime_unity_header(self.runtime))
        self.assertEqual(output.getvalue().splitlines()[1:],
                         runtime_unity_includes(self.runtime).splitlines())
        header = write_runtime_unity_header(self.runtime, root)
        self.assertEqual(header.read_text(encoding="utf-8"), output.getvalue())
        errors = io.StringIO()
        with redirect_stderr(errors), redirect_stdout(io.StringIO()) as rejected:
            self.assertEqual(main([str(self.runtime)]), 2)
            with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": ""}):
                self.assertEqual(main([]), 1)
            (self.directory / "haproxy_spop_runtime_wire.c").unlink()
            with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": str(root)}):
                self.assertEqual(main([]), 1)
        self.assertEqual(rejected.getvalue(), "")
        self.assertIn("CONNECTOR_ROOT is required", errors.getvalue())
        self.assertEqual(errors.getvalue().count("SPOP runtime unity header: FAIL:"), 2)

    def test_fragment_holder_must_be_unique(self) -> None:
        part = self.write("haproxy_spop_runtime_config.h", "static int config_set(void) { return 0; }\n")
        self.write(RUNTIME_NAME, '#include "haproxy_spop_runtime_config.h"\nint config_set_count;\n')
        self.assertEqual(runtime_file_containing(self.runtime, "static int config_set("), part)
        self.assertEqual(runtime_file_containing(self.runtime, "config_set_count"), self.runtime)
        with self.assertRaises(ValueError):
            runtime_file_containing(self.runtime, "config_set")
        with self.assertRaises(ValueError):
            runtime_file_containing(self.runtime, "absent fragment")


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
