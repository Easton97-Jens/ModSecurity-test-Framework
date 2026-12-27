"""The Common runtime reader must reproduce one source text from every layout."""
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
import io
import os
import tempfile
import unittest

from modsecurity_connector_ci.lib.common_runtime_source import (
    definition_index,
    expand_runtime_text,
    main,
    runtime_file_containing,
    runtime_file_defining,
    runtime_part_paths,
    runtime_source_names,
    runtime_translation_units,
    runtime_unity_header,
    runtime_unity_includes,
    write_runtime_unity_header,
)

RUNTIME_NAME = "msconnector_runtime.c"


class CommonRuntimeSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="common-runtime-source-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "common/runtime"
        self.directory.mkdir(parents=True)
        self.runtime = self.directory / RUNTIME_NAME

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def write_module_layout(self) -> None:
        self.write("msconnector_runtime_internal.h",
                   "static int step(void);\nstatic int load(void);\n")
        self.write("msconnector_runtime_wire.c",
                   '#include "msconnector_runtime_internal.h"\n'
                   "static int step(void) { return 2; }\n")
        self.write("msconnector_runtime_config.c",
                   '#include "msconnector_runtime_internal.h"\n'
                   "static int load(void) { return step(); }")
        self.write(RUNTIME_NAME,
                   "/* SPDX-License-Identifier: Apache-2.0 */\n"
                   "/*\n"
                   " * Common runtime: shared helpers.\n"
                   " *\n"
                   " * This file and the modules below compile separately and share\n"
                   " * msconnector_runtime_internal.h. Modules, in source order:\n"
                   " *\n"
                   " *   msconnector_runtime_wire.c        wire helpers\n"
                   " *   msconnector_runtime_config.c      configuration\n"
                   " */\n"
                   '#include "msconnector_runtime_internal.h"\n'
                   "int run(void) { return step() + load(); }\n")

    def test_unsplit_runtime_is_returned_unchanged(self) -> None:
        self.write(RUNTIME_NAME, "/* SPDX-License-Identifier: Apache-2.0 */\n"
                   "static int a(void) { return 1; }\n")
        self.assertEqual(expand_runtime_text(self.runtime), self.runtime.read_text())
        self.assertEqual(runtime_part_paths(self.runtime), (self.runtime,))
        self.assertEqual(runtime_translation_units(self.runtime), (self.runtime,))
        self.assertEqual(runtime_source_names(self.root),
                         ["common/runtime/" + RUNTIME_NAME])

    def test_unsplit_runtime_must_not_include_a_private_header(self) -> None:
        self.write("msconnector_runtime_internal.h", "static int step(void);\n")
        self.write(RUNTIME_NAME, '#include "msconnector_runtime_internal.h"\n')
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)

    def test_modules_take_the_place_of_their_list_order(self) -> None:
        self.write_module_layout()
        header = self.directory / "msconnector_runtime_internal.h"
        self.assertEqual(
            expand_runtime_text(self.runtime),
            "/* SPDX-License-Identifier: Apache-2.0 */\n"
            "/*\n"
            " * Common runtime: shared helpers.\n"
            " *\n"
            " * This file and the modules below compile separately and share\n"
            " * msconnector_runtime_internal.h. Modules, in source order:\n"
            " *\n"
            " *   msconnector_runtime_wire.c        wire helpers\n"
            " *   msconnector_runtime_config.c      configuration\n"
            " */\n"
            + header.read_text()
            + "int run(void) { return step() + load(); }\n"
            "static int step(void) { return 2; }\n"
            "static int load(void) { return step(); }\n",
        )
        modules = ("msconnector_runtime_wire.c", "msconnector_runtime_config.c")
        self.assertEqual([path.name for path in runtime_part_paths(self.runtime)],
                         [RUNTIME_NAME, "msconnector_runtime_internal.h", *modules])
        self.assertEqual([path.name for path in runtime_translation_units(self.runtime)],
                         [RUNTIME_NAME, *modules])
        self.assertEqual(runtime_source_names(self.root),
                         ["common/runtime/" + name for name in (RUNTIME_NAME, *modules)])
        self.assertEqual(runtime_unity_includes(self.runtime).splitlines(),
                         [f'#include "{self.directory / name}"' for name in (RUNTIME_NAME, *modules)])
        self.assertEqual(runtime_file_containing(self.runtime, "static int step(void) {"),
                         self.directory / "msconnector_runtime_wire.c")
        self.assertEqual(runtime_file_defining(self.runtime, "static int load(void)"),
                         self.directory / "msconnector_runtime_config.c")

    def test_module_list_must_match_the_directory(self) -> None:
        self.write_module_layout()
        originals = (self.directory / "msconnector_runtime_config.c").read_text()
        for text in ("", "\n"):
            self.write("msconnector_runtime_config.c", text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                runtime_part_paths(self.runtime)
        (self.directory / "msconnector_runtime_config.c").unlink()
        with self.assertRaises(ValueError):
            runtime_translation_units(self.runtime)
        outside = self.write("outside.c", "static int load(void) { return 1; }\n")
        os.symlink(outside, self.directory / "msconnector_runtime_config.c")
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)
        (self.directory / "msconnector_runtime_config.c").unlink()
        self.write("msconnector_runtime_config.c", originals)
        self.write("msconnector_runtime_extra.c",
                   '#include "msconnector_runtime_internal.h"\n')
        with self.assertRaises(ValueError):
            runtime_translation_units(self.runtime)
        (self.directory / "msconnector_runtime_extra.c").unlink()
        listed = self.runtime.read_text().replace(
            " *   msconnector_runtime_config.c      configuration\n",
            " *   msconnector_runtime_config.c      configuration\n"
            " *   msconnector_runtime_config.c      repeated\n")
        self.runtime.write_text(listed, encoding="utf-8")
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)
        self.runtime.write_text(listed.replace(
            " *   msconnector_runtime_config.c      repeated\n", ""), encoding="utf-8")
        self.assertEqual([path.name for path in runtime_part_paths(self.runtime)],
                         [RUNTIME_NAME, "msconnector_runtime_internal.h",
                          "msconnector_runtime_wire.c", "msconnector_runtime_config.c"])

    def test_broken_module_layouts_are_rejected(self) -> None:
        self.write_module_layout()
        wire = self.directory / "msconnector_runtime_wire.c"
        wire.write_text('#include "msconnector_runtime_internal.h"\n'
                        '#include "msconnector_runtime_internal.h"\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        wire.write_text('#include "msconnector_runtime_absent.h"\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)
        wire.write_text("static int step(void) { return 2; }\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            expand_runtime_text(self.runtime)
        self.write(RUNTIME_NAME, "/* no module list */\n"
                   '#include "msconnector_runtime_internal.h"\n')
        with self.assertRaises(ValueError):
            runtime_part_paths(self.runtime)

    def test_definition_index_skips_prototypes_and_ignores_linkage(self) -> None:
        self.write_module_layout()
        source = expand_runtime_text(self.runtime)
        self.assertEqual(definition_index(source, "static int step("),
                         source.index("static int step(void) {"))
        shared = "int load(void);\nstatic int load(void) { return 1; }\n"
        self.assertEqual(definition_index(shared, "int load("),
                         shared.index("static int load(void) {"))
        first_run = source.index("int run(void) {")
        self.assertEqual(definition_index(source + source, "int run(", first_run + 1),
                         len(source) + first_run)
        with self.assertRaises(ValueError):
            definition_index(source, "int absent(")

    def test_fragment_holder_must_be_unique(self) -> None:
        self.write_module_layout()
        self.assertEqual(runtime_file_containing(self.runtime, "int run(void)"),
                         self.runtime)
        self.assertEqual(runtime_file_containing(self.runtime, "return step();"),
                         self.directory / "msconnector_runtime_config.c")
        with self.assertRaises(ValueError):
            runtime_file_containing(self.runtime, "msconnector_runtime_internal.h")
        with self.assertRaises(ValueError):
            runtime_file_containing(self.runtime, "absent fragment")

    def test_script_prints_the_unity_header_of_connector_root(self) -> None:
        self.write_module_layout()
        output = io.StringIO()
        with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": str(self.root)}), redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertEqual(output.getvalue(), runtime_unity_header(self.runtime))
        self.assertEqual(output.getvalue().splitlines()[1:],
                         runtime_unity_includes(self.runtime).splitlines())
        header = write_runtime_unity_header(self.runtime, self.root)
        self.assertEqual(header.read_text(encoding="utf-8"), output.getvalue())
        self.assertEqual(header.name, "msconnector_runtime_unity.h")
        errors = io.StringIO()
        with redirect_stderr(errors), redirect_stdout(io.StringIO()) as rejected:
            self.assertEqual(main([str(self.runtime)]), 2)
            with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": ""}):
                self.assertEqual(main([]), 1)
            (self.directory / "msconnector_runtime_wire.c").unlink()
            with mock.patch.dict(os.environ, {"CONNECTOR_ROOT": str(self.root)}):
                self.assertEqual(main([]), 1)
        self.assertEqual(rejected.getvalue(), "")
        self.assertIn("CONNECTOR_ROOT is required", errors.getvalue())
        self.assertEqual(errors.getvalue().count("Common runtime unity header: FAIL:"), 2)


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
