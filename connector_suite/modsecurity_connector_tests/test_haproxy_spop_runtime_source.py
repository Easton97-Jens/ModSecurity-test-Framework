"""The SPOP runtime reader must reproduce one translation unit from either layout."""
from pathlib import Path
import os
import tempfile
import unittest

from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import (
    expand_runtime_text,
    runtime_file_containing,
    runtime_part_paths,
)

RUNTIME_NAME = "haproxy_spop_diagnostic_runtime.c"


class HaproxySpopRuntimeSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="haproxy-spop-runtime-source-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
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
