"""Compile real Common init/merge with Apache's effective Phase4 resolver."""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, test_root


class ApachePhase4ConfigDefaultsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = connector_root()
        compiler = shlex.split(os.environ.get("CC", "cc"))
        apr = shutil.which("apr-1-config")
        if not compiler or shutil.which(compiler[0]) is None or apr is None:
            raise RuntimeError(
                "a real C compiler and APR development files are required "
                "for the config regression"
            )
        apr_flags = shlex.split(
            subprocess.run(
                [apr, "--includes", "--cppflags", "--cflags"],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
        )
        temporary = tempfile.TemporaryDirectory(prefix="apache-phase4-config-")
        cls.addClassCleanup(temporary.cleanup)
        cls.binary = Path(temporary.name) / "phase4-config"
        probe = test_root() / "connector_suite/modsecurity_connector_tests/apache_phase4_config_probe.c"
        command = [*compiler, "-std=c17", "-Wall", "-Wextra", "-Werror", "-UNDEBUG",
                   *apr_flags,
                   "-I", str(root / "common/include"),
                   "-I", str(root / "connectors/apache/src"),
                   str(probe), str(root / "common/src/config.c"),
                   str(root / "common/src/block_statuses.c"),
                   str(root / "common/src/http_status.c"), "-o", str(cls.binary)]
        compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if compiled.returncode:
            raise AssertionError("Apache config probe compile failed:\n" + compiled.stderr)

    def observe(self, case):
        result = subprocess.run([str(self.binary), case], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unmerged_unset_resolves_off_without_mutation(self):
        self.observe("unmerged-default")

    def test_explicit_modes_are_preserved_without_mutation(self):
        self.observe("explicit-modes")

    def test_unset_child_preserves_safe_and_strict_inheritance(self):
        self.observe("inheritance")

    def test_explicit_child_off_overrides_safe_and_strict_parent(self):
        self.observe("explicit-off-override")

    def test_merged_unset_configuration_uses_off_default(self):
        self.observe("merged-default")


# Parent default discovery uses the one admitted active-case inventory.
if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
