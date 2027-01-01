"""On-demand real mount-namespace regression for borrowed product checkouts.

Run as root inside a private mount namespace, with RUNNER_TEMP on external
storage. This specialist fixture is not part of the automatic case inventory.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from modsecurity_test_framework import connector_integration as integration
from modsecurity_test_framework import product_contracts as contracts


class ReadonlyProductSources(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            raise PermissionError("BLOCKED: this fixture requires an isolated root mount namespace")
        if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
            raise PermissionError("BLOCKED: run with unshare --mount --propagation private")
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "selected-product"
        self.root.mkdir(mode=0o755)
        self.git("init", "-q")
        (self.root / "Cargo.toml").write_bytes(b"[workspace]\nresolver = '2'\n")
        self.git("add", "--", "Cargo.toml")
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "core.hooksPath=/dev/null", "commit", "-qm", "selected source",
        )
        self.revision = self.git("rev-parse", "HEAD").strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").strip().decode()
        self.tree_bytes = self.git("cat-file", "tree", self.tree)
        for directory, _, filenames in os.walk(self.root):
            for name in filenames:
                os.chown(Path(directory) / name, 65534, 65534)
            os.chown(directory, 65534, 65534)

    def git(self, *arguments):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(self.root), *arguments],
            env=integration.git_environment(), stderr=subprocess.PIPE, timeout=30,
        )

    def mount_readonly(self):
        subprocess.run(["mount", "--bind", str(self.root), str(self.root)], check=True)
        self.addCleanup(
            subprocess.run, ["umount", str(self.root)], check=True,
        )
        subprocess.run(
            ["mount", "-o", "remount,bind,ro", str(self.root)], check=True,
        )
        self.assertTrue(os.statvfs(self.root).f_flag & os.ST_RDONLY)
        with self.assertRaises(OSError):
            (self.root / "Cargo.toml").open("ab")

    def test_selected_readonly_repository_keeps_native_git_identity(self):
        self.mount_readonly()
        self.assertEqual(integration.git(self.root, "rev-parse", "HEAD").strip(), self.revision)
        self.assertEqual(
            integration.git_object_identity("tree", self.tree_bytes, repository=self.root),
            self.tree,
        )

    def test_authenticated_readonly_file_can_belong_to_checkout_owner(self):
        self.mount_readonly()
        data, info = contracts._read(self.root, "Cargo.toml")
        self.assertEqual(data, b"[workspace]\nresolver = '2'\n")
        self.assertEqual(info.st_uid, self.root.stat().st_uid)

    def test_writable_foreign_checkout_is_not_admitted(self):
        with self.assertRaises(integration.IntegrationError):
            integration.git(self.root, "rev-parse", "HEAD")
        with self.assertRaises(contracts.ProductContractError):
            contracts._read(self.root, "Cargo.toml")

    def test_other_file_owner_on_readonly_source_is_not_admitted(self):
        os.chown(self.root / "Cargo.toml", 65533, 65533)
        self.mount_readonly()
        with self.assertRaises(contracts.ProductContractError):
            contracts._read(self.root, "Cargo.toml")


if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        return unittest.TestSuite()


if __name__ == "__main__":
    unittest.main()
