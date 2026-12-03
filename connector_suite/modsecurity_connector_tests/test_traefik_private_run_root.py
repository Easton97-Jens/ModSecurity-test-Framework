"""Exercise canonical directory admission without builds or host execution."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import test_root

SCRIPT = test_root() / "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh"
SOURCE = SCRIPT.read_text()
START = SOURCE.index('case "$RUN_DIR" in\n')
END = SOURCE.index('# Reserve one exact local runtime-env destination', START)
DIRECTORY_ADMISSION = SOURCE[START:END]


class TraefikPrivateRunRootTest(unittest.TestCase):
    def run_admission(self, root, profile, raw=None):
        raw = raw or root / "raw" / "fresh"
        env = {**os.environ, "RUN_DIR": str(root / "evidence" / "fresh"),
               "RAW_DIR": str(raw), "CONNECTOR_ROOT": str(root / "checkout"),
               "NO_CRS_PROTOCOL_CLIENT_ARTIFACT_DIR": "", "connector": "traefik",
               "NO_CRS_ARTIFACT_PROFILE": "full_lifecycle", "selection_profile": profile,
               "LOG_DIR": str(root / "logs"), "RESULTS_DIR": str(raw / "results"),
               "STAGE_BUILD_ROOT": str(root / "build")}
        result = subprocess.run(["sh", "-c", "set -eu\numask 022\n" + DIRECTORY_ADMISSION],
                                env=env, text=True, capture_output=True, check=False)
        return result, raw

    def test_named_profiles_create_private_current_user_owned_root(self):
        for profile in ("traefik_native_h1_v1", "traefik_mrc1_h1_v1"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                result, raw = self.run_admission(Path(temporary), profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o700)
                self.assertEqual(raw.stat().st_uid, os.geteuid())
                self.assertTrue((raw / "results").is_dir())

    def test_existing_or_symlink_roots_are_not_reused_or_chmodded(self):
        for profile in ("traefik_native_h1_v1", "traefik_mrc1_h1_v1"):
            for kind in ("directory", "symlink", "dangling", "ancestor"):
                with self.subTest(profile=profile, kind=kind), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    target = root / "target"
                    target.mkdir(mode=0o755)
                    raw = root / "raw"
                    if kind == "directory":
                        raw.mkdir(mode=0o755)
                    elif kind == "ancestor":
                        raw.symlink_to(target, target_is_directory=True)
                        raw = raw / "fresh"
                    else:
                        raw.symlink_to(target if kind == "symlink" else root / "missing", target_is_directory=True)
                    result, _ = self.run_admission(root, profile, raw)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
                    self.assertFalse((target / "fresh").exists())
                    if kind == "directory":
                        self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o755)
                        self.assertFalse((raw / "results").exists())

    def test_checkout_path_is_rejected_before_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result, raw = self.run_admission(root, "traefik_native_h1_v1", root / "checkout" / "raw")
            self.assertEqual(result.returncode, 77)
            self.assertFalse(raw.exists())

    @unittest.skipUnless(os.geteuid() == 0, "foreign ownership fixture requires root")
    def test_foreign_existing_root_is_rejected_without_owner_or_mode_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "foreign"
            raw.mkdir(mode=0o755)
            try:
                os.chown(raw, 65534, 65534)
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EINVAL):
                    raise
                self.skipTest("host context does not permit the foreign UID fixture")
            try:
                result, _ = self.run_admission(root, "traefik_mrc1_h1_v1", raw)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(raw.stat().st_uid, 65534)
                self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o755)
                self.assertFalse((raw / "results").exists())
            finally:
                os.chown(raw, os.geteuid(), os.getegid())

    def test_generic_profile_preserves_existing_directory_mode_behavior(self):
        with tempfile.TemporaryDirectory() as temporary:
            result, raw = self.run_admission(Path(temporary), "full_catalog")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o755)
