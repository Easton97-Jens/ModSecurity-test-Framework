"""Fail-closed contract tests for the untested Lighttpd runtime output guard.

``safe_runtime_output`` is the shared write boundary for every Lighttpd harness
producer: it refuses broad or symlinked roots, enforces direct private children
held by directory descriptors, and removes only known artifacts.  These tests
pin that boundary offline with real filesystem objects.
"""

import os
import stat
import tempfile
import unittest
from pathlib import Path

from adapters.lighttpd.harness import safe_runtime_output as safe_output


RUN_ARTIFACTS_ROOT = Path(
    "/var/tmp/codex/ModSecurity-conector/runs/claude-fw-lightenv-20261214-a1/"
    "safe-runtime"
)
BROAD_ROOTS = ("/", "/tmp", "/var/tmp", "/usr/local/expand")
LEAF_NAME_ERROR = "must be one bounded direct filename"
BELOW_ROOT_ERROR = "must be below the runtime output root"
CLEANUP_UNEXPECTED_ERROR = "refuses unexpected entries"
CLOSED_HANDLE_ERROR = "handle is closed"
PRIVATE_FILE_MODE = 0o600
PRIVATE_DIRECTORY_MODE = 0o700
MAX_LEAF_NAME_LENGTH = 128
OVERLONG_NAME = "x" * (MAX_LEAF_NAME_LENGTH +1)
BAD_LEAF_NAMES = (
    "",
    "..",
    ".",
    "a/b",
    "a\\b",
    "a\x00b",
    OVERLONG_NAME,
)


def _ensure_base():
    RUN_ARTIFACTS_ROOT.mkdir(parents=True, exist_ok=True)
    return RUN_ARTIFACTS_ROOT


def fresh_runtime_root(name):
    """Return a fresh, owned, non-world-writable root below the run tree."""

    root = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=_ensure_base()))
    os.chmod(root, 0o755)
    return root


def fresh_child_root(name):
    """Return a fresh private child directory used as a runtime output root."""

    parent = fresh_runtime_root(name)
    child = parent / "child"
    child.mkdir(mode=0o700)
    return child


class SafeRuntimeRootTests(unittest.TestCase):
    def test_verified_root_rejects_relative_and_broad_roots(self):
        for value in BROAD_ROOTS:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "unsafe for writes"):
                    safe_output.verified_runtime_output_root(Path(value))

    def test_verified_root_rejects_relative_paths(self):
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            safe_output.verified_runtime_output_root(Path("relative/root"))

    def test_verified_root_rejects_symbolic_links(self):
        root = fresh_runtime_root("symlinked-root")
        target = root / "target"
        target.mkdir()
        link = root / "link"
        link.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "unsafe for writes"):
            safe_output.verified_runtime_output_root(link)

    def test_verified_root_creates_a_missing_leaf(self):
        created = Path(tempfile.mkdtemp(prefix="created-", dir=_ensure_base()))
        verified = safe_output.verified_runtime_output_root(created / "leaf")
        self.assertEqual(verified, created / "leaf")
        details = verified.stat()
        self.assertEqual(details.st_uid, os.geteuid())
        self.assertFalse(stat.S_IMODE(details.st_mode) & 0o022)


class SafeOutputPathTests(unittest.TestCase):
    def test_safe_output_path_requires_an_absolute_child_of_the_root(self):
        root = fresh_child_root("output-paths")
        inside = safe_output.safe_output_path(root, root / "out" / "result.json",
                                              "result")
        self.assertEqual(inside, root / "out" / "result.json")
        self.assertTrue(inside.is_absolute())
        with self.assertRaisesRegex(ValueError, "must be absolute"):
            safe_output.safe_output_path(root, Path("relative/out.json"), "result")
        with self.assertRaisesRegex(ValueError, BELOW_ROOT_ERROR):
            safe_output.safe_output_path(root, root, "result")
        with self.assertRaisesRegex(ValueError, BELOW_ROOT_ERROR):
            safe_output.safe_output_path(root, root.parent / "elsewhere.json", "result")

    def test_safe_output_path_rejects_symbolic_leaves_and_parents(self):
        root = fresh_child_root("symlink-paths")
        real_leaf = root / "real.txt"
        real_leaf.write_text("inside", encoding="utf-8")
        real_directory = root / "realdir"
        real_directory.mkdir()
        leaf_link = root / "leaf-link"
        leaf_link.symlink_to(real_leaf)
        with self.assertRaisesRegex(ValueError, "must not be a symbolic link"):
            safe_output.safe_output_path(root, leaf_link, "result")
        parent_link = root / "parent-link"
        parent_link.symlink_to(real_directory)
        with self.assertRaisesRegex(ValueError, "symbolic links"):
            safe_output.safe_output_path(root, parent_link / "out.json", "result")


class SafeAtomicWriteTests(unittest.TestCase):
    def test_module_write_text_atomic_writes_content_without_temporaries(self):
        root = fresh_child_root("atomic-writes")
        destination = root / "out" / "result.json"
        written = safe_output.write_text_atomic(root, destination,
                                                '{"status": "PASS"}\n', "result")
        self.assertEqual(written, destination)
        self.assertEqual(destination.read_text(encoding="utf-8"), '{"status": "PASS"}\n')
        leftovers = [name for name in os.listdir(destination.parent)
                     if name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_module_write_text_atomic_replaces_an_existing_file(self):
        root = fresh_child_root("atomic-replace")
        destination = root / "result.txt"
        safe_output.write_text_atomic(root, destination, "first\n", "result")
        safe_output.write_text_atomic(root, destination, "second\n", "result")
        self.assertEqual(destination.read_text(encoding="utf-8"), "second\n")

    def test_module_write_text_atomic_refuses_a_symlink_destination(self):
        root = fresh_child_root("symlink-write")
        existing = root / "existing.txt"
        existing.write_text("inside", encoding="utf-8")
        destination = root / "result.txt"
        destination.symlink_to(existing)
        with self.assertRaisesRegex(ValueError, "must not be a symbolic link"):
            safe_output.write_text_atomic(root, destination, "content\n", "result")

class SafeBoundDirectoryTests(unittest.TestCase):
    def test_create_rejects_bad_prefix_shapes(self):
        root = fresh_runtime_root("bound-prefix")
        for prefix in ("child", ".child"):
            with self.subTest(prefix=prefix):
                with self.assertRaisesRegex(ValueError, "opaque dotted stem"):
                    safe_output.BoundRuntimeDirectory.create(root, prefix=prefix)

    def test_create_refuses_legacy_children(self):
        root = fresh_runtime_root("bound-legacy")
        legacy = root / ".legacy-child-abc"
        legacy.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "legacy runtime child already exists"):
            safe_output.BoundRuntimeDirectory.create(
                root, prefix=".fresh-", rejected_legacy_names=(".legacy-child-abc",))

    def test_create_rejects_an_unsafe_root(self):
        with self.assertRaisesRegex(ValueError, "unsafe for writes"):
            safe_output.BoundRuntimeDirectory.create(Path("/tmp"), prefix=".run-")

    def test_created_child_is_private_and_held_by_a_descriptor(self):
        root = fresh_runtime_root("bound-private")
        with safe_output.BoundRuntimeDirectory.create(root, prefix=".run-") as handle:
            self.assertTrue(handle.name.startswith(".run-"))
            details = os.stat(root / handle.name, follow_symlinks=False)
            self.assertTrue(stat.S_ISDIR(details.st_mode))
            self.assertEqual(details.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(details.st_mode), PRIVATE_DIRECTORY_MODE)
            identity = safe_output._parse_directory_identity(handle.identity)
            self.assertEqual(identity,
                             (details.st_dev, details.st_ino))

    def test_open_requires_the_exact_identity_token(self):
        root = fresh_runtime_root("bound-open")
        handle = safe_output.BoundRuntimeDirectory.create(root, prefix=".run-")
        name, identity = handle.name, handle.identity
        handle.close()
        reopened = safe_output.BoundRuntimeDirectory.open(
            root, name=name, identity=identity)
        self.assertEqual(reopened.name, name)
        reopened.close()

    def test_open_rejects_a_changed_identity_token(self):
        root = fresh_runtime_root("bound-open-changed")
        handle = safe_output.BoundRuntimeDirectory.create(root, prefix=".run-")
        name, identity = handle.name, handle.identity
        handle.close()
        changed = f"{identity.rsplit(':', 1)[0]}:" \
            f"{int(identity.rsplit(':', 1)[1]) + 1}"
        with self.assertRaisesRegex(ValueError, "identity changed"):
            safe_output.BoundRuntimeDirectory.open(
                root, name=name, identity=changed)

    def test_open_rejects_a_malformed_identity_token(self):
        root = fresh_runtime_root("bound-open-malformed")
        handle = safe_output.BoundRuntimeDirectory.create(root, prefix=".run-")
        name = handle.name
        handle.close()
        with self.assertRaisesRegex(ValueError, "must be dev:ino"):
            safe_output.BoundRuntimeDirectory.open(
                root, name=name, identity="not-a-token")


class SafeArtifactOperationTests(unittest.TestCase):
    def handle(self, root):
        return safe_output.BoundRuntimeDirectory.create(root, prefix=".art-")

    def test_leaf_name_rules_reject_path_expressions(self):
        root = fresh_runtime_root("leaf-names")
        with self.handle(root) as bound:
            for name in BAD_LEAF_NAMES:
                with self.subTest(name=repr(name)):
                    with self.assertRaisesRegex(ValueError, LEAF_NAME_ERROR):
                        bound.create_empty_file(name, "artifact")

    def test_create_empty_file_and_require_absent_are_fresh_only(self):
        root = fresh_runtime_root("fresh-artifacts")
        with self.handle(root) as bound:
            descriptor = bound.create_empty_file("fresh.bin", "artifact")
            try:
                details = os.fstat(descriptor)
                self.assertTrue(stat.S_ISREG(details.st_mode))
                self.assertEqual(stat.S_IMODE(details.st_mode), PRIVATE_FILE_MODE)
                self.assertEqual(details.st_size, 0)
            finally:
                os.close(descriptor)
            with self.assertRaises(FileExistsError):
                bound.create_empty_file("fresh.bin", "artifact")
            with self.assertRaisesRegex(ValueError, "must be fresh"):
                bound.require_absent("fresh.bin", "artifact")
            self.assertIsNone(bound.require_absent("missing.bin", "artifact"))

    def test_bound_writes_are_atomic_and_refuse_replacement(self):
        root = fresh_runtime_root("bound-writes")
        with self.handle(root) as bound:
            bound.write_text_atomic("result.txt", "text\n", "result")
            self.assertEqual(bound.read_text("result.txt", "result",
                                             maximum_bytes=1024), "text\n")
            with self.assertRaisesRegex(ValueError, "already exists"):
                bound.write_text_atomic("result.txt", "again\n", "result")
            with self.assertRaisesRegex(ValueError, "already exists"):
                bound.write_bytes_atomic("result.txt", b"raw", "result")
            with self.assertRaisesRegex(ValueError, "must be bytes"):
                bound.write_bytes_atomic("typed.bin", "text", "typed")
            with self.assertRaisesRegex(ValueError, "must be text"):
                bound.write_text_atomic("typed.bin", b"bytes", "typed")

    def test_bound_reads_are_bounded_and_utf8_only(self):
        root = fresh_runtime_root("bound-reads")
        with self.handle(root) as bound:
            bound.write_bytes_atomic("blob.bin", b"\xff\xfe", "blob")
            with self.assertRaisesRegex(
                    ValueError, "is not UTF-8 text"):
                bound.read_text("blob.bin", "blob", maximum_bytes=1024)
            self.assertEqual(bound.read_bytes("blob.bin", "blob",
                                              maximum_bytes=1024), b"\xff\xfe")
            bound.write_text_atomic("result.txt", "0123456789", "result")
            with self.assertRaisesRegex(
                    ValueError, "exceeds the bounded private artifact size"):
                bound.read_bytes("result.txt", "result", maximum_bytes=4)
            with self.assertRaisesRegex(ValueError, "maximum size is invalid"):
                bound.read_bytes("result.txt", "result", maximum_bytes=-1)
            with self.assertRaises(FileNotFoundError):
                bound.read_bytes("missing.bin", "result", maximum_bytes=1024)

    def test_cleanup_allowed_removes_only_known_artifacts(self):
        root = fresh_runtime_root("bound-cleanup")
        with self.handle(root) as bound:
            bound.write_text_atomic("kept.txt", "kept\n", "kept")
            bound.create_empty_file("stray.bin", "stray")
            with self.assertRaisesRegex(ValueError, CLEANUP_UNEXPECTED_ERROR):
                bound.cleanup_allowed(("kept.txt",))
            self.assertTrue((root / bound.name / "stray.bin").exists())
            bound.cleanup_allowed(("kept.txt", "stray.bin"))
            self.assertFalse((root / bound.name).exists())

    def test_cleanup_allowed_rejects_duplicate_or_closed_requests(self):
        root = fresh_runtime_root("bound-cleanup-guard")
        with self.handle(root) as bound:
            bound.write_text_atomic("kept.txt", "kept\n", "kept")
            with self.assertRaisesRegex(ValueError, "names are not unique"):
                bound.cleanup_allowed(("kept.txt", "kept.txt"))
        with self.assertRaisesRegex(
                ValueError, "cleanup needs its direct parent handle"):
            bound.cleanup_allowed(("kept.txt",))


class SafeHandleLifetimeTests(unittest.TestCase):
    def test_close_is_idempotent_and_descriptor_access_fails_after_close(self):
        root = fresh_runtime_root("bound-lifetime")
        handle = safe_output.BoundRuntimeDirectory.create(root, prefix=".run-")
        descriptor = handle.descriptor
        self.assertGreater(descriptor, 0)
        handle.close()
        handle.close()
        with self.assertRaisesRegex(ValueError, CLOSED_HANDLE_ERROR):
            handle.descriptor
        with self.assertRaisesRegex(ValueError, CLOSED_HANDLE_ERROR):
            handle.create_empty_file("late.bin", "artifact")

    def test_context_manager_closes_the_held_descriptor(self):
        root = fresh_runtime_root("bound-context")
        with safe_output.BoundRuntimeDirectory.create(root, prefix=".run-") as handle:
            name = handle.name
        with self.assertRaisesRegex(ValueError, CLOSED_HANDLE_ERROR):
            handle.descriptor
        self.assertTrue((root / name).exists())


# Parent default discovery uses the one admitted active-case inventory.
if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
