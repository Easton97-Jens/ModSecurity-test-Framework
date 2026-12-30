"""Focused CLI/evidence path controls; no connector hosts are executed."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load_fixture(relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(
        "path_boundary_" + path.parent.name, path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NATIVE = load_fixture("connector_suite/adapters/traefik/harness/i12/native/client.py")
AUTH = load_fixture("connector_suite/adapters/traefik/harness/i12_auth/client.py")
PATCHED = load_fixture(
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/patched_qualification.py"
)
INVALID_NAMES = ("../outside", "/absolute", "bad\\leaf", "bad\r\nheader", "x" * 129)


class ClientFilenameBoundaryTest(unittest.TestCase):
    def test_native_rejects_unsafe_names_before_filesystem_or_network(self):
        for label in INVALID_NAMES:
            with (
                self.subTest(label=label),
                mock.patch.object(NATIVE, "Path") as path,
                mock.patch.object(
                    NATIVE.socket,
                    "create_connection",
                    side_effect=OSError("test transport unavailable"),
                ),
            ):
                with self.assertRaisesRegex(ValueError, "bounded filename component"):
                    NATIVE.run(1, label, 200)
                path.assert_not_called()

    def test_auth_rejects_unsafe_names_before_filesystem_or_network(self):
        for name in INVALID_NAMES:
            with (
                self.subTest(name=name),
                mock.patch.object(AUTH, "Path") as path,
                mock.patch.object(
                    AUTH.socket,
                    "create_connection",
                    side_effect=OSError("test transport unavailable"),
                ),
            ):
                with mock.patch.object(AUTH.sys, "argv", ["client.py", "1", name]):
                    with self.assertRaisesRegex(
                        ValueError, "bounded filename component"
                    ):
                        AUTH.main()
                path.assert_not_called()

    def test_native_keeps_valid_label_and_failure_receipt(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as temporary:
            directory = Path(temporary) / "client"
            with mock.patch.object(NATIVE, "Path", return_value=directory):
                with mock.patch.object(
                    NATIVE.socket,
                    "create_connection",
                    side_effect=OSError("test transport unavailable"),
                ):
                    receipt = NATIVE.run(1, "request-type-missing", 200)
            self.assertFalse(receipt["oracle_pass"])
            self.assertEqual(receipt["error"]["type"], "OSError")
            self.assertEqual(
                {path.name for path in directory.iterdir()},
                {
                    "request-type-missing.request.raw",
                    "request-type-missing.response.raw",
                    "request-type-missing.receipt.json",
                },
            )
            self.assertIn(
                b"POST /i12-eos-request-type-missing HTTP/1.1",
                (directory / "request-type-missing.request.raw").read_bytes(),
            )

    def test_auth_keeps_valid_name_and_failure_receipt(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as temporary:
            directory = Path(temporary) / "client"
            with mock.patch.object(AUTH, "Path", return_value=directory):
                with mock.patch.object(
                    AUTH.socket,
                    "create_connection",
                    side_effect=OSError("test transport unavailable"),
                ):
                    with mock.patch.object(
                        AUTH.sys, "argv", ["client.py", "1", "p2-deny"]
                    ):
                        with self.assertRaises(SystemExit) as stopped:
                            AUTH.main()
            self.assertEqual(stopped.exception.code, 1)
            self.assertEqual(
                {path.name for path in directory.iterdir()},
                {"p2-deny.request.raw", "p2-deny.response.raw", "p2-deny.receipt.json"},
            )
            receipt = json.loads((directory / "p2-deny.receipt.json").read_text())
            self.assertEqual(receipt["case"], "p2-deny")
            self.assertIn(
                b"i12-block-request", (directory / "p2-deny.request.raw").read_bytes()
            )


class AdmissionReached(Exception):
    """Stop before historical qualification once current input admission succeeds."""


class ProposalEvidenceBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.admitted = self.base / "admitted"
        self.admitted.mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        for root in (self.admitted, self.outside):
            (root / PATCHED.CAPTURE_RECEIPT).write_text("{}")
            (root / PATCHED.FIXTURE_SPEC).write_text('{"fixture": "trusted"}')
            (root / "source-build-binding.json").write_text("{}")
        self.qualifier = self.admitted / "qualifier.py"
        self.qualifier.write_text(
            "# Test input; loading is replaced at the explicit import boundary.\n"
        )
        configured = mock.patch.object(PATCHED, "EXTERNAL_ROOT", self.admitted)
        configured.start()
        self.addCleanup(configured.stop)
        loader = mock.patch.object(
            PATCHED,
            "load_source",
            return_value=SimpleNamespace(reference=lambda *_: None),
        )
        loader.start()
        self.addCleanup(loader.stop)

    def invoke(self, root, inputs):
        return PATCHED.propose(
            root,
            self.admitted,
            inputs,
            self.admitted / "unused-output",
            qualifier_path=self.qualifier,
        )

    def test_case_root_outside_declared_evidence_roots_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside the declared"):
            self.invoke(self.outside, self.admitted)

    def test_source_binding_outside_declared_evidence_roots_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside the declared"):
            self.invoke(self.admitted, self.outside)

    def test_existing_admitted_json_reaches_qualification_boundary(self):
        def reached(spec, root, review):
            self.assertEqual(spec, {"fixture": "trusted"})
            self.assertEqual(root, self.admitted)
            self.assertIsNone(review)
            raise AdmissionReached

        with mock.patch.object(PATCHED, "amend_source_counts", side_effect=reached):
            with self.assertRaises(AdmissionReached):
                self.invoke(self.admitted, self.admitted)


class TrustedSourceDirectoryBoundaryTest(unittest.TestCase):
    def setUp(self):
        from modsecurity_test_framework.source_path_policy import (
            verify_trusted_directory,
        )

        self.verify = verify_trusted_directory
        self.temporary = tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"])
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def test_existing_private_root_is_accepted_without_mode_changes(self):
        before = self.base.stat()
        self.assertIsNone(self.verify(self.base))
        self.assertEqual(self.base.stat().st_mode, before.st_mode)
        self.assertEqual(self.base.stat().st_ino, before.st_ino)

    def test_shared_nonsticky_ancestor_is_rejected(self):
        shared = self.base / "shared"
        shared.mkdir(mode=0o777)
        shared.chmod(0o777)
        private = shared / "private"
        private.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, "untrusted shared writes"):
            self.verify(private)
        self.assertEqual(shared.stat().st_mode & 0o777, 0o777)

    def test_symlink_ancestor_is_rejected(self):
        target = self.base / "target"
        target.mkdir(mode=0o700)
        alias = self.base / "alias"
        alias.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.verify(alias)

    def test_foreign_directory_owner_is_rejected(self):
        original = Path.lstat

        def metadata(path):
            value = original(path)
            if path == self.base:
                fields = list(value)
                fields[4] = os.geteuid() + 1000
                return os.stat_result(fields)
            return value

        with mock.patch.object(Path, "lstat", metadata):
            with self.assertRaisesRegex(ValueError, "root/current-user owned"):
                self.verify(self.base)

    def test_relative_or_missing_root_is_rejected_without_creation(self):
        missing = self.base / "missing"
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.verify(missing)
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.verify(Path("relative"))
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
