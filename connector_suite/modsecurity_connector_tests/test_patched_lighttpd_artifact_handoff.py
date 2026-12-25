"""Artifact handoff validation must never imply protected runtime acceptance."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from modsecurity_connector_ci.runtime.lifecycle import prepare_patched_artifact_handoff as handoff


class PatchedLighttpdArtifactHandoffTest(unittest.TestCase):
    HOOK_ABI = "3"

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.parent = self.root / "parent"
        self.framework = self.root / "framework"
        self.build = self.root / "build"
        self.sdk = self.root / "sdk" / "libmodsecurity.so.3.0.17"
        self.output = self.root / "output"
        self.output.mkdir(mode=0o700)
        for root in (self.parent, self.framework, self.build, self.sdk.parent):
            root.mkdir(mode=0o700)
        self.write(self.framework / "framework-source.txt", "trusted test source\n")
        self.framework_revision = self.init_repository(self.framework)
        self.write(self.parent / "connectors/lighttpd/lighttpd-version.contract", "LIGHTTPD_VERSION=1.4.85\n")
        self.write(self.parent / "connectors/lighttpd/patches/0001-lighttpd-msconnector-stream-hooks.patch", "current stream patch\n")
        self.init_repository(self.parent)
        self.git(self.parent, "update-index", "--add", "--cacheinfo",
                 f"160000,{self.framework_revision},modules/ModSecurity-test-Framework")
        self.git(self.parent, "commit", "-qm", "bind framework")
        self.parent_revision = self.git(self.parent, "rev-parse", "HEAD").strip()
        self.binary = self.write(self.build / "stage/bin/lighttpd", b"\x7fELF diagnostic core\n", 0o700)
        self.module = self.write(self.build / "stage/modules/mod_msconnector.so", b"\x7fELF connector module\n")
        self.proxy = self.write(self.build / "stage/modules/mod_proxy.so", b"\x7fELF proxy module\n")
        self.write(self.sdk, b"\x7fELF selected sdk\n")
        patch_digest = self.digest(self.parent / "connectors/lighttpd/patches/0001-lighttpd-msconnector-stream-hooks.patch")
        contract = {"plugin_hook_abi": self.HOOK_ABI, **handoff.CONTRACTS[self.HOOK_ABI]}
        self.core_values = {
            **contract, "lighttpd_version": "1.4.85", "patch_sha256": patch_digest,
            "patched_source_dir": str(self.build / "lighttpd-1.4.85"),
            "core_build_dir": str(self.build / "build-1.4.85"),
            "stage_root": str(self.build / "stage"), "binary": str(self.binary),
            "binary_sha256": self.digest(self.binary),
        }
        self.host_values = {
            **contract, "lighttpd_version": "1.4.85", "patch_sha256": patch_digest,
            "modsecurity_lib_dir": str(self.sdk.parent), "phase4_runtime_evidence": "not_executed",
            "core_binary": str(self.binary), "core_binary_sha256": self.digest(self.binary),
            "module": str(self.module), "module_sha256": self.digest(self.module),
            "proxy_module": str(self.proxy), "proxy_module_sha256": self.digest(self.proxy),
        }
        if self.HOOK_ABI == handoff.HTTP2_MODULE_ABI:
            self.http2 = self.write(self.build / "stage/modules/mod_h2.so", b"\x7fELF http2 module\n")
            self.host_values.update(h2_module=str(self.http2), h2_module_sha256=self.digest(self.http2))
        self.write_manifests()
        self.inputs = handoff.HandoffInputs(self.parent, self.framework, self.parent_revision,
                                            self.framework_revision, self.build, self.sdk, self.digest(self.sdk))

    def write(self, path: Path, content: str | bytes, mode: int = 0o600) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        path.chmod(mode)
        return path

    def git(self, root: Path, *arguments: str) -> str:
        environment = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C",
                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                       "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                       "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        return subprocess.check_output(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-C", str(root),
                                        *arguments], env=environment, text=True, stderr=subprocess.DEVNULL)

    def init_repository(self, root: Path) -> str:
        self.git(root, "init", "-q")
        self.git(root, "add", "--", ".")
        self.git(root, "commit", "-qm", "fixture")
        return self.git(root, "rev-parse", "HEAD").strip()

    def digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write_manifests(self) -> None:
        for filename, values in (("patched-core-build-info.txt", self.core_values),
                                 ("patched-host-build-info.txt", self.host_values)):
            self.write(self.build / filename, "".join(f"{key}={value}\n" for key, value in values.items()))

    def test_valid_native_manifest_snapshot_is_diagnostic_and_never_starts_host(self) -> None:
        with mock.patch.object(handoff.subprocess, "run", wraps=subprocess.run) as called:
            result = handoff.prepare_handoff(self.inputs)
        self.assertTrue(called.call_args_list)
        for call in called.call_args_list:
            self.assertEqual(call.args[0][0], "/usr/bin/git")
        self.assertTrue(result["diagnostic_only"])
        for name in ("canonical_qualification", "host_started", "immutable_seal_verified",
                     "independent_live_rules_provenance", "runtime_eligible"):
            self.assertIs(result[name], False)
        expected = {"core", "module", "proxy", "sdk_library"}
        if self.HOOK_ABI == handoff.HTTP2_MODULE_ABI:
            expected.add("h2")
        self.assertEqual(set(result["artifacts"]), expected)
        self.assertEqual(result["contract"]["plugin_hook_abi"], self.HOOK_ABI)
        destination = self.output / "handoff.json"
        handoff.write_handoff(destination, result, self.inputs)
        self.assertEqual(json.loads(destination.read_text()), result)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_stale_parent_and_framework_revisions_are_rejected(self) -> None:
        for key in ("parent_revision", "framework_revision"):
            with self.subTest(key=key), self.assertRaises(handoff.HandoffError):
                handoff.prepare_handoff(replace(self.inputs, **{key: "a" * 40}))

    def test_parent_gitlink_mismatch_is_rejected(self) -> None:
        self.git(self.parent, "update-index", "--cacheinfo",
                 f"160000,{'b' * 40},modules/ModSecurity-test-Framework")
        self.git(self.parent, "commit", "-qm", "change framework")
        revision = self.git(self.parent, "rev-parse", "HEAD").strip()
        with self.assertRaisesRegex(handoff.HandoffError, "gitlink"):
            handoff.prepare_handoff(replace(self.inputs, parent_revision=revision))

    def test_dirty_source_is_rejected(self) -> None:
        self.write(self.framework / "untracked.txt", "unreviewed source")
        with self.assertRaisesRegex(handoff.HandoffError, "must be clean"):
            handoff.prepare_handoff(self.inputs)

    def test_nested_source_roots_are_rejected(self) -> None:
        nested_framework = self.framework / "nested"
        nested_framework.mkdir(mode=0o700)
        for key, nested in (("connector_root", self.parent / "connectors"),
                            ("framework_root", nested_framework)):
            with self.subTest(key=key), self.assertRaisesRegex(handoff.HandoffError, "repository root"):
                handoff.verify_sources(replace(self.inputs, **{key: nested}))

    def test_artifact_digest_tamper_is_rejected(self) -> None:
        self.write(self.module, b"tampered module")
        with self.assertRaisesRegex(handoff.HandoffError, "module_sha256"):
            handoff.prepare_handoff(self.inputs)

    def test_selected_sdk_digest_is_required_and_checked(self) -> None:
        for expected in ("", "A" * 64, "a" * 64):
            with self.subTest(expected=expected), self.assertRaisesRegex(handoff.HandoffError, "SHA-256"):
                handoff.prepare_handoff(replace(self.inputs, sdk_sha256=expected))

    def test_symlink_ancestor_is_rejected(self) -> None:
        renamed = self.build / "retained-stage"
        (self.build / "stage").rename(renamed)
        (self.build / "stage").symlink_to(renamed, target_is_directory=True)
        with self.assertRaisesRegex(handoff.HandoffError, "symbolic links"):
            handoff.prepare_handoff(self.inputs)

    def test_symlink_and_hardlink_artifacts_are_rejected(self) -> None:
        saved = self.module.read_bytes()
        self.module.unlink()
        self.module.symlink_to(self.proxy)
        with self.assertRaisesRegex(handoff.HandoffError, "symbolic links"):
            handoff.prepare_handoff(self.inputs)
        self.module.unlink()
        self.write(self.module, saved)
        os.link(self.module, self.root / "module-link")
        with self.assertRaisesRegex(handoff.HandoffError, "hardlinks"):
            handoff.prepare_handoff(self.inputs)

    def test_writable_ancestry_and_special_permissions_are_rejected(self) -> None:
        self.build.chmod(0o777)
        with self.assertRaisesRegex(handoff.HandoffError, "writable"):
            handoff.prepare_handoff(self.inputs)
        self.build.chmod(0o700)
        self.module.chmod(0o4600)
        with self.assertRaisesRegex(handoff.HandoffError, "special permission"):
            handoff.prepare_handoff(self.inputs)

    def test_manifest_duplicate_missing_and_abi_changes_are_rejected(self) -> None:
        host_path = self.build / "patched-host-build-info.txt"
        with host_path.open("a") as stream:
            stream.write(f"plugin_hook_abi={self.HOOK_ABI}\n")
        with self.assertRaisesRegex(handoff.HandoffError, "repeats"):
            handoff.prepare_handoff(self.inputs)
        self.host_values.pop("module_sha256")
        self.write_manifests()
        with self.assertRaisesRegex(handoff.HandoffError, "module_sha256"):
            handoff.prepare_handoff(self.inputs)
        self.host_values["module_sha256"] = self.digest(self.module)
        self.host_values["plugin_hook_abi"] = "1"
        self.write_manifests()
        with self.assertRaisesRegex(handoff.HandoffError, "plugin_hook_abi"):
            handoff.prepare_handoff(self.inputs)

    def test_wrong_sdk_directory_or_escaped_native_paths_are_rejected(self) -> None:
        self.host_values["modsecurity_lib_dir"] = str(self.root / "different-sdk")
        self.write_manifests()
        with self.assertRaisesRegex(handoff.HandoffError, "modsecurity_lib_dir"):
            handoff.prepare_handoff(self.inputs)
        self.host_values["modsecurity_lib_dir"] = str(self.sdk.parent)
        self.host_values["module"] = str(self.proxy)
        self.write_manifests()
        with self.assertRaisesRegex(handoff.HandoffError, "module"):
            handoff.prepare_handoff(self.inputs)

    def test_oversized_manifest_is_rejected_before_parse(self) -> None:
        self.write(self.build / "patched-core-build-info.txt", b"x" * (handoff.MAX_MANIFEST_BYTES + 1))
        with self.assertRaisesRegex(handoff.HandoffError, "size bound"):
            handoff.prepare_handoff(self.inputs)

    def test_output_must_be_new_private_and_outside_input_roots(self) -> None:
        result = handoff.prepare_handoff(self.inputs)
        destination = self.output / "existing.json"
        self.write(destination, "retained")
        with self.assertRaises(handoff.HandoffError):
            handoff.write_handoff(destination, result, self.inputs)
        self.assertEqual(destination.read_text(), "retained")
        self.output.chmod(0o755)
        with self.assertRaisesRegex(handoff.HandoffError, "0700"):
            handoff.write_handoff(self.output / "new.json", result, self.inputs)
        with self.assertRaisesRegex(handoff.HandoffError, "overlap"):
            handoff.write_handoff(self.build / "handoff.json", result, self.inputs)

    def test_parent_descriptor_walk_rejects_traversal(self) -> None:
        for path in (Path("relative/output.json"), Path("/tmp/../tmp/output.json")):
            with self.subTest(path=path), self.assertRaisesRegex(handoff.HandoffError, "absolute path"):
                handoff.open_parent(path)

    def test_only_exact_root_owned_sticky_system_ancestors_are_trusted(self) -> None:
        details = mock.Mock(st_uid=0, st_mode=stat.S_IFDIR | stat.S_ISVTX | 0o777)
        for candidate in (Path("/tmp"), Path("/var/tmp")):
            with self.subTest(candidate=candidate):
                self.assertTrue(handoff.trusted_sticky_parent(candidate, candidate / "private/file", details))
                self.assertFalse(handoff.trusted_sticky_parent(candidate, candidate, details))
        for candidate in (Path("/tmp-other"), Path("/var/tmp/child"), Path("/other/tmp"), Path("tmp")):
            with self.subTest(candidate=candidate):
                self.assertFalse(handoff.trusted_sticky_parent(candidate, candidate / "file", details))

    def test_system_ancestor_exception_requires_root_owner_and_sticky_bit(self) -> None:
        for owner, mode in ((1000, stat.S_IFDIR | stat.S_ISVTX | 0o777),
                            (0, stat.S_IFDIR | 0o777)):
            details = mock.Mock(st_uid=owner, st_mode=mode)
            with self.subTest(owner=owner, mode=mode), self.assertRaises(handoff.HandoffError):
                handoff.verify_path_component(Path("/tmp"), Path("/tmp/private/file"), details, "artifact")

    def test_output_parent_swap_is_rejected(self) -> None:
        result = handoff.prepare_handoff(self.inputs)
        other = self.root / "other-output"
        other.mkdir(mode=0o700)
        destination = self.output / "new.json"
        with mock.patch.object(handoff, "open_parent", side_effect=lambda _: os.open(other, os.O_RDONLY | os.O_DIRECTORY)):
            with self.assertRaisesRegex(handoff.HandoffError, "parent changed"):
                handoff.write_handoff(destination, result, self.inputs)
        self.assertFalse(destination.exists())
        self.assertFalse((other / "new.json").exists())

    def test_abi3_binds_the_http2_module_and_rejects_a_mixed_contract(self) -> None:
        if self.HOOK_ABI != handoff.HTTP2_MODULE_ABI:
            self.skipTest("hook ABI 2 stages no HTTP/2 module")
        self.write(self.http2, b"tampered module")
        with self.assertRaisesRegex(handoff.HandoffError, "h2_module_sha256"):
            handoff.prepare_handoff(self.inputs)
        self.write(self.http2, b"\x7fELF http2 module\n")
        self.host_values.update(handoff.CONTRACTS["2"])
        self.write_manifests()
        with self.assertRaisesRegex(handoff.HandoffError, "response_hook_contract"):
            handoff.prepare_handoff(self.inputs)


class PatchedLighttpdHookAbi2HandoffTest(PatchedLighttpdArtifactHandoffTest):
    """The same boundaries for the contract before the response hold."""

    HOOK_ABI = "2"


if __name__ == "__main__":
    unittest.main()
