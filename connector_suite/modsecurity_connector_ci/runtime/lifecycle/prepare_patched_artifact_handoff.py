#!/usr/bin/env python3
"""Validate a patched Lighttpd artifact handoff without starting a host.

This diagnostic snapshot binds existing native build manifests to an exact
clean source pair. It is not a seal, build attestation, live-rule provenance,
runtime receipt, or permission to invoke the protected runtime supervisor.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any, Sequence


MAX_MANIFEST_BYTES = 64 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
SHA_RE = re.compile(r"[0-9a-f]{40}", re.ASCII)
SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
# Reviewed host contracts by hook ABI. ABI 3 also covers HTTP/2 and local files.
CONTRACTS = {
    "2": {
        "response_hook_contract": "http1_entity_body_before_transfer_encoding",
        "strict_post_commit_action": "abort_connection",
    },
    "3": {
        "response_hook_contract": "entity_body_before_protocol_framing",
        "strict_post_commit_action": "http1_abort_connection_http2_stream_reset",
    },
}
HTTP2_MODULE_ABI = "3"
CORE_MANIFEST_LABEL = "core manifest"
HOST_MANIFEST_LABEL = "host manifest"
PARENT_PATH_LABEL = "parent path"
TRUSTED_STICKY_ANCESTOR_COMPONENTS = frozenset({("/", "tmp"), ("/", "var", "tmp")})


class HandoffError(RuntimeError):
    """An artifact or its declared source identity cannot be validated."""


@dataclass(frozen=True)
class HandoffInputs:
    """Explicit roots and revisions supplied by the diagnostic caller."""

    connector_root: Path
    framework_root: Path
    parent_revision: str
    framework_revision: str
    patched_root: Path
    sdk_library: Path
    sdk_sha256: str


def fail(message: str) -> None:
    raise HandoffError(message)


def absolute_path(path: Path, label: str) -> Path:
    raw = os.fspath(path)
    if not raw.startswith("/") or "\x00" in raw or ".." in path.parts:
        fail(f"{label} must be an absolute path without traversal")
    return path


def single_component(value: str, label: str) -> str:
    if not value or value in {".", ".."} or "/" in value or "\x00" in value:
        fail(f"{label} must be a single path component")
    return value


def trusted_sticky_parent(candidate: Path, path: Path, details: os.stat_result) -> bool:
    """Allow only the root-owned operating-system temporary namespace parents."""

    # Match the complete lexical ancestor identity; a basename or prefix match
    # would admit arbitrary writable directories elsewhere in the tree.
    return (candidate != path and candidate.parts in TRUSTED_STICKY_ANCESTOR_COMPONENTS
            and details.st_uid == 0 and bool(details.st_mode & stat.S_ISVTX))


def verify_path_component(candidate: Path, path: Path, details: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(details.st_mode):
        fail(f"{label} must not use symbolic links")
    if details.st_uid not in {0, os.geteuid()}:
        fail(f"{label} has an unexpected owner")
    if details.st_mode & 0o022 and not trusted_sticky_parent(candidate, path, details):
        fail(f"{label} is group/other writable")
    if candidate != path and not stat.S_ISDIR(details.st_mode):
        fail(f"{label} has a non-directory ancestor")


def checked_path(path: Path, label: str, *, directory: bool = False) -> os.stat_result:
    """Check every component; only root-owned sticky system parents may be writable."""

    path = absolute_path(path, label)
    components = [*reversed(path.parents), path]
    details = None
    for candidate in components:
        try:
            details = candidate.lstat()
        except OSError as error:
            fail(f"cannot inspect {label}: {error.strerror}")
        verify_path_component(candidate, path, details, label)
    if details is None:
        fail(f"cannot inspect {label}")
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(details.st_mode):
        fail(f"{label} has an invalid file type")
    if not directory and (details.st_nlink != 1 or details.st_mode & 0o7000):
        fail(f"{label} must not have hardlinks or special permission bits")
    return details


def file_identity(details: os.stat_result) -> tuple[int, ...]:
    return (details.st_dev, details.st_ino, details.st_mode, details.st_nlink,
            details.st_uid, details.st_gid, details.st_size, details.st_mtime_ns,
            details.st_ctime_ns)


def open_parent(path: Path) -> int:
    """Walk parent directories by descriptors without following symlinks."""

    path = absolute_path(path, PARENT_PATH_LABEL)
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        verify_path_component(Path("/"), path, os.fstat(descriptor), PARENT_PATH_LABEL)
        current = Path("/")
        for component in path.parent.parts[1:]:
            component = single_component(component, "parent path component")
            current /= component
            next_descriptor = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                      dir_fd=descriptor)
            try:
                verify_path_component(current, path, os.fstat(next_descriptor), PARENT_PATH_LABEL)
            except BaseException:
                os.close(next_descriptor)
                raise
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def read_file(path: Path, label: str, limit: int) -> tuple[bytes, dict[str, Any]]:
    """Hash a bounded no-follow descriptor and reject changes during the read."""

    before = checked_path(path, label)
    if before.st_size > limit:
        fail(f"{label} exceeds its size bound")
    try:
        parent = open_parent(path)
        try:
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if file_identity(opened) != file_identity(before):
                fail(f"{label} changed before read")
            content = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        current = path.lstat()
    except OSError as error:
        fail(f"cannot read {label}: {error.strerror}")
    if (len(content) > limit or file_identity(after) != file_identity(opened)
            or file_identity(current) != file_identity(opened)):
        fail(f"{label} changed during read")
    return content, {
        "path": str(path),
        "sha256": hashlib.sha256(content).hexdigest(),
        "size_bytes": len(content),
        "mode": format(stat.S_IMODE(after.st_mode), "04o"),
    }


def file_snapshot(path: Path, label: str, limit: int = MAX_ARTIFACT_BYTES) -> dict[str, Any]:
    return read_file(path, label, limit)[1]


def read_manifest(path: Path, label: str) -> tuple[dict[str, str], dict[str, Any]]:
    content, snapshot = read_file(path, label, MAX_MANIFEST_BYTES)
    try:
        contents = content.decode("utf-8")
    except UnicodeError as error:
        fail(f"cannot decode {label}: {error}")
    values: dict[str, str] = {}
    for line in contents.splitlines():
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[a-z][a-z0-9_]*", key, re.ASCII) or not value:
            fail(f"{label} has an invalid field")
        if key in values:
            fail(f"{label} repeats a field")
        values[key] = value
    return values, snapshot


def source_version(root: Path) -> tuple[str, dict[str, Any]]:
    content, snapshot = read_file(root / "connectors/lighttpd/lighttpd-version.contract",
                                  "Lighttpd version contract", MAX_MANIFEST_BYTES)
    try:
        matches = re.findall(r"^LIGHTTPD_VERSION=(\d+\.\d+\.\d+)$",
                             content.decode("ascii"), re.MULTILINE | re.ASCII)
    except UnicodeError:
        fail("Lighttpd version contract must be ASCII")
    if len(matches) != 1:
        fail("Lighttpd source version is missing or ambiguous")
    return matches[0], snapshot


def git_value(root: Path, *arguments: str) -> str:
    """Use Git only for bounded read-only source identity queries."""

    environment = {
        "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    }
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
             "-C", str(root), *arguments],
            env=environment, capture_output=True, text=True, timeout=15, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        fail(f"source identity query failed: {error}")
    if result.returncode or len(result.stdout) > MAX_MANIFEST_BYTES:
        fail("source identity query failed")
    return result.stdout.strip()


def verify_sources(inputs: HandoffInputs) -> None:
    for root, revision, label in (
        (inputs.connector_root, inputs.parent_revision, "Parent source"),
        (inputs.framework_root, inputs.framework_revision, "Framework source"),
    ):
        checked_path(root, label, directory=True)
        if SHA_RE.fullmatch(revision) is None:
            fail(f"{label} revision must be a full lowercase Git SHA")
        if git_value(root, "rev-parse", "--show-toplevel") != str(root):
            fail(f"{label} must name the repository root")
        if git_value(root, "rev-parse", "HEAD") != revision:
            fail(f"{label} revision does not match HEAD")
        if git_value(root, "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=all"):
            fail(f"{label} must be clean")
    if git_value(inputs.connector_root, "rev-parse", "HEAD:modules/ModSecurity-test-Framework") != inputs.framework_revision:
        fail("Framework source does not match the Parent gitlink")


def require_value(values: dict[str, str], key: str, expected: str, label: str) -> None:
    if values.get(key) != expected:
        fail(f"{label} does not match {key}")


def nonoverlapping(left: Path, right: Path, label: str) -> None:
    if left == right or left in right.parents or right in left.parents:
        fail(f"{label} roots must not overlap")


def native_contract(core: dict[str, str]) -> dict[str, str]:
    """Return the closed contract of the hook ABI that the core manifest names."""

    abi = core.get("plugin_hook_abi", "")
    if abi not in CONTRACTS:
        fail(f"{CORE_MANIFEST_LABEL} does not match plugin_hook_abi")
    return {"plugin_hook_abi": abi, **CONTRACTS[abi]}


def staged_artifacts(abi: str) -> list[tuple[str, str, str]]:
    """Return label, staged path, and host manifest key of every binary."""

    staged = [
        ("core", "stage/bin/lighttpd", "core_binary"),
        ("module", "stage/modules/mod_msconnector.so", "module"),
        ("proxy", "stage/modules/mod_proxy.so", "proxy_module"),
    ]
    if abi == HTTP2_MODULE_ABI:
        staged.append(("h2", "stage/modules/mod_h2.so", "h2_module"))
    return staged


def prepare_handoff(inputs: HandoffInputs) -> dict[str, Any]:
    """Verify native manifest identities and return diagnostic handoff data."""

    verify_sources(inputs)
    checked_path(inputs.patched_root, "patched build root", directory=True)
    for source in (inputs.connector_root, inputs.framework_root):
        nonoverlapping(source, inputs.patched_root, "source and build")
    checked_path(inputs.sdk_library.parent, "SDK library directory", directory=True)
    nonoverlapping(inputs.patched_root, inputs.sdk_library.parent, "patched build and SDK")
    core, core_snapshot = read_manifest(inputs.patched_root / "patched-core-build-info.txt", CORE_MANIFEST_LABEL)
    host, host_snapshot = read_manifest(inputs.patched_root / "patched-host-build-info.txt", HOST_MANIFEST_LABEL)
    contract = native_contract(core)
    for key, value in contract.items():
        require_value(core, key, value, CORE_MANIFEST_LABEL)
        require_value(host, key, value, HOST_MANIFEST_LABEL)
    version, version_snapshot = source_version(inputs.connector_root)
    for values, label in ((core, CORE_MANIFEST_LABEL), (host, HOST_MANIFEST_LABEL)):
        require_value(values, "lighttpd_version", version, label)
    patch = file_snapshot(inputs.connector_root / "connectors/lighttpd/patches/0001-lighttpd-msconnector-stream-hooks.patch", "current stream hook patch")
    for values, label in ((core, CORE_MANIFEST_LABEL), (host, HOST_MANIFEST_LABEL)):
        require_value(values, "patch_sha256", patch["sha256"], label)
    require_value(core, "stage_root", str(inputs.patched_root / "stage"), CORE_MANIFEST_LABEL)
    require_value(core, "patched_source_dir", str(inputs.patched_root / f"lighttpd-{version}"), CORE_MANIFEST_LABEL)
    require_value(core, "core_build_dir", str(inputs.patched_root / f"build-{version}"), CORE_MANIFEST_LABEL)
    require_value(host, "modsecurity_lib_dir", str(inputs.sdk_library.parent), HOST_MANIFEST_LABEL)
    require_value(host, "phase4_runtime_evidence", "not_executed", HOST_MANIFEST_LABEL)
    artifacts: dict[str, Any] = {}
    for label, relative, host_key in staged_artifacts(contract["plugin_hook_abi"]):
        artifact = file_snapshot(inputs.patched_root / relative, label)
        require_value(host, host_key, artifact["path"], HOST_MANIFEST_LABEL)
        require_value(host, f"{host_key}_sha256", artifact["sha256"], HOST_MANIFEST_LABEL)
        if label == "core":
            if not int(artifact["mode"], 8) & stat.S_IXUSR:
                fail("core binary must be owner-executable")
            require_value(core, "binary", artifact["path"], CORE_MANIFEST_LABEL)
            require_value(core, "binary_sha256", artifact["sha256"], CORE_MANIFEST_LABEL)
        artifacts[label] = artifact
    artifacts["sdk_library"] = file_snapshot(inputs.sdk_library, "SDK library")
    if SHA256_RE.fullmatch(inputs.sdk_sha256) is None or artifacts["sdk_library"]["sha256"] != inputs.sdk_sha256:
        fail("SDK library does not match the explicitly selected SHA-256")
    # Re-check all input digests before returning; this remains a same-UID
    # snapshot, never a claim that the files have become immutable.
    for label, snapshot in {**artifacts, "core_manifest": core_snapshot, "host_manifest": host_snapshot,
                            "patch": patch, "version_contract": version_snapshot}.items():
        if file_snapshot(Path(snapshot["path"]), label)["sha256"] != snapshot["sha256"]:
            fail(f"{label} changed during validation")
    verify_sources(inputs)
    return {
        "schema_version": 1,
        "evidence_kind": "patched_artifact_handoff_diagnostic",
        "diagnostic_only": True,
        "canonical_qualification": False,
        "host_started": False,
        "immutable_seal_verified": False,
        "independent_live_rules_provenance": False,
        "runtime_eligible": False,
        "parent_revision": inputs.parent_revision,
        "framework_revision": inputs.framework_revision,
        "artifacts": artifacts,
        "native_manifests": {"core": core_snapshot, "host": host_snapshot},
        "source_patch": patch,
        "source_version_contract": version_snapshot,
        "contract": contract,
        "limits": [
            "Native manifests declare build identities; this snapshot is not independent build provenance.",
            "Files remain mutable by their owner; a protected immutable artifact handoff is still required.",
            "The protected runtime supervisor still requires independent live-rule provenance and a runtime receipt.",
        ],
    }


def write_handoff(output: Path, data: dict[str, Any], inputs: HandoffInputs) -> None:
    output = absolute_path(output, "output")
    leaf = single_component(output.name, "output name")
    parent_details = checked_path(output.parent, "output parent", directory=True)
    if parent_details.st_uid != os.geteuid() or stat.S_IMODE(parent_details.st_mode) != 0o700:
        fail("output parent must be caller-owned mode 0700")
    for source in (inputs.connector_root, inputs.framework_root, inputs.patched_root, inputs.sdk_library.parent):
        nonoverlapping(source, output, "output and input")
    content = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
    try:
        parent = open_parent(output)
        try:
            opened_parent = os.fstat(parent)
            if file_identity(opened_parent) != file_identity(parent_details):
                fail("output parent changed before creation")
            if opened_parent.st_uid != os.geteuid() or stat.S_IMODE(opened_parent.st_mode) != 0o700:
                fail("output parent must remain caller-owned mode 0700")
            descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as error:
        fail(f"cannot create handoff: {error.strerror}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("connector-root", "framework-root", "patched-root", "sdk-library", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--parent-revision", required=True)
    parser.add_argument("--framework-revision", required=True)
    parser.add_argument("--sdk-sha256", required=True)
    arguments = parser.parse_args(argv)
    inputs = HandoffInputs(arguments.connector_root, arguments.framework_root, arguments.parent_revision,
                           arguments.framework_revision, arguments.patched_root, arguments.sdk_library,
                           arguments.sdk_sha256)
    try:
        write_handoff(arguments.output, prepare_handoff(inputs), inputs)
    except HandoffError as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return 77
    print(arguments.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
