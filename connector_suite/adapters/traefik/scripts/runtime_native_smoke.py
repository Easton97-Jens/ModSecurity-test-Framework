#!/usr/bin/env python3
"""Exercise the pinned Traefik local-plugin UDS engine route without promotion.

The runner stages the repository-owned local plugin beneath Traefik's
``plugins-local`` workspace, starts the pinned binary with a File Provider,
and sends bounded body-bearing requests through a router that explicitly
selects the plugin. The plugin talks once per request to a persistent local
Common/libmodsecurity Unix-domain-socket service. The result retains actual
host status/event artifacts but never changes checked-in capability state.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path
from modsecurity_test_framework.phase4_sentinel_rules import sentinel_audit_overlay
from modsecurity_test_framework import traefik_native_config_snapshot as config_snapshot

import contextlib
import http.client
import http.server
import hashlib
import json
import mmap
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator


class MissingDependency(RuntimeError):
    """A required local host prerequisite is unavailable before execution."""


REPO_ROOT = connector_root()
PLUGIN_SOURCE = source_path('connectors/traefik/native_middleware', root=REPO_ROOT)
PLUGIN_ID = "modsecurityNative"
REQUEST_BODY = b"native-traefik-request-body"
P2_BODY = b"no-crs-request-body-marker"
P1_ALLOW_TRANSACTION_ID = "traefik-native-p1-allow"
NATIVE_REQUEST_PATH = "/native"
PLAIN_TEXT_CONTENT_TYPE = "text/plain"
CRS_ALLOW_PATH = "/?id=42"
CRS_BLOCK_PATH = "/?id=1%20UNION%20SELECT%20password%20FROM%20users"
CRS_BYPASS_PATH = "/?id=1%20union%20select%20password%20from%20users"
CRS_RUNTIME_HOST = "crs-runtime.test"
CRS_RUNTIME_RUN_ID_MAX_LENGTH = 48
CRS_RULE_ID = "942270"
CRS_INTERVENTION_RULE_ID = "949110"
ENGINE_BUILD_SCRIPT = source_path('connectors/traefik/build/build-engine-service.sh', root=REPO_ROOT)
STANDALONE_ENGINE_RULES = source_path('connectors/traefik/config/traefik-native-engine-rules.conf', root=REPO_ROOT)

CANONICAL_RULE_IDS = {
    "p1": "1100001",
    "p1_alternative": "1100002",
    "p2": "1100101",
    "p3": "1100201",
    "p4": "1100301",
}
STANDALONE_RULE_IDS = {
    "p1": "1000001",
    "p1_alternative": "1000005",
    "p2": "1000002",
    "p3": "1000003",
    "p4": "1000004",
}
ENGINE_SOCKET_DIRECTORY_PREFIX = "msconnector-traefik-uds-"
ENGINE_SOCKET_PARENT_ENV = "TRAEFIK_ENGINE_SOCKET_PARENT"
FIRST_BYTE_EVIDENCE_ROOT_ENV = "TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT"
FIRST_BYTE_EVIDENCE_FILENAME = "first-byte-evidence.json"
ENGINE_SOCKET_FILENAME = "engine.sock"
ENGINE_SOCKET_PARENT_LABEL = "Traefik engine socket parent"
ENGINE_SOCKET_DIRECTORY_RANDOM_HEX_LENGTH = 16
PERSISTENT_ENGINE_DESCRIPTION = "persistent Traefik engine service"
PHASE4_PROBE_RULES_FILENAME = "phase4-probe-rules.conf"
ENGINE_STDERR_LOG_FILENAME = "engine.stderr.log"
TRAEFIK_STDOUT_LOG_FILENAME = "traefik.stdout.log"
# Linux sockaddr_un traditionally permits 107 pathname bytes plus NUL. Keep a
# margin so a pinned host with a shorter implementation cannot silently turn
# a long canonical run root into an engine-start failure.
ENGINE_SOCKET_PATH_MAX_BYTES = 100
TRANSPORT_OBSERVATION_MAX_BODY_BYTES = 64 << 10
RESPONSE_SOCKET_EOF_TIMEOUT_MESSAGE = "native response did not reach physical socket EOF"
PHASE4_MODE_ENV = "TRAEFIK_NATIVE_PHASE4_MODE"
PROBE_OBSERVATIONS_NAME = "probe-observations.jsonl"
P4_SENTINEL_RULE_ID = "1100399"
P4_SENTINEL_BODY = b"no-crs-phase4-exec-sentinel\n"
SAFE_RUN_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True)
class DirectoryIdentity:
    """No-follow identity captured when the runner allocates a directory."""

    device: int
    inode: int


@dataclass(frozen=True)
class EngineSocketParent:
    """Validated parent plus the identity that cleanup must preserve."""

    path: Path
    identity: DirectoryIdentity


@dataclass(frozen=True)
class EngineSocketDirectory:
    """Unique runner-created UDS child plus its allocation identity."""

    path: Path
    identity: DirectoryIdentity


def assert_no_symlink_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        if current.is_symlink():
            raise MissingDependency(f"runtime path contains a symlink: {current}")
        if not current.exists():
            break


def directory_entry_is_protected_from_cross_user_replacement(
    parent_stat: os.stat_result, child_stat: os.stat_result
) -> bool:
    """Return whether an ancestor prevents another UID replacing its child."""

    if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid not in (0, os.geteuid()):
        return False
    parent_mode = stat.S_IMODE(parent_stat.st_mode)
    if parent_mode & (stat.S_IWGRP | stat.S_IWOTH) == 0:
        return True
    return bool(parent_mode & stat.S_ISVTX) and child_stat.st_uid == os.geteuid()


def assert_private_engine_socket_parent_ancestors_are_safe(parent: Path, label: str) -> None:
    """Reject a parent replaceable through a cross-user writable ancestor."""

    child = parent
    while child != child.parent:
        child_stat = child.lstat()
        ancestor = child.parent
        try:
            ancestor_stat = ancestor.lstat()
        except OSError as exc:
            raise MissingDependency(f"{label} ancestor is unavailable: {ancestor}") from exc
        if not directory_entry_is_protected_from_cross_user_replacement(
            ancestor_stat, child_stat
        ):
            raise MissingDependency(
                f"{label} has an ancestor that permits cross-user replacement: {ancestor}"
            )
        child = ancestor


def assert_runtime_root(path: Path) -> Path:
    """Validate the selected native runtime output before creating it.

    This path becomes the parent of staged plugin sources, generated configs,
    logs and a locally compiled engine. It may therefore be created only below
    an existing, owner-controlled ancestor that cannot be replaced by another
    user. An existing selected root must keep those same protections.
    """

    resolved = Path(os.path.abspath(path))
    if not resolved.is_absolute():
        raise MissingDependency("native runtime root must be absolute")
    if resolved in {Path("/"), Path("/var")}:
        raise MissingDependency(f"native runtime root is too broad: {resolved}")
    try:
        resolved.relative_to(REPO_ROOT)
    except ValueError:
        pass
    else:
        raise MissingDependency(f"native runtime root must be outside checkout: {resolved}")
    assert_no_symlink_components(resolved)
    existing_ancestor = resolved
    while not existing_ancestor.exists():
        existing_ancestor = existing_ancestor.parent
    try:
        ancestor_stat = existing_ancestor.lstat()
    except OSError as exc:
        raise MissingDependency(
            f"native runtime root ancestor is unavailable: {existing_ancestor}"
        ) from exc
    if not stat.S_ISDIR(ancestor_stat.st_mode):
        raise MissingDependency(
            f"native runtime root ancestor must be a directory: {existing_ancestor}"
        )
    if ancestor_stat.st_uid != os.geteuid():
        raise MissingDependency(
            f"native runtime root ancestor must be owned by the current user: {existing_ancestor}"
        )
    if stat.S_IMODE(ancestor_stat.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise MissingDependency(
            "native runtime root ancestor must not be group or world writable: "
            f"{existing_ancestor}"
        )
    assert_private_engine_socket_parent_ancestors_are_safe(
        existing_ancestor, "native runtime root"
    )
    return resolved


def assert_private_engine_socket_parent(path: Path, label: str) -> Path:
    """Validate an explicitly selected private parent for a UDS child."""

    if not path.is_absolute():
        raise MissingDependency(f"{label} must be an existing absolute directory")
    parent = Path(os.path.abspath(path))
    if parent == Path(parent.anchor):
        raise MissingDependency(f"{label} is too broad: {parent}")
    try:
        parent.relative_to(REPO_ROOT)
    except ValueError:
        pass
    else:
        raise MissingDependency(f"{label} must be outside checkout: {parent}")
    assert_no_symlink_components(parent)
    try:
        parent_stat = parent.stat()
    except OSError as exc:
        raise MissingDependency(f"{label} is unavailable: {parent}") from exc
    if not stat.S_ISDIR(parent_stat.st_mode):
        raise MissingDependency(f"{label} must be an existing directory: {parent}")
    if (
        parent_stat.st_uid != os.geteuid()
        or stat.S_IMODE(parent_stat.st_mode) != 0o700
    ):
        raise MissingDependency(f"{label} must be private and owned by the current user: {parent}")
    assert_private_engine_socket_parent_ancestors_are_safe(parent, label)
    if not os.access(parent, os.W_OK | os.X_OK):
        raise MissingDependency(f"{label} is not writable by the current user: {parent}")
    return parent


def assert_engine_socket_parent_text_is_safe(value: str, label: str) -> None:
    """Reject control characters before a selected path reaches YAML output."""

    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise MissingDependency(f"{label} must not contain control characters")


def resolve_engine_socket_parent() -> EngineSocketParent:
    """Resolve the required explicit private parent before host setup."""

    explicit = os.environ.get(ENGINE_SOCKET_PARENT_ENV, "")
    if not explicit:
        raise MissingDependency(
            f"set {ENGINE_SOCKET_PARENT_ENV} to an existing private "
            f"{ENGINE_SOCKET_PARENT_LABEL}"
        )
    assert_engine_socket_parent_text_is_safe(explicit, ENGINE_SOCKET_PARENT_ENV)
    parent = assert_private_engine_socket_parent(Path(explicit), ENGINE_SOCKET_PARENT_ENV)
    return EngineSocketParent(
        path=parent,
        identity=private_directory_identity(parent, ENGINE_SOCKET_PARENT_ENV),
    )


def resolve_first_byte_evidence_output(path: Path) -> Path:
    """Bind optional first-byte evidence to one explicit private parent."""

    if not path.is_absolute():
        raise MissingDependency("FULL_LIFECYCLE_EVIDENCE_OUTPUT must be an absolute path")
    root_text = os.environ.get(FIRST_BYTE_EVIDENCE_ROOT_ENV, "")
    if not root_text:
        raise MissingDependency(
            f"{FIRST_BYTE_EVIDENCE_ROOT_ENV} is required for first-byte evidence output"
        )
    assert_engine_socket_parent_text_is_safe(root_text, FIRST_BYTE_EVIDENCE_ROOT_ENV)
    root = assert_private_engine_socket_parent(Path(root_text), FIRST_BYTE_EVIDENCE_ROOT_ENV)
    output = Path(os.path.abspath(path))
    if output.parent != root or output.name != FIRST_BYTE_EVIDENCE_FILENAME:
        raise MissingDependency(
            "FULL_LIFECYCLE_EVIDENCE_OUTPUT must be the fixed first-byte artifact "
            f"below {FIRST_BYTE_EVIDENCE_ROOT_ENV}"
        )
    try:
        output.lstat()
    except FileNotFoundError:
        return output
    raise MissingDependency("FULL_LIFECYCLE_EVIDENCE_OUTPUT must not already exist")


def assert_engine_socket_path_length(parent: Path) -> None:
    candidate = (
        parent
        / f"{ENGINE_SOCKET_DIRECTORY_PREFIX}{'f' * ENGINE_SOCKET_DIRECTORY_RANDOM_HEX_LENGTH}"
        / ENGINE_SOCKET_FILENAME
    )
    if len(os.fsencode(str(candidate))) > ENGINE_SOCKET_PATH_MAX_BYTES:
        raise MissingDependency("private Traefik engine socket path is too long")


def private_directory_identity(path: Path, label: str) -> DirectoryIdentity:
    """Return the no-follow identity of a private directory boundary."""

    path_stat = path.lstat()
    if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISDIR(path_stat.st_mode):
        raise MissingDependency(f"{label} is not a safe directory: {path}")
    return DirectoryIdentity(int(path_stat.st_dev), int(path_stat.st_ino))


def create_private_engine_socket_dir(parent: EngineSocketParent) -> EngineSocketDirectory:
    """Create a short private UDS child below one validated selected parent.

    Canonical run roots include connector and timestamp components and can
    exceed the portable Unix-domain pathname limit. The socket itself is
    transient transport state, not evidence. The caller chooses only a safe
    parent; this runner creates and later removes only its unique private
    child. All durable events, configs, logs, and results remain under the
    connector's isolated runtime root.
    """
    assert_private_engine_socket_parent(parent.path, ENGINE_SOCKET_PARENT_LABEL)
    assert_engine_socket_path_length(parent.path)
    if private_directory_identity(parent.path, ENGINE_SOCKET_PARENT_LABEL) != parent.identity:
        raise MissingDependency(f"{ENGINE_SOCKET_PARENT_LABEL} changed before allocation")
    try:
        root = Path(tempfile.mkdtemp(prefix=ENGINE_SOCKET_DIRECTORY_PREFIX, dir=parent.path))
    except OSError as exc:
        raise MissingDependency(
            f"cannot create private Traefik engine socket directory below {parent.path}"
        ) from exc
    child: EngineSocketDirectory | None = None
    socket_path = root / ENGINE_SOCKET_FILENAME
    try:
        assert_no_symlink_components(root)
        if private_directory_identity(parent.path, ENGINE_SOCKET_PARENT_LABEL) != parent.identity:
            raise MissingDependency(f"{ENGINE_SOCKET_PARENT_LABEL} changed during allocation")
        root_stat = root.lstat()
        if (
            not stat.S_ISDIR(root_stat.st_mode)
            or root_stat.st_uid != os.geteuid()
            or stat.S_IMODE(root_stat.st_mode) != 0o700
        ):
            raise MissingDependency("private Traefik engine socket directory is unsafe")
        child = EngineSocketDirectory(
            path=root,
            identity=DirectoryIdentity(int(root_stat.st_dev), int(root_stat.st_ino)),
        )
        if len(os.fsencode(str(socket_path))) > ENGINE_SOCKET_PATH_MAX_BYTES:
            raise MissingDependency("private Traefik engine socket path is too long")
        return child
    except Exception:
        remove_private_engine_socket_dir(child, parent)
        raise


def remove_private_engine_socket_dir(
    directory: EngineSocketDirectory | None, parent: EngineSocketParent
) -> bool:
    """Remove only an unchanged, empty child created by this runner.

    The engine service owns its own socket lifecycle. Refusing to recursively
    delete a nonempty child keeps a raced-in or foreign socket intact and
    turns incomplete cleanup into a visible runtime failure.
    """

    if directory is None:
        return True
    expected_parent = Path(os.path.abspath(parent.path))
    try:
        if directory.path.parent != expected_parent or not directory.path.name.startswith(
            ENGINE_SOCKET_DIRECTORY_PREFIX
        ):
            return False
        if private_directory_identity(parent.path, ENGINE_SOCKET_PARENT_LABEL) != parent.identity:
            return False
        assert_no_symlink_components(directory.path)
        path_stat = directory.path.lstat()
        if (
            not stat.S_ISDIR(path_stat.st_mode)
            or path_stat.st_uid != os.geteuid()
            or stat.S_IMODE(path_stat.st_mode) != 0o700
            or DirectoryIdentity(int(path_stat.st_dev), int(path_stat.st_ino)) != directory.identity
        ):
            return False
        if any(directory.path.iterdir()):
            return False
        directory.path.rmdir()
        return True
    except FileNotFoundError:
        return True
    except (OSError, MissingDependency):
        return False


def require_local_executable(path: Path, label: str) -> Path:
    resolved = Path(os.path.abspath(path))
    if not resolved.is_absolute():
        raise MissingDependency(f"{label} must be an absolute local path")
    if str(resolved).startswith(("/usr/", "/bin/", "/sbin/", "/opt/")):
        raise MissingDependency(f"{label} must not use a global system path: {resolved}")
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise MissingDependency(f"{label} is not executable: {resolved}")
    return resolved


def require_modsecurity_environment() -> tuple[Path, Path]:
    include = Path(os.environ.get("MODSECURITY_INCLUDE_DIR", ""))
    library = Path(os.environ.get("MODSECURITY_LIB_DIR", ""))
    if not include.is_absolute() or not (include / "modsecurity/modsecurity.h").is_file():
        raise MissingDependency("MODSECURITY_INCLUDE_DIR does not contain libmodsecurity headers")
    if not library.is_absolute() or not (library / "libmodsecurity.so").is_file():
        raise MissingDependency("MODSECURITY_LIB_DIR does not contain libmodsecurity.so")
    return include, library


def native_prepared_crs_identity(rules_file: Path) -> dict[str, Any]:
    from modsecurity_test_framework.traefik_crs_identity import prepared_crs_identity
    source = os.environ.get("CRS_SOURCE_DIR", "")
    runtime = os.environ.get("CRS_RUNTIME_DIR", "")
    if not source or not runtime:
        raise MissingDependency("CRS_SOURCE_DIR and CRS_RUNTIME_DIR must identify prepared CRS roots")
    return prepared_crs_identity(rules_file, framework_root=test_root(),
                                 source_root=Path(source), runtime_root=Path(runtime))


def select_engine_rules() -> tuple[Path, dict[str, str], str]:
    configured = os.environ.get("MSCONNECTOR_RULES_FILE", "").strip()
    if configured:
        rules = Path(configured)
        if not rules.is_absolute() or not rules.is_file():
            raise MissingDependency("MSCONNECTOR_RULES_FILE must name an existing absolute rules file")
        if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
            identity = native_prepared_crs_identity(rules.resolve())
            return rules.resolve(), {"block": CRS_RULE_ID}, "framework-crs-" + identity["version"]
        return rules.resolve(), CANONICAL_RULE_IDS, "framework-no-crs"
    if not STANDALONE_ENGINE_RULES.is_file():
        raise MissingDependency(f"standalone Traefik rule fixture is unavailable: {STANDALONE_ENGINE_RULES}")
    return STANDALONE_ENGINE_RULES.resolve(), STANDALONE_RULE_IDS, "standalone-targeted"


def require_engine_inputs(rules_file: Path) -> None:
    if not ENGINE_BUILD_SCRIPT.is_file() or not os.access(ENGINE_BUILD_SCRIPT, os.X_OK):
        raise MissingDependency(f"persistent Traefik engine build script is unavailable: {ENGINE_BUILD_SCRIPT}")
    if not rules_file.is_absolute() or not rules_file.is_file():
        raise MissingDependency(f"native Traefik rules file is unavailable: {rules_file}")


def free_port() -> int:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def read_plugin_module(source: Path) -> str:
    go_mod = source / "go.mod"
    middleware = source / "middleware.go"
    uds_engine = source / "engine_uds.go"
    metadata = source / ".traefik.yml"
    if not go_mod.is_file() or not middleware.is_file() or not uds_engine.is_file() or not metadata.is_file():
        raise MissingDependency(f"native plugin source is incomplete: {source}")
    for candidate in source.rglob("*"):
        if candidate.is_symlink():
            raise MissingDependency(f"native plugin source must not contain symlinks: {candidate}")
    module_match = re.search(r"(?m)^module\s+([^\s]+)\s*$", go_mod.read_text(encoding="utf-8"))
    package_match = re.search(
        r"(?m)^package\s+([A-Za-z_]\w*)\s*$",
        middleware.read_text(encoding="utf-8"),
        flags=re.ASCII,
    )
    if module_match is None or package_match is None:
        raise MissingDependency("native plugin must declare a Go module and package")
    module_name = module_match.group(1)
    if module_name.rsplit("/", 1)[-1] != package_match.group(1):
        raise MissingDependency(
            "Traefik local-plugin package must match the final module-path component"
        )
    if f"import: {module_name}" not in metadata.read_text(encoding="utf-8"):
        raise MissingDependency("native plugin metadata import does not match go.mod")
    return module_name


def write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically replace one JSON artifact without following path symlinks."""

    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise MissingDependency("runtime JSON output must be an absolute file path")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise MissingDependency("runtime JSON output requires O_NOFOLLOW support")
    assert_no_symlink_components(path.parent)
    contents = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | nofollow
    try:
        directory_descriptor = os.open(path.parent, directory_flags)
    except OSError as exc:
        raise MissingDependency(f"runtime JSON output directory is unsafe: {path.parent}") from exc
    temporary_name = f".{path.name}.{os.urandom(16).hex()}.tmp"
    temporary_descriptor: int | None = None
    try:
        try:
            existing_stat = os.stat(path.name, dir_fd=directory_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(existing_stat.st_mode) or not stat.S_ISREG(existing_stat.st_mode):
                raise MissingDependency(f"runtime JSON artifact path is unsafe: {path}")
        temporary_descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
            0o600,
            dir_fd=directory_descriptor,
        )
        try:
            if not stat.S_ISREG(os.fstat(temporary_descriptor).st_mode):
                raise MissingDependency(f"runtime JSON temporary path is not regular: {path}")
            with os.fdopen(temporary_descriptor, "wb", closefd=False) as stream:
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(temporary_descriptor)
            temporary_descriptor = None
        os.replace(
            temporary_name,
            path.name,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
        artifact_descriptor = os.open(path.name, os.O_RDONLY | nofollow, dir_fd=directory_descriptor)
        try:
            artifact_stat = os.fstat(artifact_descriptor)
            if not stat.S_ISREG(artifact_stat.st_mode) or stat.S_IMODE(artifact_stat.st_mode) != 0o600:
                raise MissingDependency(f"runtime JSON artifact is unsafe: {path}")
        finally:
            os.close(artifact_descriptor)
        os.fsync(directory_descriptor)
    except OSError as exc:
        raise MissingDependency(f"could not atomically write runtime JSON artifact: {path}") from exc
    finally:
        if temporary_descriptor is not None:
            os.close(temporary_descriptor)
        try:
            os.unlink(temporary_name, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        finally:
            os.close(directory_descriptor)


def wait_for_port(port: int, process: subprocess.Popen[bytes], label: str) -> None:
    deadline = time.monotonic() + 15
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{label} exited early with code {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError as exc:
            last_error = exc
        time.sleep(0.1)
    raise RuntimeError(f"{label} did not listen on {port}: {last_error}")


def wait_for_socket(path: Path, process: subprocess.Popen[bytes], label: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{label} exited early with code {process.returncode}")
        if path.exists() and path.is_socket():
            return
        time.sleep(0.05)
    raise RuntimeError(f"{label} did not create its Unix socket")


def selected_phase4_mode() -> str:
    """Preserve the established smoke default, validate explicit selections."""
    mode = os.environ.get(PHASE4_MODE_ENV, "safe")
    if mode not in {"off", "safe", "strict"}:
        raise MissingDependency(f"{PHASE4_MODE_ENV} must be off, safe, or strict")
    return mode


def write_engine_config(path: Path, rules_file: Path, event_path: Path) -> None:
    if not rules_file.is_absolute() or not event_path.is_absolute():
        raise MissingDependency("engine rules and event paths must be absolute")
    for candidate in (rules_file, event_path):
        if ".." in candidate.parts or "\n" in str(candidate) or "\r" in str(candidate):
            raise MissingDependency("engine rules and event paths must be isolated normalized paths")
    path.write_text(config_snapshot.render_engine(rules_file, event_path, selected_phase4_mode()), encoding="utf-8")


def build_engine_service(runtime_root: Path, logs_dir: Path, include_dir: Path, library_dir: Path) -> Path:
    build_dir = runtime_root / "engine-build"
    engine_bin = build_dir / "traefik-engine-service"
    environment = os.environ.copy()
    environment.update(
        {
            "MODSECURITY_INCLUDE_DIR": str(include_dir),
            "MODSECURITY_LIB_DIR": str(library_dir),
            "TRAEFIK_ENGINE_SERVICE_BUILD_DIR": str(build_dir),
            "TRAEFIK_ENGINE_SERVICE_BIN": str(engine_bin),
        }
    )
    with (logs_dir / "engine-build.stdout.log").open("wb") as stdout, (
        logs_dir / "engine-build.stderr.log"
    ).open("wb") as stderr:
        completed = subprocess.run(
            [str(ENGINE_BUILD_SCRIPT), "build"],
            cwd=REPO_ROOT,
            env=environment,
            stdout=stdout,
            stderr=stderr,
            check=False,
        )
    if completed.returncode != 0:
        raise RuntimeError("persistent Traefik engine build failed")
    return require_local_executable(engine_bin, PERSISTENT_ENGINE_DESCRIPTION)


def process_directory_identity(pid: int) -> dict[str, int]:
    """Capture Linux process-directory identity without reading process payloads."""
    if type(pid) is not int or pid <= 0:
        raise RuntimeError("Native process PID is invalid")
    details = os.stat(f"/proc/{pid}", follow_symlinks=False)
    if not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid():
        raise RuntimeError("Native process directory identity is unsafe")
    return {"pid": pid, "device": details.st_dev, "inode": details.st_ino,
            "created_ns": details.st_ctime_ns}


def native_process_start(process) -> dict[str, Any]:
    return {"pid": process.pid, "process_identity": process_directory_identity(process.pid),
            "observed_start_ns": time.time_ns(), "observed_alive": process.poll() is None,
            "run_id": optional_canonical_run_id(),
            "source_revision": os.environ.get("CONNECTOR_REVISION", ""),
            "framework_revision": os.environ.get("FRAMEWORK_REVISION", "")}



LOADED_PROCESS_NAME = "native-loaded-process.json"
LOADED_MAPS_MAX_BYTES = 4 * 1024 * 1024
LOADED_FILE_MAX_BYTES = 256 * 1024 * 1024
NATIVE_MAPPING_INPUT_CHANGED = "Native expected mapping input changed"
SOURCE_REVISION_PATTERN = re.compile(r"[0-9a-f]{40}")

NATIVE_LOADED_ERROR_REASONS = {
    "Native loaded file must be bounded and regular": "loaded-file-bounds",
    "Native loaded file changed while hashing": "loaded-file-changed",
    NATIVE_MAPPING_INPUT_CHANGED: "mapping-input-changed",
    "Native expected mapping device is missing or ambiguous": "mapping-device-unavailable",
    "Native expected loaded file path changed": "expected-path-changed",
    "Native loaded process no longer matches original child": "original-child-mismatch",
    "Native loaded executable path differs": "executable-path-mismatch",
    "Native loaded executable identity or digest differs": "executable-identity-mismatch",
    "Native loaded executable changed during observation": "executable-observation-race",
    "Native process mapping inventory is missing or oversized": "mapping-inventory-bounds",
    "Native process contains a foreign or deleted libmodsecurity mapping": "library-mapping-mismatch",
    "Native library mapping has invalid bounds": "library-mapping-bounds",
    "Native expected library has no executable mapping": "library-executable-mapping-missing",
    "Native library mapping inventory is ambiguous": "library-mapping-ambiguous",
    "Native expected command line is invalid": "expected-argv-invalid",
    "Native observed command line is missing, unbounded or incomplete": "observed-argv-bounds",
    "Native observed command line differs from the selected invocation": "observed-argv-mismatch",
    "Native expected executable changed since spawn": "expected-executable-changed",
    "Native expected library changed since spawn": "expected-library-changed",
    "Native expected library changed during observation": "library-observation-race",
    "Native loaded executable changed during command-line observation": "argv-executable-race",
    "Native process PID is invalid": "process-pid-invalid",
    "Native process directory identity is unsafe": "process-directory-unsafe",
    "Native library alias escapes selected directory": "library-alias-directory-mismatch",
    "Native loader library differs from selected linker input": "library-link-input-mismatch",
    "Native selected library aliases changed during binding": "library-alias-binding-race",
}


def native_loaded_error_reason(error):
    """Classify exact fixed validation messages without retaining exception text."""
    if (type(error) is RuntimeError and len(error.args) == 1
            and type(error.args[0]) is str and len(error.args[0]) <= 128):
        return NATIVE_LOADED_ERROR_REASONS.get(error.args[0])
    return None



def loaded_file_identity(details):
    return {"device": details.st_dev, "inode": details.st_ino,
            "size": details.st_size, "modified_ns": details.st_mtime_ns}


def hash_loaded_descriptor(descriptor):
    with os.fdopen(descriptor, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= LOADED_FILE_MAX_BYTES:
            raise RuntimeError("Native loaded file must be bounded and regular")
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
        after = os.fstat(handle.fileno())
    if loaded_file_identity(before) != loaded_file_identity(after):
        raise RuntimeError("Native loaded file changed while hashing")
    return {**loaded_file_identity(after), "sha256": digest}


def native_mapping_device(path, observed):
    """Get the kernel maps device from a local mapping of the same stable file.

    Overlay filesystems can expose a different st_dev through stat than through
    /proc/maps. Sampling the expected file avoids treating that translation as
    a foreign library while still requiring an exact mapped device and inode.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        identity = {key: observed[key] for key in loaded_file_identity(os.fstat(handle.fileno()))}
        if loaded_file_identity(os.fstat(handle.fileno())) != identity:
            raise RuntimeError(NATIVE_MAPPING_INPUT_CHANGED)
        with mmap.mmap(handle.fileno(), 1, access=mmap.ACCESS_READ):
            devices = set()
            for line in read_native_loaded_maps(os.getpid()):
                parts = line.split(maxsplit=5)
                if len(parts) != 6 or parts[5] != str(path) or int(parts[4]) != observed["inode"]:
                    continue
                major, minor = (int(value, 16) for value in parts[3].split(":"))
                devices.add(os.makedev(major, minor))
        if loaded_file_identity(os.fstat(handle.fileno())) != identity:
            raise RuntimeError(NATIVE_MAPPING_INPUT_CHANGED)
    if len(devices) != 1:
        raise RuntimeError("Native expected mapping device is missing or ambiguous")
    return devices.pop()


def native_loaded_file_binding(path):
    """Explicit expected on-disk input, without claiming resident memory bytes."""
    selected = Path(path).absolute()
    resolved = selected.resolve(strict=True)
    observed = hash_loaded_descriptor(os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK))
    mapping_device = native_mapping_device(resolved, observed)
    if selected.resolve(strict=True) != resolved:
        raise RuntimeError("Native expected loaded file path changed")
    return {"path": str(selected), "resolved_path": str(resolved),
            "mapping_device": mapping_device, **observed}


def native_loaded_library_binding(library_dir):
    """Bind the pinned Linux ABI loader file to the selected linker input."""
    directory = Path(library_dir).absolute().resolve(strict=True)
    linker = native_loaded_file_binding(directory / "libmodsecurity.so")
    loader = native_loaded_file_binding(directory / "libmodsecurity.so.3")
    if any(Path(item["resolved_path"]).parent != directory for item in (linker, loader)):
        raise RuntimeError("Native library alias escapes selected directory")
    if (loader["sha256"], loader["size"]) != (linker["sha256"], linker["size"]):
        raise RuntimeError("Native loader library differs from selected linker input")
    if (native_loaded_file_binding(linker["path"]) != linker
            or native_loaded_file_binding(loader["path"]) != loader):
        raise RuntimeError("Native selected library aliases changed during binding")
    return {**loader, "linker_input": linker, "soname": "libmodsecurity.so.3"}


def current_native_library_binding(expected):
    if "linker_input" in expected:
        return native_loaded_library_binding(Path(expected["path"]).parent)
    return native_loaded_file_binding(expected["path"])


def check_native_loaded_child(process, start):
    if (process is None or process.poll() is not None or start.get("observed_alive") is not True
            or start.get("pid") != process.pid
            or process_directory_identity(process.pid) != start.get("process_identity")):
        raise RuntimeError("Native loaded process no longer matches original child")


def native_loaded_executable(pid, expected):
    link = f"/proc/{pid}/exe"
    target = os.readlink(link)
    if target != expected["resolved_path"] or target.endswith(" (deleted)"):
        raise RuntimeError("Native loaded executable path differs")
    actual = hash_loaded_descriptor(os.open(link, os.O_RDONLY | os.O_NONBLOCK))
    if actual != {key: expected[key] for key in actual}:
        raise RuntimeError("Native loaded executable identity or digest differs")
    if os.readlink(link) != target:
        raise RuntimeError("Native loaded executable changed during observation")
    return {"resolved_path": target, **actual}


def read_native_loaded_maps(pid):
    descriptor = os.open(f"/proc/{pid}/maps", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(LOADED_MAPS_MAX_BYTES + 1)
    if not raw or len(raw) > LOADED_MAPS_MAX_BYTES:
        raise RuntimeError("Native process mapping inventory is missing or oversized")
    return raw.decode("utf-8", errors="strict").splitlines()


def native_library_mappings(lines, expected):
    selected = []
    for line in lines:
        parts = line.split(maxsplit=5)
        if len(parts) != 6 or "libmodsecurity" not in Path(parts[5]).name:
            continue
        span, permissions, offset, device, inode, name = parts
        major, minor = (int(value, 16) for value in device.split(":"))
        if (name != expected["resolved_path"] or name.endswith(" (deleted)")
                or int(inode) != expected["inode"]
                or os.makedev(major, minor) != expected.get("mapping_device", expected["device"])):
            raise RuntimeError("Native process contains a foreign or deleted libmodsecurity mapping")
        start, end = (int(value, 16) for value in span.split("-"))
        if start >= end or len(permissions) != 4:
            raise RuntimeError("Native library mapping has invalid bounds")
        selected.append({"start": start, "end": end, "permissions": permissions,
                         "offset": int(offset, 16), "device": os.makedev(major, minor),
                         "file_device": expected["device"], "inode": int(inode),
                         "resolved_path": name})
    if not selected or not any("x" in item["permissions"] for item in selected):
        raise RuntimeError("Native expected library has no executable mapping")
    if len({item["start"] for item in selected}) != len(selected):
        raise RuntimeError("Native library mapping inventory is ambiguous")
    return selected


def read_native_process_command_line(pid, expected):
    """Observe only the exact expected argv of an already identity-checked child."""
    if (type(pid) is not int or pid <= 0 or not isinstance(expected, list)
            or not 1 <= len(expected) <= 32
            or any(not isinstance(value, str) or not value or "\x00" in value
                   or len(value.encode("utf-8")) > 4096 for value in expected)):
        raise RuntimeError("Native expected command line is invalid")
    maximum = 64 * 1024
    descriptor = os.open(f"/proc/{pid}/cmdline", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(maximum + 1)
    if not raw or len(raw) > maximum or not raw.endswith(b"\x00"):
        raise RuntimeError("Native observed command line is missing, unbounded or incomplete")
    actual = [value.decode("utf-8", errors="strict") for value in raw[:-1].split(b"\x00")]
    if actual != expected:
        raise RuntimeError("Native observed command line differs from the selected invocation")
    return {"argv": actual, "sha256": hashlib.sha256(raw).hexdigest(),
            "source": "linux-proc-cmdline", "argv_observed": True,
            "configuration_bytes_loaded_attested": False}


def observe_native_loaded_child(process, start, executable, library=None, expected_argv=None):
    check_native_loaded_child(process, start)
    if native_loaded_file_binding(executable["path"]) != executable:
        raise RuntimeError("Native expected executable changed since spawn")
    actual = native_loaded_executable(process.pid, executable)
    mappings = []
    if library is not None:
        if current_native_library_binding(library) != library:
            raise RuntimeError("Native expected library changed since spawn")
        mappings = native_library_mappings(read_native_loaded_maps(process.pid), library)
        if current_native_library_binding(library) != library:
            raise RuntimeError("Native expected library changed during observation")
    command_line = None
    if expected_argv is not None:
        command_line = read_native_process_command_line(process.pid, expected_argv)
    # exec preserves a PID and its /proc-directory identity. Bind the argv
    # observation to the same executable identity and bytes on both sides.
    if native_loaded_executable(process.pid, executable) != actual:
        raise RuntimeError("Native loaded executable changed during command-line observation")
    check_native_loaded_child(process, start)
    return {"pid": process.pid, "process_identity": start["process_identity"],
            "executable": actual, "library_mappings": mappings, "command_line": command_line,
            "mapped_file_content_only": True, "resident_memory_digest_attested": False}


def record_native_loaded_processes(inputs, artifacts, processes, expected, checkpoint):
    row = {"checkpoint": checkpoint, "observed_ns": time.time_ns(), "status": "FAIL", "roles": {}}
    processes.loaded_observations.append(row)
    try:
        for role in ("engine", "traefik"):
            row["roles"][role] = observe_native_loaded_child(
                getattr(processes, role), processes.starts[role], expected[role],
                expected["library"] if role == "engine" else None,
                expected.get("command_lines", {}).get(role))
        row["status"] = "PASS"
    except (OSError, ValueError, RuntimeError) as error:
        row["error_class"] = type(error).__name__
        reason = native_loaded_error_reason(error)
        if reason is not None:
            row["error_reason"] = reason
        raise RuntimeError("Native loaded process observation failed") from error
    finally:
        write_json(artifacts.result_path.parent / LOADED_PROCESS_NAME, {
            "schema_version": 1, "kind": "native-loaded-process-observation",
            "run_id": inputs.run_id, "source_revision": os.environ.get("CONNECTOR_REVISION", ""),
            "framework_revision": os.environ.get("FRAMEWORK_REVISION", ""),
            "expected": expected, "checkpoints": processes.loaded_observations,
            "canonical_evidence": False, "config_loaded_attested": False,
            "resident_memory_digest_attested": False})


def reap_owned_process_without_start(process, receipt: dict[str, Any]) -> dict[str, Any]:
    """Bound cleanup through an owned Popen handle; never attest an unknown start."""
    try:
        if process.poll() is not None:
            receipt["premature_exit"] = True
        else:
            try:
                process.terminate()
                receipt["termination_requested"] = True
            except ProcessLookupError:
                # The child exited between poll and terminate; wait still reaps it.
                pass
        try:
            receipt["returncode"] = process.wait(timeout=5)
            receipt["wait_completed"] = True
        except subprocess.TimeoutExpired:
            receipt["timed_out"] = True
            if process.poll() is None:
                process.kill()
                receipt["forced_kill"] = True
            receipt["returncode"] = process.wait(timeout=5)
            receipt["wait_completed"] = True
    except (OSError, RuntimeError, subprocess.SubprocessError):
        pass
    return receipt


def stop_process(process, start: dict[str, Any]) -> dict[str, Any]:
    """Reap one original child and retain terminal evidence, including failures."""
    receipt = {"start": start, "pid": process.pid, "identity_verified": False,
               "premature_exit": False, "termination_requested": False,
               "timed_out": False, "forced_kill": False, "wait_completed": False,
               "returncode": None, "stop_method": "SIGTERM",
               "identity_absent_after_wait": False, "verified": False}
    # Popen retains child ownership until waitpid. An unknown start is cleaned
    # through that handle, but a positively mismatched identity is never signalled.
    identity = start.get("process_identity")
    if not identity:
        return reap_owned_process_without_start(process, receipt)
    if identity.get("pid") != process.pid:
        return receipt
    try:
        if process.poll() is not None:
            receipt["premature_exit"] = True
            receipt["returncode"] = process.wait(timeout=5)
            receipt["wait_completed"] = True
            return receipt
        if process_directory_identity(process.pid) != start.get("process_identity"):
            return receipt
        receipt["identity_verified"] = True
        process.terminate()
        receipt["termination_requested"] = True
        try:
            receipt["returncode"] = process.wait(timeout=5)
            receipt["wait_completed"] = True
        except subprocess.TimeoutExpired:
            receipt["timed_out"] = True
            # Recheck the process before escalation; failures remain unverified.
            if process_directory_identity(process.pid) == start["process_identity"]:
                process.kill()
                receipt["forced_kill"] = True
                receipt["returncode"] = process.wait(timeout=5)
                receipt["wait_completed"] = True
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return receipt
    if receipt["wait_completed"]:
        try:
            process_directory_identity(process.pid)
        except FileNotFoundError:
            receipt["identity_absent_after_wait"] = True
        except (OSError, RuntimeError):
            pass
    receipt["verified"] = (start.get("observed_alive") is True
                           and receipt["identity_verified"] is True
                           and receipt["wait_completed"] is True
                           and type(receipt["returncode"]) is int
                           and receipt["returncode"] in (0, -signal.SIGTERM)
                           and receipt["termination_requested"] is True
                           and receipt["identity_absent_after_wait"] is True
                           and not receipt["premature_exit"]
                           and not receipt["timed_out"] and not receipt["forced_kill"])
    return receipt


UPSTREAM_RECEIPTS_NAME = "upstream-receipts.jsonl"
UPSTREAM_TERMINAL_NAME = "upstream-terminal.json"
UPSTREAM_MAX_REQUESTS = 256
UPSTREAM_MAX_RECORDS = 2048


def upstream_response_write_complete(response):
    return (isinstance(response, dict) and response.get("response_write_complete") is True
            and response.get("terminal_reason") == "writes_completed"
            and type(response.get("response_status")) is int and response["response_status"] == 200
            and type(response.get("response_bytes_written")) is int
            and 0 < response["response_bytes_written"] <= TRANSPORT_OBSERVATION_MAX_BODY_BYTES)


class NativeUpstreamReceipts:
    """Record only actual fixture metadata under a predeclared request identity."""

    def __init__(self, directory, run_id, source_revision, framework_revision):
        if (not isinstance(run_id, str) or not SAFE_RUN_ID_PATTERN.fullmatch(run_id)
                or any(not isinstance(value, str) or not SOURCE_REVISION_PATTERN.fullmatch(value)
                       for value in (source_revision, framework_revision))):
            raise RuntimeError("upstream receipt context is incomplete")
        self.directory = directory
        self.context = {"run_id": run_id, "source_revision": source_revision,
                        "framework_revision": framework_revision,
                        "integration_mode": "native-traefik-middleware"}
        self.lock = threading.RLock()
        self.expected = {}
        self.requests = {}
        self.connections = {}
        self.errors = set()
        self.records = 0
        self.closed = False
        self.path = directory / UPSTREAM_RECEIPTS_NAME
        assert_no_symlink_components(directory)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        details = os.fstat(self.fd)
        self.file_identity = (details.st_dev, details.st_ino)

    def event(self, kind, **metadata):
        with self.lock:
            if self.closed or self.records >= UPSTREAM_MAX_RECORDS:
                self.errors.add("receipt_bound_or_lifetime_exceeded")
                raise RuntimeError("upstream receipt bound or lifetime exceeded")
            record = {**self.context, "event": kind, "sequence": self.records + 1,
                      "observed_monotonic_ns": time.monotonic_ns(), **metadata}
            raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
            if len(raw) > 4096 or os.write(self.fd, raw) != len(raw):
                self.errors.add("receipt_write_failed")
                raise RuntimeError("upstream receipt write failed")
            self.records += 1

    def register(self, transaction, case_id, allowed):
        with self.lock:
            if (not isinstance(transaction, str) or not SAFE_RUN_ID_PATTERN.fullmatch(transaction)
                    or not isinstance(case_id, str) or not SAFE_RUN_ID_PATTERN.fullmatch(case_id)
                    or type(allowed) is not bool):
                raise RuntimeError("upstream expected request identity is invalid")
            value = {"case_id": case_id, "upstream_allowed": allowed}
            if transaction in self.expected:
                if self.expected[transaction] != value:
                    raise RuntimeError("upstream expected request identity changed")
                return
            if len(self.expected) >= UPSTREAM_MAX_REQUESTS:
                raise RuntimeError("upstream expected request bound exceeded")
            self.expected[transaction] = value

    def register_streaming_rejection(self, transaction, case_id):
        """Permit only the declared Native P2 probe to observe pre-EOS contact."""
        if (transaction, case_id) != ("traefik-native-p2-deny", "deny_request_body_marker_403"):
            raise RuntimeError("upstream streaming rejection identity is invalid")
        with self.lock:
            value = {"case_id": case_id, "upstream_allowed": False,
                     "streaming_rejection_observation": True}
            if transaction in self.expected and self.expected[transaction] != value:
                raise RuntimeError("upstream expected request identity changed")
            if transaction not in self.expected and len(self.expected) >= UPSTREAM_MAX_REQUESTS:
                raise RuntimeError("upstream expected request bound exceeded")
            self.expected[transaction] = value

    def open_connection(self, connection):
        with self.lock:
            if len(self.connections) >= UPSTREAM_MAX_REQUESTS:
                raise RuntimeError("upstream connection bound exceeded")
            details = os.fstat(connection.fileno())
            token = f"upstream-connection-{len(self.connections) + 1}"
            self.connections[id(connection)] = {"connection_id": token, "socket": connection,
                "socket_identity": {"device": details.st_dev, "inode": details.st_ino},
                "thread": None, "closed": False, "forced_close": False}
            self.event("connection_opened", connection_id=token,
                       socket_identity=self.connections[id(connection)]["socket_identity"])

    def bind_handler(self, connection):
        with self.lock:
            bound = self.connections.get(id(connection))
            if bound is None:
                self.errors.add("untracked_connection")
                raise RuntimeError("upstream connection is untracked")
            bound["thread"] = threading.current_thread()

    def begin(self, transaction_values, connection):
        with self.lock:
            if len(transaction_values) != 1 or transaction_values[0] not in self.expected:
                self.errors.add("foreign_or_missing_request_identity")
                raise RuntimeError("upstream request identity is not declared")
            transaction = transaction_values[0]
            expected = self.expected[transaction]
            if not expected["upstream_allowed"] and not expected.get("streaming_rejection_observation"):
                self.errors.add("blocked_request_reached_upstream")
                raise RuntimeError("blocked request reached upstream")
            if transaction in self.requests:
                self.errors.add("duplicate_request_identity")
                raise RuntimeError("upstream request identity is duplicated")
            bound = self.connections.get(id(connection))
            if bound is None:
                self.errors.add("untracked_connection")
                raise RuntimeError("upstream connection is untracked")
            bound["thread"] = threading.current_thread()
            identity = {"case_id": self.expected[transaction]["case_id"],
                        "transaction_id": transaction, "request_id": transaction,
                        "connection_id": bound["connection_id"]}
            self.requests[transaction] = {"identity": identity, "received": False, "finished": False,
                                          "streaming_rejection_observation":
                                              expected.get("streaming_rejection_observation", False)}
            self.event("request_started", **identity)
            return transaction

    def streaming_rejection_received(self, transaction, declared, observed, digest, terminal_reason):
        with self.lock:
            row = self.requests[transaction]
            if (not row["streaming_rejection_observation"] or row["received"]
                    or type(declared) is not int or type(observed) is not int
                    or not 0 <= observed <= declared <= TRANSPORT_OBSERVATION_MAX_BODY_BYTES
                    or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or terminal_reason not in {"peer_closed", "body_complete", "read_timeout", "read_error"}):
                self.errors.add("invalid_streaming_rejection_observation")
                raise RuntimeError("upstream streaming rejection observation is invalid")
            row["received"] = True
            row["streaming_terminal_reason"] = terminal_reason
            prefix_ok = (declared == len(P2_BODY)
                         and digest == hashlib.sha256(P2_BODY[:observed]).hexdigest())
            row["streaming_prefix_verified"] = prefix_ok
            if not prefix_ok or terminal_reason not in {"peer_closed", "body_complete"}:
                self.errors.add("invalid_streaming_rejection_body")
            self.event("streaming_rejection_received", **row["identity"],
                       declared_body_bytes=declared, received_body_bytes=observed,
                       received_body_sha256=digest, body_complete=observed == declared,
                       terminal_reason=terminal_reason, fixture_prefix_verified=prefix_ok,
                       deny_order_attested=False)

    def confirm_streaming_rejection(self, transaction, client_status, event, rule_id):
        with self.lock:
            if transaction not in self.expected or not self.expected[transaction].get("streaming_rejection_observation"):
                raise RuntimeError("upstream streaming rejection was not declared")
            # Source revisions are bound by this observer's run context and
            # the enclosing checkout receipt; the Engine event has no revision fields.
            expected = {"transaction_id": transaction, "run_id": self.context["run_id"],
                        "phase": "request_body", "status": "blocked", "requested_action": "deny",
                        "actual_action": "deny", "visible_http_status": 403,
                        "integration_mode": "native-traefik-middleware"}
            if (type(client_status) is not int or client_status != 403
                    or not isinstance(event, dict) or any(event.get(key) != value for key, value in expected.items())
                    or str(event.get("rule_id")) != rule_id):
                self.errors.add("streaming_rejection_deny_mismatch")
                raise RuntimeError("upstream streaming rejection deny is inconsistent")
            self.expected[transaction]["denial_verified"] = True
            self.event("streaming_rejection_denied", case_id=self.expected[transaction]["case_id"],
                       transaction_id=transaction, request_id=transaction, client_status=client_status,
                       rule_id=rule_id, phase="request_body", actual_action="deny", deny_order_attested=False)

    def received(self, transaction, declared, observed):
        with self.lock:
            row = self.requests[transaction]
            if (row["received"] or type(declared) is not int or type(observed) is not int
                    or observed < 0 or observed > declared or declared < 0
                    or declared > TRANSPORT_OBSERVATION_MAX_BODY_BYTES):
                self.errors.add("invalid_request_receive")
                raise RuntimeError("upstream request receive is invalid")
            row["received"] = observed == declared
            if not row["received"]:
                self.errors.add("incomplete_request_body")
            self.event("request_received", **row["identity"], declared_body_bytes=declared,
                       received_body_bytes=observed, body_complete=row["received"])

    def finished(self, transaction, response):
        with self.lock:
            row = self.requests[transaction]
            if row["finished"]:
                self.errors.add("duplicate_request_finish")
                raise RuntimeError("upstream request finish is duplicated")
            row["finished"] = True
            if row["streaming_rejection_observation"]:
                row["response_absent"] = (response["response_status"] == 0
                                          and response["response_bytes_written"] == 0
                                          and response["response_write_complete"] is False
                                          and response["terminal_reason"] == "streaming_rejection_observed")
                if not row["response_absent"]:
                    self.errors.add("streaming_rejection_response_observed")
                self.event("streaming_rejection_finished", **row["identity"], handler_returned=True,
                           response_status=response["response_status"],
                           response_bytes_written=response["response_bytes_written"],
                           response_write_complete=response["response_write_complete"],
                           terminal_reason=response["terminal_reason"], deny_order_attested=False)
                return
            row["response_complete"] = upstream_response_write_complete(response)
            if not row["response_complete"]:
                self.errors.add("incomplete_response_write")
            self.event("response_write", **row["identity"], **response)
            self.event("request_finished", **row["identity"], handler_returned=True,
                       response_complete=row["response_complete"])

    def close_connection(self, connection):
        with self.lock:
            row = self.connections.get(id(connection))
            if row is None:
                self.errors.add("untracked_connection_close")
                return
            row["closed"] = connection.fileno() == -1
            self.event("connection_closed", connection_id=row["connection_id"],
                       socket_closed=row["closed"], forced_close=row["forced_close"])

    def close_remaining_connections(self):
        with self.lock:
            remaining = [row for row in self.connections.values() if not row["closed"]]
        for row in remaining:
            row["forced_close"] = True
            self.errors.add("connection_required_forced_close")
            try:
                row["socket"].shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            row["socket"].close()

    def close_receipt_fd(self):
        if self.closed:
            raise RuntimeError("upstream receipt descriptor was already closed")
        try:
            os.fsync(self.fd)
        finally:
            os.close(self.fd)
            self.closed = True

    def receipt_digest(self):
        descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            details = os.fstat(descriptor)
            if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or details.st_nlink != 1
                    or (details.st_dev, details.st_ino) != self.file_identity
                    or stat.S_IMODE(details.st_mode) != 0o600 or details.st_size > UPSTREAM_MAX_RECORDS * 4096):
                raise RuntimeError("upstream receipt identity changed")
            digest = hashlib.sha256()
            remaining = details.st_size
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    raise RuntimeError("upstream receipt ended unexpectedly")
                digest.update(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise RuntimeError("upstream receipt grew during finalization")
            return digest.hexdigest()
        finally:
            os.close(descriptor)

    def abort(self):
        self.errors.add("fixture_setup_failed")
        if not self.closed:
            self.close_receipt_fd()
        write_json(self.directory / UPSTREAM_TERMINAL_NAME, {
            "schema_version": 1, **self.context, "status": "FAIL", "cleanup_verified": False,
            "identity_inventory_verified": False, "errors": sorted(self.errors),
            "canonical_evidence": False, "capability_promotion": "not_permitted"})

    def request_complete(self, transaction, row):
        if not row["received"] or not row["finished"]:
            return False
        if row["streaming_rejection_observation"]:
            return (row.get("streaming_prefix_verified") is True and row.get("response_absent") is True
                    and self.expected[transaction].get("denial_verified") is True
                    and row.get("streaming_terminal_reason") in {"peer_closed", "body_complete"})
        return row.get("response_complete") is True

    def finalize(self, server, server_thread):
        with self.lock:
            expected = {key for key, value in self.expected.items()
                        if value["upstream_allowed"] or value.get("streaming_rejection_observation")}
            identities_ok = (bool(expected) and expected == set(self.requests)
                             and all(self.request_complete(transaction, row)
                                     for transaction, row in self.requests.items())
                             and not self.errors)
            connection_rows = [{"connection_id": row["connection_id"],
                                "socket_identity": row["socket_identity"], "socket_closed": row["closed"],
                                "forced_close": row["forced_close"],
                                "handler_thread_stopped": row["thread"] is not None and not row["thread"].is_alive()}
                               for row in self.connections.values()]
            cleanup_ok = (not server_thread.is_alive() and server.socket.fileno() == -1
                          and bool(connection_rows) and all(row["socket_closed"] and row["handler_thread_stopped"]
                          and not row["forced_close"] for row in connection_rows))
            self.close_receipt_fd()
            result = {"schema_version": 1, "evidence_type": "native_fixture_upstream_metadata",
                      **self.context, "artifact_scope": "payload_free_per_request_fixture",
                      "expected_requests": [{"transaction_id": key, **value} for key, value in sorted(self.expected.items())],
                      "observed_request_ids": sorted(self.requests), "connections": connection_rows,
                      "server_thread_stopped": not server_thread.is_alive(),
                      "listener_socket_closed": server.socket.fileno() == -1,
                      "identity_inventory_verified": identities_ok, "cleanup_verified": cleanup_ok,
                      "events_sha256": self.receipt_digest(),
                      "events_records": self.records, "errors": sorted(self.errors),
                      "status": "PASS" if identities_ok and cleanup_ok else "FAIL",
                      "canonical_evidence": False, "capability_promotion": "not_permitted"}
            write_json(self.directory / UPSTREAM_TERMINAL_NAME, result)
            return result["status"] == "PASS"


class ReceiptThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """Own bounded fixture handler cleanup independently of transaction cleanup."""
    daemon_threads = True

    def __init__(self, address, handler, receipts):
        self.receipts = receipts
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        try:
            self.receipts.open_connection(connection)
        except Exception:
            connection.close()
            raise
        return connection, address

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            self.receipts.close_connection(request)

    def server_close(self):
        super().server_close()
        deadline = time.monotonic() + 3
        threads = [row["thread"] for row in self.receipts.connections.values() if row["thread"] is not None]
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            self.receipts.close_remaining_connections()
            for thread in threads:
                thread.join(timeout=1)


def register_upstream_request(state, transaction, case_id, allowed=True):
    if state is not None and state.upstream_receipts is not None:
        state.upstream_receipts.register(transaction, case_id, allowed)


@dataclass
class UpstreamState:
    request_count: int = 0
    request_body_bytes: int = 0
    response_chunks: int = 0
    p1_allow_upstream_requests: int = 0
    p3_requests: int = 0
    p4_requests: int = 0
    barrier_first_chunk_size: int = 0
    barrier_response_bytes: int = 0
    barrier_eos_sent: bool = False
    barrier_reached: threading.Event = field(default_factory=threading.Event)
    barrier_release: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    upstream_receipts: NativeUpstreamReceipts | None = None


def write_upstream_response_chunks(handler, state, chunks, barrier_requested):
    result = {"response_status": 200, "response_bytes_written": 0,
              "response_write_complete": False, "terminal_reason": "handler_error"}
    try:
        first_count = handler.wfile.write(chunks[0])
        handler.wfile.flush()
        result["response_bytes_written"] += first_count
        if first_count != len(chunks[0]):
            result["terminal_reason"] = "short_write"
            return result
        if barrier_requested:
            with state.lock:
                state.barrier_first_chunk_size = len(chunks[0])
                state.barrier_response_bytes = sum(len(chunk) for chunk in chunks)
                state.barrier_eos_sent = False
            state.barrier_reached.set()
            if not state.barrier_release.wait(timeout=20):
                result["terminal_reason"] = "barrier_timeout"
                return result
        final_count = handler.wfile.write(chunks[1])
        handler.wfile.flush()
        result["response_bytes_written"] += final_count
        if final_count != len(chunks[1]):
            result["terminal_reason"] = "short_write"
            return result
        if barrier_requested:
            with state.lock:
                state.barrier_eos_sent = True
        result.update(response_write_complete=True, terminal_reason="writes_completed")
    except (BrokenPipeError, ConnectionResetError):
        result["terminal_reason"] = "peer_disconnected"
    return result


class NativeUpstreamHandler(http.server.BaseHTTPRequestHandler):
    """The actual fixture callbacks retain only bounded metadata observations."""
    fixture_state: UpstreamState
    protocol_version = "HTTP/1.1"

    def handle(self) -> None:
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            return

    def read_request_body_bytes(self) -> int:
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") is not None or len(lengths) > 1
                or lengths and not re.fullmatch(r"\d{1,6}", lengths[0], flags=re.ASCII)):
            raise RuntimeError("upstream body framing is unsupported")
        expected = int(lengths[0]) if lengths else 0
        if expected > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("upstream request body bound exceeded")
        seen = 0
        while seen < expected:
            chunk = self.rfile.read(min(4096, expected - seen))
            if not chunk:
                break
            seen += len(chunk)
        return seen

    def recorded_request(self, action):
        receipts = self.fixture_state.upstream_receipts
        if receipts is None:
            action()
            return
        transaction = None
        response = {"response_status": 0, "response_bytes_written": 0,
                    "response_write_complete": False, "terminal_reason": "handler_error"}
        try:
            receipts.bind_handler(self.connection)
            transaction = receipts.begin(self.headers.get_all("X-Request-Id", []), self.connection)
            observed = action()
            if isinstance(observed, dict):
                response = observed
            if not upstream_response_write_complete(response):
                self.close_connection = True
        except (RuntimeError, ValueError, OSError):
            self.close_connection = True
            if transaction is None:
                try:
                    self.send_error(http.HTTPStatus.BAD_REQUEST)
                except OSError:
                    pass
        finally:
            if transaction is not None:
                receipts.finished(transaction, response)

    def do_POST(self) -> None:  # noqa: N802 - HTTP server callback name
        self.recorded_request(self.post_response)

    def observe_streaming_rejection(self, receipts, transaction):
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
                or not re.fullmatch(r"\d{1,6}", lengths[0], flags=re.ASCII)):
            raise RuntimeError("upstream streaming rejection framing is unsupported")
        declared = int(lengths[0])
        if declared > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("upstream streaming rejection body bound exceeded")
        seen = 0
        digest = hashlib.sha256()
        reason = "body_complete"
        self.connection.settimeout(3)
        try:
            while seen < declared:
                chunk = self.rfile.read1(min(4096, declared - seen))
                if not chunk:
                    reason = "peer_closed"
                    break
                seen += len(chunk)
                digest.update(chunk)
        except TimeoutError:
            reason = "read_timeout"
        except OSError:
            reason = "read_error"
        receipts.streaming_rejection_received(transaction, declared, seen, digest.hexdigest(), reason)
        self.close_connection = True
        return {"response_status": 0, "response_bytes_written": 0,
                "response_write_complete": False, "terminal_reason": "streaming_rejection_observed"}

    def post_response(self):
        receipts = self.fixture_state.upstream_receipts
        transaction = self.headers.get("X-Request-Id")
        if receipts is not None and receipts.requests[transaction]["streaming_rejection_observation"]:
            return self.observe_streaming_rejection(receipts, transaction)
        seen = self.read_request_body_bytes()
        if self.fixture_state.upstream_receipts is not None:
            self.fixture_state.upstream_receipts.received(self.headers["X-Request-Id"],
                                             int(self.headers.get("Content-Length", "0")), seen)
        p3_requested = self.headers.get("X-Native-Response-Rule") == "block"
        p4_requested = self.headers.get("X-Native-P4-Rule") == "block"
        sentinel_requested = self.headers.get("X-Native-P4-Sentinel") == "true"
        barrier_requested = self.headers.get("X-Native-P4-Barrier") == "true"
        p1_allow_requested = self.headers.get("X-Request-Id") == P1_ALLOW_TRANSACTION_ID
        if barrier_requested and not (p4_requested or sentinel_requested):
            raise RuntimeError("upstream barrier identity is invalid")
        if p4_requested:
            tail = b"no-crs-response-body-marker\n"
        elif sentinel_requested:
            tail = P4_SENTINEL_BODY
        else:
            tail = b"native-traefik-final-chunk\n"
        chunks = (b"native-traefik-first-chunk\n", tail)
        with self.fixture_state.lock:
            self.fixture_state.request_count += 1
            self.fixture_state.request_body_bytes += seen
            self.fixture_state.response_chunks += len(chunks)
            self.fixture_state.p1_allow_upstream_requests += int(p1_allow_requested)
            self.fixture_state.p3_requests += int(p3_requested)
            self.fixture_state.p4_requests += int(p4_requested)
        self.send_response(200)
        self.send_header("Content-Type", PLAIN_TEXT_CONTENT_TYPE)
        if p3_requested:
            self.send_header("X-Modsec-Upstream", "block")
        if self.headers.get("X-Native-P4-Close-Delimited") == "true":
            self.send_header("Connection", "close")
            self.close_connection = True
        else:
            self.send_header("Content-Length", str(sum(len(chunk) for chunk in chunks)))
        self.end_headers()
        return write_upstream_response_chunks(self, self.fixture_state, chunks, barrier_requested)

    def do_GET(self) -> None:  # noqa: N802 - HTTP server callback name
        self.recorded_request(self.get_response)

    def get_response(self):
        if self.headers.get("Transfer-Encoding") is not None or self.headers.get("Content-Length", "0") != "0":
            raise RuntimeError("upstream GET body framing is unsupported")
        if self.fixture_state.upstream_receipts is not None:
            self.fixture_state.upstream_receipts.received(self.headers["X-Request-Id"], 0, 0)
        with self.fixture_state.lock:
            self.fixture_state.request_count += 1
            self.fixture_state.response_chunks += 1
        payload = b"traefik-crs-upstream-ok\n"
        self.send_response(200)
        self.send_header("Content-Type", PLAIN_TEXT_CONTENT_TYPE)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        result = {"response_status": 200, "response_bytes_written": 0,
                  "response_write_complete": False, "terminal_reason": "peer_disconnected"}
        try:
            written = self.wfile.write(payload)
            self.wfile.flush()
            result.update(response_bytes_written=written, response_write_complete=written == len(payload),
                          terminal_reason="writes_completed" if written == len(payload) else "short_write")
        except (BrokenPipeError, ConnectionResetError):
            pass
        return result

    def log_message(self, _format: str, *_args: object) -> None:
        # Request paths and body values are not useful evidence.
        return



def upstream_handler(state: UpstreamState) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(NativeUpstreamHandler):
        fixture_state = state
    return Handler


def write_static_config(path: Path, dynamic_path: Path, port: int, module_name: str) -> None:
    path.write_text(config_snapshot.render_static(dynamic_path, port, module_name), encoding="utf-8")


def write_dynamic_config(path: Path, upstream_port: int, engine_socket: Path,
                         request_hold_dir: Path | None = None) -> None:
    path.write_text(config_snapshot.render_dynamic(upstream_port, engine_socket, selected_phase4_mode(),
                                                   request_hold_dir), encoding="utf-8")


def resolve_request_hold_dir(runtime_root: Path) -> Path | None:
    """Provision the private hold spool only for the blocking CRS runtime.

    The request-body hold policy makes the CRS cell a blocking profile: the
    middleware spools inspected bytes below this private 0700 directory and
    replays them only after a Phase 2 allow.
    """
    if os.environ.get("MSCONNECTOR_CRS_RUNTIME") != "1":
        return None
    hold_dir = runtime_root / "request-hold"
    hold_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chmod(hold_dir, 0o700)
    return hold_dir


class CompletionHTTPResponse(http.client.HTTPResponse):
    """Avoid reading past the body before the separate physical EOF check."""

    def __init__(self, sock: socket.socket, *args: Any, **kwargs: Any) -> None:
        super().__init__(sock, *args, **kwargs)
        self.fp.close()
        self.fp = sock.makefile("rb", buffering=0)

    def _safe_read(self, amount: int) -> bytes:
        # Raw socket reads may be short. Preserve HTTP chunk framing without
        # buffering bytes that belong to the separate completion observation.
        chunks = []
        remaining = amount
        while remaining:
            chunk = self.fp.read(remaining)
            if not chunk:
                raise http.client.IncompleteRead(b"".join(chunks), remaining)
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)


class ResponseSocketEOFTimeout(RuntimeError):
    """The response socket did not close within its allowed wait."""


def receive_response_socket_eof(completion_socket: socket.socket) -> None:
    """Require one actual peer EOF observation; only timeouts are retryable."""

    try:
        extra = completion_socket.recv(1)
    except TimeoutError as exc:
        raise ResponseSocketEOFTimeout(RESPONSE_SOCKET_EOF_TIMEOUT_MESSAGE) from exc
    except OSError as exc:
        raise RuntimeError(RESPONSE_SOCKET_EOF_TIMEOUT_MESSAGE) from exc
    if extra:
        raise RuntimeError("native response carried bytes beyond its declared body")


def require_response_socket_eof(
    completion_socket: socket.socket, *, deadline: float | None = None,
) -> None:
    """Observe real peer EOF on this socket within the existing request deadline."""

    if deadline is None:
        receive_response_socket_eof(completion_socket)
        return
    original_timeout = completion_socket.gettimeout()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ResponseSocketEOFTimeout(RESPONSE_SOCKET_EOF_TIMEOUT_MESSAGE)
            completion_socket.settimeout(
                remaining if original_timeout is None else min(original_timeout, remaining)
            )
            try:
                receive_response_socket_eof(completion_socket)
                return
            except ResponseSocketEOFTimeout:
                if time.monotonic() >= deadline:
                    raise
    finally:
        completion_socket.settimeout(original_timeout)


def read_response_body(response: http.client.HTTPResponse) -> tuple[int, int]:
    """Require a bounded, complete body through the actual sized-read path."""

    try:
        status, body_bytes, _ = read_complete_response(response)
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError("native response body did not complete") from exc
    if response.length not in (None, 0):
        raise RuntimeError("native response ended before its declared body length")
    return status, body_bytes


def close_response_resources(
    response: http.client.HTTPResponse | None,
    connection: http.client.HTTPConnection,
    completion_socket: socket.socket | None,
) -> None:
    """Close every owned resource while retaining an active failure cause."""

    active_error = sys.exception()
    cleanup_errors: list[OSError] = []
    for resource in (response, connection, completion_socket):
        if resource is not None:
            try:
                resource.close()
            except OSError as exc:
                cleanup_errors.append(exc)
    if cleanup_errors:
        if active_error is None:
            raise cleanup_errors[0]
        active_error.add_note(
            "native response cleanup failures: "
            + ", ".join(type(error).__name__ for error in cleanup_errors)
        )


def request_through_traefik(
    port: int,
    body: bytes,
    request_id: str,
    expected_status: int,
    extra_headers: dict[str, str] | None = None,
    method: str = "POST",
    path: str = NATIVE_REQUEST_PATH,
) -> tuple[int, int]:
    deadline = time.monotonic() + 15
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        connection.response_class = CompletionHTTPResponse
        completion_socket: socket.socket | None = None
        response: http.client.HTTPResponse | None = None
        try:
            headers = {
                "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
                "X-Request-Id": request_id,
            }
            if extra_headers:
                headers.update(extra_headers)
            headers["Connection"] = "close"
            connection.request(
                method,
                path,
                body=body,
                headers=headers,
            )
            if connection.sock is None:
                raise RuntimeError("native request has no connected completion socket")
            completion_socket = connection.sock.dup()
            response = connection.getresponse()
            status, body_bytes = read_response_body(response)
            require_response_socket_eof(completion_socket, deadline=deadline)
            if status == expected_status:
                return status, body_bytes
            last_error = RuntimeError(f"native router returned unexpected status {status}")
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            close_response_resources(response, connection, completion_socket)
        time.sleep(0.2)
    raise RuntimeError(f"native router did not complete expected status {expected_status}: {last_error}")


def read_complete_response(response: http.client.HTTPResponse) -> tuple[int, int, bool]:
    """Read one bounded test response without retaining a payload artifact.

    The native transport sidecar may record whether a client saw headers, a
    body byte, and a complete Content-Length response.  It must never persist
    the response itself, including the deliberate Phase-4 marker fixture.
    """
    status = int(response.status)
    declared_length = response.getheader("Content-Length")
    expected_length: int | None = None
    if declared_length is not None:
        try:
            expected_length = int(declared_length)
        except ValueError as exc:
            raise RuntimeError("native router returned an invalid Content-Length") from exc
        if expected_length < 0 or expected_length > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("native router returned an out-of-range Content-Length")
    body_bytes = 0
    first_byte_received = False
    while True:
        chunk = response.read(4096)
        if not chunk:
            break
        body_bytes += len(chunk)
        if body_bytes > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("native router exceeded the transport observation body limit")
        first_byte_received = True
    if expected_length is not None and body_bytes != expected_length:
        raise RuntimeError(
            f"native router returned incomplete body {body_bytes}, expected {expected_length}"
        )
    return status, body_bytes, first_byte_received


def read_response_after_first_byte(
    response: http.client.HTTPResponse, first_byte_count: int,
) -> tuple[int, int]:
    """Finish one response after a separately observed first entity byte.

    The caller keeps at most the single byte needed for the barrier assertion
    in memory.  This helper counts the rest without retaining payload data.
    """
    if first_byte_count < 1:
        raise RuntimeError("first-byte barrier did not deliver an entity byte")
    status = int(response.status)
    declared_length = response.getheader("Content-Length")
    expected_length: int | None = None
    if declared_length is not None:
        try:
            expected_length = int(declared_length)
        except ValueError as exc:
            raise RuntimeError("native router returned an invalid Content-Length") from exc
        if expected_length < first_byte_count or expected_length > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("native router returned an invalid bounded entity length")
    body_bytes = first_byte_count
    while True:
        chunk = response.read(4096)
        if not chunk:
            break
        body_bytes += len(chunk)
        if body_bytes > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
            raise RuntimeError("native router exceeded the transport observation body limit")
    if expected_length is not None and body_bytes != expected_length:
        raise RuntimeError(
            f"native router returned incomplete body {body_bytes}, expected {expected_length}"
        )
    return status, body_bytes


def synchronized_safe_followup_attempt(
    port: int,
    state: UpstreamState,
    body: bytes,
    safe_request_id: str,
    followup_request_id: str,
) -> dict[str, int | bool]:
    """Run one first-byte proof attempt on one HTTP/1.1 connection."""

    register_upstream_request(state, safe_request_id, "phase4_deny_after_commit_log_only_safe")
    register_upstream_request(state, followup_request_id, "traefik_native_safe_followup")
    state.barrier_reached.clear()
    state.barrier_release.clear()
    with state.lock:
        state.barrier_first_chunk_size = 0
        state.barrier_response_bytes = 0
        state.barrier_eos_sent = False
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            "POST",
            NATIVE_REQUEST_PATH,
            body=body,
            headers={
                "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
                "X-Request-Id": safe_request_id,
                "X-Native-P4-Rule": "block",
                "X-Native-P4-Barrier": "true",
            },
        )
        safe_response = connection.getresponse()
        if not state.barrier_reached.wait(timeout=5):
            raise RuntimeError("upstream did not reach the Phase-4 first-byte barrier")
        first_byte = safe_response.read(1)
        with state.lock:
            upstream_paused = state.barrier_reached.is_set() and not state.barrier_eos_sent
            first_chunk_size = state.barrier_first_chunk_size
            response_bytes = state.barrier_response_bytes
        if not first_byte or not upstream_paused or first_chunk_size < 1:
            raise RuntimeError("client did not receive a first body byte while upstream was paused")
        state.barrier_release.set()
        safe_status, safe_bytes = read_response_after_first_byte(safe_response, len(first_byte))
        first_socket = connection.sock
        if safe_status != http.HTTPStatus.OK or safe_bytes != response_bytes or first_socket is None:
            raise RuntimeError("native safe barrier response did not complete correctly")
        if safe_response.will_close:
            raise RuntimeError("native safe barrier response closed the HTTP/1.1 connection")
        connection.request(
            "POST",
            NATIVE_REQUEST_PATH,
            body=body,
            headers={
                "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
                "X-Request-Id": followup_request_id,
            },
        )
        followup_response = connection.getresponse()
        followup_status, followup_bytes, followup_first_byte = read_complete_response(followup_response)
        if followup_status != http.HTTPStatus.OK or not followup_first_byte:
            raise RuntimeError("native first-byte follow-up did not complete")
        if first_socket is not connection.sock:
            raise RuntimeError("native first-byte follow-up opened a different TCP connection")
        return {
            "connection_reused": True,
            "first_chunk_size": first_chunk_size,
            "followup_first_byte_received": followup_first_byte,
            "followup_response_bytes": followup_bytes,
            "followup_status": followup_status,
            "safe_first_byte_received": True,
            "safe_response_bytes": safe_bytes,
            "safe_status": safe_status,
            "upstream_eos_sent_at_first_byte": False,
            "upstream_paused": True,
        }
    finally:
        connection.close()


def read_phase4_entity(response: http.client.HTTPResponse, first_byte: bytes) -> tuple[int, str, str]:
    """Retain a bounded body digest, including bytes returned with incomplete framing."""
    digest = hashlib.sha256(first_byte)
    body_bytes = len(first_byte)
    terminal = "complete_http_entity"
    try:
        while True:
            chunk = response.read(1)
            if not chunk:
                break
            digest.update(chunk)
            body_bytes += len(chunk)
            if body_bytes > TRANSPORT_OBSERVATION_MAX_BODY_BYTES:
                raise RuntimeError("P4 probe exceeded its body bound")
    except http.client.IncompleteRead as exc:
        digest.update(exc.partial)
        body_bytes += len(exc.partial)
        terminal = "incomplete_http_entity"
    except ConnectionResetError:
        terminal = "incomplete_http_entity"
    return body_bytes, digest.hexdigest(), terminal


def require_phase4_entity(
    response: http.client.HTTPResponse, terminal: str, body_bytes: int,
    expected_bytes: int, strict_target: bool,
) -> None:
    if strict_target:
        if terminal != "incomplete_http_entity" or not response.chunked:
            raise RuntimeError("Strict did not interrupt the chunked HTTP entity")
    elif terminal != "complete_http_entity" or body_bytes != expected_bytes:
        raise RuntimeError("non-disruptive P4 probe did not complete its entity")


def phase4_followup(
    connection: http.client.HTTPConnection, transaction_id: str, *, require_same_socket: bool,
) -> tuple[str, int, int]:
    original_socket = connection.sock
    followup_id = transaction_id + "-followup"
    connection.request("POST", NATIVE_REQUEST_PATH, body=REQUEST_BODY,
                       headers={"Content-Type": PLAIN_TEXT_CONTENT_TYPE, "X-Request-Id": followup_id})
    followup = connection.getresponse()
    followup_status, followup_bytes, _ = read_complete_response(followup)
    if followup_status != 200 or followup_bytes < 1:
        raise RuntimeError("P4 follow-up request did not recover")
    if require_same_socket and original_socket is not connection.sock:
        raise RuntimeError("P4 follow-up silently reconnected")
    return followup_id, followup_status, followup_bytes


def phase4_wire_probe(port: int, state: UpstreamState, mode: str, *, sentinel: bool) -> dict[str, Any]:
    """Observe one bounded HTTP/1 entity and a recovery request on the host."""
    transaction_id = f"traefik-native-p4-{mode}-{'sentinel' if sentinel else 'deny'}"
    case_id = "traefik_phase4_allow_sentinel" if sentinel else f"traefik_native_phase4_{mode}_deny"
    register_upstream_request(state, transaction_id, case_id)
    register_upstream_request(state, transaction_id + "-followup", case_id + "_followup")
    state.barrier_reached.clear()
    state.barrier_release.clear()
    with state.lock:
        state.barrier_eos_sent = False
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    strict_target = mode == "strict" and not sentinel
    try:
        headers = {
            "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
            "X-Request-Id": transaction_id,
            "X-Native-P4-Barrier": "true",
        }
        headers["X-Native-P4-Sentinel" if sentinel else "X-Native-P4-Rule"] = "true" if sentinel else "block"
        if strict_target:
            # Content-Length can make the entire entity complete before the
            # EOS policy decision. Force a stream whose terminal framing is
            # still owned by net/http when ErrAbortHandler escapes.
            headers["X-Native-P4-Close-Delimited"] = "true"
        connection.request("POST", NATIVE_REQUEST_PATH, body=REQUEST_BODY, headers=headers)
        response = connection.getresponse()
        if response.status != 200 or not state.barrier_reached.wait(timeout=5):
            raise RuntimeError("P4 probe did not reach its response barrier")
        first_byte = response.read(1)
        with state.lock:
            paused = not state.barrier_eos_sent
            expected_bytes = state.barrier_response_bytes
        if not first_byte or not paused:
            raise RuntimeError("P4 first byte did not precede upstream EOS")
        state.barrier_release.set()
        body_bytes, body_sha256, terminal = read_phase4_entity(response, first_byte)
        require_phase4_entity(response, terminal, body_bytes, expected_bytes, strict_target)
        if strict_target:
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        elif response.will_close or connection.sock is None:
            raise RuntimeError("non-disruptive P4 probe lost its keepalive connection")
        followup_id, followup_status, followup_bytes = phase4_followup(
            connection, transaction_id, require_same_socket=not strict_target,
        )
        return {
            "transaction_id": transaction_id,
            "phase4_mode": mode,
            "sentinel": sentinel,
            "http_status": int(response.status),
            "body_bytes": body_bytes,
            "body_sha256": body_sha256,
            "upstream_body_bytes": expected_bytes,
            "framing": "chunked" if response.chunked else "content_length",
            "terminal": terminal,
            "first_byte_before_upstream_eos": True,
            "followup_transaction_id": followup_id,
            "followup_status": followup_status,
            "followup_body_bytes": followup_bytes,
            "followup_connection_reused": not strict_target,
        }
    finally:
        state.barrier_release.set()
        connection.close()


def require_native_audit_match(audit_path: Path, transaction_id: str, rule_id: str) -> None:
    """Require one unambiguous native audit message for the exact rule and tx.

    This is corroborating diagnostic evidence. The audit format may omit the
    evaluation phase, so the match alone never promotes a P4 canonical event.
    """
    from modsecurity_test_framework.traefik_sentinel_proof import audit_match
    try:
        audit_match(audit_path.read_bytes(), transaction_id, rule_id)
    except ValueError as exc:
        raise RuntimeError("invalid transaction-bound native P4 audit match") from exc


def synchronized_safe_followup(
    port: int,
    state: UpstreamState,
    body: bytes,
    safe_request_id: str,
    followup_request_id: str,
) -> dict[str, int | bool]:
    """Prove a real Traefik byte crossed the host before upstream EOS."""

    deadline = time.monotonic() + 15
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return synchronized_safe_followup_attempt(
                port, state, body, safe_request_id, followup_request_id
            )
        except (OSError, http.client.HTTPException, RuntimeError) as exc:
            last_error = exc
            state.barrier_release.set()
        time.sleep(0.2)
    raise RuntimeError(f"native first-byte barrier probe did not complete: {last_error}")


def keepalive_safe_followup(
    port: int,
    body: bytes,
    safe_request_id: str,
    followup_request_id: str,
) -> dict[str, int | bool]:
    """Exercise a real HTTP/1.1 keep-alive after a late Safe decision.

    This is deliberately a narrow native-host observation.  A reused socket is
    required; silently reconnecting would only prove two unrelated requests
    and must not be reported as keep-alive evidence.
    """
    deadline = time.monotonic() + 15
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            connection.request(
                "POST",
                NATIVE_REQUEST_PATH,
                body=body,
                headers={
                    "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
                    "X-Request-Id": safe_request_id,
                    "X-Native-P4-Rule": "block",
                },
            )
            safe_response = connection.getresponse()
            safe_status, safe_bytes, safe_first_byte = read_complete_response(safe_response)
            first_socket = connection.sock
            if safe_status != http.HTTPStatus.OK or not safe_first_byte or first_socket is None:
                raise RuntimeError("native safe request did not complete on a reusable HTTP/1.1 connection")
            if safe_response.will_close:
                raise RuntimeError("native safe response closed the HTTP/1.1 connection")

            connection.request(
                "POST",
                NATIVE_REQUEST_PATH,
                body=body,
                headers={
                    "Content-Type": PLAIN_TEXT_CONTENT_TYPE,
                    "X-Request-Id": followup_request_id,
                },
            )
            followup_response = connection.getresponse()
            followup_status, followup_bytes, followup_first_byte = read_complete_response(followup_response)
            second_socket = connection.sock
            if followup_status != http.HTTPStatus.OK or not followup_first_byte:
                raise RuntimeError("native keep-alive follow-up did not complete")
            if first_socket is not second_socket:
                raise RuntimeError("native keep-alive follow-up opened a different TCP connection")
            return {
                "connection_reused": True,
                "followup_first_byte_received": followup_first_byte,
                "followup_response_bytes": followup_bytes,
                "followup_status": followup_status,
                "safe_first_byte_received": safe_first_byte,
                "safe_response_bytes": safe_bytes,
                "safe_status": safe_status,
            }
        except (OSError, http.client.HTTPException, RuntimeError) as exc:
            last_error = exc
        finally:
            connection.close()
        time.sleep(0.2)
    raise RuntimeError(f"native keep-alive probe did not complete: {last_error}")


def traefik_version(binary: Path) -> str:
    completed = subprocess.run(
        [str(binary), "version"],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if completed.returncode != 0:
        raise MissingDependency("could not determine pinned Traefik version")
    return next((line.strip() for line in completed.stdout.splitlines() if line.strip()), "unknown")


def read_host_outcomes(event_path: Path) -> list[dict[str, Any]]:
    if not event_path.is_file():
        raise RuntimeError("persistent engine did not produce run-local events.jsonl")
    outcomes: list[dict[str, Any]] = []
    for raw_line in event_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_line:
            continue
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise RuntimeError("persistent engine emitted malformed JSONL") from exc
        if not isinstance(event, dict):
            raise RuntimeError("persistent engine emitted a non-object JSONL event")
        if event.get("integration_mode") != "native-traefik-middleware":
            continue
        if event.get("transport_result") in {"http_status", "log_only", "connection_aborted"}:
            outcomes.append(event)
    return outcomes


def host_outcome(
    outcomes: list[dict[str, Any]], phase: str, actual_action: str, visible_status: int, rule_id: str
) -> dict[str, Any]:
    for event in outcomes:
        if (
            event.get("phase") == phase
            and event.get("actual_action") == actual_action
            and event.get("visible_http_status") == visible_status
            and str(event.get("rule_id")) == rule_id
        ):
            return event
    raise RuntimeError(
        f"missing host-confirmed outcome phase={phase} action={actual_action} status={visible_status} rule={rule_id}"
    )


def require_host_outcome(
    outcomes: list[dict[str, Any]], phase: str, actual_action: str, visible_status: int, rule_id: str
) -> None:
    host_outcome(outcomes, phase, actual_action, visible_status, rule_id)


def append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")


def optional_canonical_run_id() -> str | None:
    """Return the run ID when this host probe is running canonically.

    Direct local host runs predate canonical evidence collection and do not
    necessarily have a run ID.  A supplied ID, however, is used as evidence
    metadata and must therefore obey the same bounded token policy as the
    full-lifecycle dispatcher.
    """
    environment_name = (
        "CRS_RUNTIME_RUN_ID"
        if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1"
        else "NO_CRS_RUN_ID"
    )
    run_id = os.environ.get(environment_name, "").strip()
    if not run_id:
        return None
    if not SAFE_RUN_ID_PATTERN.fullmatch(run_id):
        raise RuntimeError(f"{environment_name} is not a bounded safe canonical run ID")
    return run_id


def canonical_engine_run_arguments() -> list[str]:
    """Require operator run identity for the canonical native event chain."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return []
    run_id = optional_canonical_run_id()
    if run_id is None:
        raise RuntimeError("canonical Native observations require an explicit run ID")
    return ["--run-id", run_id]


def append_allow_host_event(
    event_path: Path,
    observed_status: int,
    response_bytes: int,
    transaction_id: str,
    upstream_requests: int,
    run_id: str | None,
) -> None:
    """Append one causally checked, payload-free P1 allow outcome.

    The no-rule case is summary-derived, so this event deliberately follows
    the P4 barrier event.  That makes the final confirmed HTTP 200 belong to
    the actual P1 request instead of incorrectly borrowing the P4-safe
    response.  It is a host-forward observation, not a policy action: allow
    is intentionally absent from the closed action vocabularies.
    """
    if transaction_id != P1_ALLOW_TRANSACTION_ID:
        raise RuntimeError("Traefik P1 allow event has an unexpected transaction ID")
    if observed_status != http.HTTPStatus.OK or response_bytes < 1:
        raise RuntimeError("Traefik P1 allow client outcome must preserve HTTP 200 with a body")
    if upstream_requests != 1:
        raise RuntimeError("Traefik P1 allow transaction was not observed exactly once upstream")
    record: dict[str, Any] = {
        "connector": "traefik",
        "integration_mode": "native-traefik-middleware",
        "event": "native_traefik_host_forward",
        "message_id": "TRAEFIK_NATIVE_P1_ALLOW",
        "transaction_id": transaction_id,
        "phase": 1,
        "status": "allowed",
        "http_status": http.HTTPStatus.OK,
        "visible_http_status": http.HTTPStatus.OK,
        "headers_sent": True,
        "response_committed": True,
        "connection_aborted": False,
        "transport_result": "http_status",
    }
    if run_id is not None:
        record["run_id"] = run_id
    append_jsonl(event_path, record)


def write_first_byte_evidence(
    path: Path, observation: dict[str, int | bool], total_entity_bytes: int,
) -> None:
    if not path.is_absolute():
        raise RuntimeError("FULL_LIFECYCLE_EVIDENCE_OUTPUT must be an absolute path")
    first_chunk_size = int(observation["first_chunk_size"])
    if first_chunk_size < 1 or total_entity_bytes < first_chunk_size:
        raise RuntimeError("invalid bounded Traefik first-byte observation")
    write_json(
        path,
        {
            "schema_version": 1,
            "evidence_type": "synchronized_first_byte",
            "evidence_origin": "real_host",
            "promotion_eligible": True,
            "client_first_byte_received": observation["safe_first_byte_received"] is True,
            "first_byte_before_response_end": observation["upstream_paused"] is True,
            "first_chunk_size": first_chunk_size,
            "upstream_paused": observation["upstream_paused"] is True,
            "upstream_eos_sent_at_first_byte": observation["upstream_eos_sent_at_first_byte"] is True,
            "upstream_response_finished_at_first_byte": False,
            "response_committed": True,
            "body_bytes_seen": total_entity_bytes,
            "body_bytes_inspected": total_entity_bytes,
            "no_full_response_buffering": True,
            "connector_owned_full_response_buffer": False,
            "transport_protocol": "http1",
            "body_payload_persisted": False,
            "outcome": "PASS",
        },
    )


def append_first_byte_host_event(
    event_path: Path,
    phase4_event: dict[str, Any],
    observation: dict[str, int | bool],
    safe_request_id: str,
    rule_id: str,
    total_entity_bytes: int,
    run_id: str | None,
) -> None:
    transaction_id = str(phase4_event.get("transaction_id") or "")
    if transaction_id != safe_request_id:
        raise RuntimeError("Traefik Phase-4 event is not causally bound to the barrier transaction")
    first_chunk_size = int(observation["first_chunk_size"])
    if first_chunk_size < 1 or total_entity_bytes < first_chunk_size:
        raise RuntimeError("invalid Traefik Phase-4 barrier byte counters")
    host_event = dict(phase4_event)
    host_event.update(
        {
            "connector": "traefik",
            "integration_mode": "native-traefik-middleware",
            "event": "traefik_native_first_byte_barrier",
            "message_id": "TRAEFIK_NATIVE_P4_FIRST_BYTE",
            "transaction_id": transaction_id,
            "rule_id": int(rule_id),
            "phase": 4,
            "requested_action": "deny",
            "actual_action": "log_only",
            "late_intervention": True,
            "late_intervention_mode": "safe",
            "http_status": http.HTTPStatus.FORBIDDEN,
            "original_http_status": http.HTTPStatus.OK,
            "visible_http_status": http.HTTPStatus.OK,
            "headers_sent": True,
            "body_started": True,
            "response_committed": True,
            "connection_aborted": False,
            "transport_result": "log_only",
            "negotiated_protocol": "http1",
            "transport_case_id": "phase4-first-byte-traefik",
            "connection_id": "traefik-native-p4-safe",
            "barrier_id": "traefik-native-p4",
            "client_first_byte_received": observation["safe_first_byte_received"] is True,
            "first_byte_before_response_end": observation["upstream_paused"] is True,
            "first_chunk_size": first_chunk_size,
            "upstream_paused": observation["upstream_paused"] is True,
            "upstream_eos_sent_at_first_byte": observation["upstream_eos_sent_at_first_byte"] is True,
            "upstream_response_finished_at_first_byte": False,
            "no_full_response_buffering": True,
            "body_bytes_seen": total_entity_bytes,
            "body_bytes_inspected": total_entity_bytes,
            "eos_seen": True,
            "end_of_stream_evaluation": True,
            "cleanup_reason": "normal",
        }
    )
    if run_id is not None:
        host_event["run_id"] = run_id
    append_jsonl(event_path, host_event)


@dataclass(frozen=True)
class NativeRuntimeInputs:
    """Validated immutable inputs for one native Traefik host run."""

    runtime_root: Path
    engine_socket_parent: EngineSocketParent
    run_id: str | None
    first_byte_output: Path | None
    binary: Path
    include_dir: Path
    library_dir: Path
    rules_file: Path
    rule_ids: dict[str, str]
    rules_profile: str
    module_name: str


@dataclass(frozen=True)
class NativeRuntimeArtifacts:
    """Paths staged below the validated runtime root."""

    logs_dir: Path
    result_path: Path
    transport_observations_path: Path
    static_config: Path
    dynamic_config: Path
    engine_config: Path
    event_path: Path


@dataclass(frozen=True)
class NativeRuntimeSetup:
    """Private socket, loopback fixture, and generated runtime configuration."""

    engine_socket_dir: EngineSocketDirectory
    engine_socket: Path
    upstream: http.server.ThreadingHTTPServer
    upstream_thread: threading.Thread
    upstream_port: int
    traefik_port: int
    state: UpstreamState


@dataclass
class NativeProcesses:
    """Owned child processes that must be stopped on every outcome."""

    traefik: subprocess.Popen[bytes] | None = None
    engine: subprocess.Popen[bytes] | None = None
    readiness_verified: bool = False
    starts: dict[str, dict[str, Any]] = field(default_factory=dict)
    terminals: dict[str, dict[str, Any]] = field(default_factory=dict)
    loaded_observations: list[dict[str, Any]] = field(default_factory=list)
    cleanup_observation: dict[str, Any] | None = None


@dataclass(frozen=True)
class NativeRequestResults:
    """Responses observed through the live Traefik host."""

    p1_allow_status: int
    p1_allow_bytes: int
    p1_deny_status: int
    p1_alternative_status: int
    p2_deny_status: int
    p3_deny_status: int
    p4_safe_status: int
    p4_safe_bytes: int
    keepalive_observation: dict[str, int | bool]
    sentinel_observation: dict[str, Any] | None = None


@dataclass(frozen=True)
class CrsRequestIDs:
    """Run-scoped request identifiers that remain within Common's 128-byte limit."""

    allow: str
    block: str
    bypass: str


def crs_request_ids(run_id: str) -> CrsRequestIDs:
    """Derive injective CRS transaction IDs from the validated canonical run ID."""

    if not SAFE_RUN_ID_PATTERN.fullmatch(run_id):
        raise MissingDependency("CRS_RUNTIME_RUN_ID is not a bounded safe canonical run ID")
    if len(run_id) > CRS_RUNTIME_RUN_ID_MAX_LENGTH:
        raise MissingDependency(
            "CRS_RUNTIME_RUN_ID exceeds the Traefik CRS transaction-ID safety limit"
        )
    prefix = f"traefik-native-crs-{run_id}"
    return CrsRequestIDs(
        allow=f"{prefix}-allow",
        block=f"{prefix}-block",
        bypass=f"{prefix}-bypass",
    )


@dataclass(frozen=True)
class CrsRequestResults:
    """Responses observed through the live Traefik CRS host path."""

    request_ids: CrsRequestIDs
    allow_status: int
    allow_bytes: int
    block_status: int
    bypass_status: int
    bypass_bytes: int


@dataclass(frozen=True)
class NativeLiveObservation:
    """State confirmed while the native host is still running."""

    plugin_loaded: bool
    upstream_requests: int
    request_body_bytes: int
    response_chunks: int
    p1_allow_upstream_requests: int


def collect_native_runtime_inputs() -> NativeRuntimeInputs:
    """Resolve all environment-derived inputs before making runtime changes."""

    runtime_root = assert_runtime_root(Path(os.environ.get("TRAEFIK_NATIVE_RUNTIME_ROOT", "")))
    first_byte_output_text = os.environ.get("FULL_LIFECYCLE_EVIDENCE_OUTPUT", "").strip()
    first_byte_output = Path(first_byte_output_text) if first_byte_output_text else None
    if first_byte_output is not None:
        first_byte_output = resolve_first_byte_evidence_output(first_byte_output)
    if os.environ.get("NO_CRS_ARTIFACT_PROFILE") == "full_lifecycle" and first_byte_output is None:
        raise MissingDependency("FULL_LIFECYCLE_EVIDENCE_OUTPUT is required for the native first-byte proof")
    engine_socket_parent = resolve_engine_socket_parent()
    binary = require_local_executable(Path(os.environ.get("TRAEFIK_BIN", "")), "Traefik binary")
    rules_file, rule_ids, rules_profile = select_engine_rules()
    require_engine_inputs(rules_file)
    include_dir, library_dir = require_modsecurity_environment()
    run_id = optional_canonical_run_id()
    if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1" and run_id is None:
        raise MissingDependency("CRS_RUNTIME_RUN_ID is required for Traefik CRS request correlation")
    if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
        assert run_id is not None
        crs_request_ids(run_id)
    selected_phase4_mode()
    if PHASE4_MODE_ENV in os.environ and os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
        raise MissingDependency("explicit P4 mode probes require the isolated no-CRS ruleset")
    if PHASE4_MODE_ENV in os.environ and first_byte_output is not None:
        raise MissingDependency("explicit P4 mode probes use diagnostic receipts, not the canonical Safe finalizer")
    return NativeRuntimeInputs(
        runtime_root=runtime_root,
        engine_socket_parent=engine_socket_parent,
        run_id=run_id,
        first_byte_output=first_byte_output,
        binary=binary,
        include_dir=include_dir,
        library_dir=library_dir,
        rules_file=rules_file,
        rule_ids=rule_ids,
        rules_profile=rules_profile,
        module_name=read_plugin_module(PLUGIN_SOURCE),
    )


def stage_native_runtime(inputs: NativeRuntimeInputs) -> NativeRuntimeArtifacts:
    """Stage one isolated local-plugin workspace below the trusted root."""

    if inputs.runtime_root.exists() and any(inputs.runtime_root.iterdir()):
        raise MissingDependency(f"native runtime root must be empty: {inputs.runtime_root}")
    staging_started = False
    try:
        inputs.runtime_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(inputs.runtime_root, 0o700)
        staging_started = True
        plugin_destination = inputs.runtime_root / "plugins-local/src" / Path(inputs.module_name)
        plugin_destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(PLUGIN_SOURCE, plugin_destination)
        # copytree preserves sealed source modes. The fresh owned copy must
        # remain writable so fail-closed cleanup can remove its directories.
        plugin_workspace = inputs.runtime_root / "plugins-local"
        for candidate in (plugin_workspace, *plugin_workspace.rglob("*")):
            if candidate.is_symlink():
                raise MissingDependency(f"staged native plugin contains a symlink: {candidate}")
            os.chmod(candidate, 0o700 if candidate.is_dir() else 0o600)
        config_dir = inputs.runtime_root / "effective-config"
        logs_dir = inputs.runtime_root / "logs"
        config_dir.mkdir()
        logs_dir.mkdir()
        return NativeRuntimeArtifacts(
            logs_dir=logs_dir,
            result_path=inputs.runtime_root / "result.json",
            transport_observations_path=inputs.runtime_root / "transport-observations.diagnostic.json",
            static_config=config_dir / "traefik-native-static.yaml",
            dynamic_config=config_dir / "traefik-native-dynamic.yaml",
            engine_config=config_dir / "traefik-native-engine.conf",
            event_path=logs_dir / "events.jsonl",
        )
    except Exception as exc:
        if staging_started and not cleanup_staged_runtime_workspaces(inputs):
            raise RuntimeError("Traefik staged runtime cleanup was refused") from exc
        raise


def cleanup_staged_runtime_workspaces(
    inputs: NativeRuntimeInputs, artifacts: NativeRuntimeArtifacts | None = None
) -> bool:
    """Remove only the exact temporary workspaces after preserving raw evidence.

    The result and log files are evidence inputs for the Parent normalizer, so
    they deliberately remain below ``runtime_root``. The local plugin copy,
    generated configuration, and native engine build are instead ephemeral
    execution material. Refuse cleanup when a selected path no longer has its
    expected direct-child, non-symlink directory identity.
    """

    del artifacts  # Documents that evidence paths are intentionally retained.
    root = inputs.runtime_root
    try:
        root_stat = root.lstat()
        if (
            root.is_symlink()
            or not stat.S_ISDIR(root_stat.st_mode)
            or root_stat.st_uid != os.geteuid()
            or stat.S_IMODE(root_stat.st_mode) != 0o700
        ):
            return False
        assert_private_engine_socket_parent_ancestors_are_safe(root, "native runtime root")
        if not shutil.rmtree.avoids_symlink_attacks:
            return False
        for name in ("plugins-local", "effective-config", "engine-build"):
            workspace = root / name
            if workspace.parent != root:
                return False
            try:
                workspace_stat = workspace.lstat()
            except FileNotFoundError:
                continue
            if workspace.is_symlink() or not stat.S_ISDIR(workspace_stat.st_mode):
                return False
            shutil.rmtree(workspace)
            if workspace.exists() or workspace.is_symlink():
                return False
    except (OSError, RuntimeError):
        return False
    return True


def cleanup_failed_native_upstream(upstream, upstream_thread) -> bool:
    """Attempt every upstream cleanup step after incomplete native setup."""
    cleanup_ok = True
    actions = []
    thread_started = upstream_thread is not None and upstream_thread.ident is not None
    if upstream is not None:
        if thread_started:
            actions.append(upstream.shutdown)
        actions.append(upstream.server_close)
    if thread_started:
        actions.append(lambda: upstream_thread.join(timeout=3))
    for action in actions:
        try:
            action()
        except Exception:
            cleanup_ok = False
    if thread_started:
        try:
            cleanup_ok = not upstream_thread.is_alive() and cleanup_ok
        except Exception:
            cleanup_ok = False
    return cleanup_ok


def start_native_runtime_setup(
    inputs: NativeRuntimeInputs, artifacts: NativeRuntimeArtifacts
) -> NativeRuntimeSetup:
    """Start the loopback fixture after creating one private engine socket path."""

    engine_socket_dir: EngineSocketDirectory | None = None
    upstream: http.server.ThreadingHTTPServer | None = None
    upstream_thread: threading.Thread | None = None
    state: UpstreamState | None = None
    try:
        engine_socket_dir = create_private_engine_socket_dir(inputs.engine_socket_parent)
        engine_socket = engine_socket_dir.path / ENGINE_SOCKET_FILENAME
        upstream_port = free_port()
        traefik_port = free_port()
        write_static_config(artifacts.static_config, artifacts.dynamic_config, traefik_port, inputs.module_name)
        write_dynamic_config(artifacts.dynamic_config, upstream_port, engine_socket,
                             resolve_request_hold_dir(inputs.runtime_root))
        rules_file = inputs.rules_file
        if PHASE4_MODE_ENV in os.environ or os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1":
            rules_file = artifacts.engine_config.parent / PHASE4_PROBE_RULES_FILENAME
            rules_file.write_text(
                f"Include {json.dumps(str(inputs.rules_file))}\n"
                "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n"
                "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts H\n"
                f"SecAuditLog {json.dumps(str(artifacts.logs_dir / 'phase4-audit.log'))}\n"
                + sentinel_audit_overlay(inputs.rules_file),
                encoding="utf-8",
            )
            shutil.copyfile(rules_file, artifacts.logs_dir / PHASE4_PROBE_RULES_FILENAME)
        write_engine_config(artifacts.engine_config, rules_file, artifacts.event_path)
        state = UpstreamState()
        state.upstream_receipts = NativeUpstreamReceipts(
            artifacts.result_path.parent, inputs.run_id,
            os.environ.get("CONNECTOR_REVISION", ""), os.environ.get("FRAMEWORK_REVISION", ""),
        )
        upstream = ReceiptThreadingHTTPServer(
            ("127.0.0.1", upstream_port), upstream_handler(state), state.upstream_receipts,
        )
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        upstream_thread.start()
        return NativeRuntimeSetup(
            engine_socket_dir=engine_socket_dir,
            engine_socket=engine_socket,
            upstream=upstream,
            upstream_thread=upstream_thread,
            upstream_port=upstream_port,
            traefik_port=traefik_port,
            state=state,
        )
    except Exception as exc:
        cleanup_ok = cleanup_failed_native_upstream(upstream, upstream_thread)
        if state is not None and state.upstream_receipts is not None:
            try:
                state.upstream_receipts.abort()
            except Exception:
                cleanup_ok = False
        try:
            cleanup_ok = remove_private_engine_socket_dir(
                engine_socket_dir, inputs.engine_socket_parent) and cleanup_ok
        except Exception:
            cleanup_ok = False
        if not cleanup_ok:
            raise RuntimeError(
                "Traefik engine socket setup failed and safe cleanup was refused"
            ) from exc
        raise


def native_config_context(inputs, artifacts, setup):
    context = {
        "run_id": inputs.run_id, "source_revision": os.environ.get("CONNECTOR_REVISION", ""),
        "framework_revision": os.environ.get("FRAMEWORK_REVISION", ""),
        "runtime_root": str(inputs.runtime_root), "phase4_mode": selected_phase4_mode(),
        "module_name": inputs.module_name, "host_port": setup.traefik_port,
        "upstream_port": setup.upstream_port, "engine_socket": str(setup.engine_socket),
        "rules_file": str(artifacts.engine_config.parent / PHASE4_PROBE_RULES_FILENAME),
        "event_path": str(artifacts.event_path),
        "paths": {"static": str(artifacts.static_config), "dynamic": str(artifacts.dynamic_config),
                  "engine": str(artifacts.engine_config)},
        "spawn_config_paths": {"engine": str(artifacts.engine_config), "host": str(artifacts.static_config)},
    }
    if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
        context["request_hold_dir"] = str(inputs.runtime_root / "request-hold")
    return context


def capture_native_config_snapshot(inputs, artifacts, setup):
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return None
    snapshot = config_snapshot.make_snapshot(native_config_context(inputs, artifacts, setup))
    path = inputs.runtime_root / config_snapshot.LEAF
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(config_snapshot.encode(snapshot))
    return snapshot


def verify_native_config_snapshot(inputs, artifacts, setup, snapshot):
    if snapshot is None:
        return
    actual = config_snapshot.make_snapshot(native_config_context(inputs, artifacts, setup))
    data = config_snapshot.read_regular(inputs.runtime_root / config_snapshot.LEAF, config_snapshot.MAX_SNAPSHOT_BYTES)
    saved = config_snapshot.decode_snapshot(data, {key: snapshot["context"][key] for key in config_snapshot.IDENTITY})
    if actual != snapshot or saved != snapshot:
        raise RuntimeError("Native config changed between spawn and finalization")


NATIVE_VALUE_RECEIPTS_NAME = "native-runtime-value-receipts.json"
CONSTRUCTOR_RECEIPT_KIND = "msconnector-native-constructor-v1"
CONSTRUCTOR_RUN_ENV = "MSCONNECTOR_NATIVE_CONSTRUCTOR_RUN_ID"
CONSTRUCTOR_SELECTION_ENV = "MSCONNECTOR_NATIVE_CONSTRUCTOR_SELECTION_SHA256"
CONSTRUCTOR_PATH_ENV = "MSCONNECTOR_NATIVE_CONSTRUCTOR_RECEIPT_PATH"
CONSTRUCTOR_RECEIPT_LEAF = "native-constructor-receipt.json"
NATIVE_STDOUT_RECEIPT_LIMIT = 4 << 20
ENGINE_VALUE_FIELDS = (
    "enabled", "use_error_log", "request_body_mode", "response_body_mode", "phase4_mode",
    "default_block_status", "default_error_status", "late_intervention_timeout_ms",
    "max_header_count", "max_header_name_size", "max_header_value_size",
    "max_total_header_bytes", "max_event_json_bytes", "response_companion_pending_limit",
    "response_companion_total_limit", "response_companion_ttl_ms",
)


def native_constructor_selection(run_id, engine_socket):
    """Reproduce the fixed renderer's normalized Go Config encoding and selection."""
    if not isinstance(run_id, str) or not SAFE_RUN_ID_PATTERN.fullmatch(run_id):
        raise RuntimeError("Native constructor run identity is invalid")
    config_snapshot.absolute_path(str(engine_socket))
    # Go json.Marshal follows struct order and omits the two nil tombstones.
    config = {"maxHeaderCount": 128, "maxHeaderBytes": 65536, "maxRequestChunkBytes": 32768,
              "requestBodyIdleTimeoutMillis": 1000, "maxResponseChunkBytes": 32768,
              "transactionIDHeader": "X-Request-Id", "engineMode": "uds", "phase4Mode": "safe",
              "engineSocketPath": str(engine_socket)}
    encoded = json.dumps(config, separators=(",", ":"), ensure_ascii=False)
    for character, escaped in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"),
                               ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        encoded = encoded.replace(character, escaped)
    token = "r" + hashlib.sha256(run_id.encode("utf-8")).hexdigest()
    name = "native@file"
    def digest(value):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    selection = digest(CONSTRUCTOR_RECEIPT_KIND + "\0" + token + "\0" + name + "\0" + encoded)
    return {"run_id": token, "selection_sha256": selection, "config_sha256": digest(encoded),
            "middleware_name_sha256": digest(name),
            "transaction_id_header_sha256": digest(config["transactionIDHeader"]),
            "engine_socket_path_sha256": digest(config["engineSocketPath"]),
            "max_header_count": 128, "max_header_bytes": 65536, "max_request_chunk_bytes": 32768,
            "max_response_chunk_bytes": 32768, "request_body_idle_timeout_millis": 1000,
            "engine_mode": "uds", "phase4_mode": "safe"}


def native_constructor_environment(inputs, setup, enabled):
    environment = dict(os.environ)
    for key in (CONSTRUCTOR_RUN_ENV, CONSTRUCTOR_SELECTION_ENV, CONSTRUCTOR_PATH_ENV):
        environment.pop(key, None)
    if enabled:
        if selected_phase4_mode() != "safe":
            raise RuntimeError("Native constructor receipt requires Safe selection")
        selection = native_constructor_selection(inputs.run_id, setup.engine_socket)
        environment[CONSTRUCTOR_RUN_ENV] = selection["run_id"]
        environment[CONSTRUCTOR_SELECTION_ENV] = selection["selection_sha256"]
        root = assert_private_engine_socket_parent(inputs.runtime_root, "Native constructor receipt directory")
        path = root / CONSTRUCTOR_RECEIPT_LEAF
        if os.path.lexists(path):
            raise RuntimeError("Native constructor receipt file must be fresh")
        environment[CONSTRUCTOR_PATH_ENV] = str(path)
    return environment


def decode_native_receipt_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate Native runtime receipt field")
            value[key] = item
        return value
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError) as error:
        raise RuntimeError("Native runtime receipt JSON is invalid") from error
    if not isinstance(value, dict):
        raise RuntimeError("Native runtime receipt object is required")
    return value


def read_native_stdout_receipt(path, role):
    """Retain an exact receipt line and the bounded prefix of its owned stdout."""
    data = config_snapshot.read_regular(path, NATIVE_STDOUT_RECEIPT_LIMIT)
    if role != "engine":
        raise RuntimeError("Native stdout receipt role is invalid")
    prefix = b"traefik_engine_runtime_config="
    candidates = []
    offset = 0
    for line in data.splitlines(keepends=True):
        selected = line.startswith(prefix)
        if selected:
            if len(line) > 2049 or not line.endswith(b"\n"):
                raise RuntimeError("Native runtime receipt line is unbounded or incomplete")
            record = decode_native_receipt_json(line[len(prefix):])
            candidates.append((line, offset, record))
        offset += len(line)
    if len(candidates) != 1:
        raise RuntimeError("Native runtime receipt must be unique")
    line, offset, record = candidates[0]
    return record, {"path": "logs/" + path.name, "observed_prefix_bytes": len(data),
                    "observed_prefix_sha256": hashlib.sha256(data).hexdigest(),
                    "line_offset": offset, "line_utf8": line.decode("utf-8"),
                    "line_sha256": hashlib.sha256(line).hexdigest()}


def read_native_constructor_file(path):
    """Read the fixed private O_EXCL file independently from Yaegi logging."""
    path = config_snapshot.absolute_path(str(path))
    if path.name != CONSTRUCTOR_RECEIPT_LEAF:
        raise RuntimeError("Native constructor receipt leaf differs")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as handle:
            before = os.fstat(handle.fileno())
            if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_uid != os.geteuid() or before.st_nlink != 1 or before.st_size > 2049):
                raise RuntimeError("Native constructor receipt file is not private and bounded")
            raw = handle.read(2050)
            after = os.fstat(handle.fileno())
            def identity(value):
                return (value.st_dev, value.st_ino, value.st_size, value.st_mode,
                        value.st_uid, value.st_nlink, value.st_mtime_ns, value.st_ctime_ns)
            if (identity(before) != identity(after) or len(raw) != before.st_size or not raw.endswith(b"\n")
                    or raw.count(b"\n") != 1):
                raise RuntimeError("Native constructor receipt file changed or is incomplete")
    finally:
        os.close(directory)
    record = decode_native_receipt_json(raw)
    return record, {"path": CONSTRUCTOR_RECEIPT_LEAF, "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(), "line_utf8": raw.decode("utf-8")}


def check_native_constructor_receipt(record, selection, pid):
    expected = {"schema_version": 1, "kind": CONSTRUCTOR_RECEIPT_KIND, "process_id": pid,
                **selection, "plugin_values_attested": True,
                "provider_configuration_attested": False, "host_protocol_attested": False,
                "engine_rules_loaded_attested": False}
    if (record != expected or set(record) != set(expected)
            or any(type(record[key]) is not type(value) for key, value in expected.items())):
        raise RuntimeError("Native constructor receipt differs from the launch selection")


def check_native_engine_value_receipt(record, run_id, pid):
    expected = {"schema_version": 1, "run_id": run_id, "pid": pid,
                "runtime_values_observed": True, "full_effective_config_attested": False,
                "rules_loaded_attested": False, "include_closure_attested": False}
    if (set(record) != {*expected, "values"}
            or any(record[key] != value or type(record[key]) is not type(value)
                   for key, value in expected.items())):
        raise RuntimeError("Native engine runtime receipt identity or claims differ")
    values = record["values"]
    if (not isinstance(values, dict) or set(values) != set(ENGINE_VALUE_FIELDS)
            or any(type(value) is not int or not 0 <= value <= (1 << 64) - 1 for value in values.values())):
        raise RuntimeError("Native engine runtime receipt scalars are invalid")


def record_native_runtime_value_receipts(inputs, artifacts, setup, processes):
    """Capture process self-observations; complete config/rule/host proofs stay open."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return
    if (processes.engine is None or processes.traefik is None
            or processes.engine.pid == processes.traefik.pid):
        raise RuntimeError("Native runtime receipts require two distinct owned children")
    selection = native_constructor_selection(inputs.run_id, setup.engine_socket)
    records = {}
    for role, filename in (("engine", "engine.stdout.log"), ("traefik", TRAEFIK_STDOUT_LOG_FILENAME)):
        child = getattr(processes, role)
        check_native_loaded_child(child, processes.starts[role])
        if role == "engine":
            record, source = read_native_stdout_receipt(artifacts.logs_dir / filename, role)
            check_native_engine_value_receipt(record, inputs.run_id, child.pid)
            channel = "stdout"
        else:
            record, source = read_native_constructor_file(inputs.runtime_root / CONSTRUCTOR_RECEIPT_LEAF)
            check_native_constructor_receipt(record, selection, child.pid)
            channel = "receipt_file"
        check_native_loaded_child(child, processes.starts[role])
        records[role] = {"process_start": processes.starts[role], channel: source, "record": record}
    revisions = {name: os.environ.get(name, "") for name in ("CONNECTOR_REVISION", "FRAMEWORK_REVISION")}
    if any(not SOURCE_REVISION_PATTERN.fullmatch(value) for value in revisions.values()):
        raise RuntimeError("Native runtime receipt revisions are invalid")
    write_json(artifacts.result_path.parent / NATIVE_VALUE_RECEIPTS_NAME, {
        "schema_version": 1, "kind": "native-runtime-value-receipts", "run_id": inputs.run_id,
        "source_revision": revisions["CONNECTOR_REVISION"], "framework_revision": revisions["FRAMEWORK_REVISION"],
        "selection": selection, "roles": records, "canonical_evidence": False,
        "engine_values_compared_to_expected": False, "full_effective_config_attested": False,
        "rules_loaded_attested": False, "host_protocol_attested": False, "terminal_status_attested": False})


@contextlib.contextmanager
def running_traefik_host(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    setup: NativeRuntimeSetup,
    processes: NativeProcesses,
    *,
    engine_description: str,
    host_description: str,
) -> Iterator[None]:
    """Start the common engine/host pair while keeping its log descriptors open."""

    engine_binary = build_engine_service(
        inputs.runtime_root, artifacts.logs_dir, inputs.include_dir, inputs.library_dir
    )
    snapshot = capture_native_config_snapshot(inputs, artifacts, setup)
    engine_command = [str(engine_binary), "--serve", *canonical_engine_run_arguments(),
                      "--config", str(artifacts.engine_config), "--socket", str(setup.engine_socket)]
    traefik_command = [str(inputs.binary), f"--configFile={artifacts.static_config}"]
    expected_loaded = {"engine": native_loaded_file_binding(engine_binary),
                       "traefik": native_loaded_file_binding(inputs.binary),
                       "library": native_loaded_library_binding(inputs.library_dir),
                       "command_lines": {"engine": engine_command, "traefik": traefik_command}}
    if snapshot is not None:
        expected_loaded["generated_config_selection"] = {
            "snapshot_path": str(inputs.runtime_root / config_snapshot.LEAF),
            "snapshot_sha256": hashlib.sha256(config_snapshot.encode(snapshot)).hexdigest(),
            "spawn_config_paths": snapshot["context"]["spawn_config_paths"],
            "file_provider_path": snapshot["context"]["paths"]["dynamic"],
            "provider_selection_source": "generated-static-config-bytes",
            "provider_loaded_attested": False,
            "engine_options_loaded_attested": False,
            "rules_loaded_attested": False,
        }
    with (artifacts.logs_dir / "engine.stdout.log").open("wb") as engine_stdout, (
        artifacts.logs_dir / ENGINE_STDERR_LOG_FILENAME
    ).open("wb") as engine_stderr:
        processes.engine = subprocess.Popen(
            engine_command,
            cwd=inputs.runtime_root,
            stdout=engine_stdout,
            stderr=engine_stderr,
        )
        processes.starts["engine"] = native_process_start(processes.engine)
        wait_for_socket(setup.engine_socket, processes.engine, engine_description)
        with (artifacts.logs_dir / TRAEFIK_STDOUT_LOG_FILENAME).open("wb") as stdout, (
            artifacts.logs_dir / "traefik.stderr.log"
        ).open("wb") as stderr:
            processes.traefik = subprocess.Popen(
                traefik_command,
                cwd=inputs.runtime_root,
                stdout=stdout,
                stderr=stderr,
                env=native_constructor_environment(inputs, setup, snapshot is not None),
            )
            processes.starts["traefik"] = native_process_start(processes.traefik)
            wait_for_port(setup.traefik_port, processes.traefik, host_description)
            processes.readiness_verified = True
            record_native_loaded_processes(inputs, artifacts, processes, expected_loaded, "ready")
            try:
                yield
            finally:
                record_native_loaded_processes(inputs, artifacts, processes, expected_loaded, "before_shutdown")
            record_native_runtime_value_receipts(inputs, artifacts, setup, processes)
            verify_native_config_snapshot(inputs, artifacts, setup, snapshot)


def run_native_early_phase_controls(artifacts, port: int, state=None, *, p2_rule_id=None) -> dict[str, int]:
    """Execute the same actual P1–P3 client controls under each selected mode."""
    for transaction, case_id, allowed in (
        (P1_ALLOW_TRANSACTION_ID, "allow_without_marker", True),
        ("traefik-native-p1-deny", "deny_header_marker_403", False),
        ("traefik-native-p1-alternative", "deny_with_alternative_status", False),
        ("traefik-native-p3-deny", "deny_response_header_marker_403", True),
    ):
        register_upstream_request(state, transaction, case_id, allowed)
    if state is not None and state.upstream_receipts is not None:
        state.upstream_receipts.register_streaming_rejection(
            "traefik-native-p2-deny", "deny_request_body_marker_403")
    p1_allow_status, p1_allow_bytes = request_through_traefik(
        port, REQUEST_BODY, P1_ALLOW_TRANSACTION_ID, http.HTTPStatus.OK
    )
    append_native_client_observation(artifacts, "allow_without_marker", P1_ALLOW_TRANSACTION_ID, p1_allow_status)
    p1_deny_status, _ = request_through_traefik(
        port,
        REQUEST_BODY,
        "traefik-native-p1-deny",
        http.HTTPStatus.FORBIDDEN,
        {"X-Modsec-Smoke": "block"},
    )
    append_native_client_observation(artifacts, "deny_header_marker_403", "traefik-native-p1-deny", p1_deny_status)
    p1_alternative_status, _ = request_through_traefik(
        port,
        REQUEST_BODY,
        "traefik-native-p1-alternative",
        http.HTTPStatus.TOO_MANY_REQUESTS,
        {"X-Modsec-Smoke": "alternative-status"},
    )
    append_native_client_observation(artifacts, "deny_with_alternative_status", "traefik-native-p1-alternative", p1_alternative_status)
    p2_deny_status, _ = request_through_traefik(
        port, P2_BODY, "traefik-native-p2-deny", http.HTTPStatus.FORBIDDEN
    )
    append_native_client_observation(artifacts, "deny_request_body_marker_403", "traefik-native-p2-deny", p2_deny_status)
    if state is not None and state.upstream_receipts is not None:
        event = host_outcome(read_host_outcomes(artifacts.event_path), "request_body", "deny", 403, p2_rule_id)
        state.upstream_receipts.confirm_streaming_rejection("traefik-native-p2-deny", p2_deny_status, event, p2_rule_id)
    p3_deny_status, _ = request_through_traefik(
        port,
        REQUEST_BODY,
        "traefik-native-p3-deny",
        http.HTTPStatus.FORBIDDEN,
        {"X-Native-Response-Rule": "block"},
    )
    append_native_client_observation(artifacts, "deny_response_header_marker_403", "traefik-native-p3-deny", p3_deny_status)
    return {
        "p1_allow_status": p1_allow_status, "p1_allow_bytes": p1_allow_bytes,
        "p1_deny_status": p1_deny_status, "p1_alternative_status": p1_alternative_status,
        "p2_deny_status": p2_deny_status, "p3_deny_status": p3_deny_status,
    }


def run_native_requests(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    setup: NativeRuntimeSetup,
    processes: NativeProcesses,
) -> NativeRequestResults:
    """Start both host processes and make the bounded lifecycle requests."""

    if os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
        raise RuntimeError("CRS mode must use run_crs_requests")

    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1":
        (artifacts.result_path.parent / PROBE_OBSERVATIONS_NAME).open("x").close()
    with running_traefik_host(
        inputs,
        artifacts,
        setup,
        processes,
        engine_description=PERSISTENT_ENGINE_DESCRIPTION,
        host_description="Traefik native local-plugin host",
    ):
        early = run_native_early_phase_controls(
            artifacts, setup.traefik_port, setup.state, p2_rule_id=inputs.rule_ids["p2"])
        sentinel_observation = None
        if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1":
            sentinel_observation = phase4_wire_probe(setup.traefik_port, setup.state, "safe", sentinel=True)
        keepalive_observation = synchronized_safe_followup(
            setup.traefik_port,
            setup.state,
            REQUEST_BODY,
            "traefik-native-p4-safe",
            "traefik-native-keepalive-followup",
        )
        append_native_client_observation(artifacts, "phase4_deny_after_commit_log_only_safe",
                                         "traefik-native-p4-safe", int(keepalive_observation["safe_status"]))
    if processes.traefik.poll() is not None:
        raise RuntimeError(
            f"Traefik exited after native requests with code {processes.traefik.returncode}"
        )
    if processes.engine.poll() is not None:
        raise RuntimeError("persistent Traefik engine exited before lifecycle completion")
    return NativeRequestResults(
        p1_allow_status=early["p1_allow_status"],
        p1_allow_bytes=early["p1_allow_bytes"],
        p1_deny_status=early["p1_deny_status"],
        p1_alternative_status=early["p1_alternative_status"],
        p2_deny_status=early["p2_deny_status"],
        p3_deny_status=early["p3_deny_status"],
        p4_safe_status=int(keepalive_observation["safe_status"]),
        p4_safe_bytes=int(keepalive_observation["safe_response_bytes"]),
        keepalive_observation=keepalive_observation,
        sentinel_observation=sentinel_observation,
    )


def run_crs_requests(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    setup: NativeRuntimeSetup,
    processes: NativeProcesses,
) -> CrsRequestResults:
    """Run canonical CRS requests through Traefik and its private UDS engine."""

    if not inputs.rules_profile.startswith("framework-crs-v"):
        raise MissingDependency("CRS mode requires the pinned Framework CRS rules profile")
    if inputs.run_id is None:
        raise MissingDependency("CRS_RUNTIME_RUN_ID is required for Traefik CRS request correlation")
    request_ids = crs_request_ids(inputs.run_id)
    for transaction, case_id, allowed in ((request_ids.allow, "crs_allow", True),
                                          (request_ids.block, "crs_sqli", False),
                                          (request_ids.bypass, "crs_bypass", False)):
        register_upstream_request(setup.state, transaction, case_id, allowed)
    crs_headers = {
        "Host": CRS_RUNTIME_HOST,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Framework-Run-ID": inputs.run_id,
    }
    with running_traefik_host(
        inputs,
        artifacts,
        setup,
        processes,
        engine_description="persistent Traefik CRS engine service",
        host_description="Traefik CRS native host",
    ):
        allow_status, allow_bytes = request_through_traefik(
            setup.traefik_port,
            b"",
            request_ids.allow,
            http.HTTPStatus.OK,
            crs_headers,
            method="GET",
            path=CRS_ALLOW_PATH,
        )
        block_status, _ = request_through_traefik(
            setup.traefik_port,
            b"",
            request_ids.block,
            http.HTTPStatus.FORBIDDEN,
            crs_headers,
            method="GET",
            path=CRS_BLOCK_PATH,
        )
        bypass_status, bypass_bytes = request_through_traefik(
            setup.traefik_port,
            b"",
            request_ids.bypass,
            http.HTTPStatus.FORBIDDEN,
            crs_headers,
            method="GET",
            path=CRS_BYPASS_PATH,
        )
    if processes.traefik.poll() is not None:
        raise RuntimeError(f"Traefik exited after CRS requests with code {processes.traefik.returncode}")
    if processes.engine.poll() is not None:
        raise RuntimeError("persistent Traefik CRS engine exited before lifecycle completion")
    return CrsRequestResults(
        request_ids=request_ids,
        allow_status=allow_status,
        allow_bytes=allow_bytes,
        block_status=block_status,
        bypass_status=bypass_status,
        bypass_bytes=bypass_bytes,
    )


def finalize_crs_host_observations(
    artifacts: NativeRuntimeArtifacts,
    results: CrsRequestResults,
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any]]:
    """Bind host decisions and CRS triggers to actual per-request evidence.

    libmodsecurity reports a disruptive anomaly-score decision as rule 949110,
    while the request's canonical SQLi trigger is 942270 in the raw audit/log
    stream.  Keep those observations separate; treating the intervention rule
    as the trigger would lose the contract's requested CRS provenance.
    """

    outcomes = read_host_outcomes(artifacts.event_path)
    matching_events = [
        event
        for event in outcomes
        if event.get("phase") in {"request_headers", "request_body"}
        and event.get("actual_action") == "deny"
        and event.get("visible_http_status") == http.HTTPStatus.FORBIDDEN
        and str(event.get("rule_id")) == CRS_INTERVENTION_RULE_ID
    ]
    block_event = next(
        (event for event in matching_events if event.get("transaction_id") == results.request_ids.block),
        None,
    )
    bypass_event = next(
        (event for event in matching_events if event.get("transaction_id") == results.request_ids.bypass),
        None,
    )
    if block_event is None:
        raise RuntimeError("Traefik CRS block event is not bound to its attack transaction")
    if bypass_event is None:
        raise RuntimeError("Traefik CRS bypass event is not bound to its transformed transaction")

    engine_log = artifacts.logs_dir / ENGINE_STDERR_LOG_FILENAME
    if not engine_log.is_file():
        raise RuntimeError("Traefik CRS engine stderr evidence is missing")
    raw_lines = engine_log.read_text(encoding="utf-8", errors="replace").splitlines()

    def require_trigger(transaction_id: str) -> None:
        marker = f'[unique_id "{transaction_id}"]'
        rule_marker = f'[id "{CRS_RULE_ID}"]'
        if not any(marker in line and rule_marker in line for line in raw_lines):
            raise RuntimeError(
                f"Traefik CRS trigger {CRS_RULE_ID} is not correlated to {transaction_id}"
            )

    require_trigger(results.request_ids.block)
    require_trigger(results.request_ids.bypass)
    allow_event = next(
        (
            event
            for event in outcomes
            if event.get("transaction_id") == results.request_ids.allow
            and event.get("visible_http_status") == http.HTTPStatus.OK
        ),
        None,
    )
    if results.allow_status != http.HTTPStatus.OK or results.allow_bytes < 1:
        raise RuntimeError("Traefik CRS allow request did not produce a real 200 host outcome")
    return allow_event, block_event, bypass_event


def write_crs_success(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    results: CrsRequestResults,
    events: tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any]],
    processes_stopped: bool,
) -> None:
    """Persist only observed CRS host outcomes for the parent normalizer."""

    allow_event, block_event, bypass_event = events
    allow_payload: dict[str, Any] = {
        "request_path": CRS_ALLOW_PATH,
        "request_id": results.request_ids.allow,
        "status": results.allow_status,
        "response_bytes": results.allow_bytes,
    }
    if allow_event is not None:
        allow_payload["observed_event"] = allow_event
    write_json(
        artifacts.result_path,
        {
            "capability_promotion": "canonical-finalization-required",
            "connector": "traefik",
            # This record is written only after the pinned host configuration
            # was accepted, the process became reachable, all CRS outcomes
            # were validated, and both owned processes stopped cleanly.
            "config_test_status": "PASS",
            "engine_mode": "uds",
            "host_start_status": "PASS",
            "integration_mode": "native-traefik-middleware",
            "plugin_loaded": "Plugins loaded." in (artifacts.logs_dir / TRAEFIK_STDOUT_LOG_FILENAME).read_text(
                encoding="utf-8", errors="replace"
            ),
            "processes_stopped": processes_stopped,
            "production_ready": False,
            "reachability_status": "PASS",
            "run_id": inputs.run_id,
            "rules_profile": inputs.rules_profile,
            "crs_rule_id": CRS_RULE_ID,
            "allow": allow_payload,
            "block": {
                "request_path": CRS_BLOCK_PATH,
                "request_id": block_event.get("transaction_id"),
                "status": results.block_status,
                "observed_action": block_event["actual_action"],
                "observed_rule_id": str(block_event.get("rule_id")),
                "trigger_rule_id": CRS_RULE_ID,
                "raw_trigger_log": f"logs/{ENGINE_STDERR_LOG_FILENAME}",
                "intervention_rule_id": str(block_event.get("rule_id")),
                "observed_event": block_event,
            },
            "bypass": {
                "class": "sql-keyword-case-variation",
                "request_path": CRS_BYPASS_PATH,
                "request_id": bypass_event.get("transaction_id"),
                "status": results.bypass_status,
                "response_bytes": results.bypass_bytes,
                "observed_action": bypass_event["actual_action"],
                "observed_rule_id": str(bypass_event.get("rule_id")),
                "trigger_rule_id": CRS_RULE_ID,
                "raw_trigger_log": f"logs/{ENGINE_STDERR_LOG_FILENAME}",
                "intervention_rule_id": str(bypass_event.get("rule_id")),
                "observed_event": bypass_event,
            },
            "status": "PASS",
            "cleanup_status": "PASS" if processes_stopped else "FAIL",
            "traefik_version": traefik_version(inputs.binary),
        },
    )


def observe_live_native_host(
    artifacts: NativeRuntimeArtifacts, setup: NativeRuntimeSetup, processes: NativeProcesses
) -> NativeLiveObservation:
    """Require the expected plugin, streaming fixture, and keep-alive state."""

    host_log = (artifacts.logs_dir / TRAEFIK_STDOUT_LOG_FILENAME).read_text(
        encoding="utf-8", errors="replace"
    )
    plugin_loaded = "Plugins loaded." in host_log and PLUGIN_ID in host_log
    if not plugin_loaded:
        raise RuntimeError("Traefik did not confirm local-plugin loading")
    with setup.state.lock:
        observation = NativeLiveObservation(
            plugin_loaded=plugin_loaded,
            upstream_requests=setup.state.request_count,
            request_body_bytes=setup.state.request_body_bytes,
            response_chunks=setup.state.response_chunks,
            p1_allow_upstream_requests=setup.state.p1_allow_upstream_requests,
        )
        p3_requests = setup.state.p3_requests
        p4_requests = setup.state.p4_requests
    if (
        observation.upstream_requests < 3
        or observation.request_body_bytes < len(REQUEST_BODY)
        or observation.response_chunks < 6
    ):
        raise RuntimeError("native plugin route did not reach the streaming upstream contract")
    if p3_requests < 1 or p4_requests < 1:
        raise RuntimeError("native host did not reach the P3/P4 upstream fixture branches")
    if processes.traefik is None or processes.traefik.poll() is not None:
        raise RuntimeError("Traefik did not survive the keep-alive follow-up")
    return observation


def stop_native_processes(processes: NativeProcesses) -> tuple[bool, bool]:
    """Reap both original children and retain their independent terminal receipts."""
    stopped = []
    for name in ("traefik", "engine"):
        process = getattr(processes, name)
        if process is None:
            complete = processes.terminals.get(name, {}).get("verified", name not in processes.starts)
        else:
            try:
                receipt = stop_process(process, processes.starts.get(name, {}))
                if not isinstance(receipt, dict):
                    raise RuntimeError("Native process terminal receipt must be an object")
                complete = receipt.get("verified") is True
            except Exception as exc:
                complete = False
                receipt = {"pid": getattr(process, "pid", None), "verified": False,
                           "wait_completed": False, "error_class": type(exc).__name__}
            processes.terminals[name] = receipt
            # Keep un-reaped handles for another cleanup attempt; keep failure
            # evidence after reaping so a later no-op cannot turn it into PASS.
            if receipt.get("wait_completed") is True:
                setattr(processes, name, None)
        stopped.append(complete is True)
    return stopped[0], stopped[1]


NATIVE_CLEANUP_OBSERVATION_NAME = "native-filesystem-cleanup.json"
NATIVE_CLEANUP_WORKSPACES = ("plugins-local", "effective-config", "engine-build")


def native_cleanup_path_observation(path: Path) -> dict[str, Any]:
    """Record no-follow filesystem facts, including genuine pathname absence."""
    assert_no_symlink_components(path.parent)
    observed = {"path": str(path), "observed_ns": time.time_ns()}
    try:
        details = path.lstat()
    except FileNotFoundError:
        return {**observed, "state": "absent"}
    kind = "other"
    for selected, matches in (("directory", stat.S_ISDIR), ("socket", stat.S_ISSOCK),
                              ("symlink", stat.S_ISLNK)):
        if matches(details.st_mode):
            kind = selected
            break
    return {**observed, "state": "present", "kind": kind,
            "device": int(details.st_dev), "inode": int(details.st_ino),
            "uid": int(details.st_uid), "mode": stat.S_IMODE(details.st_mode)}


def native_cleanup_filesystem_inventory(inputs, setup) -> dict[str, Any]:
    paths = {"runtime_root": inputs.runtime_root,
             "socket_parent": inputs.engine_socket_parent.path,
             "socket_directory": setup.engine_socket_dir.path,
             "socket": setup.engine_socket}
    paths.update({name: inputs.runtime_root / name for name in NATIVE_CLEANUP_WORKSPACES})
    return {name: native_cleanup_path_observation(path) for name, path in paths.items()}


def capture_native_cleanup_allocation(inputs, setup, processes) -> None:
    """Bind the actual live socket and temporary directories before shutdown."""
    allocated = native_cleanup_filesystem_inventory(inputs, setup)
    processes.cleanup_observation = {
        "schema_version": 1, "evidence_type": "native_filesystem_cleanup_observation",
        "run_id": inputs.run_id, "source_revision": os.environ.get("CONNECTOR_REVISION", ""),
        "framework_revision": os.environ.get("FRAMEWORK_REVISION", ""),
        "integration_mode": "native-traefik-middleware", "uid": os.geteuid(),
        "allocation": allocated, "before_removal": None, "after_removal": None,
        "removal_results": None, "canonical_evidence": False,
        "complete_cleanup_attested": False,
    }
    # Allocation failures must retain raw diagnostics but cannot reach host PASS.
    for name, entry in allocated.items():
        expected = "socket" if name == "socket" else "directory"
        if entry.get("state") != "present" or entry.get("kind") != expected:
            raise RuntimeError("Native cleanup allocation identity is missing or unsafe")
    for role, expected in (("socket_parent", inputs.engine_socket_parent.identity),
                           ("socket_directory", setup.engine_socket_dir.identity)):
        entry = allocated[role]
        if (entry["device"], entry["inode"]) != (expected.device, expected.inode):
            raise RuntimeError("Native cleanup allocation identity differs from owned directory")


def begin_native_cleanup_observation(inputs, setup, processes) -> bool:
    observation = processes.cleanup_observation
    if observation is None:
        return True
    try:
        observation["before_removal"] = native_cleanup_filesystem_inventory(inputs, setup)
    except (OSError, RuntimeError) as error:
        observation["observation_error"] = type(error).__name__
        return False
    return True


def finish_native_cleanup_observation(inputs, artifacts, setup, processes, socket_ok, workspace_ok) -> bool:
    observation = processes.cleanup_observation
    if observation is None:
        return True
    observed = True
    try:
        observation["after_removal"] = native_cleanup_filesystem_inventory(inputs, setup)
    except (OSError, RuntimeError) as error:
        observation["observation_error"] = type(error).__name__
        observed = False
    observation["removal_results"] = {"socket_directory": socket_ok, "workspaces": workspace_ok}
    try:
        write_json(artifacts.result_path.parent / NATIVE_CLEANUP_OBSERVATION_NAME, observation)
    except (OSError, RuntimeError, ValueError):
        return False
    return observed


def cleanup_native_runtime(inputs, artifacts, setup, processes) -> tuple[bool, bool, bool, bool, bool]:
    """Attempt every owned cleanup action, even when an earlier action fails."""
    traefik_stopped, engine_stopped = stop_native_processes(processes)
    try:
        write_json(artifacts.result_path.parent / "process-terminal.json", {
            "schema_version": 1, "evidence_type": "native_child_process_terminal",
            "expected_processes": ["engine", "traefik"],
            "processes": processes.terminals,
            "verified": set(processes.starts) == {"engine", "traefik"}
                        and set(processes.terminals) == {"engine", "traefik"}
                        and all(item.get("verified") is True for item in processes.terminals.values()),
        })
    except Exception:
        # An artifact failure must fail the result while allowing every other
        # owned cleanup action to run.
        traefik_stopped = engine_stopped = False
    upstream_ok = True
    for action in (setup.upstream.shutdown, setup.upstream.server_close,
                   lambda: setup.upstream_thread.join(timeout=3)):
        try:
            action()
        except Exception:
            upstream_ok = False
    try:
        upstream_ok = not setup.upstream_thread.is_alive() and upstream_ok
    except Exception:
        upstream_ok = False
    receipts = getattr(getattr(setup, "state", None), "upstream_receipts", None)
    if receipts is not None:
        try:
            upstream_ok = receipts.finalize(setup.upstream, setup.upstream_thread) and upstream_ok
        except Exception:
            upstream_ok = False
    filesystem_observed = begin_native_cleanup_observation(inputs, setup, processes)
    try:
        socket_ok = remove_private_engine_socket_dir(setup.engine_socket_dir, inputs.engine_socket_parent)
    except Exception:
        socket_ok = False
    try:
        workspace_ok = cleanup_staged_runtime_workspaces(inputs, artifacts)
    except Exception:
        workspace_ok = False
    filesystem_observed = finish_native_cleanup_observation(
        inputs, artifacts, setup, processes, socket_ok, workspace_ok) and filesystem_observed
    if not filesystem_observed:
        socket_ok = workspace_ok = False
    return traefik_stopped, engine_stopped, upstream_ok, socket_ok, workspace_ok


def finalize_native_host_observations(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    results: NativeRequestResults,
    live_observation: NativeLiveObservation,
) -> int:
    """Bind all lifecycle outcomes to the completed local host transactions."""

    outcomes = read_host_outcomes(artifacts.event_path)
    require_host_outcome(
        outcomes, "request_headers", "deny", http.HTTPStatus.FORBIDDEN, inputs.rule_ids["p1"]
    )
    p1_alternative_event = host_outcome(
        outcomes,
        "request_headers",
        "deny",
        http.HTTPStatus.TOO_MANY_REQUESTS,
        inputs.rule_ids["p1_alternative"],
    )
    if p1_alternative_event.get("transaction_id") != "traefik-native-p1-alternative":
        raise RuntimeError("Traefik P1 alternative outcome is not bound to its host transaction")
    require_host_outcome(
        outcomes, "request_body", "deny", http.HTTPStatus.FORBIDDEN, inputs.rule_ids["p2"]
    )
    require_host_outcome(
        outcomes, "response_headers", "deny", http.HTTPStatus.FORBIDDEN, inputs.rule_ids["p3"]
    )
    phase4_event = host_outcome(
        outcomes, "response_body", "log_only", http.HTTPStatus.OK, inputs.rule_ids["p4"]
    )
    if inputs.first_byte_output is not None:
        write_first_byte_evidence(
            inputs.first_byte_output, results.keepalive_observation, results.p4_safe_bytes
        )
    append_first_byte_host_event(
        artifacts.event_path,
        phase4_event,
        results.keepalive_observation,
        "traefik-native-p4-safe",
        inputs.rule_ids["p4"],
        results.p4_safe_bytes,
        inputs.run_id,
    )
    append_allow_host_event(
        artifacts.event_path,
        results.p1_allow_status,
        results.p1_allow_bytes,
        P1_ALLOW_TRANSACTION_ID,
        live_observation.p1_allow_upstream_requests,
        inputs.run_id,
    )
    write_json(
        artifacts.transport_observations_path,
        {
            "artifact_profile": "native-http1-barrier-observation",
            "capability_promotion": "canonical-finalization-required",
            "canonical_evidence": True,
            "connection_reused": bool(results.keepalive_observation["connection_reused"]),
            "connector": "traefik",
            "diagnostic_case": "phase4_safe_first_byte_barrier",
            "diagnostic_only": False,
            "eos_received": True,
            "first_byte_received": bool(results.keepalive_observation["safe_first_byte_received"]),
            "followup_request_result": "completed",
            "host_survived": True,
            "integration_mode": "native-traefik-middleware",
            "protocol": "http1",
            "response_committed": True,
            "schema_version": 1,
            "strict": {
                "client_visible_abort": False,
                "reason": "The public middleware path has no verified post-commit HTTP/1 abort implementation and no HTTP/2 stream-reset API.",
                "state": "NOT_EXECUTED",
            },
            "transport_result": "completed",
        },
    )
    return len(outcomes)


def append_native_client_observation(artifacts, case_id, transaction_id, actual):
    """Persist each verified response before the next request can fail."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return
    from modsecurity_test_framework.result_identity import validate_result_binding
    row = {"run_id": os.environ.get("NO_CRS_RUN_ID", ""),
           "source_revision": os.environ.get("CONNECTOR_REVISION", ""),
           "case_id": case_id, "request_id": transaction_id, "transaction_id": transaction_id,
           "actual_status": actual, "status": "PASS", "live_executed": True,
           "evidence_type": "traefik_http_client_probe", "integration_mode": "native-traefik-middleware",
           "decision_log_path": str(artifacts.event_path)}
    validate_result_binding(row)
    path = artifacts.result_path.parent / PROBE_OBSERVATIONS_NAME
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def write_native_client_observations(inputs, artifacts, results):
    """Retain bounded real client results for the opt-in canonical lifecycle."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return {}
    from modsecurity_test_framework.result_identity import validate_result_binding
    context = {"run_id": os.environ.get("NO_CRS_RUN_ID", ""),
               "source_revision": os.environ.get("CONNECTOR_REVISION", "")}
    observed = (
        ("allow_without_marker", P1_ALLOW_TRANSACTION_ID, results.p1_allow_status),
        ("deny_header_marker_403", "traefik-native-p1-deny", results.p1_deny_status),
        ("deny_with_alternative_status", "traefik-native-p1-alternative", results.p1_alternative_status),
        ("deny_request_body_marker_403", "traefik-native-p2-deny", results.p2_deny_status),
        ("deny_response_header_marker_403", "traefik-native-p3-deny", results.p3_deny_status),
        ("phase4_deny_after_commit_log_only_safe", "traefik-native-p4-safe", results.p4_safe_status),
    )
    rows = []
    for case_id, transaction_id, actual in observed:
        row = {**context, "case_id": case_id, "request_id": transaction_id,
               "transaction_id": transaction_id, "actual_status": actual,
               "status": "PASS", "live_executed": True,
               "evidence_type": "traefik_http_client_probe",
               "integration_mode": "native-traefik-middleware",
               "decision_log_path": str(artifacts.event_path)}
        validate_result_binding(row)
        rows.append(row)
    if results.sentinel_observation is not None:
        proof = results.sentinel_observation
        require_native_audit_match(artifacts.logs_dir / "phase4-audit.log", proof["transaction_id"], P4_SENTINEL_RULE_ID)
        rows.append({**context, "case_id": "traefik_phase4_allow_sentinel",
                     "request_id": proof["transaction_id"], "transaction_id": proof["transaction_id"],
                     "actual_status": proof["http_status"], "status": "PASS", "live_executed": True,
                     "evidence_type": "traefik_http_client_probe", "integration_mode": "native-traefik-middleware",
                     "decision_log_path": str(artifacts.event_path), "promotion_allowed": False,
                     "diagnostic_wire_observation": proof})
        from modsecurity_test_framework.traefik_sentinel_proof import FILES, digest, verify
        shutil.copyfile(inputs.rules_file, artifacts.logs_dir / FILES["rules"])
        rows[-1]["native_sentinel_proof"] = {
            "version": 1, **context, "request_id": proof["transaction_id"],
            "transaction_id": proof["transaction_id"],
            "loaded_base_rules": str(inputs.rules_file),
            "loaded_audit_path": str(artifacts.logs_dir / FILES["audit"]),
            "files": {name: str(artifacts.logs_dir / leaf) for name, leaf in FILES.items()},
            "hashes": {name: digest((artifacts.logs_dir / leaf).read_bytes()) for name, leaf in FILES.items()}}
        events = [json.loads(line) for line in artifacts.event_path.read_text().splitlines() if line.strip()]
        verify(rows[-1], artifacts.result_path.parent, events)
        rows[-1]["promotion_allowed"] = True
    path = artifacts.result_path.parent / PROBE_OBSERVATIONS_NAME
    existing = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    if existing != rows[:6]:
        raise RuntimeError("Native durable observations differ from verified client results")
    with path.open("a", encoding="utf-8") as handle:
        for row in rows[6:]:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return {**context, "probe_observations_path": str(path)}


def native_runtime_value_reference(artifacts, lifecycle):
    if lifecycle is None:
        return {}
    path = artifacts.result_path.parent / NATIVE_VALUE_RECEIPTS_NAME
    data = config_snapshot.read_regular(path, 128 << 10)
    record = decode_native_receipt_json(data)
    if any(record.get(key) != lifecycle[key] for key in ("run_id", "source_revision", "framework_revision")):
        raise RuntimeError("Native runtime value reference identity differs")
    return {"native_runtime_value_receipts": {"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}}


def write_native_success(
    inputs: NativeRuntimeInputs,
    artifacts: NativeRuntimeArtifacts,
    results: NativeRequestResults,
    live_observation: NativeLiveObservation,
    outcome_count: int,
    processes_stopped: bool,
    lifecycle: dict[str, Any] | None = None,
) -> None:
    """Write the successful local-host result after complete owned cleanup."""

    client_observations = write_native_client_observations(inputs, artifacts, results)
    if lifecycle is not None:
        lifecycle["result"]["client_observations_verified"] = bool(client_observations)
        if not client_observations or not all(lifecycle["evidence"].values()):
            raise RuntimeError("canonical hostruntime evidence is incomplete")
    write_json(
        artifacts.result_path,
        {
            **client_observations,
            **native_runtime_value_reference(artifacts, lifecycle),
            **({"hostruntime_evidence": lifecycle["evidence"],
                "hostruntime_observations": lifecycle} if lifecycle is not None else {}),
            "capability_promotion": "not_permitted",
            "common_runtime_bridge": True,
            "connector": "traefik",
            "engine_mode": "uds",
            "engine_service_started": True,
            "host_outcome_events": outcome_count,
            "integration_mode": "native-traefik-middleware",
            "p1_deny_rule_id": inputs.rule_ids["p1"],
            "p1_alternative_rule_id": inputs.rule_ids["p1_alternative"],
            "plugin_loaded": live_observation.plugin_loaded,
            "plugin_module": inputs.module_name,
            "p1_allow_response_bytes": results.p1_allow_bytes,
            "p1_allow_status": results.p1_allow_status,
            "p1_deny_status": results.p1_deny_status,
            "p1_alternative_status": results.p1_alternative_status,
            "allowed_request_status": results.p1_allow_status,
            "blocked_request_status": results.p1_deny_status,
            "phase1_alternative_status_client_status": results.p1_alternative_status,
            "p2_deny_status": results.p2_deny_status,
            "p2_deny_rule_id": inputs.rule_ids["p2"],
            "p3_precommit_deny_status": results.p3_deny_status,
            "p3_precommit_deny_rule_id": inputs.rule_ids["p3"],
            "p4_safe_log_only_response_bytes": results.p4_safe_bytes,
            "p4_safe_log_only_status": results.p4_safe_status,
            "p4_safe_log_only_rule_id": inputs.rule_ids["p4"],
            "phase4_rule_observed_status": results.p4_safe_status,
            "phase4_end_of_stream_evaluation_status": results.p4_safe_status,
            "phase4_first_byte_before_response_end_status": results.p4_safe_status,
            "phase4_no_full_response_buffering_status": results.p4_safe_status,
            "p4_strict": "NOT_EXECUTED",
            "keepalive_connection_reused": bool(results.keepalive_observation["connection_reused"]),
            "keepalive_followup_status": int(results.keepalive_observation["followup_status"]),
            "processes_stopped": processes_stopped,
            "production_ready": False,
            "request_body_bytes_observed": live_observation.request_body_bytes,
            "response_chunks_observed": live_observation.response_chunks,
            "rule_evaluation": "host_runtime_observed_not_promoted",
            "rules_profile": inputs.rules_profile,
            "status": "PASS",
            "traefik_version": traefik_version(inputs.binary),
            "transport_observations_diagnostic": artifacts.transport_observations_path.name,
            "upstream_requests": live_observation.upstream_requests,
        },
    )


def native_failure_origin(error: Exception) -> str:
    """Identify the last runner frame without exposing paths, payloads or locals."""

    origin = "unknown"
    frame = error.__traceback__
    while frame is not None:
        code = frame.tb_frame.f_code
        if code.co_filename == __file__:
            origin = f"{code.co_name}:{frame.tb_lineno}"
        frame = frame.tb_next
    return origin


def write_native_failure(
    result_path: Path, error_class: str, rule_evaluation: str, stopped: bool,
    error_origin: str = "",
) -> None:
    """Write a non-promoting failure result for the isolated native host run."""

    payload: dict[str, Any] = {
        "common_runtime_bridge": True,
        "connector": "traefik",
        "engine_mode": "uds",
        "integration_mode": "native-traefik-middleware",
        "processes_stopped": stopped,
        "production_ready": False,
        "rule_evaluation": rule_evaluation,
        "status": "FAIL",
    }
    observation_path = result_path.parent / PROBE_OBSERVATIONS_NAME
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1" and observation_path.is_file():
        payload.update(run_id=os.environ.get("NO_CRS_RUN_ID", ""),
                       source_revision=os.environ.get("CONNECTOR_REVISION", ""),
                       probe_observations_path=str(observation_path))
    if error_class:
        payload["error_class"] = error_class
    if error_origin:
        payload["error_origin"] = error_origin
    write_json(result_path, payload)


def require_native_early_phase_outcomes(outcomes, rule_ids) -> list[dict[str, Any]]:
    """Bind every disruptive early control to its actual Native transaction."""
    expected = (
        ("request_headers", 403, "p1", "traefik-native-p1-deny"),
        ("request_headers", 429, "p1_alternative", "traefik-native-p1-alternative"),
        ("request_body", 403, "p2", "traefik-native-p2-deny"),
        ("response_headers", 403, "p3", "traefik-native-p3-deny"),
    )
    verified = []
    for phase, status, rule, transaction in expected:
        event = host_outcome(outcomes, phase, "deny", status, rule_ids[rule])
        if event.get("transaction_id") != transaction:
            raise RuntimeError("early Native outcome belongs to a different transaction")
        verified.append({"phase": phase, "actual_action": "deny", "visible_http_status": status,
                         "rule_id": rule_ids[rule], "transaction_id": transaction})
    return verified


def require_native_phase4_mode_outcome(outcomes, mode, run_id, rule_id, wire):
    """Require one actual mode-bound host outcome in addition to the client wire."""
    if mode not in {"off", "safe", "strict"} or not run_id:
        raise RuntimeError("P4 outcome requires an explicit mode and run identity")
    transaction = wire["transaction_id"]
    candidates = [event for event in outcomes
                  if event.get("phase") == "response_body" and event.get("transaction_id") == transaction]
    if len(candidates) != 1:
        raise RuntimeError("P4 requires exactly one transaction-bound native host outcome")
    event = candidates[0]
    expected = {"run_id": run_id, "transaction_id": transaction,
                "integration_mode": "native-traefik-middleware", "phase": "response_body",
                "late_intervention_mode": mode, "requested_action": "deny",
                "http_status": 403, "original_http_status": 200, "visible_http_status": 200,
                "late_intervention": True, "response_started": True, "response_committed": True,
                "headers_sent": True, "body_started": True, "connection_aborted": mode == "strict"}
    if mode == "strict":
        expected.update(event="MSCONN_EVENT_RESPONSE_BLOCKED",
                        message_id="MSCONN_EVENT_RESPONSE_BLOCKED",
                        status="blocked", action="deny",
                        actual_action="abort_connection", transport_result="connection_aborted")
    else:
        expected.update(actual_action="log_only", transport_result="log_only")
    if any(type(event.get(name)) is not type(value) or event[name] != value
           for name, value in expected.items()) or str(event.get("rule_id")) != rule_id:
        raise RuntimeError("P4 native host outcome contradicts the selected mode or run")
    if mode == "strict":
        if (wire.get("terminal") != "incomplete_http_entity" or wire.get("framing") != "chunked"
                or wire.get("followup_connection_reused") is not False):
            raise RuntimeError("Strict host abort lacks its interrupted wire and recovery")
    elif wire.get("terminal") != "complete_http_entity" or wire.get("followup_connection_reused") is not True:
        raise RuntimeError("non-disruptive host outcome lacks its complete wire and connection reuse")
    return {**expected, "rule_id": rule_id}


def run_explicit_phase4_probe(
    inputs: NativeRuntimeInputs, artifacts: NativeRuntimeArtifacts,
    setup: NativeRuntimeSetup, processes: NativeProcesses,
) -> None:
    """Keep opt-in mode evidence outside the established canonical Safe chain."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1":
        raise RuntimeError("explicit mode diagnostics cannot publish canonical observations")
    mode = selected_phase4_mode()
    with running_traefik_host(
        inputs, artifacts, setup, processes,
        engine_description=PERSISTENT_ENGINE_DESCRIPTION,
        host_description="Traefik native P4 diagnostic host",
    ):
        early = run_native_early_phase_controls(
            artifacts, setup.traefik_port, setup.state, p2_rule_id=inputs.rule_ids["p2"])
        deny = phase4_wire_probe(setup.traefik_port, setup.state, mode, sentinel=False)
        sentinel = phase4_wire_probe(setup.traefik_port, setup.state, mode, sentinel=True)
        host_survived = processes.traefik is not None and processes.traefik.poll() is None
        engine_survived = processes.engine is not None and processes.engine.poll() is None
        if not host_survived or not engine_survived:
            raise RuntimeError("P4 host or engine did not survive control requests")
    traefik_stopped, engine_stopped = stop_native_processes(processes)
    if not traefik_stopped or not engine_stopped:
        raise RuntimeError("Native diagnostic child process did not stop gracefully")
    audit_path = artifacts.logs_dir / "phase4-audit.log"
    require_native_audit_match(audit_path, deny["transaction_id"], inputs.rule_ids["p4"])
    require_native_audit_match(audit_path, sentinel["transaction_id"], P4_SENTINEL_RULE_ID)
    outcomes = read_host_outcomes(artifacts.event_path)
    early_events = require_native_early_phase_outcomes(outcomes, inputs.rule_ids)
    p4_host_outcome = require_native_phase4_mode_outcome(
        outcomes, mode, inputs.run_id, inputs.rule_ids["p4"], deny,
    )
    write_json(artifacts.result_path, {
        "status": "PASS", "evidence_kind": "native_http1_phase4_mode_diagnostic",
        "canonical_evidence": False, "capability_promotion": "not_permitted",
        "integration_mode": "native-traefik-middleware", "engine_mode": "uds",
        "phase4_mode": mode, "protocol": "http1", "p4_late_deny": deny,
        "early_phase_client_controls": early,
        "early_phase_host_outcomes": early_events,
        "p4_host_outcome": p4_host_outcome,
        "p4_allow_sentinel": sentinel, "native_rule_match_verified": True,
        "sentinel_rule_id": P4_SENTINEL_RULE_ID, "deny_rule_id": inputs.rule_ids["p4"],
        "host_survived": host_survived, "engine_survived": engine_survived,
        "processes_stopped": traefik_stopped and engine_stopped,
        "process_terminal_receipts": processes.terminals,
        "parent_base_revision": os.environ.get("CONNECTOR_REVISION", ""),
        "framework_base_revision": os.environ.get("FRAMEWORK_REVISION", ""),
        "source_hashes": {
            "runner": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "native_middleware": hashlib.sha256((PLUGIN_SOURCE / "middleware.go").read_bytes()).hexdigest(),
            "native_uds_client": hashlib.sha256((PLUGIN_SOURCE / "engine_uds.go").read_bytes()).hexdigest(),
            "phase4_sentinel_rules": hashlib.sha256(
                (test_root() / "modsecurity_test_framework/phase4_sentinel_rules.py").read_bytes()
            ).hexdigest(),
        },
        "artifact_hashes": {
            "traefik": hashlib.sha256(inputs.binary.read_bytes()).hexdigest(),
            "engine_service": hashlib.sha256((inputs.runtime_root / "engine-build/traefik-engine-service").read_bytes()).hexdigest(),
            "effective_engine_config": hashlib.sha256(artifacts.engine_config.read_bytes()).hexdigest(),
            "effective_plugin_config": hashlib.sha256(artifacts.dynamic_config.read_bytes()).hexdigest(),
        },
        "rules_file_sha256": hashlib.sha256(inputs.rules_file.read_bytes()).hexdigest(),
        "probe_rules_sha256": hashlib.sha256((artifacts.logs_dir / PHASE4_PROBE_RULES_FILENAME).read_bytes()).hexdigest(),
        "rules_profile": inputs.rules_profile, "traefik_version": traefik_version(inputs.binary),
    })


def run_native_crs_lifecycle(inputs, artifacts, setup, processes):
    """Verify stable CRS inputs and finalize the actual host observations."""
    crs_identity = native_prepared_crs_identity(inputs.rules_file)
    crs_results = run_crs_requests(inputs, artifacts, setup, processes)
    if native_prepared_crs_identity(inputs.rules_file) != crs_identity:
        raise RuntimeError("prepared CRS identity changed during the host run")
    write_json(artifacts.result_path.parent / "crs-identity.json", crs_identity)
    traefik_stopped, engine_stopped = stop_native_processes(processes)
    if not traefik_stopped or not engine_stopped:
        raise RuntimeError("Native CRS child process did not stop gracefully")
    crs_events = finalize_crs_host_observations(artifacts, crs_results)
    write_crs_success(
        inputs,
        artifacts,
        crs_results,
        crs_events,
        traefik_stopped and engine_stopped,
    )



def native_hostruntime_lifecycle(
    inputs: NativeRuntimeInputs, artifacts: NativeRuntimeArtifacts,
    processes: NativeProcesses, live_observation: NativeLiveObservation,
) -> dict[str, Any] | None:
    """Capture the exact canonical host identity before execution files are removed."""

    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return None
    run_id = os.environ.get("NO_CRS_RUN_ID", "")
    source_revision = os.environ.get("CONNECTOR_REVISION", "")
    framework_revision = os.environ.get("FRAMEWORK_REVISION", "")
    if os.environ.get("FULL_LIFECYCLE_HOST_PROFILE") != "native-middleware":
        raise RuntimeError("canonical hostruntime host profile is not native-middleware")
    if os.environ.get("NO_CRS_ARTIFACT_PROFILE") != "full_lifecycle" or selected_phase4_mode() != "safe":
        raise RuntimeError("canonical hostruntime requires the full-lifecycle Safe selection")
    if (run_id != inputs.run_id or not SAFE_RUN_ID_PATTERN.fullmatch(run_id)
            or not SOURCE_REVISION_PATTERN.fullmatch(source_revision)
            or not SOURCE_REVISION_PATTERN.fullmatch(framework_revision)):
        raise RuntimeError("canonical hostruntime identity is incomplete or inconsistent")
    if (not processes.readiness_verified or not live_observation.plugin_loaded
            or processes.traefik is None or processes.traefik.poll() is not None
            or processes.engine is None or processes.engine.poll() is not None):
        raise RuntimeError("canonical hostruntime process/config/readiness was not observed")
    return {
        "schema_version": 1,
        "run_id": run_id, "source_revision": source_revision,
        "framework_revision": framework_revision, "host_profile": "native-middleware",
        "selection_profile": "traefik_native_h1_v1",
        "artifact_profile": os.environ.get("NO_CRS_ARTIFACT_PROFILE", ""),
        "phase4_mode": selected_phase4_mode(), "transport_protocol": "http1",
        "integration_mode": "native-traefik-middleware",
        "process": {"host": processes.starts.get("traefik", {}),
                    "engine": processes.starts.get("engine", {})},
        "config": {"plugin_loaded": live_observation.plugin_loaded,
                   "native_config_snapshot": {
                       "path": str(inputs.runtime_root / config_snapshot.LEAF),
                       "sha256": hashlib.sha256(config_snapshot.read_regular(
                           inputs.runtime_root / config_snapshot.LEAF,
                           config_snapshot.MAX_SNAPSHOT_BYTES)).hexdigest(),
                   }, "effective_config_sha256": {
            name: hashlib.sha256(path.read_bytes()).hexdigest()
            for name, path in (("static", artifacts.static_config),
                               ("dynamic", artifacts.dynamic_config),
                               ("engine", artifacts.engine_config))
        }},
        "readiness": {"engine_socket_ready": processes.readiness_verified,
                      "host_port_ready": processes.readiness_verified},
        "interaction": {"upstream_requests": live_observation.upstream_requests,
                        "request_body_bytes": live_observation.request_body_bytes,
                        "response_chunks": live_observation.response_chunks},
        "result": {"host_outcome_events": 0, "client_observations_verified": False},
        "evidence": {
            "host_process_verified": True, "config_loaded": live_observation.plugin_loaded,
            "readiness_verified": processes.readiness_verified,
            "interaction_verified": live_observation.upstream_requests >= 3,
            "result_verified": False, "cleanup_verified": False,
        },
    }


def record_native_cleanup(artifacts, outcome: int, cleanup) -> int:
    (traefik_stopped, engine_stopped, upstream_stopped,
     socket_cleanup_ok, workspace_cleanup_ok) = cleanup
    if (not traefik_stopped or not engine_stopped or not upstream_stopped
            or not socket_cleanup_ok or not workspace_cleanup_ok):
        write_native_failure(
            artifacts.result_path,
            "",
            "host_runtime_cleanup_incomplete",
            False,
        )
        print("FAIL: Traefik native local-plugin cleanup was refused", file=sys.stderr)
        return 1
    if outcome == 0 and PHASE4_MODE_ENV in os.environ:
        receipt = json.loads(artifacts.result_path.read_text(encoding="utf-8"))
        receipt["cleanup"] = {
            "processes": receipt["processes_stopped"],
            "upstream_thread": upstream_stopped,
            "socket": socket_cleanup_ok,
            "workspaces": workspace_cleanup_ok,
        }
        write_json(artifacts.result_path, receipt)
    return outcome


def finalize_native_runtime_result(inputs, artifacts, outcome: int, pending_success,
                                   lifecycle, stopped_before_cleanup: bool, cleanup) -> int:
    """Publish canonical success only after every cleanup dimension is verified."""
    if outcome != 0 or pending_success is None:
        return outcome
    (traefik_stopped, engine_stopped, upstream_stopped,
     socket_cleanup_ok, workspace_cleanup_ok) = cleanup
    if lifecycle is not None:
        lifecycle["cleanup"] = {
            "processes": stopped_before_cleanup and traefik_stopped and engine_stopped,
            "upstream_thread": upstream_stopped, "socket": socket_cleanup_ok,
            "workspaces": workspace_cleanup_ok,
        }
        lifecycle["cleanup"]["verified"] = all(lifecycle["cleanup"].values())
        lifecycle["evidence"]["cleanup_verified"] = lifecycle["cleanup"]["verified"]
    try:
        write_native_success(inputs, artifacts, *pending_success, stopped_before_cleanup, lifecycle)
    except Exception as exc:
        write_native_failure(artifacts.result_path, type(exc).__name__,
                             "host_runtime_finalization_failed", stopped_before_cleanup,
                             native_failure_origin(exc))
        return 1
    return outcome


def run_native_canonical_lifecycle(inputs, artifacts, setup, processes):
    """Collect actual canonical observations and stop both children before finalization."""
    results = run_native_requests(inputs, artifacts, setup, processes)
    live_observation = observe_live_native_host(artifacts, setup, processes)
    lifecycle = native_hostruntime_lifecycle(inputs, artifacts, processes, live_observation)
    if lifecycle is not None:
        capture_native_cleanup_allocation(inputs, setup, processes)
    traefik_stopped, engine_stopped = stop_native_processes(processes)
    stopped_before_cleanup = traefik_stopped and engine_stopped
    if not stopped_before_cleanup:
        raise RuntimeError("canonical host processes did not stop")
    outcome_count = finalize_native_host_observations(inputs, artifacts, results, live_observation)
    if lifecycle is not None:
        lifecycle["process_terminal_receipts"] = dict(processes.terminals)
        lifecycle["result"]["host_outcome_events"] = outcome_count
        lifecycle["evidence"]["result_verified"] = outcome_count > 0
    return (results, live_observation, outcome_count), lifecycle, stopped_before_cleanup


def run() -> int:
    """Run the isolated native host lifecycle with safe cleanup on every path."""

    inputs = collect_native_runtime_inputs()
    artifacts = stage_native_runtime(inputs)
    processes = NativeProcesses()
    try:
        setup = start_native_runtime_setup(inputs, artifacts)
    except Exception as exc:
        workspace_ok = cleanup_staged_runtime_workspaces(inputs)
        write_native_failure(artifacts.result_path, type(exc).__name__,
                             "host_runtime_setup_failed", False, native_failure_origin(exc))
        if not workspace_ok:
            raise RuntimeError("Traefik staged runtime cleanup was refused") from exc
        raise
    outcome = 1
    pending_success = None
    lifecycle = None
    stopped_before_cleanup = False
    try:
        if PHASE4_MODE_ENV in os.environ:
            run_explicit_phase4_probe(inputs, artifacts, setup, processes)
        elif os.environ.get("MSCONNECTOR_CRS_RUNTIME") == "1":
            run_native_crs_lifecycle(inputs, artifacts, setup, processes)
        else:
            pending_success, lifecycle, stopped_before_cleanup = run_native_canonical_lifecycle(
                inputs, artifacts, setup, processes)
        outcome = 0
    except Exception as exc:
        traefik_stopped, engine_stopped = stop_native_processes(processes)
        origin = native_failure_origin(exc)
        write_native_failure(
            artifacts.result_path,
            type(exc).__name__,
            "host_runtime_failed",
            traefik_stopped and engine_stopped,
            origin,
        )
        print(f"FAIL: Traefik native local-plugin host: {type(exc).__name__} at {origin}", file=sys.stderr)
    finally:
        cleanup = cleanup_native_runtime(inputs, artifacts, setup, processes)
        outcome = record_native_cleanup(artifacts, outcome, cleanup)
    return finalize_native_runtime_result(
        inputs, artifacts, outcome, pending_success, lifecycle, stopped_before_cleanup, cleanup)


def main() -> int:
    try:
        return run()
    except MissingDependency as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 77
    except Exception as exc:
        origin = native_failure_origin(exc)
        print(f"FAIL: Traefik native local-plugin host: {type(exc).__name__} at {origin}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover - command entry point
    raise SystemExit(main())
