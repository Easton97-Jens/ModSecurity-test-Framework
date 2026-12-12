#!/usr/bin/env python3
"""Run a real Traefik -> forwardAuth service -> libmodsecurity smoke."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path
from modsecurity_test_framework.phase4_sentinel_rules import sentinel_audit_overlay

import argparse
import contextlib
import http.server
import http.client
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


class MissingDependency(RuntimeError):
    """A required local executable is absent before the smoke starts."""


RUNTIME_ROOT_ENVIRONMENTS = ("BUILD_ROOT", "CONNECTOR_COMPONENT_CACHE")
RESULT_FILE_NAME = "result.json"
EVENT_FILE_NAME = "events.jsonl"
SERVICE_CONFIG_FILE_NAME = "traefik-forwardauth.conf"
OBSERVER_MODULE = "github.com/Easton97-Jens/ModSecurity-conector/connectors/traefik/response_observer"
FORWARDAUTH_P2_BODY_LIMIT = 4096
PLAIN_TEXT_CONTENT_TYPE = "text/plain"
DIAGNOSTIC_CLEAN_PATH = "/clean"
MRC1_PROVENANCE_SELECTION = "traefik_mrc1_h1_v1"
MRC1_MODE_SELECTIONS = {"safe": MRC1_PROVENANCE_SELECTION, "off": "traefik_mrc1_h1_off_v1"}
MRC1_HOST_PROFILE = "classic-mrc1-response-observer"
MRC1_PROVENANCE_SOCKET_NAME = "provenance.sock"
TRUSTED_RESERVATION_HEADER = "X-Msconnector-Trusted-Reservation"


class TrustedExecutable:
    """A regular local executable validated below an owner-controlled root."""

    __slots__ = ("path",)

    def __init__(self, path: Path) -> None:
        object.__setattr__(self, "path", path)

    def __setattr__(self, name: str, value: object) -> None:
        del value
        raise AttributeError(f"{self.__class__.__name__} instances are immutable: {name}")

    def arguments(self, *values: str) -> tuple[str, ...]:
        """Build a shell-free command and reject malformed dynamic arguments."""

        if any(any(ord(character) < 0x20 or ord(character) == 0x7F for character in value) for value in values):
            raise MissingDependency("runtime command arguments must not contain control characters")
        return (str(self.path), *values)


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        body = b"traefik forwardauth upstream ok\n"
        response_headers: list[tuple[str, str]] = []
        if self.path == "/phase3-block":
            response_headers.append(("X-Modsec-Upstream", "block"))
        elif self.path == "/phase4-marker":
            body = b"no-crs-response-body-marker\n"
        self.send_response(200)
        self.send_header("Content-Type", PLAIN_TEXT_CONTENT_TYPE)
        for name, value in response_headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        del fmt, args


def free_port() -> int:
    with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def directory_entry_is_protected_from_cross_user_replacement(
    parent_stat: os.stat_result, child_stat: os.stat_result
) -> bool:
    """Return whether an ancestor prevents another UID replacing its child."""

    if not stat.S_ISDIR(parent_stat.st_mode):
        return False
    parent_mode = stat.S_IMODE(parent_stat.st_mode)
    if parent_mode & (stat.S_IWGRP | stat.S_IWOTH) == 0:
        return True
    return bool(parent_mode & stat.S_ISVTX) and child_stat.st_uid == os.geteuid()


def assert_path_ancestors_are_safe(
    path: Path, label: str, stop_at: Path | None = None
) -> None:
    """Reject a path replaceable through a cross-user writable ancestor."""

    child = path
    while child != child.parent:
        try:
            child_stat = child.lstat()
            parent_stat = child.parent.lstat()
        except OSError as exc:
            raise MissingDependency(f"{label} ancestor is unavailable: {child.parent}") from exc
        if not directory_entry_is_protected_from_cross_user_replacement(
            parent_stat, child_stat
        ):
            raise MissingDependency(
                f"{label} has an ancestor that permits cross-user replacement: {child.parent}"
            )
        if stop_at is not None and child.parent == stop_at:
            return
        child = child.parent


def require_trusted_runtime_root(path: Path, label: str, repo_root: Path) -> Path:
    """Require an existing user-owned root safe for executable runtime inputs."""

    if not path.is_absolute():
        raise MissingDependency(f"{label} must be an existing absolute directory: {path}")
    root = Path(os.path.abspath(path))
    if root == Path(root.anchor):
        raise MissingDependency(f"{label} is too broad for runtime inputs: {root}")
    try:
        root.relative_to(repo_root.resolve())
    except ValueError:
        pass
    else:
        raise MissingDependency(f"{label} must be outside the checkout: {root}")
    assert_no_symlink_components(root)
    try:
        root_stat = root.lstat()
    except OSError as exc:
        raise MissingDependency(f"{label} is unavailable: {root}") from exc
    if not stat.S_ISDIR(root_stat.st_mode):
        raise MissingDependency(f"{label} must be an existing directory: {root}")
    if root_stat.st_uid != os.geteuid():
        raise MissingDependency(f"{label} must be owned by the current user: {root}")
    if stat.S_IMODE(root_stat.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise MissingDependency(f"{label} must not be group or world writable: {root}")
    assert_path_ancestors_are_safe(root, label)
    if not os.access(root, os.X_OK):
        raise MissingDependency(f"{label} is not searchable by the current user: {root}")
    return root


def require_runtime_root_from_environment(label: str, repo_root: Path) -> Path:
    """Resolve one mandatory runtime root without falling back to shared temporary storage."""

    value = os.environ.get(label, "")
    if not value:
        raise MissingDependency(f"{label} must be set to a trusted runtime root")
    return require_trusted_runtime_root(Path(value), label, repo_root)


def require_local_executable(path: Path, label: str, root: Path) -> TrustedExecutable:
    """Require a trusted regular executable below its validated runtime root."""

    if not path.is_absolute():
        raise MissingDependency(f"{label} must be an absolute local path: {path}")
    executable = Path(os.path.abspath(path))
    try:
        executable.relative_to(root)
    except ValueError as exc:
        raise MissingDependency(f"{label} must remain below {root}: {executable}") from exc
    assert_no_symlink_components(executable)
    try:
        executable_stat = executable.lstat()
    except OSError as exc:
        raise MissingDependency(f"{label} is unavailable: {executable}") from exc
    if not stat.S_ISREG(executable_stat.st_mode):
        raise MissingDependency(f"{label} must be a regular file: {executable}")
    if executable_stat.st_uid != os.geteuid():
        raise MissingDependency(f"{label} must be owned by the current user: {executable}")
    if stat.S_IMODE(executable_stat.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise MissingDependency(f"{label} must not be group or world writable: {executable}")
    assert_path_ancestors_are_safe(executable, label, stop_at=root)
    if not os.access(executable, os.X_OK):
        raise MissingDependency(f"{label} is not executable: {executable}")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in str(executable)):
        raise MissingDependency(f"{label} must not contain control characters: {executable}")
    return TrustedExecutable(executable)


def require_private_result_root(path: Path, build_root: Path) -> Path:
    """Require an output leaf below the validated build root.

    The runner removes this directory before writing fresh runtime evidence, so
    accepting an arbitrary caller-supplied location would turn a smoke option
    into a recursive-delete capability. A missing leaf is safe to create only
    below the already validated, owner-controlled build root; an existing
    leaf must retain the same ownership and replacement protections.
    """

    if not path.is_absolute():
        raise MissingDependency(f"runtime smoke output root must be absolute: {path}")
    result_root = Path(os.path.abspath(path))
    try:
        result_root.relative_to(build_root)
    except ValueError as exc:
        raise MissingDependency(
            f"runtime smoke output root must remain below {build_root}: {result_root}"
        ) from exc
    if result_root == build_root:
        raise MissingDependency("runtime smoke output root must not be the build root")
    assert_no_symlink_components(result_root)

    existing_ancestor = result_root
    while not existing_ancestor.exists():
        existing_ancestor = existing_ancestor.parent
    ancestor_stat = existing_ancestor.lstat()
    if not stat.S_ISDIR(ancestor_stat.st_mode):
        raise MissingDependency(
            f"runtime smoke output ancestor must be a directory: {existing_ancestor}"
        )
    if ancestor_stat.st_uid != os.geteuid():
        raise MissingDependency(
            f"runtime smoke output ancestor must be owned by the current user: {existing_ancestor}"
        )
    if stat.S_IMODE(ancestor_stat.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise MissingDependency(
            f"runtime smoke output ancestor must not be group or world writable: {existing_ancestor}"
        )
    assert_path_ancestors_are_safe(existing_ancestor, "runtime smoke output", stop_at=build_root)
    return result_root


def resolve_runtime_paths(
    args: argparse.Namespace, repo_root: Path
) -> tuple[Path, TrustedExecutable, TrustedExecutable]:
    """Resolve the build root and both local binaries before process startup."""

    build_root = require_runtime_root_from_environment(RUNTIME_ROOT_ENVIRONMENTS[0], repo_root)
    component_cache = require_runtime_root_from_environment(
        RUNTIME_ROOT_ENVIRONMENTS[1], repo_root
    )
    connector_binary = require_local_executable(
        args.connector_binary, "Traefik connector binary", build_root
    )
    # The Framework provisioner stages its verified host executable at this
    # exact build location. Other caller-selected build executables must not
    # become trusted host binaries merely because BUILD_ROOT is trusted.
    staged_host = build_root / "traefik-connector" / "bin" / "traefik"
    host_root = (
        build_root
        if args.traefik_binary == staged_host
        else component_cache
    )
    traefik_binary = require_local_executable(
        args.traefik_binary, "Traefik binary", host_root
    )
    return build_root, connector_binary, traefik_binary


def consume_no_crs_selected_cases(repo_root: Path) -> None:
    """Require the canonical plan before using the narrow host smoke.

    The shell helper intentionally records no PASS result: evidence finalization
    will retain selected catalog entries with no live case result as
    ``NOT_EXECUTED``.
    """
    if os.environ.get("MSCONNECTOR_NO_CRS_BASELINE", "") != "1":
        return
    consumer = (
        repo_root
        / "ci"
        / "runtime"
        / "lifecycle"
        / "consume-no-crs-selected-cases.sh"
    )
    if not consumer.is_file() or not os.access(consumer, os.X_OK):
        raise MissingDependency(f"No-CRS selected-case consumer is missing: {consumer}")
    completed = subprocess.run(
        [str(consumer), "traefik"],
        cwd=repo_root,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if completed.stdout:
        print(completed.stdout, end="")
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "selected-case consumer failed"
        raise RuntimeError(detail)


def assert_no_symlink_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        if current.is_symlink():
            raise MissingDependency(
                f"runtime smoke output path must not contain symlinks: {current}"
            )
        if not current.exists():
            break


def write_runtime_result(result_root: Path, payload: dict[str, object]) -> Path:
    """Write the fixed-name result only below the validated result root."""

    return write_fixed_runtime_text(
        result_root,
        RESULT_FILE_NAME,
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )


def write_fixed_runtime_text(directory: Path, filename: str, contents: str) -> Path:
    """Write one fixed regular artifact beneath a private, non-symlink directory."""

    if filename not in {RESULT_FILE_NAME, SERVICE_CONFIG_FILE_NAME}:
        raise MissingDependency(f"unexpected runtime artifact name: {filename}")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    artifact_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    try:
        directory_descriptor = os.open(directory, directory_flags)
    except OSError as exc:
        raise MissingDependency(f"runtime artifact directory is unsafe: {directory}") from exc
    try:
        artifact_descriptor = os.open(filename, artifact_flags, 0o600, dir_fd=directory_descriptor)
    except OSError as exc:
        raise MissingDependency(f"runtime artifact path is unsafe: {directory / filename}") from exc
    finally:
        os.close(directory_descriptor)
    with os.fdopen(artifact_descriptor, "w", encoding="utf-8") as artifact:
        if not stat.S_ISREG(os.fstat(artifact.fileno()).st_mode):
            raise MissingDependency(f"runtime artifact is not a regular file: {directory / filename}")
        artifact.write(contents)
    return directory / filename


def verify_block_event(path: Path, expected_rule_id: str) -> dict[str, object]:
    if not path.is_file():
        raise RuntimeError(f"Common event JSONL is missing: {path}")
    records: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise RuntimeError("Common event JSONL record is not an object")
            records.append(value)
    for record in records:
        if (
            record.get("connector") == "traefik"
            and record.get("transaction_id") == "traefik-forwardauth-block"
            and record.get("rule_id") == expected_rule_id
            and record.get("status") == "blocked"
            and record.get("http_status") == 403
        ):
            forbidden = {"request_body", "response_body", "body_payload", "body_snippet"}
            if forbidden.intersection(record):
                raise RuntimeError("Common event JSONL contains a forbidden body payload field")
            return record
    raise RuntimeError(
        f"Common event JSONL lacks the expected rule {expected_rule_id} blocked event"
    )


def verify_response_phase_events(path: Path) -> None:
    """Require P3 deny plus P4 Safe metadata without retaining body data."""

    if not path.is_file():
        raise RuntimeError(f"Common event JSONL is missing: {path}")
    records: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise RuntimeError("Common event JSONL record is not an object")
            records.append(value)
    forbidden = {"request_body", "response_body", "body_payload", "body_snippet"}
    p3 = [
        record for record in records
        if record.get("connector") == "traefik"
        and record.get("transaction_id") == "traefik-forwardauth-p3-block"
        and record.get("rule_id") == "1000003"
        and record.get("phase") == "response_headers"
        and record.get("status") == "blocked"
        and record.get("actual_action") == "deny"
        and record.get("response_committed") is False
    ]
    p4 = [
        record for record in records
        if record.get("connector") == "traefik"
        and record.get("transaction_id") == "traefik-forwardauth-p4-safe"
        and record.get("rule_id") == "1000004"
        and record.get("phase") == "response_body"
        and record.get("status") == "blocked"
        and record.get("actual_action") == "log_only"
        and record.get("response_committed") is True
    ]
    if not p3 or not p4:
        raise RuntimeError("Common event JSONL lacks P3 deny or P4 Safe evidence")
    if any(forbidden.intersection(record) for record in [*p3, *p4]):
        raise RuntimeError("Common event JSONL contains a forbidden body payload field")


MRC1_CONFIG_SPACE = " \t\r\v\f"
MRC1_CONFIG_AUTHORITY = frozenset({"phase4_mode", "rules_file", "event_path"})


def mrc1_config_fields(text: str) -> dict[str, str]:
    """Reject ambiguous spellings using the product parser's ASCII trim rules."""
    if "\0" in text:
        raise MissingDependency("MRC1 config contains a NUL byte")
    fields: dict[str, str] = {}
    for line in text.split("\n"):
        trimmed = line.strip(MRC1_CONFIG_SPACE)
        if not trimmed or trimmed.startswith("#"):
            continue
        key, separator, value = trimmed.partition("=")
        key, value = key.strip(MRC1_CONFIG_SPACE), value.strip(MRC1_CONFIG_SPACE)
        if not separator or not key or not value or key in fields:
            raise MissingDependency("MRC1 config contains a missing or duplicate assignment")
        if key in {"phase4_event_log", "rules_inline", "rules_remote_key", "rules_remote_url"}:
            raise MissingDependency("MRC1 config contains an alternate rules or event authority")
        if key in MRC1_CONFIG_AUTHORITY and line != f"{key}={value}":
            raise MissingDependency("MRC1 config authority fields require canonical whitespace")
        fields[key] = value
    return fields


def mrc1_bound_config(text: str, expected: dict[str, str]) -> dict[str, str]:
    fields = mrc1_config_fields(text)
    if any(fields.get(name) != value for name, value in expected.items()):
        raise MissingDependency("MRC1 config differs from selected mode, rules or event authority")
    return fields


def write_concrete_service_config(
    template: Path, config_dir: Path, rules_file: Path, event_path: Path
) -> Path:
    """Materialize the fixed service config below the validated runtime root."""

    text = template.read_text(encoding="utf-8")
    fields = mrc1_config_fields(text)
    if not fields.keys() >= MRC1_CONFIG_AUTHORITY:
        raise MissingDependency("MRC1 config template lacks explicit mode, rules or event authority")
    lines: list[str] = []
    for line in text.split("\n"):
        if line.startswith("rules_file="):
            line = f"rules_file={rules_file}"
        elif line.startswith("event_path="):
            line = f"event_path={event_path}"
        lines.append(line)
    concrete = "\n".join(lines).rstrip("\n") + "\n"
    mrc1_bound_config(concrete, {"rules_file": str(rules_file), "event_path": str(event_path),
                                "phase4_mode": fields["phase4_mode"]})
    return write_fixed_runtime_text(config_dir, SERVICE_CONFIG_FILE_NAME, concrete)


def validate_mrc1_dynamic_provenance(
    provenance_socket: Path | None, run_id: str | None,
    companion_socket: Path, selection_profile: str,
) -> bool:
    """Validate the trusted host selection before rendering its configuration."""
    if (provenance_socket is None) != (run_id is None):
        raise ValueError("MRC1 provenance socket and run ID must be set together")
    provenance = provenance_socket is not None
    if selection_profile not in MRC1_MODE_SELECTIONS.values():
        raise ValueError("MRC1 trusted selection profile is unknown")
    if provenance and (not isinstance(run_id, str) or
                       re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", run_id) is None):
        raise ValueError("MRC1 trusted run ID must be a bounded ASCII token")
    if provenance and (not provenance_socket.is_absolute() or
                       provenance_socket.parent != companion_socket.parent):
        raise ValueError("MRC1 provenance socket must be an absolute sibling")
    if provenance and any(ord(c) < 0x20 or ord(c) == 0x7f
                          for c in str(provenance_socket)):
        raise ValueError("MRC1 provenance socket path contains control characters")
    return provenance


def dynamic_config(upstream_port: int, auth_port: int, companion_socket: Path,
                   *, provenance_socket: Path | None = None,
                   run_id: str | None = None,
                   selection_profile: str = MRC1_PROVENANCE_SELECTION) -> str:
    """Use the supported outer/auth/inner chain only for a selected host run.

    The transport case identifies this multi-request H1 selection. Individual
    catalog cases remain bound by request/transaction IDs and client receipts.
    No HTTP header supplies run or transport-case provenance.
    """
    provenance = validate_mrc1_dynamic_provenance(
        provenance_socket, run_id, companion_socket, selection_profile)
    chain = ("      - modsecurity-response-observer\n"
             "      - modsecurity-forwardauth\n"
             "      - modsecurity-response-observer-confirm" if provenance else
             "      - modsecurity-forwardauth\n"
             "      - modsecurity-response-observer")
    reservation = (f"        - {TRUSTED_RESERVATION_HEADER}\n" if provenance else "")
    response_capacity = "        maxResponseBodySize: 32768\n" if provenance else ""
    outer = (f"          provenanceSocketPath: {json.dumps(str(provenance_socket))}\n"
             f"          runID: {json.dumps(run_id)}\n"
             f"          transportCaseID: {selection_profile}\n" if provenance else "")
    inner = ("    modsecurity-response-observer-confirm:\n"
             "      plugin:\n"
             "        modsecurityResponseObserver:\n"
             f"          socketPath: {json.dumps(str(companion_socket))}\n"
             "          timeoutMillis: 5000\n"
             "          confirmProvenance: true\n" if provenance else "")
    return f"""http:
  routers:
    smoke:
      entryPoints:
      - web
      rule: PathPrefix(`/`)
      middlewares:
{chain}
      service: upstream
  middlewares:
    modsecurity-forwardauth:
      forwardAuth:
        address: http://127.0.0.1:{auth_port}/authorize
        trustForwardHeader: false
        preserveRequestMethod: true
        # Keep the logical forwardAuth P2 contract explicit and bounded.
        forwardBody: true
        maxBodySize: 4096
{response_capacity}        authRequestHeaders:
        - X-Modsec-Smoke
        - X-Request-Id
        - Content-Type
        - Content-Length
{reservation}        authResponseHeaders:
        - X-Msconnector-Response-Handle
    modsecurity-response-observer:
      plugin:
        modsecurityResponseObserver:
          socketPath: {companion_socket}
          timeoutMillis: 5000
{outer}{inner}  services:
    upstream:
      loadBalancer:
        servers:
        - url: http://127.0.0.1:{upstream_port}
"""


def validate_forwardauth_p2_contract(dynamic_text: str) -> None:
    """Reject a forwardAuth host configuration that disables or loosens P2."""

    methods = re.findall(r"(?m)^\s{8}preserveRequestMethod:\s*(\S+)\s*$", dynamic_text)
    if methods != ["true"]:
        raise RuntimeError("forwardAuth requires preserveRequestMethod: true")
    forwarded = re.findall(r"(?m)^\s{8}trustForwardHeader:\s*(\S+)\s*$", dynamic_text)
    if forwarded != ["false"]:
        raise RuntimeError("forwardAuth requires trustForwardHeader: false")
    if "        forwardBody: true" not in dynamic_text:
        raise RuntimeError("forwardAuth P2 requires forwardBody: true")
    body_size = re.search(r"(?m)^\s{8}maxBodySize:\s*(\d+)\s*$", dynamic_text)
    if body_size is None:
        raise RuntimeError("forwardAuth P2 requires maxBodySize")
    if int(body_size.group(1)) != FORWARDAUTH_P2_BODY_LIMIT:
        raise RuntimeError("forwardAuth maxBodySize must equal 4096")


def http_status(url: str, headers: dict[str, str] | None = None) -> int:
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            response.read()
            return int(response.status)
    except urllib.error.HTTPError as exc:
        exc.read()
        return int(exc.code)


def wait_for_tcp(port: int, process: subprocess.Popen[bytes], label: str) -> None:
    deadline = time.monotonic() + 10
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
    raise RuntimeError(f"{label} did not listen on port {port}: {last_error}")


def wait_for_traefik(port: int, process: subprocess.Popen[bytes]) -> int:
    """Wait for transport/provider startup and return the canonical allow result.

    The smoke router intentionally covers ``/`` and its forwardAuth/response
    companion path.  A synthetic ``/ready`` request would therefore exercise
    the transaction contract and can fail for reasons unrelated to process
    startup. Reuse the first routed canonical allow response after the provider
    becomes available, so startup never adds a different HTTP/WAF input.
    """

    deadline = time.monotonic() + 12
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Traefik exited early with code {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError as exc:
            last_error = exc
        time.sleep(0.2)
    else:
        raise RuntimeError(f"Traefik did not become ready: {last_error}")

    # The entrypoint can accept TCP before the file provider has installed the
    # router.  A 404 means only that the provider is still loading; any other
    # HTTP status proves that the configured route is live.  Do not require a
    # 2xx status because this probe itself traverses forwardAuth and the
    # response companion.
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Traefik exited early with code {process.returncode}")
        try:
            status = http_status(f"http://127.0.0.1:{port}/allowed",
                                 {"X-Request-Id": "traefik-forwardauth-allow"})
            if status != 404:
                return status
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("Traefik file-provider route did not become available")


def wait_for_private_socket(path: Path, process: subprocess.Popen[bytes]) -> None:
    """Require the connector-created observer socket before response traffic."""

    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"forwardAuth service exited early with code {process.returncode}")
        try:
            socket_stat = path.lstat()
        except FileNotFoundError:
            time.sleep(0.1)
            continue
        if not stat.S_ISSOCK(socket_stat.st_mode):
            raise RuntimeError(f"companion path is not a Unix socket: {path}")
        if socket_stat.st_uid != os.geteuid() or stat.S_IMODE(socket_stat.st_mode) != 0o600:
            raise RuntimeError(f"companion socket ownership/mode is unsafe: {path}")
        return
    raise RuntimeError(f"response companion socket did not become ready: {path}")


def mrc1_provenance_socket(companion_socket: Path) -> Path:
    """Select a new sibling listener inside the service-owned 0700 directory."""
    parent = companion_socket.parent
    assert_no_symlink_components(parent)
    state = parent.lstat()
    if (not stat.S_ISDIR(state.st_mode) or stat.S_IMODE(state.st_mode) != 0o700 or
            (state.st_uid, state.st_gid) != (os.geteuid(), os.getegid())):
        raise MissingDependency("MRC1 provenance parent must be service-owned mode 0700")
    assert_path_ancestors_are_safe(parent, "MRC1 provenance socket")
    selected = parent / MRC1_PROVENANCE_SOCKET_NAME
    if len(os.fsencode(str(selected))) > 107:
        raise MissingDependency("MRC1 provenance socket path is too long")
    if selected.exists() or selected.is_symlink():
        raise MissingDependency("MRC1 provenance socket must not already exist")
    return selected


def mrc1_service_environment(companion_socket: Path,
                             provenance_socket: Path | None) -> dict[str, str]:
    """Keep inherited listener settings out of ordinary/default runs."""
    environment = os.environ.copy()
    environment["MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET"] = str(companion_socket)
    environment.pop("MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET", None)
    if provenance_socket is not None:
        environment["MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET"] = str(provenance_socket)
    return environment


def mrc1_provenance_socket_receipt(path: Path) -> dict:
    """Attest the actual MTP1 listener without opening a capability session."""
    assert_no_symlink_components(path.parent)
    assert_path_ancestors_are_safe(path.parent, "MRC1 provenance socket")
    parent = path.parent.lstat()
    state = path.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700 or
            (parent.st_uid, parent.st_gid) != (os.geteuid(), os.getegid()) or
            not stat.S_ISSOCK(state.st_mode) or stat.S_IMODE(state.st_mode) != 0o600 or
            (state.st_uid, state.st_gid) != (os.geteuid(), os.getegid())):
        raise RuntimeError("MRC1 provenance listener identity or mode is unsafe")
    return {"path": str(path), "mode": 0o600, "parent_mode": 0o700,
            "uid": state.st_uid, "gid": state.st_gid,
            "device": state.st_dev, "inode": state.st_ino,
            "parent_device": parent.st_dev, "parent_inode": parent.st_ino,
            "observed_by": "lstat", "connected": False}


def mrc1_socket_cleanup(companion_socket: Path, provenance_socket: Path | None) -> dict:
    """Retained listener entries, including dangling aliases, fail cleanup."""
    paths = {"socket": companion_socket}
    if provenance_socket is not None:
        paths["provenance_socket"] = provenance_socket
    return {name: not (path.exists() or path.is_symlink()) for name, path in paths.items()}


def stage_response_observer(source: Path, runtime_root: Path) -> None:
    """Stage the repository-owned local plugin below the private Traefik root."""

    if not source.is_dir() or source.is_symlink():
        raise MissingDependency(f"response observer source is missing or symlinked: {source}")
    for candidate in source.rglob("*"):
        if candidate.is_symlink():
            raise MissingDependency(f"response observer source contains a symlink: {candidate}")
    destination = runtime_root / "plugins-local" / "src" / OBSERVER_MODULE
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination, symlinks=False)
    os.chmod(runtime_root / "plugins-local", 0o700)
    os.chmod(runtime_root / "plugins-local" / "src", 0o700)
    for candidate in destination.rglob("*"):
        if candidate.is_dir():
            os.chmod(candidate, 0o700)
        else:
            os.chmod(candidate, 0o600)


def stop_process(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def parse_args() -> argparse.Namespace:
    repo_root = connector_root()
    build_root = Path(os.environ.get("BUILD_ROOT", ""))
    component_cache = Path(os.environ.get("CONNECTOR_COMPONENT_CACHE", ""))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--connector-binary",
        type=Path,
        default=Path(
            os.environ.get(
                "TRAEFIK_CONNECTOR_BIN",
                str(build_root / "traefik-connector/traefik-forwardauth"),
            )
        ),
    )
    parser.add_argument(
        "--traefik-binary",
        type=Path,
        default=Path(os.environ.get("TRAEFIK_BIN", str(component_cache / "traefik/bin/traefik"))),
    )
    parser.add_argument(
        "--config-template",
        type=Path,
        default=repo_root / "connectors/traefik/config/traefik-forwardauth.conf",
    )
    parser.add_argument(
        "--result-root",
        type=Path,
        default=Path(
            os.environ.get(
                "TRAEFIK_CONNECTOR_RESULT_ROOT",
                str(build_root / "traefik-connector/runtime-smoke"),
            )
        ),
    )
    parser.add_argument("--crs", action="store_true",
                        help="run pinned CRS H1 request controls without claiming full P4 coverage")
    parser.add_argument("--strict-admission", action="store_true",
                        help="attest MRC1 Strict config rejection without starting a host")
    return parser.parse_args()


def private_companion_directory(result_root: Path, repo_root: Path) -> Path:
    selected = os.environ.get("MSCONNECTOR_PRIVATE_SOCKET_ROOT", "")
    if not selected:
        directory = result_root / "mrc"
    else:
        directory = require_trusted_runtime_root(Path(selected), "private socket root", repo_root)
        if stat.S_IMODE(directory.stat().st_mode) != 0o700:
            raise MissingDependency("private socket root must have mode 0700")
    if len(os.fsencode(directory / "traefik-forwardauth-companion.sock")) >= 108:
        raise MissingDependency("private companion socket path is too long")
    return directory


def prepare_smoke_inputs(args: argparse.Namespace, repo_root: Path):
    consume_no_crs_selected_cases(repo_root)
    build_root, connector_binary, traefik_binary = resolve_runtime_paths(args, repo_root)
    result_root = require_private_result_root(args.result_root, build_root)
    expected_rule_id = os.environ.get("MSCONNECTOR_EXPECTED_RULE_ID", "1000001")
    response_phase_smoke_value = os.environ.get("MSCONNECTOR_RESPONSE_PHASE_SMOKE", "0")
    if response_phase_smoke_value not in {"0", "1"}:
        raise MissingDependency("MSCONNECTOR_RESPONSE_PHASE_SMOKE must be 0 or 1")
    response_phase_smoke = response_phase_smoke_value == "1"
    template = args.config_template.resolve()
    rules_file = Path(
        os.environ.get(
            "MSCONNECTOR_RULES_FILE",
            str(source_path("common/rules/modsecurity_targeted_smoke.conf", root=repo_root)),
        )
    ).resolve()
    if not template.is_file():
        raise MissingDependency(f"connector config template is missing: {template}")
    if not rules_file.is_file():
        raise MissingDependency(f"targeted smoke rule is missing: {rules_file}")
    return (build_root, connector_binary, traefik_binary, result_root,
            expected_rule_id, response_phase_smoke, template, rules_file)


def prepare_smoke_workspace(repo_root: Path, result_root: Path,
                            template: Path, rules_file: Path):

    if result_root.exists():
        shutil.rmtree(result_root)
    result_root.mkdir(parents=True, exist_ok=True)
    log_dir = result_root / "logs"
    config_dir = result_root / "config"
    companion_dir = private_companion_directory(result_root, repo_root)
    log_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)
    companion_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(result_root, 0o700)
    os.chmod(companion_dir, 0o700)
    companion_socket = companion_dir / "traefik-forwardauth-companion.sock"
    stage_response_observer(repo_root / "connectors/traefik/response_observer", result_root)
    observer_build = repo_root / "connectors/traefik/build/build-response-observer.sh"
    if not observer_build.is_file() or not os.access(observer_build, os.X_OK):
        raise MissingDependency(f"response observer build script is unavailable: {observer_build}")
    observer_check = subprocess.run(
        [str(observer_build), "build"], cwd=repo_root, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    (log_dir / "response-observer-build.log").write_text(observer_check.stdout, encoding="utf-8")
    if observer_check.returncode != 0:
        raise MissingDependency(f"response observer build failed with code {observer_check.returncode}")
    traefik_config = config_dir / "traefik-dynamic.yml"
    event_path = log_dir / EVENT_FILE_NAME
    service_config = write_concrete_service_config(template, config_dir, rules_file, event_path)
    return log_dir, config_dir, companion_socket, traefik_config, event_path, service_config


def traefik_command(
    binary: TrustedExecutable, port: int, config: Path, access_log: Path
) -> tuple[str, ...]:
    """Load only the staged observer, including its authenticated UDS imports."""
    return binary.arguments(
        f"--entryPoints.web.address=127.0.0.1:{port}",
        f"--experimental.localPlugins.modsecurityResponseObserver.moduleName={OBSERVER_MODULE}",
        "--experimental.localPlugins.modsecurityResponseObserver.settings.useUnsafe=true",
        "--experimental.abortOnPluginFailure=true",
        f"--providers.file.filename={config}",
        "--providers.file.watch=false",
        "--api=false",
        "--log.level=ERROR",
        "--global.sendAnonymousUsage=false",
        "--accesslog=true",
        f"--accesslog.filepath={access_log}",
    )


def run(args: argparse.Namespace) -> int:
    repo_root = connector_root()
    (build_root, connector_binary, traefik_binary, result_root,
     expected_rule_id, response_phase_smoke, template, rules_file) = prepare_smoke_inputs(
        args, repo_root
    )
    log_dir, config_dir, companion_socket, traefik_config, event_path, service_config = prepare_smoke_workspace(
        repo_root, result_root, template, rules_file
    )

    upstream_port = free_port()
    auth_port = free_port()
    traefik_port = free_port()
    dynamic_text = dynamic_config(upstream_port, auth_port, companion_socket)
    validate_forwardauth_p2_contract(dynamic_text)
    traefik_config.write_text(dynamic_text, encoding="utf-8")

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", upstream_port), UpstreamHandler)
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()
    service_process: subprocess.Popen[bytes] | None = None
    traefik_process: subprocess.Popen[bytes] | None = None
    allowed_status: int | None = None
    blocked_status: int | None = None
    p3_status: int | None = None
    p4_status: int | None = None
    blocked_event: dict[str, object] | None = None

    service_stdout_path = log_dir / "service.stdout.log"
    service_stderr_path = log_dir / "service.stderr.log"
    traefik_stdout_path = log_dir / "traefik.stdout.log"
    traefik_stderr_path = log_dir / "traefik.stderr.log"
    traefik_access_path = log_dir / "traefik-access.log"
    try:
        check = subprocess.run(
            connector_binary.arguments("--check-config", "--config", str(service_config)),
            cwd=repo_root,
            check=False,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        (log_dir / "config-check.stdout.log").write_text(check.stdout, encoding="utf-8")
        (log_dir / "config-check.stderr.log").write_text(check.stderr, encoding="utf-8")
        if check.returncode != 0:
            raise RuntimeError(f"connector config check failed with code {check.returncode}")

        with service_stdout_path.open("wb") as service_stdout, service_stderr_path.open("wb") as service_stderr:
            service_process = subprocess.Popen(
                connector_binary.arguments(
                    "--serve",
                    "--config",
                    str(service_config),
                    "--listen",
                    f"127.0.0.1:{auth_port}",
                ),
                cwd=repo_root,
                shell=False,
                env={
                    **os.environ,
                    "MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET": str(companion_socket),
                },
                stdout=service_stdout,
                stderr=service_stderr,
            )
            wait_for_tcp(auth_port, service_process, "Traefik forwardAuth service")

            command = traefik_command(
                traefik_binary, traefik_port, traefik_config, traefik_access_path
            )
            (config_dir / "traefik-command.txt").write_text(" ".join(command) + "\n", encoding="utf-8")
            with traefik_stdout_path.open("wb") as traefik_stdout, traefik_stderr_path.open("wb") as traefik_stderr:
                traefik_process = subprocess.Popen(
                    command,
                    cwd=result_root,
                    shell=False,
                    stdout=traefik_stdout,
                    stderr=traefik_stderr,
                )
                allowed_status = wait_for_traefik(traefik_port, traefik_process)
                wait_for_private_socket(companion_socket, service_process)
                blocked_status = http_status(
                    f"http://127.0.0.1:{traefik_port}/blocked",
                    {
                        "X-Modsec-Smoke": "block",
                        "X-Request-Id": "traefik-forwardauth-block",
                    },
                )
                if response_phase_smoke:
                    p3_status = http_status(
                        f"http://127.0.0.1:{traefik_port}/phase3-block",
                        {"X-Request-Id": "traefik-forwardauth-p3-block"},
                    )
                    p4_status = http_status(
                        f"http://127.0.0.1:{traefik_port}/phase4-marker",
                        {"X-Request-Id": "traefik-forwardauth-p4-safe"},
                    )

        if allowed_status != 200 or blocked_status != 403:
            raise RuntimeError(
                f"unexpected Traefik statuses: allowed={allowed_status}, blocked={blocked_status}"
            )
        if response_phase_smoke and (p3_status != 403 or p4_status != 200):
            raise RuntimeError(
                f"unexpected Traefik response-phase statuses: P3={p3_status}, P4 Safe={p4_status}"
            )
        if service_process.poll() is not None:
            raise RuntimeError(f"forwardAuth service exited with code {service_process.returncode}")
        if traefik_process.poll() is not None:
            raise RuntimeError(f"Traefik exited with code {traefik_process.returncode}")
        blocked_event = verify_block_event(event_path, expected_rule_id)
        if response_phase_smoke:
            verify_response_phase_events(event_path)

        result_path = write_runtime_result(
            result_root,
            {
                "allowed_request_status": allowed_status,
                "blocked_request_status": blocked_status,
                "common_runtime_path_verified": True,
                "connector": "traefik",
                "connector_binary": str(connector_binary.path),
                "crs_complete": False,
                "event_path": str(event_path),
                "companion_socket": str(companion_socket),
                "full_matrix_ready": False,
                "integration_mode": "forwardAuth",
                "intervention_status": 403,
                "modsecurity_rule_file": str(rules_file),
                "modsecurity_rule_id": str(blocked_event["rule_id"]),
                "modsecurity_rule_loaded": True,
                "production_ready": False,
                "request_body_verified": False,
                "response_body_verified": response_phase_smoke,
                "response_processing_supported": response_phase_smoke,
                "response_phase_smoke": response_phase_smoke,
                "p3_response_status": p3_status,
                "p4_safe_response_status": p4_status,
                "runtime_verified": True,
                "status": "PASS",
                "traefik_binary": str(traefik_binary.path),
            },
        )
        print(f"PASS: Traefik forwardAuth runtime smoke (200/403), result={result_path}")
        return 0
    except Exception as exc:
        result_path = write_runtime_result(
            result_root,
            {
                "allowed_request_status": allowed_status,
                "blocked_request_status": blocked_status,
                "common_runtime_path_verified": False,
                "connector": "traefik",
                "error": str(exc),
                "event_path": str(event_path),
                "companion_socket": str(companion_socket),
                "integration_mode": "forwardAuth",
                "request_body_verified": False,
                "response_body_verified": False,
                "response_processing_supported": False,
                "response_phase_smoke": response_phase_smoke,
                "p3_response_status": p3_status,
                "p4_safe_response_status": p4_status,
                "runtime_verified": False,
                "status": "FAIL",
            },
        )
        print(f"FAIL: Traefik forwardAuth runtime smoke: {exc}", file=sys.stderr)
        return 1
    finally:
        stop_process(traefik_process)
        stop_process(service_process)
        upstream.shutdown()
        upstream.server_close()



def diagnostic_mode() -> str | None:
    mode = os.environ.get("TRAEFIK_MRC1_PHASE4_MODE")
    if mode is not None and mode not in {"off", "safe"}:
        raise MissingDependency("MRC1 diagnostic supports off/safe; Strict requires admission rejection")
    return mode


def diagnostic_upstream(state: dict, reached: threading.Event, release: threading.Event):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            # Keep synthetic request IDs and payloads out of server access logs.
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            identity = self.headers.get("X-Request-Id", "")
            state[identity] = {"request_bytes": len(body), "request_sha256": hashlib.sha256(body).hexdigest()}
            prefix = b"mrc1-first-prefix\n" * 512
            if self.path == "/p4-deny":
                tail = b"no-crs-response-body-marker\n"
            elif self.path == "/p4-allow":
                tail = b"no-crs-phase4-exec-sentinel\n"
            else:
                tail = b"mrc1-clean-tail\n"
            response = prefix + tail
            state[identity].update(response_bytes=len(response), response_sha256=hashlib.sha256(response).hexdigest())
            self.send_response(200)
            self.send_header("Content-Type", PLAIN_TEXT_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(response)))
            if self.path == "/p3-deny":
                self.send_header("X-Modsec-Upstream", "block")
            self.end_headers()
            if self.path.startswith("/p4-"):
                state[identity].update(barrier_reached=True, eos_released=False, response_finished=False,
                                       first_chunk_size=len(prefix))
                reached.set()
                self.wfile.write(response[:len(prefix)])
                self.wfile.flush()
                if not release.wait(8):
                    return
                state[identity]["eos_released"] = True
                self.wfile.write(response[len(prefix):])
            else:
                self.wfile.write(response)
            state[identity]["response_finished"] = True
    return Handler


def diagnostic_audit_match(path: Path, identity: str, rule: str) -> None:
    if not any(f'[id "{rule}"]' in line and f'[unique_id "{identity}"]' in line
               for line in path.read_text().splitlines()):
        raise RuntimeError("missing transaction-bound native rule match")


def read_mrc1_live_events(path: Path, *, final: bool = False) -> list[dict]:
    """Tolerate a pending live record; require complete JSONL after writers stop."""
    content = path.read_text()
    lines = content.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        if final:
            raise ValueError("unterminated final MRC1 event record")
        lines.pop()
    return [json.loads(line) for line in lines if line.strip()]


def wait_for_mrc1_allow_completion(events: Path | None, identity: str, run_id: str | None) -> list[dict]:
    if events is None:
        return []
    from modsecurity_test_framework.traefik_sentinel_proof import contradicts_allow, verify_native_completion
    row = {"run_id": run_id, "transaction_id": identity, "integration_mode": "forwardAuth"}
    deadline = time.monotonic() + 3
    while True:
        records = read_mrc1_live_events(events)
        own = [event for event in records if event.get("transaction_id") == identity]
        if any(contradicts_allow(event) for event in own):
            raise ValueError("MRC1 allow lifecycle contains a technical or disruptive outcome")
        try:
            verify_native_completion(row, records)
            return records
        except ValueError:
            if any(event.get("event") == "transaction_cleanup" for event in own) or time.monotonic() >= deadline:
                raise
            time.sleep(.02)


def wait_for_diagnostic_route(host_port: int, events: Path | None = None, run_id: str | None = None) -> None:
    """Poll the file-provider route with distinct bounded requests."""
    for attempt in range(100):
        connection = http.client.HTTPConnection("127.0.0.1", host_port, timeout=3)
        try:
            connection.request("POST", "/ready", body=b"ready", headers={
                "Content-Type": PLAIN_TEXT_CONTENT_TYPE, "X-Request-Id": f"ready-{attempt}"})
            response = connection.getresponse()
            status = response.status
            response.read()
            if status == 200:
                wait_for_mrc1_allow_completion(events, f"ready-{attempt}", run_id)
        finally:
            connection.close()
        if status == 200:
            return
        time.sleep(.1)
    raise RuntimeError("MRC1 plugin route did not become ready")


def diagnostic_cases():
    return (("p1-allow", DIAGNOSTIC_CLEAN_PATH, b"clean", {}, 200),
            ("p1-deny", DIAGNOSTIC_CLEAN_PATH, b"clean", {"X-Modsec-Smoke": "block"}, 403),
            ("p2-allow", DIAGNOSTIC_CLEAN_PATH, b"clean-request", {}, 200),
            ("p2-deny", DIAGNOSTIC_CLEAN_PATH, b"no-crs-request-body-marker", {}, 403),
            ("p3-allow", DIAGNOSTIC_CLEAN_PATH, b"clean", {}, 200),
            ("p3-deny", "/p3-deny", b"clean", {}, 403),
            ("p4-deny", "/p4-deny", b"clean", {}, 200),
            ("p4-allow", "/p4-allow", b"clean", {}, 200))


def capture_mrc1_barrier(first, identity, release, upstream_state, run_id):
    """Snapshot only the matching controlled upstream before releasing its EOS."""
    snapshot = upstream_state.get(identity, {}).copy()
    if (snapshot.get("barrier_reached") is not True or release.is_set()
            or snapshot.get("eos_released") is not False
            or snapshot.get("response_finished") is not False
            or type(snapshot.get("first_chunk_size")) is not int or snapshot["first_chunk_size"] < 1):
        raise RuntimeError("first-byte upstream identity or pause is missing")
    return {
        "run_id": run_id, "transaction_id": identity,
        "client_first_byte_received": bool(first), "first_chunk_size": snapshot["first_chunk_size"],
        "upstream_paused": not release.is_set(),
        "upstream_eos_sent_at_first_byte": snapshot["eos_released"],
        "upstream_response_finished_at_first_byte": snapshot["response_finished"],
    }


def read_diagnostic_response(response, path, identity, reached, release, upstream_state,
                             barriers=None, run_id=None):
    first = response.read(1)
    if path.startswith("/p4-"):
        if not reached.wait(3) or upstream_state.get(identity, {}).get("eos_released") or not first:
            raise RuntimeError("client prefix did not precede upstream EOS")
        if barriers is not None:
            barriers[identity] = capture_mrc1_barrier(first, identity, release, upstream_state, run_id)
        release.set()
    return first + response.read()


def verify_diagnostic_response(name, identity, response, data, expected, upstream_state):
    if response.status != expected:
        raise RuntimeError(f"{name}: expected {expected}, observed {response.status}")
    if name in {"p1-deny", "p2-deny"} and identity in upstream_state:
        raise RuntimeError("denied request reached protected upstream")
    if name == "p3-deny" and b"mrc1-first-prefix" in data:
        raise RuntimeError("P3 denial exposed original entity")


def diagnostic_followup(connection, identity, events=None, run_id=None):
    original_socket = connection.sock
    followup = identity + "-followup"
    connection.request("POST", DIAGNOSTIC_CLEAN_PATH, body=b"control", headers={
        "Content-Type": PLAIN_TEXT_CONTENT_TYPE, "X-Request-Id": followup})
    control = connection.getresponse()
    control_body = control.read()
    if control.status != 200 or not control_body:
        raise RuntimeError("follow-up failed")
    wait_for_mrc1_allow_completion(events, followup, run_id)
    return {"followup_status": control.status, "followup_transaction_id": followup,
            "followup_same_connection": original_socket is not None and connection.sock is original_socket,
            "followup_body_bytes": len(control_body)}


def probe_diagnostic_case(host_port, mode, case, reached, release, upstream_state, results=None, events=None, run_id=None, barriers=None):
    name, path, body, extra, expected = case
    identity = f"mrc1-{mode}-{name}"
    reached.clear()
    release.clear()
    connection = http.client.HTTPConnection("127.0.0.1", host_port, timeout=5)
    try:
        connection.request("POST", path, body=body, headers={
            "Content-Type": PLAIN_TEXT_CONTENT_TYPE, "X-Request-Id": identity, **extra})
        response = connection.getresponse()
        data = read_diagnostic_response(
            response, path, identity, reached, release, upstream_state, barriers, run_id)
        verify_diagnostic_response(name, identity, response, data, expected, upstream_state)
        result = {"transaction_id": identity, "http_status": response.status,
                  "body_bytes": len(data), "body_sha256": hashlib.sha256(data).hexdigest(),
                  "terminal": "complete_http_entity", "upstream_request": identity in upstream_state,
                  "first_byte_before_upstream_eos": path.startswith("/p4-"),
                  "upstream_body_bytes": upstream_state.get(identity, {}).get("response_bytes"),
                  "upstream_body_sha256": upstream_state.get(identity, {}).get("response_sha256"),
                  "phase4_mode": mode, "sentinel": name == "p4-allow"}
        result.update(diagnostic_followup(connection, identity, events, run_id))
        result["followup_connection_reused"] = result["followup_same_connection"]
        if name == "p4-allow" and (len(data) != upstream_state.get(identity, {}).get("response_bytes")
                or hashlib.sha256(data).hexdigest() != upstream_state[identity].get("response_sha256")):
            raise RuntimeError("MRC1 sentinel entity differs from controlled upstream")
        if results is not None:
            results[name] = result
        if path.startswith("/p4-") and not result["followup_same_connection"]:
            raise RuntimeError("P4 follow-up lost keepalive")
        return result
    finally:
        release.set()
        connection.close()


def verify_diagnostic_outcome(records, identity, rule, action, committed, mode=None):
    correlated = [record for record in records if record.get("transaction_id") == identity
                  and record.get("rule_id") == rule]
    selected = [record for record in correlated if record.get("actual_action") not in (None, "")]
    if (not selected or any(record.get("actual_action") != action
                            or record.get("response_committed") is not committed for record in selected)):
        raise RuntimeError("missing or contradictory correlated host outcome")
    if mode is not None:
        if any(record.get("late_intervention_mode") != mode for record in selected):
            raise RuntimeError("correlated P4 host outcome differs from selected late mode")
        flags = ("connection_aborted", "stream_reset", "cancelled", "client_disconnected", "upstream_disconnected")
        if len(selected) != 1 or any(record.get(flag) is True for record in correlated for flag in flags):
            raise RuntimeError("P4 requires one non-disruptive terminal host outcome")


def verify_diagnostic_evidence(audit: Path, events: Path, mode: str) -> None:
    for name, rule in (("p1-deny", "1100001"), ("p2-deny", "1100101"),
                       ("p3-deny", "1100201"), ("p4-deny", "1100301"), ("p4-allow", "1100399")):
        diagnostic_audit_match(audit, f"mrc1-{mode}-{name}", rule)
    records = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
    for name, rule, action in (("p3-deny", "1100201", "deny"), ("p4-deny", "1100301", "log_only")):
        verify_diagnostic_outcome(records, f"mrc1-{mode}-{name}", rule, action,
                                  name == "p4-deny", mode if name == "p4-deny" else None)


MRC1_CANONICAL_CASES = {
    "p1-allow": "allow_without_marker",
    "p1-deny": "deny_header_marker_403",
    "p2-deny": "deny_request_body_marker_403",
    "p3-deny": "deny_response_header_marker_403",
    "p4-deny": "phase4_deny_after_commit_log_only_safe",
    "p4-allow": "traefik_phase4_allow_sentinel",
}


def canonical_mrc1_context(result_root: Path, events: Path) -> dict:
    """Require explicit provenance before the selected host sends any traffic."""
    if os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") != "1":
        return {}
    mode = diagnostic_mode()
    if mode not in MRC1_MODE_SELECTIONS:
        raise ValueError("canonical MRC1 H1 selection requires explicit off or safe mode")
    selection = MRC1_MODE_SELECTIONS[mode]
    selected = os.environ.get("NO_CRS_SELECTION_PROFILE", selection if mode == "safe" else "")
    if selected != selection:
        raise ValueError("canonical MRC1 mode and selection profile differ")
    if os.environ.get("FULL_LIFECYCLE_HOST_PROFILE") != MRC1_HOST_PROFILE:
        raise ValueError("canonical MRC1 requires the explicit classic host profile")
    from modsecurity_test_framework.result_identity import validate_result_context
    context = validate_result_context({
        "run_id": os.environ.get("NO_CRS_RUN_ID"),
        "source_revision": os.environ.get("CONNECTOR_REVISION"),
        "case_id": "allow_without_marker",
    })
    path = result_root / "probe-observations.jsonl"
    # Refuse reuse, including dangling symlinks, rather than inheriting rows.
    path.open("x", encoding="utf-8").close()
    return {"run_id": context["run_id"], "source_revision": context["source_revision"],
            "probe_observations_path": str(path), "integration_mode": "forwardAuth",
            "decision_log_path": str(events),
            "framework_revision": os.environ.get("FRAMEWORK_REVISION"),
            "host_profile": os.environ["FULL_LIFECYCLE_HOST_PROFILE"],
            "selection_profile": selection, "phase4_mode": mode}


def mrc1_canonical_cases(mode: str = "safe") -> dict[str, str]:
    if mode not in MRC1_MODE_SELECTIONS:
        raise ValueError("MRC1 canonical cases require off or safe mode")
    cases = dict(MRC1_CANONICAL_CASES)
    if mode == "off":
        cases["p4-deny"] = "traefik_phase4_off_log_only"
    return cases


def append_mrc1_observation(context: dict, name: str, result: dict, expected: int) -> None:
    if not context:
        return
    mode = context.get("phase4_mode", "safe")
    cases = mrc1_canonical_cases(mode)
    if name not in cases:
        return
    if (result.get("transaction_id") != f"mrc1-{mode}-{name}"
            or result.get("phase4_mode", "safe") != mode
            or context.get("selection_profile", MRC1_PROVENANCE_SELECTION) != MRC1_MODE_SELECTIONS[mode]):
        raise ValueError("MRC1 observation transaction, result or selector differs from selected mode")
    from modsecurity_test_framework.result_identity import validate_result_binding
    identity = validate_result_binding({
        "run_id": context["run_id"], "source_revision": context["source_revision"],
        "case_id": cases[name],
        "request_id": result["transaction_id"], "transaction_id": result["transaction_id"],
    })
    row = {**identity, "evidence_type": "traefik_http_client_probe",
           "integration_mode": "forwardAuth", "phase4_mode": mode, "actual_status": result["http_status"],
           "status": "PASS" if result["http_status"] == expected else "FAIL",
           "live_executed": True, "decision_log_path": context["decision_log_path"],
           "body_bytes": result["body_bytes"], "body_sha256": result["body_sha256"],
           "response_complete": result.get("terminal") == "complete_http_entity",
           "followup_status": result.get("followup_status"),
           "followup_transaction_id": result.get("followup_transaction_id"),
           "followup_same_connection": result.get("followup_same_connection") is True,
           "first_byte_before_response_end": result.get("first_byte_before_upstream_eos") is True}
    if name == "p4-allow":
        from modsecurity_test_framework.traefik_sentinel_proof import FILES, digest, verify
        row["promotion_allowed"] = False
        row["diagnostic_wire_observation"] = result
        logs = Path(context["decision_log_path"]).parent
        wait_for_mrc1_allow_completion(
            Path(context["decision_log_path"]), row["transaction_id"], row["run_id"])
        events = wait_for_mrc1_allow_completion(
            Path(context["decision_log_path"]), result["followup_transaction_id"], row["run_id"])
        row["native_sentinel_proof"] = {
            "version": 1, **{key: row[key] for key in ("run_id", "source_revision", "request_id", "transaction_id")},
            "loaded_base_rules": context["loaded_base_rules"],
            "loaded_audit_path": str(logs / FILES["audit"]),
            "files": {key: str(logs / leaf) for key, leaf in FILES.items()},
            "hashes": {key: digest((logs / leaf).read_bytes()) for key, leaf in FILES.items()}}
        verify(row, logs.parent, events)
        row["promotion_allowed"] = True
    with Path(context["probe_observations_path"]).open("a", encoding="utf-8") as output:
        output.write(json.dumps(row, sort_keys=True) + "\n")
        output.flush()
        os.fsync(output.fileno())


def finalize_mrc1_sentinel_observation(context: dict, payload: dict, results: dict) -> bool:
    """Called after the host and audit writers stop, so the digest stays final."""
    if not context or payload["status"] != "PASS" or "p4-allow" not in results:
        return False
    try:
        read_mrc1_live_events(Path(context["decision_log_path"]), final=True)
        append_mrc1_observation(context, "p4-allow", results["p4-allow"], 200)
        return True
    except Exception as exc:
        payload.update(status="FAIL", error=str(exc))
        return False


def mark_mrc1_canonical_observation_state(payload: dict, selected: bool) -> None:
    """Record producer completion without claiming final canonical acceptance."""
    payload["canonical_observations_produced"] = selected and payload["status"] == "PASS"
    payload["canonical_evidence"] = False
    if selected:
        payload["canonical_evidence_reason"] = "collector_acceptance_pending"


def resolve_mrc1_first_byte_output(context: dict) -> Path | None:
    """Accept only the fixed fresh artifact in the canonical private run root."""
    if not context:
        return None
    text = os.environ.get("FULL_LIFECYCLE_EVIDENCE_OUTPUT", "")
    root_text = os.environ.get("TRAEFIK_FIRST_BYTE_EVIDENCE_ROOT", "")
    if not text or not root_text:
        raise MissingDependency("canonical MRC1 requires explicit first-byte output and root")
    root = require_trusted_runtime_root(Path(root_text), "MRC1 first-byte root", connector_root())
    if stat.S_IMODE(root.lstat().st_mode) != 0o700:
        raise MissingDependency("MRC1 first-byte root must be private mode0700")
    output = Path(text)
    if output != root / "first-byte-evidence.json":
        raise MissingDependency("MRC1 first-byte output must be the fixed canonical artifact")
    if output.exists() or output.is_symlink():
        raise MissingDependency("MRC1 first-byte output must not already exist")
    return output


def verified_mrc1_barrier(context: dict, barriers: dict) -> dict:
    """Require the actual pre-release snapshot for this run and sentinel."""
    identity = f"mrc1-{context.get('phase4_mode', 'safe')}-p4-allow"
    barrier = barriers.get(identity, {})
    if (barrier.get("transaction_id") != identity or barrier.get("run_id") != context["run_id"]
            or barrier.get("client_first_byte_received") is not True
            or type(barrier.get("first_chunk_size")) is not int or barrier["first_chunk_size"] < 1
            or barrier.get("upstream_paused") is not True
            or barrier.get("upstream_eos_sent_at_first_byte") is not False
            or barrier.get("upstream_response_finished_at_first_byte") is not False):
        raise ValueError("missing or inconsistent MRC1 real-host first-byte barrier")
    return barrier


def mrc1_first_byte_host_proof(context: dict, barriers: dict) -> tuple[dict, dict]:
    """Join the in-memory pre-EOS snapshot to a completed native sentinel."""
    from modsecurity_test_framework.traefik_sentinel_proof import verify
    identity = f"mrc1-{context.get('phase4_mode', 'safe')}-p4-allow"
    barrier = verified_mrc1_barrier(context, barriers)
    rows = [json.loads(line) for line in Path(context["probe_observations_path"]).read_text().splitlines()]
    selected = [row for row in rows if row.get("case_id") == "traefik_phase4_allow_sentinel"]
    if len(selected) != 1:
        raise ValueError("MRC1 first-byte proof requires one native sentinel observation")
    row = selected[0]
    if any(row.get(name) != expected for name, expected in (
            ("run_id", context["run_id"]), ("source_revision", context["source_revision"]),
            ("transaction_id", identity), ("integration_mode", "forwardAuth"))):
        raise ValueError("MRC1 first-byte sentinel identity mismatch")
    events = read_mrc1_live_events(Path(context["decision_log_path"]), final=True)
    verify(row, Path(context["decision_log_path"]).parent.parent, events)
    phase4 = next(event for event in events if event.get("transaction_id") == identity
                  and event.get("event") == "phase_complete" and event.get("phase") in {4, "response_body"})
    total = row["diagnostic_wire_observation"]["body_bytes"]
    if (phase4.get("response_committed") is not True or phase4.get("headers_sent") is not True
            or any(type(phase4.get(name)) is not int or phase4[name] != total
                   for name in ("body_bytes_seen", "body_bytes_inspected"))
            or total <= barrier["first_chunk_size"]):
        raise ValueError("MRC1 first-byte native response counters or commit mismatch")
    return barrier, phase4


def write_mrc1_first_byte_evidence(context: dict, payload: dict, barriers: dict,
                                  output: Path | None) -> None:
    """Publish after writers stop; counters describe final native P4 totals."""
    if not context or payload["status"] != "PASS":
        return
    try:
        if output is None:
            raise ValueError("canonical MRC1 first-byte output is missing")
        if any(payload.get("cleanup", {}).get(name) is not True
               for name in ("processes", "upstream", "socket", "provenance_socket")):
            raise ValueError("MRC1 first-byte proof requires completed host cleanup")
        barrier, phase4 = mrc1_first_byte_host_proof(context, barriers)
        evidence = {
            "schema_version": 1, "evidence_type": "synchronized_first_byte",
            "evidence_origin": "real_host", "promotion_eligible": True,
            "client_first_byte_received": barrier["client_first_byte_received"],
            "first_byte_before_response_end": barrier["upstream_paused"],
            "first_chunk_size": barrier["first_chunk_size"],
            "upstream_paused": barrier["upstream_paused"],
            "upstream_eos_sent_at_first_byte": barrier["upstream_eos_sent_at_first_byte"],
            "upstream_response_finished_at_first_byte": barrier["upstream_response_finished_at_first_byte"],
            "response_committed": phase4["response_committed"],
            "body_bytes_seen": phase4["body_bytes_seen"],
            "body_bytes_inspected": phase4["body_bytes_inspected"],
            # A client body byte while this response's upstream is paused
            # before EOS excludes full-entity holdback on the observed path.
            "no_full_response_buffering": True, "connector_owned_full_response_buffer": False,
            "transport_protocol": "http1", "body_payload_persisted": False, "outcome": "PASS",
        }
        if resolve_mrc1_first_byte_output(context) != output:
            raise ValueError("MRC1 first-byte output changed during host execution")
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            descriptor = os.open(output.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=directory)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(evidence, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(directory)
    except Exception as exc:
        payload.update(status="FAIL", error=str(exc))


def initialize_mrc1_hostruntime_observations(context: dict, mode: str) -> dict:
    """Keep the explicit canonical identity beside actual lifecycle observations."""
    if not context:
        return {}
    fields = ("run_id", "source_revision", "framework_revision", "integration_mode",
              "host_profile", "selection_profile")
    return {"schema_version": 1, **{name: context.get(name) for name in fields},
            "artifact_profile": "full_lifecycle", "phase4_mode": mode,
            "transport_protocol": "http1", "process": {},
            "config": {}, "readiness": {}, "interaction": {}, "result": {}}


def finalize_mrc1_hostruntime_evidence(payload: dict, observations: dict,
                                      results: dict, sentinel_verified: bool,
                                      first_byte_output: Path | None) -> None:
    """Publish lifecycle flags only after all host writers and resources stop."""
    if not observations:
        return
    process = observations["process"]
    process_verified = (all(process.get(name, {}).get("observed_alive") is True
                            for name in ("service", "host"))
                        and process.get("upstream_thread_alive") is True)
    readiness = observations["readiness"]
    readiness_verified = all(readiness.get(name) is True for name in
                             ("route_verified", "companion_socket_verified", "provenance_socket_verified"))
    cases = mrc1_canonical_cases(observations["phase4_mode"])
    expected = {case[0]: case[4] for case in diagnostic_cases() if case[0] in cases}
    selected = {name: results[name] for name in cases if name in results}
    interaction_verified = set(selected) == set(expected) and all(
        row.get("http_status") == expected[name]
        and row.get("terminal") == "complete_http_entity"
        and row.get("transaction_id") == f"mrc1-{observations['phase4_mode']}-{name}"
        for name, row in selected.items())
    observations["interaction"] = {
        "case_ids": [cases[name] for name in selected],
        "transaction_ids": [row.get("transaction_id") for row in selected.values()],
        "completed_case_count": len(selected), "expected_case_count": len(expected)}
    cleanup = payload.get("cleanup", {})
    cleanup_verified = bool(cleanup) and all(value is True for value in cleanup.values())
    observations["cleanup"] = {**cleanup, "verified": cleanup_verified}
    first_byte_verified = (first_byte_output is not None and first_byte_output.is_file()
                           and not first_byte_output.is_symlink() and payload["status"] == "PASS")
    identity_verified = (all(isinstance(observations.get(field), str) and observations[field]
                             for field in ("run_id", "source_revision", "framework_revision"))
                         and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?",
                                          observations.get("framework_revision") or "") is not None
                         and observations.get("host_profile") == MRC1_HOST_PROFILE
                         and observations.get("selection_profile") == MRC1_MODE_SELECTIONS.get(observations["phase4_mode"]))
    config_loaded = observations["config"].get("check_exit_code") == 0 and readiness_verified
    evidence = {"host_process_verified": process_verified, "config_loaded": config_loaded,
                "readiness_verified": readiness_verified, "interaction_verified": interaction_verified,
                "cleanup_verified": cleanup_verified}
    result_verified = (payload["status"] == "PASS" and payload.get("native_rule_match_verified") is True
                       and sentinel_verified is True and first_byte_verified and identity_verified
                       and all(evidence.values()))
    evidence["result_verified"] = result_verified
    observations["result"] = {"native_rule_match_verified": payload.get("native_rule_match_verified") is True,
                              "sentinel_observation_verified": sentinel_verified is True,
                              "first_byte_verified": first_byte_verified,
                              "identity_verified": identity_verified, "status": "PASS" if result_verified else "FAIL"}
    payload["hostruntime_observations"] = observations
    payload["hostruntime_evidence"] = evidence


def start_mrc1_diagnostic_processes(launches, logs, processes, handles, payload,
                                    provenance_socket):
    """Start the authorization service and host while preserving eager provenance."""
    for label, command, cwd, env, port in launches:
        handle = (logs / (label + ".log")).open("wb")
        handles.append(handle)
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=handle, stderr=subprocess.STDOUT)
        processes.append(process)
        wait_for_tcp(port, process, label)
        observations = payload.get("hostruntime_observations")
        if observations is not None:
            observations["process"][label] = {"pid": process.pid, "observed_alive": process.poll() is None}
        if label == "service" and provenance_socket is not None:
            # Provenance starts eagerly; the companion starts on the first
            # allowed authorization and is checked after route readiness.
            wait_for_private_socket(provenance_socket, process)
            payload["provenance_socket_before"] = mrc1_provenance_socket_receipt(provenance_socket)
            if observations is not None:
                observations["readiness"]["provenance_socket_verified"] = True



def cleanup_mrc1_diagnostic_sockets(sock, provenance_socket) -> dict:
    try:
        return mrc1_socket_cleanup(sock, provenance_socket)
    except Exception:
        sockets = {"socket": False}
        if provenance_socket is not None:
            sockets["provenance_socket"] = False
        return sockets


def cleanup_mrc1_diagnostic(release, processes, upstream, thread, handles,
                            sock, provenance_socket, upstream_started: bool) -> dict:
    """Retain failed dimensions while attempting all independent teardown steps."""
    process_ok = True
    upstream_ok = True
    try:
        release.set()
    except Exception:
        upstream_ok = False
    for process in reversed(processes):
        try:
            stop_process(process)
            process_ok = process.poll() is not None and process_ok
        except Exception:
            process_ok = False
    actions = ([upstream.shutdown] if upstream_started else []) + [upstream.server_close]
    if upstream_started:
        actions.append(lambda: thread.join(timeout=3))
    for action in actions:
        try:
            action()
        except Exception:
            upstream_ok = False
    try:
        upstream_ok = not thread.is_alive() and upstream_ok
    except Exception:
        upstream_ok = False
    for handle in handles:
        try:
            handle.close()
        except Exception:
            process_ok = False
    sockets = cleanup_mrc1_diagnostic_sockets(sock, provenance_socket)
    return {"processes": process_ok, "upstream": upstream_ok, **sockets}



def write_mrc1_final_result(result_root, canonical, payload, observations, results,
                            barriers, first_byte_output) -> None:
    """Persist a failed receipt if supplementary post-cleanup proof work fails."""
    try:
        sentinel_verified = finalize_mrc1_sentinel_observation(canonical, payload, results)
        write_mrc1_first_byte_evidence(canonical, payload, barriers, first_byte_output)
        finalize_mrc1_hostruntime_evidence(
            payload, observations, results, sentinel_verified, first_byte_output)
        # The collector owns canonical acceptance after all supplementary checks.
        mark_mrc1_canonical_observation_state(payload, bool(canonical))
    except Exception as exc:
        payload.update(status="FAIL", error=f"MRC1 finalization failed: {type(exc).__name__}",
                       canonical_observations_produced=False, canonical_evidence=False,
                       canonical_evidence_reason="post_cleanup_finalization_failed")
        payload.pop("hostruntime_evidence", None)
        payload.pop("hostruntime_observations", None)
    write_runtime_result(result_root, payload)


def prepare_mrc1_diagnostic_rules(canonical, logs, configs, base_rules, service_config,
                                  mode) -> tuple[Path, Path]:
    """Write the diagnostic overlay and bind it into the service configuration."""
    from modsecurity_test_framework.traefik_sentinel_proof import FILES
    audit = logs / (FILES["audit"] if canonical else "native-audit.log")
    rules = logs / FILES["overlay"] if canonical else configs / "diagnostic-rules.conf"
    rules.write_text(f'Include {json.dumps(str(base_rules))}\n'
                     "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n"
                     f'SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts H\nSecAuditLog {json.dumps(str(audit))}\n'
                     + sentinel_audit_overlay(base_rules))
    if canonical:
        (logs / FILES["rules"]).write_bytes(base_rules.read_bytes())
        canonical["loaded_base_rules"] = str(base_rules)
    text = service_config.read_text()
    fields = mrc1_bound_config(text, {"rules_file": str(base_rules), "event_path": str(logs / EVENT_FILE_NAME)})
    if mode not in MRC1_MODE_SELECTIONS or fields.get("phase4_mode") not in MRC1_MODE_SELECTIONS:
        raise MissingDependency("MRC1 runtime requires an explicit Off or Safe config mode")
    text = text.replace(f"rules_file={base_rules}\n", f"rules_file={rules}\n")
    text = text.replace(f"phase4_mode={fields['phase4_mode']}\n", f"phase4_mode={mode}\n")
    mrc1_bound_config(text, {"phase4_mode": mode, "rules_file": str(rules),
                            "event_path": str(logs / EVENT_FILE_NAME)})
    service_config.write_text(text)
    return audit, rules


def run_mrc1_diagnostic(args: argparse.Namespace) -> int:
    mode = diagnostic_mode()
    assert mode is not None
    repo = connector_root()
    (_build, connector, host, result_root, _rule, _response, template, base_rules) = prepare_smoke_inputs(args, repo)
    logs, configs, sock, dynamic, events, service_config = prepare_smoke_workspace(repo, result_root, template, base_rules)
    canonical = canonical_mrc1_context(result_root, events)
    first_byte_output = resolve_mrc1_first_byte_output(canonical)
    barriers: dict = {}
    provenance_socket = mrc1_provenance_socket(sock) if canonical else None
    audit, rules = prepare_mrc1_diagnostic_rules(
        canonical, logs, configs, base_rules, service_config, mode)
    reached, release = threading.Event(), threading.Event()
    upstream_state: dict = {}
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), diagnostic_upstream(upstream_state, reached, release))
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_started = False
    processes = []
    results = {}
    handles = []
    payload = {"status": "FAIL", "canonical_evidence": False, "adapter": "classic-mrc1-response-observer", "phase4_mode": mode, **canonical}
    observations = initialize_mrc1_hostruntime_observations(canonical, mode)
    if observations:
        payload["hostruntime_observations"] = observations
    if canonical:
        payload.update(observer_mode="trusted-provenance",
                       transport_case_id=canonical["selection_profile"],
                       transport_case_scope="multi_request_h1_selection",
                       connection_reuse_requires_client_probe=True)
    try:
        thread.start()
        upstream_started = True
        auth_port, host_port = free_port(), free_port()
        dynamic.write_text(dynamic_config(upstream.server_port, auth_port, sock,
                                         provenance_socket=provenance_socket,
                                         run_id=canonical.get("run_id"),
                                         selection_profile=canonical.get("selection_profile", MRC1_PROVENANCE_SELECTION)).replace("      loadBalancer:\n", "      loadBalancer:\n        responseForwarding:\n          flushInterval: -1ms\n"))
        if observations:
            observations["process"]["upstream_thread_alive"] = thread.is_alive()
            observations["config"] = {"service_sha256": hashlib.sha256(service_config.read_bytes()).hexdigest(),
                                       "dynamic_sha256": hashlib.sha256(dynamic.read_bytes()).hexdigest(),
                                       "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest()}
        check = subprocess.run(connector.arguments("--check-config", "--config", str(service_config)), capture_output=True)
        if observations:
            observations["config"]["check_exit_code"] = check.returncode
        if check.returncode:
            raise RuntimeError("MRC1 config check rejected diagnostic configuration")
        launches = (
            ("service", connector.arguments("--serve", "--config", str(service_config), "--listen", f"127.0.0.1:{auth_port}"), repo,
             mrc1_service_environment(sock, provenance_socket), auth_port),
            ("host", traefik_command(host, host_port, dynamic, logs / "access.log"), result_root, os.environ.copy(), host_port),
        )
        start_mrc1_diagnostic_processes(
            launches, logs, processes, handles, payload, provenance_socket)
        wait_for_diagnostic_route(host_port, events, canonical.get("run_id"))
        wait_for_private_socket(sock, processes[0])
        if observations:
            observations["readiness"].update(route_verified=True, companion_socket_verified=True)
        for case in diagnostic_cases():
            result = probe_diagnostic_case(
                host_port, mode, case, reached, release, upstream_state, results, events, canonical.get("run_id"), barriers)
            if case[0] != "p4-allow":
                append_mrc1_observation(canonical, case[0], result, case[4])
        verify_diagnostic_evidence(audit, events, mode)
        payload.update(status="PASS", cases=results, native_rule_match_verified=True,
                       parent_base_revision=os.environ.get("CONNECTOR_REVISION"), framework_base_revision=os.environ.get("FRAMEWORK_REVISION"),
                       source_hashes={
                           "runner": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                           "phase4_sentinel_rules": hashlib.sha256(
                               (test_root() / "modsecurity_test_framework/phase4_sentinel_rules.py").read_bytes()
                           ).hexdigest(),
                       },
                       artifact_hashes={"connector": hashlib.sha256(connector.path.read_bytes()).hexdigest(), "traefik": hashlib.sha256(host.path.read_bytes()).hexdigest()},
                       rules_sha256=hashlib.sha256(rules.read_bytes()).hexdigest(), base_rules_sha256=hashlib.sha256(base_rules.read_bytes()).hexdigest())
    except Exception as exc:
        payload.update(error=str(exc), cases=results)
    finally:
        payload["cleanup"] = cleanup_mrc1_diagnostic(
            release, processes, upstream, thread, handles, sock, provenance_socket, upstream_started)
        if not all(payload["cleanup"].values()):
            payload["status"] = "FAIL"
        write_mrc1_final_result(result_root, canonical, payload, observations, results,
                                barriers, first_byte_output)
    return 0 if payload["status"] == "PASS" else 1


def mrc1_strict_admission_context() -> dict:
    """Select a config-only MRC1 proof without admitting Strict host traffic."""
    if (os.environ.get("FULL_LIFECYCLE_HOST_PROFILE") != MRC1_HOST_PROFILE
            or os.environ.get("TRAEFIK_MRC1_PHASE4_MODE") != "strict"
            or os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1"):
        raise MissingDependency("MRC1 Strict admission requires its explicit profile and config-only mode")
    from modsecurity_test_framework.result_identity import validate_result_context
    context = validate_result_context({
        "run_id": os.environ.get("NO_CRS_RUN_ID"),
        "source_revision": os.environ.get("CONNECTOR_REVISION"),
        "case_id": "traefik_mrc1_strict_admission_rejected",
    })
    framework = os.environ.get("FRAMEWORK_REVISION", "")
    if re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", framework) is None:
        raise MissingDependency("MRC1 Strict admission requires an exact Framework revision")
    return {**context, "framework_revision": framework, "host_profile": MRC1_HOST_PROFILE,
            "integration_mode": "forwardAuth", "phase4_mode": "strict",
            "evidence_layer": "configuration_admission"}


def mrc1_admission_mode_config(text: str, mode: str) -> str:
    fields = mrc1_config_fields(text)
    if fields.get("phase4_mode") != "safe" or mode not in {"safe", "strict"}:
        raise MissingDependency("MRC1 admission requires one unambiguous Safe template mode")
    return re.sub(r"(?m)^phase4_mode=safe$", f"phase4_mode={mode}", text)


def mrc1_admission_check(connector: TrustedExecutable, config: Path, expected_mode: str) -> dict:
    before = config.read_bytes()
    fields = mrc1_config_fields(before.decode("utf-8", errors="strict"))
    if expected_mode not in {"safe", "strict"} or fields.get("phase4_mode") != expected_mode:
        raise MissingDependency("MRC1 admission check mode differs from config bytes")
    command = connector.arguments("--check-config", "--config", str(config))
    completed = subprocess.run(command, capture_output=True, timeout=30, check=False)
    expected = ((0, b"connector=traefik integration_mode=forwardAuth config_status=valid\n", b"")
                if expected_mode == "safe" else
                (1, b"", b"traefik transaction-profile setup failed\n"))
    verified = (type(completed.returncode) is int
                and (completed.returncode, completed.stdout, completed.stderr) == expected
                and config.read_bytes() == before)
    return {"command": list(command), "mode": expected_mode,
            "exit_code": completed.returncode, "expected_outcome_verified": verified,
            "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(completed.stderr).hexdigest(),
            "config_sha256": hashlib.sha256(before).hexdigest()}


def run_mrc1_strict_admission(args: argparse.Namespace) -> int:
    """Run Safe/Strict/Safe config checks; publish no Host or P1–P4 claim."""
    context = mrc1_strict_admission_context()
    repo = connector_root()
    build, connector, host = resolve_runtime_paths(args, repo)
    result_root = require_private_result_root(args.result_root, build)
    if result_root.exists() or result_root.is_symlink():
        raise MissingDependency("MRC1 admission output must be fresh")
    rules = (test_root() / "tests/rules/no-crs-baseline.conf").resolve()
    if Path(os.environ.get("MSCONNECTOR_RULES_FILE", str(rules))).resolve() != rules:
        raise MissingDependency("MRC1 admission requires the exact canonical NoCRS rules")
    template = args.config_template.resolve()
    result_root.mkdir(mode=0o700, parents=True, exist_ok=False)
    config_dir = result_root / "config"
    config_dir.mkdir(mode=0o700)
    config = write_concrete_service_config(template, config_dir, rules, result_root / EVENT_FILE_NAME)
    base = config.read_text(encoding="utf-8")
    configurations = {mode: mrc1_admission_mode_config(base, mode) for mode in ("safe", "strict")}
    safe = write_fixed_runtime_text(config_dir, SERVICE_CONFIG_FILE_NAME, configurations["safe"])
    strict_dir = result_root / "strict-config"
    strict_dir.mkdir(mode=0o700)
    strict = write_fixed_runtime_text(strict_dir, SERVICE_CONFIG_FILE_NAME, configurations["strict"])
    tracked = {"connector": connector.path, "host": host.path, "rules": rules,
               "safe_config": safe, "strict_config": strict, "runner": Path(__file__)}
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in tracked.items()}
    payload = {**context, "schema_version": 1, "status": "FAIL", "admission_verified": False,
               "canonical_evidence": False, "admission_attested": False,
               "build_provenance_verified": False, "host_started": False, "requests_sent": 0,
               "host_cases_executed": 0, "checks": [], "artifact_hashes": hashes,
               "admission_reason": "strict_post_commit_action_unavailable"}
    try:
        for path, mode in ((safe, "safe"), (strict, "strict"), (safe, "safe")):
            payload["checks"].append(mrc1_admission_check(connector, path, mode))
        final = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in tracked.items()}
        payload["artifacts_unchanged"] = final == hashes
        verified = final == hashes and all(row["expected_outcome_verified"] for row in payload["checks"])
        payload.update(status="PASS" if verified else "FAIL", admission_verified=verified)
    except (OSError, subprocess.SubprocessError) as exc:
        payload["error_class"] = type(exc).__name__
    write_runtime_result(result_root, payload)
    return 0 if payload["admission_verified"] else 1


MRC1_CRS_CASES = (
    ("allow", "/?id=42", 200),
    ("block", "/?id=1%20UNION%20SELECT%20password%20FROM%20users", 403),
    ("bypass", "/?id=1%20union%20select%20password%20from%20users", 403),
)


def mrc1_prepared_crs_identity(rules_file: Path) -> dict:
    """Use the shared pinned Include closure rather than a caller's CRS label."""
    from modsecurity_test_framework.traefik_crs_identity import prepared_crs_identity
    source = os.environ.get("CRS_SOURCE_DIR", "")
    runtime = os.environ.get("CRS_RUNTIME_DIR", "")
    if not source or not runtime:
        raise MissingDependency("CRS_SOURCE_DIR and CRS_RUNTIME_DIR must identify prepared CRS roots")
    return prepared_crs_identity(rules_file, framework_root=test_root(),
                                 source_root=Path(source), runtime_root=Path(runtime))


def mrc1_crs_context() -> dict:
    """Reject canonical No-CRS selection and require exact revision identities."""
    if (os.environ.get("TRAEFIK_CANONICAL_OBSERVATIONS") == "1"
            or os.environ.get("MSCONNECTOR_NO_CRS_BASELINE") == "1"
            or os.environ.get("TRAEFIK_MRC1_PHASE4_MODE", "safe") != "safe"):
        raise MissingDependency("MRC1 CRS requires separate Safe host selection")
    run_id = os.environ.get("CRS_RUNTIME_RUN_ID", "")
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}", run_id) is None:
        raise MissingDependency("CRS_RUNTIME_RUN_ID must be a bounded ASCII token")
    pins = {name: os.environ.get(variable, "") for name, variable in (
        ("parent_base_revision", "CONNECTOR_REVISION"),
        ("framework_base_revision", "FRAMEWORK_REVISION"))}
    if any(re.fullmatch(r"[0-9a-f]{40}", value) is None for value in pins.values()):
        raise MissingDependency("MRC1 CRS requires exact Parent and Framework revisions")
    return {"run_id": run_id, **pins}


def mrc1_crs_probe(port: int, run_id: str, case: tuple, upstream_state: dict) -> dict:
    name, path, expected = case
    identity = f"{run_id}-{name}"
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", path, headers={"Host": "crs-runtime.test",
            "User-Agent": "Chat07-CRS-runtime", "Accept": "*/*",
            "X-Request-Id": identity})
        response = connection.getresponse()
        body = response.read()
        if response.status != expected:
            raise RuntimeError(f"CRS {name}: expected {expected}, observed {response.status}")
        reached = identity in upstream_state
        if reached is not (name == "allow") or (name == "allow" and not body):
            raise RuntimeError("CRS upstream reachability or allow entity differs")
        return {"request_id": identity, "request_path": path, "status": response.status,
                "response_bytes": len(body), "response_sha256": hashlib.sha256(body).hexdigest(),
                "terminal": "complete_http_entity", "upstream_request": reached}
    finally:
        connection.close()


def mrc1_crs_upstream(state: dict):
    class Handler(UpstreamHandler):
        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            identity = self.headers.get("X-Request-Id", "")
            if identity:
                state[identity] = {"request_received": True}
            super().do_GET()
    return Handler


def verify_mrc1_crs_events(events: Path, stderr: Path, results: dict) -> None:
    records = read_mrc1_live_events(events, final=True)
    raw_lines = stderr.read_text(encoding="utf-8", errors="replace").splitlines()
    for name in ("block", "bypass"):
        identity = results[name]["request_id"]
        deny = [event for event in records if event.get("transaction_id") == identity
                and event.get("actual_action") == "deny"]
        if (len(deny) != 1 or str(deny[0].get("rule_id")) != "949110"
                or deny[0].get("visible_http_status") != 403
                or deny[0].get("phase") not in {"request_headers", "request_body"}):
            raise RuntimeError("CRS intervention is missing, ambiguous or mismatched")
        if not any(f'[unique_id "{identity}"]' in line and '[id "942270"]' in line
                   for line in raw_lines):
            raise RuntimeError("CRS SQLi trigger is not correlated with its request")
        results[name].update(trigger_rule_id="942270", intervention_rule_id="949110",
                             observed_event=deny[0])
    own = [event for event in records if event.get("transaction_id") == results["allow"]["request_id"]]
    if not own or any(event.get("actual_action") in {"deny", "error"} for event in own):
        raise RuntimeError("CRS allow transaction has missing or contradictory events")


def run_mrc1_crs(args: argparse.Namespace) -> int:
    context = mrc1_crs_context()
    repo = connector_root()
    (_build, connector, host, result_root, _rule, _response, template, rules) = prepare_smoke_inputs(args, repo)
    identity = mrc1_prepared_crs_identity(rules)
    logs, configs, sock, dynamic, events, service_config = prepare_smoke_workspace(repo, result_root, template, rules)
    del configs
    mrc1_bound_config(service_config.read_text(), {"phase4_mode": "safe", "rules_file": str(rules),
                                                  "event_path": str(events)})
    state, results, processes, handles = {}, {}, [], []
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), mrc1_crs_upstream(state))
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    started = False
    payload = {"status": "FAIL", "connector": "traefik", "adapter": MRC1_HOST_PROFILE,
               "integration_mode": "forwardAuth", "phase4_mode": "safe", **context,
               "canonical_evidence": False, "full_phase4_crs_verified": False,
               "crs_complete": False, "production_ready": False, "cases": results}
    try:
        auth_port, host_port = free_port(), free_port()
        dynamic.write_text(dynamic_config(upstream.server_port, auth_port, sock))
        check = subprocess.run(connector.arguments("--check-config", "--config", str(service_config)),
                               capture_output=True, check=False)
        (logs / "config-check.stdout.log").write_bytes(check.stdout)
        (logs / "config-check.stderr.log").write_bytes(check.stderr)
        if check.returncode:
            raise RuntimeError("MRC1 rejected pinned CRS configuration")
        thread.start()
        started = True
        launches = (
            ("service", connector.arguments("--serve", "--config", str(service_config), "--listen",
                f"127.0.0.1:{auth_port}"), repo, mrc1_service_environment(sock, None), auth_port),
            ("host", traefik_command(host, host_port, dynamic, logs / "access.log"),
                result_root, os.environ.copy(), host_port))
        start_mrc1_diagnostic_processes(launches, logs, processes, handles, payload, None)
        if wait_for_traefik(host_port, processes[1]) != 200:
            raise RuntimeError("MRC1 CRS allow readiness failed")
        wait_for_private_socket(sock, processes[0])
        for case in MRC1_CRS_CASES:
            results[case[0]] = mrc1_crs_probe(host_port, context["run_id"], case, state)
        if any(process.poll() is not None for process in processes):
            raise RuntimeError("MRC1 CRS process terminated during requests")
        payload.update(config_test_status="PASS", host_start_status="PASS", reachability_status="PASS")
    except Exception as exc:
        payload["error"] = str(exc)
    finally:
        payload["cleanup"] = cleanup_mrc1_diagnostic(threading.Event(), processes, upstream,
                                                     thread, handles, sock, None, started)
    try:
        if "error" in payload or not all(payload["cleanup"].values()):
            raise RuntimeError(payload.get("error", "MRC1 CRS cleanup failed"))
        if mrc1_prepared_crs_identity(rules) != identity:
            raise RuntimeError("CRS Include closure changed during host execution")
        verify_mrc1_crs_events(events, logs / "service.log", results)
        payload.update(status="PASS", request_crs_verified=True, crs_identity=identity,
                       rules_sha256=hashlib.sha256(rules.read_bytes()).hexdigest(),
                       artifact_hashes={"connector": hashlib.sha256(connector.path.read_bytes()).hexdigest(),
                                        "traefik": hashlib.sha256(host.path.read_bytes()).hexdigest()})
    except Exception as exc:
        payload.update(status="FAIL", error=str(exc), request_crs_verified=False)
    write_runtime_result(result_root, payload)
    return 0 if payload["status"] == "PASS" else 1


def main() -> int:
    args = parse_args()
    try:
        if args.crs and args.strict_admission:
            raise MissingDependency("CRS host and Strict admission selections are exclusive")
        if args.crs:
            return run_mrc1_crs(args)
        if args.strict_admission:
            return run_mrc1_strict_admission(args)
        return run_mrc1_diagnostic(args) if diagnostic_mode() is not None else run(args)
    except MissingDependency as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 77


if __name__ == "__main__":
    raise SystemExit(main())
