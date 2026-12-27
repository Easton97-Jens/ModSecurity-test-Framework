#!/usr/bin/env python3
"""Check completeness and artifact binding of the explicit Chat07 closure bundle.

This validator does not infer runtime support from a digest or a boolean. Every
obligation needs a reviewed producer mapping and independently validated receipts.
The initial registry intentionally blocks completion while mappings are unresolved.
Receipt metadata is not artifact validation. Until proof-specific artifact adapters
exist, even reviewed mappings and structurally excluded rows remain blocked.
Artifact roots must stay within the independently configured private BUILD_ROOT.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
from typing import Any, Mapping

IDENTITY_FIELDS = (
    "obligation_id", "logical_profile", "implementation_variant", "evidence_layer",
    "mode", "downstream_protocol", "fixture_variant",
)
PIN_FIELDS = ("parent_sha", "framework_sha", "mrts_sha")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}\Z")
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 64
REGISTRY = Path(__file__).resolve().parents[3] / "config/testing/chat07-traefik-obligations.json"
_runtime_safety = runpy.run_path(
    str(Path(__file__).resolve().parents[4] / "ci/lib/mrts_path_safety.py")
)
approved_runtime_root = _runtime_safety["approved_runtime_root"]


class ClosureError(ValueError):
    """The submitted bundle cannot prove the closed expected set."""


def require_object(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ClosureError(f"{label} must be an object")
    return value


def exact_fields(value: Mapping[str, Any], fields: tuple[str, ...], label: str) -> None:
    if set(value) != set(fields):
        raise ClosureError(f"{label} has missing or unexpected fields")


def identity(value: Any) -> tuple[str, ...]:
    record = require_object(value, "identity")
    exact_fields(record, IDENTITY_FIELDS, "identity")
    values = tuple(record[name] for name in IDENTITY_FIELDS)
    if any(not isinstance(item, str) or not TOKEN.fullmatch(item) for item in values):
        raise ClosureError("identity fields must be bounded tokens")
    return values


def pins(value: Any) -> dict[str, str]:
    record = require_object(value, "pins")
    exact_fields(record, PIN_FIELDS, "pins")
    if any(not isinstance(item, str) or not SHA.fullmatch(item) for item in record.values()):
        raise ClosureError("pins must contain exact source revisions")
    return dict(record)


def unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ClosureError("duplicate JSON property")
        result[key] = value
    return result


def approved_artifact_root(root: Path) -> Path:
    """Bind the selected root to independent, private runtime authority."""
    configured = os.environ.get("BUILD_ROOT")
    if not configured:
        raise ClosureError("BUILD_ROOT is required to authorize the artifact root")
    try:
        authority = approved_runtime_root(configured, "Chat07 BUILD_ROOT")
        selected = approved_runtime_root(root, "Chat07 artifact root")
    except (OSError, ValueError) as exc:
        raise ClosureError("artifact root or BUILD_ROOT is unsafe") from exc
    if selected != authority and not str(selected).startswith(str(authority) + os.sep):
        raise ClosureError("artifact root is outside BUILD_ROOT")
    return selected


def open_artifact_root(root: Path) -> int:
    if not root.is_absolute() or any(part in (".", "..") for part in root.parts):
        raise ClosureError("artifact root must be an absolute path without traversal")
    root = approved_artifact_root(root)
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in root.parts[1:]:
            if re.fullmatch(r"(?!\.{1,2}\Z)[^/\x00]+", part) is None:
                raise ClosureError("artifact root contains an unsafe component")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except (OSError, ValueError) as exc:
        os.close(descriptor)
        raise ClosureError("artifact root contains an unsafe component") from exc
    return descriptor


def read_artifact_bytes(root: Path, relative: Any, digest: Any) -> bytes:
    """Read exact producer bytes through the authorized, bounded no-follow root."""
    if not isinstance(relative, str) or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ClosureError("artifact requires a relative path and SHA-256")
    if "\x00" in relative:
        raise ClosureError("artifact path is unsafe")
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ClosureError("artifact path is unsafe")
    if relative != path.as_posix():
        raise ClosureError("artifact path is not canonical")
    descriptor = open_artifact_root(root)
    try:
        for part in path.parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(leaf, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ClosureError("artifact must be a regular file")
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    except OSError as exc:
        raise ClosureError("artifact could not be read through the bounded root") from exc
    finally:
        os.close(descriptor)
    if len(raw) > MAX_ARTIFACT_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ClosureError("artifact size or SHA-256 does not match")
    return raw


def reject_json_constant(_value: str) -> None:
    raise ClosureError("artifact is not strict JSON")


def decode_json_text(raw: bytes) -> str:
    """Require one JSON encoding before applying lexical resource limits."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ClosureError("artifact is not strict UTF-8 JSON") from exc
    if text.startswith(chr(0xFEFF)) or chr(0) in text:
        raise ClosureError("artifact is not strict UTF-8 JSON")
    return text


def check_json_depth(raw: str) -> None:
    """Bound parser nesting independently of interpreter recursion settings."""
    depth = 0
    quoted = False
    escaped = False
    for character in raw:
        value = ord(character)
        if quoted:
            if escaped:
                escaped = False
            elif value == 92:  # JSON escape byte.
                escaped = True
            elif value == 34:
                quoted = False
        elif value == 34:
            quoted = True
        elif value in (91, 123):  # Array or object open.
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ClosureError("artifact exceeds maximum JSON nesting depth")
        elif value in (93, 125):
            depth -= 1
            # Malformed delimiter/string structure is rejected by json.loads.


def decode_artifact(raw: bytes) -> dict[str, Any]:
    """Decode bounded bytes that the caller has already acquired safely."""
    if not isinstance(raw, bytes) or len(raw) > MAX_ARTIFACT_BYTES:
        raise ClosureError("artifact exceeds the bounded JSON byte contract")
    text = decode_json_text(raw)
    check_json_depth(text)
    try:
        result = json.loads(text, object_pairs_hook=unique_json,
                            parse_constant=reject_json_constant)
    except ClosureError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ClosureError("artifact is not strict JSON") from exc
    return dict(require_object(result, "artifact"))



def read_artifact(root: Path, relative: Any, digest: Any) -> dict[str, Any]:
    return decode_artifact(read_artifact_bytes(root, relative, digest))


def cleanup_transactions(run_id: str, transaction_ids: list[str]) -> set[str]:
    if not isinstance(run_id, str) or not TOKEN.fullmatch(run_id):
        raise ClosureError("cleanup run_id must be bounded")
    if (not isinstance(transaction_ids, list) or not transaction_ids
            or any(not isinstance(item, str) or not TOKEN.fullmatch(item)
                   for item in transaction_ids)
            or len(transaction_ids) != len(set(transaction_ids))):
        raise ClosureError("cleanup transaction IDs must be unique bounded tokens")
    return set(transaction_ids)


def cleanup_event(line: bytes, run_id: str) -> Mapping[str, Any]:
    text = decode_json_text(line)
    check_json_depth(text)
    try:
        record = require_object(json.loads(
            text, object_pairs_hook=unique_json, parse_constant=reject_json_constant,
        ), "cleanup event")
    except ClosureError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ClosureError("cleanup event stream is not strict JSONL") from exc
    if (record.get("run_id") != run_id or record.get("connector") != "traefik"
            or record.get("integration_mode") != "native-traefik-middleware"):
        raise ClosureError("cleanup event run or Native integration differs")
    transaction = record.get("transaction_id")
    if not isinstance(transaction, str) or not TOKEN.fullmatch(transaction):
        raise ClosureError("cleanup event transaction ID must be bounded")
    return record


def cleanup_event_is_lifecycle(record: Mapping[str, Any]) -> bool:
    # Host-summary observations may follow normalized engine events. Their
    # ordering does not establish transaction reuse or prove cleanup on its own.
    supplemental = {
        "native_traefik_host_forward": "TRAEFIK_NATIVE_P1_ALLOW",
        "traefik_native_first_byte_barrier": "TRAEFIK_NATIVE_P4_FIRST_BYTE",
        "native_audit_rule_match": "TRAEFIK_NATIVE_AUDIT_SENTINEL",
    }
    lifecycle = {
        "phase_complete": "MSCONN_EVENT_TRANSACTION_PHASE",
        "transaction_cleanup": "MSCONN_EVENT_TRANSACTION_CLEANUP",
    }
    event = record.get("event")
    if not isinstance(event, str) or not TOKEN.fullmatch(event):
        raise ClosureError("transaction event kind must be a bounded token")
    if event in supplemental:
        if record.get("message_id") != supplemental[event]:
            raise ClosureError("supplemental host event identity differs")
        return False
    if event in lifecycle:
        if record.get("message_id") != lifecycle[event]:
            raise ClosureError("engine lifecycle event identity differs")
        return True
    raise ClosureError("unsupported transaction event kind")


def validate_normal_terminal(record: Mapping[str, Any], previous: int) -> None:
    if (previous != 4
            or record.get("message_id") != "MSCONN_EVENT_TRANSACTION_CLEANUP"
            or type(record.get("phase")) is not int or record["phase"] != 5
            or record.get("status") != "ok"
            or record.get("cleanup_reason") != "normal"
            or any(record.get(name) is not False for name in (
                "cancelled", "client_disconnected", "connection_aborted",
                "upstream_disconnected", "stream_reset", "truncated"))):
        raise ClosureError("transaction normal cleanup event is incomplete")


def validate_normal_phase(record: Mapping[str, Any], previous: int) -> int:
    if (record.get("message_id") != "MSCONN_EVENT_TRANSACTION_PHASE"
            or type(record.get("phase")) is not int
            or record["phase"] not in (1, 2, 3, 4)
            or record.get("status") != "ok"):
        raise ClosureError("transaction phase event is incomplete")
    if record["phase"] != previous + 1:
        raise ClosureError("transaction phases are missing, duplicated, or out of order")
    return record["phase"]


def advance_normal_transaction(record: Mapping[str, Any], last_phase: dict[str, int],
                               finished: set[str]) -> None:
    transaction = record["transaction_id"]
    if any(name in record and record[name] is not False for name in (
            "cancelled", "client_disconnected", "connection_aborted",
            "upstream_disconnected", "stream_reset", "truncated")):
        raise ClosureError("normal cleanup contradicts a transaction failure event")
    lifecycle = cleanup_event_is_lifecycle(record)
    if transaction in finished and lifecycle:
        raise ClosureError("transaction has an event after terminal cleanup")
    if record["event"] == "transaction_cleanup":
        validate_normal_terminal(record, last_phase.get(transaction, 0))
        finished.add(transaction)
    elif record["event"] == "phase_complete":
        last_phase[transaction] = validate_normal_phase(record, last_phase.get(transaction, 0))


def validate_native_h1_normal_transaction_cleanup(
        root: Path, reference: Mapping[str, Any], run_id: str,
        transaction_ids: list[str]) -> dict[str, Mapping[str, Any]]:
    """Check successful P1-P4 and terminal events, without attesting process cleanup.

    Callers must derive transaction_ids independently from their case producer.
    This narrow check does not attest socket ownership, process reaping, ACKs,
    cancellation, or abort cleanup and therefore cannot satisfy a cleanup receipt.
    Engine decisions and intervention events require separate semantic adapters;
    they are rejected by this normal-successful-phase trace checker.
    """
    exact_fields(reference, ("path", "sha256"), "event reference")
    selected = cleanup_transactions(run_id, transaction_ids)
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    lines = raw.splitlines()
    if not lines or len(lines) > 8192:
        raise ClosureError("cleanup event stream must be nonempty and bounded")
    last_phase: dict[str, int] = {}
    finished: set[str] = set()
    terminals: dict[str, Mapping[str, Any]] = {}
    for line in lines:
        record = cleanup_event(line, run_id)
        if record["transaction_id"] in selected:
            advance_normal_transaction(record, last_phase, finished)
            if record["event"] == "transaction_cleanup":
                terminals[record["transaction_id"]] = record
    if finished != selected:
        raise ClosureError("transaction terminal cleanup is missing")
    return terminals



def native_process_start_context(start: Any, run_id: str,
                                 expected_pins: Mapping[str, str]) -> Mapping[str, Any]:
    """Bind one observed child start to the exact run and original procdir."""
    start = require_object(start, "Native process start")
    exact_fields(start, ("pid", "process_identity", "observed_start_ns", "observed_alive",
                         "run_id", "source_revision", "framework_revision"), "Native process start")
    process_identity = require_object(start["process_identity"], "Native process identity")
    exact_fields(process_identity, ("pid", "device", "inode", "created_ns"), "Native process identity")
    if any(type(start[name]) is not int or start[name] <= 0 for name in ("pid", "observed_start_ns")):
        raise ClosureError("Native process start lacks a positive PID or observation time")
    if any(type(process_identity[name]) is not int or process_identity[name] <= 0
           for name in ("pid", "inode", "created_ns")):
        raise ClosureError("Native process directory identity is incomplete")
    if type(process_identity["device"]) is not int or process_identity["device"] < 0:
        raise ClosureError("Native process directory device is invalid")
    if (process_identity["pid"] != start["pid"] or start["observed_alive"] is not True
            or start["run_id"] != run_id or start["source_revision"] != expected_pins["parent_sha"]
            or start["framework_revision"] != expected_pins["framework_sha"]):
        raise ClosureError("Native process start identity, run or revisions differ")
    return start


def native_process_terminal(receipt: Any, observed_start: Any, run_id: str,
                            expected_pins: Mapping[str, str]) -> Mapping[str, Any]:
    """Reconstruct successful SIGTERM/wait semantics rather than trusting verified."""
    receipt = require_object(receipt, "Native process terminal")
    exact_fields(receipt, ("start", "pid", "identity_verified", "premature_exit",
                           "termination_requested", "timed_out", "forced_kill", "wait_completed",
                           "returncode", "stop_method", "identity_absent_after_wait", "verified"),
                 "Native process terminal")
    start = native_process_start_context(receipt["start"], run_id, expected_pins)
    observed_start = native_process_start_context(observed_start, run_id, expected_pins)
    if json.dumps(start, sort_keys=True) != json.dumps(observed_start, sort_keys=True):
        raise ClosureError("Native terminal start differs from the original host observation")
    if type(receipt["pid"]) is not int or receipt["pid"] != start["pid"]:
        raise ClosureError("Native terminal PID differs from its original child")
    succeeded = ("identity_verified", "termination_requested", "wait_completed",
                 "identity_absent_after_wait", "verified")
    failed = ("premature_exit", "timed_out", "forced_kill")
    if (any(receipt[name] is not True for name in succeeded)
            or any(receipt[name] is not False for name in failed)
            or type(receipt["returncode"]) is not int or receipt["returncode"] not in (0, -15)
            or receipt["stop_method"] != "SIGTERM"):
        raise ClosureError("Native child was not independently identified, terminated and reaped")
    return receipt


def validate_native_h1_process_terminals(
        root: Path, reference: Mapping[str, Any], run_id: str,
        expected_pins: Mapping[str, str], observed_processes: Mapping[str, Any],
) -> dict[str, Mapping[str, Any]]:
    """Validate the existing producer's two child terminals, without full cleanup promotion.

    This checks actual SIGTERM/wait receipt fields and their original start
    identities. It does not prove socket ownership/unlink, upstream thread
    termination, binary build identity or configuration load. Those independent
    dimensions remain required before a complete cleanup/host proof can pass.
    """
    if not isinstance(run_id, str) or not TOKEN.fullmatch(run_id):
        raise ClosureError("Native terminal run_id must be bounded")
    exact_fields(reference, ("path", "sha256"), "Native terminal reference")
    artifact = read_artifact(root, reference["path"], reference["sha256"])
    return validate_native_process_terminal_artifact(artifact, run_id, expected_pins, observed_processes)


def validate_native_process_terminal_artifact(artifact, run_id, expected_pins, observed_processes):
    """Replay semantic fields from bytes acquired by an independent safe reader."""
    if not isinstance(run_id, str) or not TOKEN.fullmatch(run_id):
        raise ClosureError("Native terminal run_id must be bounded")
    artifact = require_object(artifact, "Native process terminal artifact")
    exact_fields(artifact, ("schema_version", "evidence_type", "expected_processes", "processes", "verified"),
                 "Native process terminal artifact")
    if (type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1
            or artifact["evidence_type"] != "native_child_process_terminal"
            or artifact["expected_processes"] != ["engine", "traefik"]
            or artifact["verified"] is not True):
        raise ClosureError("Native process terminal artifact contract differs")
    processes = require_object(artifact["processes"], "Native child terminal map")
    observed_processes = require_object(observed_processes, "Native observed process map")
    exact_fields(processes, ("engine", "traefik"), "Native child terminal map")
    exact_fields(observed_processes, ("engine", "host"), "Native observed process map")
    result = {role: native_process_terminal(processes[role], observed_processes[source],
                                           run_id, expected_pins)
              for role, source in (("engine", "engine"), ("traefik", "host"))}
    if result["engine"]["pid"] == result["traefik"]["pid"]:
        raise ClosureError("Native child roles reuse one process identity")
    return result



NATIVE_CLEANUP_PATH_ROLES = (
    "runtime_root", "socket_parent", "socket_directory", "socket",
    "plugins-local", "effective-config", "engine-build",
)


def native_cleanup_filesystem_entry(entry: Any, path: str, uid: int, role: str) -> Mapping[str, Any]:
    entry = require_object(entry, "Native cleanup path observation")
    fields = ("path", "observed_ns", "state")
    if entry.get("state") == "present":
        fields += ("kind", "device", "inode", "uid", "mode")
    exact_fields(entry, fields, "Native cleanup path observation")
    if (entry["path"] != path or type(entry["observed_ns"]) is not int
            or entry["observed_ns"] <= 0 or entry["state"] not in ("present", "absent")):
        raise ClosureError("Native cleanup path or observation time differs")
    if entry["state"] == "present":
        validate_native_cleanup_present_entry(entry, uid, role)
    return entry


def validate_native_cleanup_present_entry(entry, uid, role):
    if (type(entry["device"]) is not int or entry["device"] < 0
            or type(entry["inode"]) is not int or entry["inode"] <= 0
            or type(entry["uid"]) is not int or entry["uid"] != uid
            or type(entry["mode"]) is not int or not 0 <= entry["mode"] <= 0o777):
        raise ClosureError("Native cleanup filesystem identity is invalid")
    expected_kind = "socket" if role == "socket" else "directory"
    mode = entry["mode"]
    # The native producer creates an owner-only Unix socket with mode 0700.
    # Socket execute bits grant no additional access; both forms stay private.
    private_mode = mode in ((0o600, 0o700) if role == "socket" else (0o700,))
    workspace_mode = role in NATIVE_CLEANUP_PATH_ROLES[4:] and mode & 0o022 == 0 and mode & 0o700 == 0o700
    if entry["kind"] != expected_kind or not (private_mode or workspace_mode):
        raise ClosureError("Native cleanup filesystem kind or privacy differs")


def native_cleanup_stable_identity(first, second) -> bool:
    fields = ("path", "state", "kind", "device", "inode", "uid", "mode")
    return all(first.get(name) == second.get(name) for name in fields)


def validate_native_filesystem_cleanup(
        root: Path, reference: Mapping[str, Any], run_id: str,
        expected_pins: Mapping[str, str], runtime_root: str, engine_socket: str,
) -> Mapping[str, Any]:
    """Replay actual allocation/removal facts without promoting full cleanup.

    The caller must independently bind runtime_root and engine_socket through
    the immutable configuration snapshot. Process, upstream and transaction
    terminal validation remain required for the complete cleanup dimension.
    """
    exact_fields(reference, ("path", "sha256"), "Native filesystem cleanup reference")
    artifact = read_artifact(root, reference["path"], reference["sha256"])
    return validate_native_filesystem_cleanup_artifact(artifact, run_id, expected_pins, runtime_root, engine_socket)


def validate_native_filesystem_cleanup_artifact(artifact, run_id, expected_pins, runtime_root, engine_socket):
    """Replay path identities without treating supplied source paths as authority."""
    artifact = require_object(artifact, "Native filesystem cleanup observation")
    exact_fields(artifact, ("schema_version", "evidence_type", "run_id", "source_revision",
                           "framework_revision", "integration_mode", "uid", "allocation",
                           "before_removal", "after_removal", "removal_results",
                           "canonical_evidence", "complete_cleanup_attested"),
                 "Native filesystem cleanup observation")
    context = {"schema_version": 1, "evidence_type": "native_filesystem_cleanup_observation",
               "run_id": run_id, "source_revision": expected_pins["parent_sha"],
               "framework_revision": expected_pins["framework_sha"],
               "integration_mode": "native-traefik-middleware",
               "canonical_evidence": False, "complete_cleanup_attested": False}
    if any(type(artifact.get(key)) is not type(value) or artifact[key] != value
           for key, value in context.items()):
        raise ClosureError("Native filesystem cleanup context differs")
    if type(artifact["uid"]) is not int or artifact["uid"] < 0:
        raise ClosureError("Native filesystem cleanup UID is invalid")
    runtime, socket = Path(runtime_root), Path(engine_socket)
    if (not runtime.is_absolute() or not socket.is_absolute()
            or ".." in runtime.parts or ".." in socket.parts or socket.name != "engine.sock"
            or not socket.parent.name.startswith("msconnector-traefik-uds-")):
        raise ClosureError("Native cleanup expected paths are invalid")
    paths = {"runtime_root": str(runtime), "socket_parent": str(socket.parent.parent),
             "socket_directory": str(socket.parent), "socket": str(socket)}
    paths.update({name: str(runtime / name) for name in NATIVE_CLEANUP_PATH_ROLES[4:]})
    phases = {}
    for phase in ("allocation", "before_removal", "after_removal"):
        inventory = require_object(artifact[phase], "Native cleanup inventory")
        exact_fields(inventory, NATIVE_CLEANUP_PATH_ROLES, "Native cleanup inventory")
        phases[phase] = {role: native_cleanup_filesystem_entry(inventory[role], path, artifact["uid"], role)
                         for role, path in paths.items()}
    validate_native_cleanup_phase_identities(phases)
    results = require_object(artifact["removal_results"], "Native removal results")
    exact_fields(results, ("socket_directory", "workspaces"), "Native removal results")
    if any(value is not True for value in results.values()):
        raise ClosureError("Native filesystem removal operation failed")
    return artifact


def validate_native_cleanup_phase_identities(phases):
    for role in NATIVE_CLEANUP_PATH_ROLES:
        allocated, before, after = (phases[phase][role]
                                   for phase in ("allocation", "before_removal", "after_removal"))
        if (allocated["state"] != "present"
                or not allocated["observed_ns"] < before["observed_ns"] < after["observed_ns"]):
            raise ClosureError("Native cleanup allocation or observation ordering differs")
        validate_native_cleanup_role_identity(role, allocated, before, after)


def validate_native_cleanup_role_identity(role, allocated, before, after):
    if role in ("runtime_root", "socket_parent"):
        if not (native_cleanup_stable_identity(allocated, before)
                and native_cleanup_stable_identity(allocated, after)):
            raise ClosureError("Native cleanup preserved directory identity differs")
    elif role == "socket":
        if before["state"] != "absent" or after["state"] != "absent":
            raise ClosureError("Native engine socket remained after process shutdown")
    elif not native_cleanup_stable_identity(allocated, before) or after["state"] != "absent":
        raise ClosureError("Native owned directory was replaced or remained after cleanup")


def validate_native_generated_config_snapshot(
        root: Path, reference: Mapping[str, Any], run_id: str,
        expected_pins: Mapping[str, str], lifecycle_config: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Check actual fixed-renderer bytes, without claiming the host loaded them.

    This binds the canonical snapshot to its source lifecycle digests, exact
    run/revisions, Safe mode and three fixed generated config roles. The saved
    source paths are never followed. A valid snapshot intentionally retains
    config_loaded_attested=false; this subcheck cannot satisfy effective_config.
    """
    exact_fields(reference, ("path", "sha256"), "Native snapshot reference")
    if reference["path"] != "inventory/native-config-snapshot.json":
        raise ClosureError("Native snapshot must use its fixed canonical artifact path")
    lifecycle_config = require_object(lifecycle_config, "Native lifecycle config")
    exact_fields(lifecycle_config, ("plugin_loaded", "native_config_snapshot", "effective_config_sha256"),
                 "Native lifecycle config")
    source_ref = require_object(lifecycle_config["native_config_snapshot"], "Native source snapshot reference")
    exact_fields(source_ref, ("path", "sha256"), "Native source snapshot reference")
    if source_ref["sha256"] != reference["sha256"]:
        raise ClosureError("Native canonical snapshot differs from the original lifecycle digest")
    contract_path = Path(__file__).resolve().parents[4] / "modsecurity_test_framework/traefik_native_config_snapshot.py"
    # Only the trusted checkout contract executes; producer artifact text is data.
    contract = runpy.run_path(str(contract_path), run_name="chat07_native_config_contract")
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    expected_identity = {"run_id": run_id, "source_revision": expected_pins["parent_sha"],
                         "framework_revision": expected_pins["framework_sha"]}
    try:
        original = contract["absolute_path"](source_ref["path"])
        if original.name != contract["LEAF"]:
            raise ValueError("unexpected Native snapshot source leaf")
        snapshot = contract["decode_snapshot"](raw, expected_identity)
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ClosureError("Native snapshot bytes, source reference or context differ") from exc
    hashes = {role: record["sha256"] for role, record in snapshot["configs"].items()}
    if (snapshot["context"]["phase4_mode"] != "safe" or lifecycle_config["plugin_loaded"] is not True
            or lifecycle_config["effective_config_sha256"] != hashes):
        raise ClosureError("Native snapshot contradicts the selected Safe lifecycle config")
    return snapshot


def manifest_artifact(root: Path, manifest: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    artifacts = require_object(manifest.get("artifacts"), "manifest artifacts")
    reference = require_object(artifacts.get(name), "manifest artifact")
    exact_fields(reference, ("path", "sha256", "state"), "manifest artifact")
    if reference["state"] != "produced":
        raise ClosureError("required manifest artifact was not produced")
    # The byte reader enforces relative no-follow paths and digest/size bounds.
    read_artifact_bytes(root, reference["path"], reference["sha256"])
    return reference


def validate_allow_manifest(manifest: Mapping[str, Any], run_id: str,
                            expected_pins: Mapping[str, str]) -> None:
    shared = {
        "schema_version": 1, "connector": "traefik", "run_id": run_id,
        "status": "PASS", "artifact_profile": "full_lifecycle",
        "host_profile": "native-middleware",
        "integration_mode": "native-traefik-middleware",
        "selection_profile": "traefik_native_h1_v1", "ruleset": "no-crs-baseline",
        "connector_commit": expected_pins["parent_sha"],
        "connector_commit_at_finalize": expected_pins["parent_sha"],
        "framework_commit": expected_pins["framework_sha"],
        "framework_commit_at_finalize": expected_pins["framework_sha"],
        "connector_worktree_clean": True, "framework_worktree_clean": True,
        "provenance_required": True,
    }
    if any(type(manifest.get(name)) is not type(value) or manifest[name] != value
           for name, value in shared.items()):
        raise ClosureError("client manifest identity, revisions or clean provenance differs")
    if manifest.get("executed_targets") != ["full-lifecycle-traefik-native"]:
        raise ClosureError("client manifest target differs")
    cases = manifest.get("cases")
    if (not isinstance(cases, list) or not cases or len(cases) > 1024
            or any(not isinstance(case, str) or not TOKEN.fullmatch(case) for case in cases)
            or len(cases) != len(set(cases)) or cases.count("allow_without_marker") != 1):
        raise ClosureError("client manifest selected case is missing or ambiguous")


def validate_allow_source(source: Mapping[str, Any], run_id: str,
                          expected_pins: Mapping[str, str]) -> None:
    required_source = {
        "schema_version": 1, "connector": "traefik", "run_id": run_id,
        "connector_commit": expected_pins["parent_sha"], "status": "PASS",
        "stage_exit_code": 0, "started": True, "requests_sent": True,
    }
    if any(type(source.get(name)) is not type(value) or source[name] != value
           for name, value in required_source.items()):
        raise ClosureError("client source identity or execution differs")
    host = require_object(source.get("hostruntime_observations"), "host observations")
    expected_host = {
        "run_id": run_id, "source_revision": expected_pins["parent_sha"],
        "framework_revision": expected_pins["framework_sha"],
        "integration_mode": "native-traefik-middleware", "host_profile": "native-middleware",
        "selection_profile": "traefik_native_h1_v1", "phase4_mode": "safe",
        "transport_protocol": "http1", "artifact_profile": "full_lifecycle",
    }
    if any(host.get(name) != value for name, value in expected_host.items()):
        raise ClosureError("client host context differs")


def require_unique_client_identities(observations: list[Mapping[str, Any]]) -> None:
    requests: set[str] = set()
    transactions: set[str] = set()
    for observation in observations:
        request = observation.get("request_id")
        transaction = observation.get("transaction_id")
        if (not isinstance(request, str) or not TOKEN.fullmatch(request)
                or not isinstance(transaction, str) or not TOKEN.fullmatch(transaction)):
            raise ClosureError("client request and transaction identities must be bounded")
        if request in requests or transaction in transactions:
            raise ClosureError("client request or transaction identity is reused")
        requests.add(request)
        transactions.add(transaction)


def native_allow_observation(source: Mapping[str, Any], run_id: str,
                             expected_pins: Mapping[str, str]) -> Mapping[str, Any]:
    observations = source.get("executed_request_observations")
    if (not isinstance(observations, list) or not observations or len(observations) > 1024
            or type(source.get("executed_request_count")) is not int
            or source["executed_request_count"] != len(observations)
            or any(not isinstance(item, dict) for item in observations)):
        raise ClosureError("client observations are missing or count differs")
    require_unique_client_identities(observations)
    selected = [item for item in observations if item.get("case_id") == "allow_without_marker"]
    if len(selected) != 1:
        raise ClosureError("client allow observation must occur exactly once")
    observation = selected[0]
    transaction = observation.get("transaction_id")
    if (not isinstance(transaction, str) or not TOKEN.fullmatch(transaction)
            or observation.get("request_id") != transaction):
        raise ClosureError("client transaction identity is missing or ambiguous")
    required_observation = {
        "actual_status": 200, "status": "PASS", "live_executed": True,
        "run_id": run_id, "source_revision": expected_pins["parent_sha"],
        "integration_mode": "native-traefik-middleware",
        "evidence_type": "traefik_http_client_probe",
    }
    if any(type(observation.get(name)) is not type(value) or observation[name] != value
           for name, value in required_observation.items()):
        raise ClosureError("client allow outcome or provenance differs")
    return observation


def validate_allow_case(source: Mapping[str, Any], observation: Mapping[str, Any]) -> None:
    transaction = observation["transaction_id"]
    cases = source.get("cases")
    if not isinstance(cases, list) or any(not isinstance(item, dict) for item in cases):
        raise ClosureError("client source case results are missing")
    matching = [item for item in cases if item.get("case_id") == "allow_without_marker"]
    if len(matching) != 1:
        raise ClosureError("client allow case must occur exactly once")
    case = matching[0]
    for name in ("actual_status", "status", "live_executed", "run_id", "source_revision"):
        if type(case.get(name)) is not type(observation[name]) or case[name] != observation[name]:
            raise ClosureError("client allow case contradicts observation")
    if case.get("transaction_id") != transaction or case.get("request_id") != transaction:
        raise ClosureError("client allow case transaction differs")
    if any(item is not case and transaction in (item.get("transaction_id"), item.get("request_id"))
           for item in cases):
        raise ClosureError("client allow case identity is reused")
    required_outcome = {
        "expected_status": 200, "http_status": 200, "visible_http_status": 200,
        "original_http_status": 200, "transport_result": "http_status",
        "source_status": "PASS", "promotion_allowed": True,
        "response_committed": True, "headers_sent": True, "body_started": True,
        "late_intervention": False, "connection_aborted": False,
    }
    if any(type(case.get(name)) is not type(value) or case[name] != value
           for name, value in required_outcome.items()):
        raise ClosureError("client allow case contains a contradictory outcome")


def validate_allow_terminal(record: Mapping[str, Any]) -> None:
    expected = {
        "visible_http_status": 200, "original_http_status": 200, "http_status": 0,
        "response_committed": True, "headers_sent": True, "body_started": True,
        "eos_seen": True, "late_intervention": False, "fallback_used": False,
    }
    if any(type(record.get(name)) is not type(value) or record[name] != value
           for name, value in expected.items()):
        raise ClosureError("client allow terminal event contains a contradictory outcome")
    if "transport_result" in record and record["transport_result"] != "http_status":
        raise ClosureError("client allow terminal transport differs")


def validate_allow_phase_outcome(record: Mapping[str, Any]) -> None:
    phase = record["phase"]
    committed = phase == 4
    visible_status = 200 if phase >= 3 else 0
    expected = {
        "original_http_status": visible_status, "visible_http_status": visible_status,
        "http_status": 0, "late_intervention": False,
        "response_committed": committed, "headers_sent": committed,
        "body_started": committed, "eos_seen": phase in (2, 4),
    }
    if any(type(record.get(name)) is not type(value) or record[name] != value
           for name, value in expected.items()):
        raise ClosureError("client allow phase contains a contradictory outcome")
    if "transport_result" in record and record["transport_result"] != "http_status":
        raise ClosureError("client allow phase transport differs")


def validate_allow_forward_outcome(record: Mapping[str, Any]) -> None:
    expected = {
        "phase": 1, "status": "allowed", "http_status": 200,
        "visible_http_status": 200, "response_committed": True,
        "headers_sent": True, "connection_aborted": False,
        "transport_result": "http_status",
    }
    if any(type(record.get(name)) is not type(value) or record[name] != value
           for name, value in expected.items()):
        raise ClosureError("client allow host-forward event contradicts the client outcome")


def validate_allow_event_outcomes(root: Path, reference: Mapping[str, Any],
                                  run_id: str, transaction: str) -> None:
    # The normal trace validator independently enforces bounded event count,
    # identities, phase order and terminal lifecycle before this narrow check.
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    for line in raw.splitlines():
        record = cleanup_event(line, run_id)
        if record["transaction_id"] != transaction:
            continue
        event = record["event"]
        if event == "phase_complete":
            validate_allow_phase_outcome(record)
        elif event == "native_traefik_host_forward":
            validate_allow_forward_outcome(record)
        elif event != "transaction_cleanup":
            raise ClosureError("client allow transaction contains an unrelated host summary")


def validate_native_h1_allow_client(
        root: Path, artifacts: Mapping[str, Any], row: Mapping[str, Any],
        expected_pins: Mapping[str, str], obligation: Mapping[str, Any]) -> None:
    """Attest only the baseline allow client's HTTP outcome and normal transaction.

    This checks producer bytes rather than receipt success assertions. It does
    not attest host/process cleanup, upstream behavior, loaded configuration,
    wire framing, or any deny, CRS, H2, Off or Strict case.
    """
    expected_identity = (
        "pc_traefik_native_uds_p1_allow", "traefik-native-uds", "native-uds",
        "host", "safe", "http1", "no-crs",
    )
    if (identity(row["identity"]) != expected_identity
            or obligation.get("producer_case_id") != "allow_without_marker"
            or row["status"] != "PASS" or row["disposition"] is not None):
        raise ClosureError("client adapter does not cover this obligation")
    exact_fields(artifacts, ("manifest",), "client artifacts")
    reference = require_object(artifacts["manifest"], "manifest reference")
    exact_fields(reference, ("path", "sha256"), "manifest reference")
    manifest = read_artifact(root, reference["path"], reference["sha256"])
    run_id = row["run_id"]
    validate_allow_manifest(manifest, run_id, expected_pins)
    source_ref = manifest_artifact(root, manifest, "source_result_0")
    event_ref = manifest_artifact(root, manifest, "events")
    rules_ref = manifest_artifact(root, manifest, "rules")
    if len({reference["path"], source_ref["path"], event_ref["path"], rules_ref["path"]}) != 4:
        raise ClosureError("client artifacts must have distinct paths")
    if rules_ref["sha256"] != row["ruleset_sha256"]:
        raise ClosureError("client ruleset differs")
    if manifest.get("rules") != [rules_ref["path"]]:
        raise ClosureError("client manifest rules differ from the bound baseline artifact")
    source = read_artifact(root, source_ref["path"], source_ref["sha256"])
    validate_allow_source(source, run_id, expected_pins)
    observation = native_allow_observation(source, run_id, expected_pins)
    validate_allow_case(source, observation)
    transaction = observation["transaction_id"]
    terminals = validate_native_h1_normal_transaction_cleanup(
        root, {name: event_ref[name] for name in ("path", "sha256")}, run_id, [transaction],
    )
    validate_allow_terminal(terminals[transaction])
    validate_allow_event_outcomes(
        root, {name: event_ref[name] for name in ("path", "sha256")}, run_id, transaction,
    )




def collector_optional_revisions(record: Mapping[str, Any], expected_pins: Mapping[str, str]) -> None:
    # These aliases are not mandatory producer fields. A present alias must not
    # contradict the independently selected revisions.
    aliases = {
        "source_revision": "parent_sha", "connector_commit": "parent_sha",
        "framework_revision": "framework_sha", "framework_commit": "framework_sha",
    }
    if any(name in record and record[name] != expected_pins[pin] for name, pin in aliases.items()):
        raise ClosureError("collector optional source revision contradicts selected pins")


def collector_event_record(line, run_id, expected_pins, producer_contract):
    record = cleanup_event(line, run_id)
    collector_optional_revisions(record, expected_pins)
    if producer_contract["event_record_violation"](record, "collector-event") is not None:
        raise ClosureError("collector event violates producer privacy contract")
    fingerprint = json.dumps(record, sort_keys=True, separators=(",", ":"))
    projected = json.dumps(producer_contract["sanitized_event"](dict(record)),
                           sort_keys=True, separators=(",", ":"))
    if fingerprint != projected:
        raise ClosureError("collector event differs from canonical sanitized projection")
    event = record.get("event")
    if not isinstance(event, str) or not TOKEN.fullmatch(event):
        raise ClosureError("collector event kind must be bounded")
    return record, fingerprint


def collector_transaction_inventory(source, transactions, terminals):
    if set(terminals) != transactions or any(count != 1 for count in terminals.values()):
        raise ClosureError("collector transaction terminal inventory differs")
    declared = source.get("transaction_ids")
    if (not isinstance(declared, list) or not declared or len(declared) > 1024
            or any(not isinstance(item, str) or not TOKEN.fullmatch(item) for item in declared)
            or len(declared) != len(set(declared)) or set(declared) != transactions):
        raise ClosureError("collector transaction inventory differs")


def collector_events(root: Path, reference: Mapping[str, Any], run_id: str,
                     source: Mapping[str, Any], expected_pins: Mapping[str, str]) -> set[str]:
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    lines = raw.splitlines()
    count = source.get("event_records")
    if (not lines or len(lines) > 8192 or type(count) is not int or count != len(lines)):
        raise ClosureError("collector event count differs")
    # The source-owned path cannot be supplied by a receipt or artifact.
    producer_contract = runpy.run_path(str(Path(__file__).with_name("collect-no-crs-source.py")))
    transactions: set[str] = set()
    records: set[str] = set()
    terminals: dict[str, int] = {}
    for line in lines:
        record, fingerprint = collector_event_record(line, run_id, expected_pins, producer_contract)
        if fingerprint in records:
            raise ClosureError("collector contains a duplicate event")
        records.add(fingerprint)
        transaction = record["transaction_id"]
        transactions.add(transaction)
        if record["event"] == "transaction_cleanup":
            terminals[transaction] = terminals.get(transaction, 0) + 1
    collector_transaction_inventory(source, transactions, terminals)
    return transactions


def collector_case_inventory(source: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    cases = source.get("cases")
    if not isinstance(cases, list) or not cases or len(cases) > 4096:
        raise ClosureError("collector source cases must be nonempty and bounded")
    result: dict[str, Mapping[str, Any]] = {}
    for raw_case in cases:
        case = require_object(raw_case, "collector source case")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not TOKEN.fullmatch(case_id) or case_id in result:
            raise ClosureError("collector source case identity is missing or duplicated")
        if case.get("status") != "PASS" or case.get("live_executed") is not True:
            raise ClosureError("collector source case contains a failed or unexecuted outcome")
        result[case_id] = case
    return result


def collector_case_observation(case: Mapping[str, Any], observation: Mapping[str, Any]) -> None:
    for name in ("actual_status", "status", "live_executed", "run_id", "source_revision",
                 "request_id", "transaction_id"):
        if type(case.get(name)) is not type(observation.get(name)) or case.get(name) != observation.get(name):
            raise ClosureError("collector source case contradicts its observation")
    status = observation.get("actual_status")
    if type(status) is not int or not 100 <= status <= 599:
        raise ClosureError("collector HTTP observation status must be an integer")
    if observation.get("status") != "PASS":
        raise ClosureError("collector observation contains a failed outcome")



def collector_source_case_roles(cases: Mapping[str, Mapping[str, Any]], observed: set[str]) -> None:
    derived = {
        "phase4_rule_observed", "phase4_end_of_stream_evaluation",
        "phase4_first_byte_before_response_end", "phase4_no_full_response_buffering",
    }
    http_cases: set[str] = set()
    for case_id, case in cases.items():
        request = case.get("request_id")
        transaction = case.get("transaction_id")
        if request is not None or transaction is not None:
            if (not isinstance(request, str) or not TOKEN.fullmatch(request)
                    or not isinstance(transaction, str) or not TOKEN.fullmatch(transaction)
                    or case.get("promotion_allowed") is not True):
                raise ClosureError("collector HTTP source case identity or promotion differs")
            http_cases.add(case_id)
        elif case_id not in derived or case.get("promotion_allowed") is not False:
            raise ClosureError("collector derived source case is not a reviewed non-HTTP summary")
    if http_cases != observed:
        raise ClosureError("collector HTTP source case has no unique observation and manifest entry")


def collector_case_contexts(cases, run_id, expected_pins):
    for case in cases.values():
        collector_optional_revisions(case, expected_pins)
        if "run_id" in case and case["run_id"] != run_id:
            raise ClosureError("collector source case run identity differs")


def collector_observation_identity(observation, case_ids, cases, expected):
    case_id = observation.get("case_id")
    if not isinstance(case_id, str) or not TOKEN.fullmatch(case_id) or case_id in case_ids:
        raise ClosureError("collector observation case is missing or duplicated")
    if case_id not in cases:
        raise ClosureError("collector observation has no source case")
    if any(type(observation.get(name)) is not type(value) or observation[name] != value
           for name, value in expected.items()):
        raise ClosureError("collector observation provenance differs")
    collector_case_observation(cases[case_id], observation)
    return case_id


def collector_observations(source: Mapping[str, Any], manifest: Mapping[str, Any],
                           run_id: str, expected_pins: Mapping[str, str],
                           transactions: set[str]) -> None:
    # The client adapter already checks count, unique request/transaction IDs and
    # the selected allow outcome. This adds collection-wide identity consistency.
    observations = source["executed_request_observations"]
    digest = hashlib.sha256(json.dumps(
        observations, sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    if source.get("executed_request_observations_sha256") != digest:
        raise ClosureError("collector observation digest differs")
    expected = {
        "run_id": run_id, "source_revision": expected_pins["parent_sha"],
        "integration_mode": "native-traefik-middleware",
        "evidence_type": "traefik_http_client_probe", "live_executed": True,
    }
    case_ids: set[str] = set()
    cases = collector_case_inventory(source)
    collector_case_contexts(cases, run_id, expected_pins)
    for observation in observations:
        case_id = collector_observation_identity(observation, case_ids, cases, expected)
        case_ids.add(case_id)
        if observation["transaction_id"] not in transactions:
            raise ClosureError("collector observation transaction has no events")
    if case_ids != set(manifest["cases"]):
        raise ClosureError("collector selected case inventory differs")
    collector_source_case_roles(cases, case_ids)


def validate_native_h1_allow_collector(
        root: Path, artifacts: Mapping[str, Any], row: Mapping[str, Any],
        expected_pins: Mapping[str, str], obligation: Mapping[str, Any]) -> None:
    """Check collection integrity for the narrow Safe H1 allow obligation.

    This reconciles actual producer bytes and inventories. It does not attest
    other cases' runtime semantics or process, socket, wire or config behavior.
    """
    validate_native_h1_allow_client(root, artifacts, row, expected_pins, obligation)
    reference = artifacts["manifest"]
    manifest = read_artifact(root, reference["path"], reference["sha256"])
    source_ref = manifest_artifact(root, manifest, "source_result_0")
    event_ref = manifest_artifact(root, manifest, "events")
    source = read_artifact(root, source_ref["path"], source_ref["sha256"])
    if (source.get("event_metadata_verified") is not True
            or source.get("event_validation_errors") != []
            or source.get("forbidden_event_keys") != []):
        raise ClosureError("collector metadata validation is incomplete")
    collector_optional_revisions(source, expected_pins)
    transactions = collector_events(root, event_ref, row["run_id"], source, expected_pins)
    collector_observations(source, manifest, row["run_id"], expected_pins, transactions)



UPSTREAM_CONTEXT_FIELDS = ("run_id", "source_revision", "framework_revision", "integration_mode")
UPSTREAM_REQUEST_FIELDS = ("case_id", "transaction_id", "request_id", "connection_id")
UPSTREAM_EVENT_FIELDS = {
    "connection_opened": ("connection_id", "socket_identity"),
    "connection_closed": ("connection_id", "socket_closed", "forced_close"),
    "request_started": UPSTREAM_REQUEST_FIELDS,
    "request_received": UPSTREAM_REQUEST_FIELDS + ("declared_body_bytes", "received_body_bytes", "body_complete"),
    "response_write": UPSTREAM_REQUEST_FIELDS + ("response_status", "response_bytes_written",
                                                 "response_write_complete", "terminal_reason"),
    "request_finished": UPSTREAM_REQUEST_FIELDS + ("handler_returned", "response_complete"),
}


def native_upstream_context(record, run_id, expected_pins):
    expected = {"run_id": run_id, "source_revision": expected_pins["parent_sha"],
                "framework_revision": expected_pins["framework_sha"],
                "integration_mode": "native-traefik-middleware"}
    if any(type(record.get(key)) is not type(value) or record[key] != value
           for key, value in expected.items()):
        raise ClosureError("Native upstream context differs")


def native_upstream_expected(terminal):
    rows = terminal["expected_requests"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 256:
        raise ClosureError("Native upstream expected inventory is missing or oversized")
    expected = {}
    for value in rows:
        row = require_object(value, "Native upstream expected request")
        exact_fields(row, ("transaction_id", "case_id", "upstream_allowed"), "Native upstream expected request")
        if (any(not isinstance(row[name], str) or not TOKEN.fullmatch(row[name])
                for name in ("transaction_id", "case_id"))
                or type(row["upstream_allowed"]) is not bool or row["transaction_id"] in expected):
            raise ClosureError("Native upstream expected request identity differs")
        expected[row["transaction_id"]] = row
    return expected


def native_upstream_record(line, sequence, previous_ns, run_id, expected_pins):
    text = decode_json_text(line)
    check_json_depth(text)
    try:
        record = require_object(json.loads(text, object_pairs_hook=unique_json,
                                           parse_constant=reject_json_constant), "Native upstream event")
    except (ValueError, RecursionError) as error:
        raise ClosureError("Native upstream event is not strict JSON") from error
    event = record.get("event")
    if not isinstance(event, str) or event not in UPSTREAM_EVENT_FIELDS:
        raise ClosureError("Native upstream event kind is unsupported")
    fields = UPSTREAM_CONTEXT_FIELDS + ("event", "sequence", "observed_monotonic_ns")
    exact_fields(record, fields + UPSTREAM_EVENT_FIELDS[event], "Native upstream event")
    native_upstream_context(record, run_id, expected_pins)
    if (type(record["sequence"]) is not int or record["sequence"] != sequence
            or type(record["observed_monotonic_ns"]) is not int
            or record["observed_monotonic_ns"] <= previous_ns):
        raise ClosureError("Native upstream event ordering differs")
    return record


def native_upstream_connection(record, connections):
    token = record["connection_id"]
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ClosureError("Native upstream connection token is invalid")
    if record["event"] == "connection_opened":
        observed = require_object(record["socket_identity"], "Native upstream socket identity")
        exact_fields(observed, ("device", "inode"), "Native upstream socket identity")
        if (token in connections or len(connections) >= 256
                or type(observed["device"]) is not int or observed["device"] < 0
                or type(observed["inode"]) is not int or observed["inode"] <= 0):
            raise ClosureError("Native upstream socket identity is invalid or duplicated")
        connections[token] = {"socket_identity": observed, "closed": False, "active": None, "requests": 0}
    elif token not in connections or connections[token]["closed"]:
        raise ClosureError("Native upstream event uses an unknown or closed connection")
    return connections[token]


def native_upstream_request_outcome(record):
    event = record["event"]
    if event == "request_received":
        lengths = (record["declared_body_bytes"], record["received_body_bytes"])
        if (any(type(value) is not int or not 0 <= value <= 65536 for value in lengths)
                or lengths[0] != lengths[1] or record["body_complete"] is not True):
            raise ClosureError("Native upstream request body is incomplete")
    elif event == "response_write":
        if (type(record["response_status"]) is not int or record["response_status"] != 200
                or type(record["response_bytes_written"]) is not int
                or not 0 < record["response_bytes_written"] <= 65536
                or record["response_write_complete"] is not True
                or record["terminal_reason"] != "writes_completed"):
            raise ClosureError("Native upstream response write is incomplete")
    elif event == "request_finished":
        if record["handler_returned"] is not True or record["response_complete"] is not True:
            raise ClosureError("Native upstream handler did not finish normally")


def native_upstream_request(record, connection, expected, requests):
    transaction = record["transaction_id"]
    declared = expected.get(transaction) if isinstance(transaction, str) else None
    if (declared is None or declared["upstream_allowed"] is not True
            or record["case_id"] != declared["case_id"] or record["request_id"] != transaction):
        raise ClosureError("Native upstream request is foreign or forbidden")
    event = record["event"]
    if event == "request_started":
        if transaction in requests or connection["active"] is not None:
            raise ClosureError("Native upstream request overlaps or repeats")
        requests[transaction] = {"connection_id": record["connection_id"], "stage": 0}
        connection["active"] = transaction
        connection["requests"] += 1
    else:
        request = requests.get(transaction)
        stages = {"request_received": 0, "response_write": 1, "request_finished": 2}
        if (request is None or connection["active"] != transaction
                or request["connection_id"] != record["connection_id"] or request["stage"] != stages[event]):
            raise ClosureError("Native upstream request lifecycle ordering differs")
        native_upstream_request_outcome(record)
        request["stage"] += 1
        if event == "request_finished":
            connection["active"] = None


def native_upstream_terminal_connections(terminal, connections):
    rows = terminal["connections"]
    if not isinstance(rows, list) or len(rows) != len(connections) or not rows:
        raise ClosureError("Native upstream terminal connection inventory differs")
    observed = set()
    for value in rows:
        row = require_object(value, "Native upstream terminal connection")
        exact_fields(row, ("connection_id", "socket_identity", "socket_closed", "forced_close",
                           "handler_thread_stopped"), "Native upstream terminal connection")
        token = row["connection_id"]
        if not isinstance(token, str) or token in observed or token not in connections:
            raise ClosureError("Native upstream terminal connection identity differs")
        observed.add(token)
        connection = connections[token]
        if (json.dumps(row["socket_identity"], sort_keys=True) != json.dumps(connection["socket_identity"], sort_keys=True)
                or not connection["closed"]
                or connection["active"] is not None or not connection["requests"]
                or row["socket_closed"] is not True or row["forced_close"] is not False
                or row["handler_thread_stopped"] is not True):
            raise ClosureError("Native upstream connection or handler was not closed normally")


def validate_native_upstream_receipts(root, event_reference, terminal_reference, run_id, expected_pins):
    """Replay payload-free fixture events and reconcile every terminal identity.

    This checks completed reads/writes, normal connection closes, handler/thread
    termination and the declared blocked-request inventory. It attests neither
    host configuration loading nor connector runtime support by itself.
    """
    for reference in (event_reference, terminal_reference):
        exact_fields(reference, ("path", "sha256"), "Native upstream artifact reference")
    if event_reference["path"] == terminal_reference["path"]:
        raise ClosureError("Native upstream artifacts must have distinct paths")
    terminal = read_artifact(root, terminal_reference["path"], terminal_reference["sha256"])
    fields = ("schema_version", "evidence_type", "artifact_scope", "expected_requests", "observed_request_ids",
              "connections", "server_thread_stopped", "listener_socket_closed", "identity_inventory_verified",
              "cleanup_verified", "events_sha256", "events_records", "errors", "status", "canonical_evidence",
              "capability_promotion")
    exact_fields(terminal, UPSTREAM_CONTEXT_FIELDS + fields, "Native upstream terminal")
    native_upstream_context(terminal, run_id, expected_pins)
    required = {"schema_version": 1, "evidence_type": "native_fixture_upstream_metadata",
                "artifact_scope": "payload_free_per_request_fixture", "server_thread_stopped": True,
                "listener_socket_closed": True, "identity_inventory_verified": True, "cleanup_verified": True,
                "errors": [], "status": "PASS", "canonical_evidence": False, "capability_promotion": "not_permitted"}
    if any(type(terminal[name]) is not type(value) or terminal[name] != value for name, value in required.items()):
        raise ClosureError("Native upstream terminal contains an incomplete or promoted outcome")
    raw = read_artifact_bytes(root, event_reference["path"], event_reference["sha256"])
    lines = raw.splitlines()
    if (not 1 <= len(lines) <= 2048 or any(not line or len(line) > 4096 for line in lines)
            or type(terminal["events_records"]) is not int or terminal["events_records"] != len(lines)
            or terminal["events_sha256"] != event_reference["sha256"]):
        raise ClosureError("Native upstream event count or digest differs")
    expected = native_upstream_expected(terminal)
    connections, requests = replay_native_upstream_events(lines, run_id, expected_pins, expected)
    allowed = {key for key, value in expected.items() if value["upstream_allowed"]}
    if (not allowed or set(requests) != allowed or any(value["stage"] != 3 for value in requests.values())
            or terminal["observed_request_ids"] != sorted(allowed)):
        raise ClosureError("Native upstream request inventory is incomplete")
    native_upstream_terminal_connections(terminal, connections)
    return terminal



def replay_native_upstream_events(lines, run_id, expected_pins, expected):
    connections, requests = {}, {}
    previous_ns = 0
    for sequence, line in enumerate(lines, 1):
        record = native_upstream_record(line, sequence, previous_ns, run_id, expected_pins)
        previous_ns = record["observed_monotonic_ns"]
        connection = native_upstream_connection(record, connections)
        event = record["event"]
        if event == "connection_closed":
            if (record["socket_closed"] is not True or record["forced_close"] is not False
                    or connection["active"] is not None):
                raise ClosureError("Native upstream connection closed before normal request completion")
            connection["closed"] = True
        elif event != "connection_opened":
            native_upstream_request(record, connection, expected, requests)
    return connections, requests


def native_allow_manifest_source(root, artifacts, row, expected_pins, obligation):
    validate_native_h1_allow_client(root, artifacts, row, expected_pins, obligation)
    reference = artifacts["manifest"]
    manifest = read_artifact(root, reference["path"], reference["sha256"])
    source_ref = manifest_artifact(root, manifest, "source_result_0")
    return manifest, read_artifact(root, source_ref["path"], source_ref["sha256"])


def native_fixed_manifest_reference(root, manifest, name, path):
    reference = manifest_artifact(root, manifest, name)
    if reference["path"] != path:
        raise ClosureError("Native support artifact differs from its fixed canonical path")
    return {key: reference[key] for key in ("path", "sha256")}


def validate_native_h1_allow_upstream(root, artifacts, row, expected_pins, obligation):
    """Bind the baseline allow request to independently replayed upstream bytes."""
    manifest, source = native_allow_manifest_source(root, artifacts, row, expected_pins, obligation)
    event_ref = native_fixed_manifest_reference(root, manifest, "native_upstream_receipts",
                                                "inventory/native-upstream-receipts.jsonl")
    terminal_ref = native_fixed_manifest_reference(root, manifest, "native_upstream_terminal",
                                                   "inventory/native-upstream-terminal.json")
    terminal = validate_native_upstream_receipts(root, event_ref, terminal_ref, row["run_id"], expected_pins)
    observation = native_allow_observation(source, row["run_id"], expected_pins)
    expected = native_upstream_expected(terminal).get(observation["transaction_id"])
    if expected != {"transaction_id": observation["transaction_id"],
                    "case_id": "allow_without_marker", "upstream_allowed": True}:
        raise ClosureError("Native allow observation differs from the upstream request")


def validate_native_h1_allow_cleanup(root, artifacts, row, expected_pins, obligation):
    """Replay the selected transaction and every owned process/fixture/path cleanup.

    Snapshot bytes bind the removed resource paths without claiming those configs
    were loaded. Config and engine admission remain separate required proofs.
    """
    validate_native_h1_allow_upstream(root, artifacts, row, expected_pins, obligation)
    validate_native_h1_allow_collector(root, artifacts, row, expected_pins, obligation)
    manifest, source = native_allow_manifest_source(root, artifacts, row, expected_pins, obligation)
    snapshot_ref = native_fixed_manifest_reference(root, manifest, "native_config_snapshot",
                                                   "inventory/native-config-snapshot.json")
    host = source["hostruntime_observations"]
    snapshot = validate_native_generated_config_snapshot(root, snapshot_ref, row["run_id"],
                                                          expected_pins, host.get("config"))
    process_ref = native_fixed_manifest_reference(root, manifest, "native_process_terminal",
                                                  "inventory/native-process-terminal.json")
    filesystem_ref = native_fixed_manifest_reference(root, manifest, "native_filesystem_cleanup",
                                                     "inventory/native-filesystem-cleanup.json")
    validate_native_h1_process_terminals(root, process_ref, row["run_id"], expected_pins, host.get("process"))
    validate_native_filesystem_cleanup(root, filesystem_ref, row["run_id"], expected_pins,
                                       snapshot["context"]["runtime_root"], snapshot["context"]["engine_socket"])


def apache_catalog_contract(row: Mapping[str, Any], obligation: Mapping[str, Any]) -> tuple[str, str]:
    """Admit only the four registered Apache-only structural identities."""
    selected = row["identity"]
    profiles = {
        ("traefik-native-uds", "native-uds"): "traefik_native_h1_v1",
        ("traefik-forwardauth", "classic-mrc1-response-observer"): "traefik_mrc1_h1_v1",
    }
    profile = profiles.get((selected["logical_profile"], selected["implementation_variant"]))
    case_id = obligation.get("source_catalog_case_id")
    if (profile is None or case_id not in {"apache_phase4_off_sentinel", "apache_phase4_off_deny"}
            or selected["obligation_id"] != "catalog:" + case_id
            or selected["evidence_layer"] != "catalog-host" or selected["mode"] != "safe"
            or selected["downstream_protocol"] != "http1" or selected["fixture_variant"] != "no-crs"
            or row["status"] != "NOT_APPLICABLE"
            or obligation.get("structural_condition") != "catalog_case_outside_selected_host_contract"
            or obligation.get("producer_case_id") != case_id):
        raise ClosureError("unsupported Apache catalog structural identity")
    return case_id, profile


def current_apache_catalog_bytes() -> bytes:
    """Read the fixed checkout catalog, never a receipt-selected source path."""
    source = Path(__file__).resolve().parents[4] / "tests/cases/no-crs-baseline/catalog.json"
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in source.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        leaf = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(leaf, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ClosureError("checkout catalog is not a regular file")
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    except OSError as exc:
        raise ClosureError("checkout catalog could not be read safely") from exc
    finally:
        os.close(directory)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ClosureError("checkout catalog exceeds size limit")
    return raw


def apache_catalog_selection(case: Mapping[str, Any], capabilities: Mapping[str, Any],
                             profile: str) -> Mapping[str, Any]:
    # This fixed trusted module has a __main__ guard. Artifact bytes are never
    # interpreted as code; replay uses the actual checkout selector implementation.
    selector = Path(__file__).resolve().parents[4] / "ci/checks/catalog/no_crs_baseline.py"
    module = runpy.run_path(str(selector), run_name="chat07_catalog_selector")
    module["validate_named_selection"](profile, "traefik", "no_crs_baseline", "full_lifecycle", "http1")
    host = {"traefik_native_h1_v1": "native-middleware",
            "traefik_mrc1_h1_v1": "classic-mrc1-response-observer"}[profile]
    module["validate_selection_host_profile"](profile, host)
    catalog = json.loads(current_apache_catalog_bytes(), object_pairs_hook=unique_json,
                         parse_constant=reject_json_constant)
    named = module["selected_catalog_cases"](catalog, "no_crs_baseline", profile)
    selected_ids = [record["case_id"] for record in named]
    if case["case_id"] in selected_ids:
        raise ClosureError("Apache-only case entered the named Traefik selection")
    selection = module["select_catalog_case"](case, capabilities, "http1", "traefik")
    return {**selection, "named_selection_case_ids": selected_ids}


def apache_catalog_source(root, catalog_ref, case_id):
    raw = read_artifact_bytes(root, catalog_ref["path"], catalog_ref["sha256"])
    if raw != current_apache_catalog_bytes():
        raise ClosureError("structural catalog differs from the current checkout bytes")
    catalog = read_artifact(root, catalog_ref["path"], catalog_ref["sha256"])
    cases = catalog.get("cases")
    if not isinstance(cases, list):
        raise ClosureError("structural catalog has no cases")
    matches = [case for case in cases if isinstance(case, dict) and case.get("case_id") == case_id]
    if len(matches) != 1 or matches[0].get("connectors") != ["apache"]:
        raise ClosureError("structural catalog case is not uniquely Apache-only")
    return matches[0]


def apache_admission_context(admission, row, expected_pins, profile, catalog_digest):
    exact_fields(admission, ("schema_version", "identity", "pins", "run_id", "ruleset_sha256",
                             "catalog_sha256", "connector", "selection_profile", "artifact_profile",
                             "evidence_stage", "downstream_protocol", "capabilities", "selection"),
                 "catalog admission")
    expected = {
        "schema_version": 1, "identity": row["identity"], "pins": dict(expected_pins),
        "run_id": row["run_id"], "ruleset_sha256": row["ruleset_sha256"],
        "catalog_sha256": catalog_digest, "connector": "traefik",
        "selection_profile": profile, "artifact_profile": "full_lifecycle",
        "evidence_stage": "no_crs_baseline", "downstream_protocol": "http1",
    }
    if any(json.dumps(admission[name], sort_keys=True) != json.dumps(value, sort_keys=True)
           for name, value in expected.items()):
        raise ClosureError("catalog admission context differs")


def apache_admission_replay(admission, case):
    capabilities = require_object(admission["capabilities"], "admission capabilities")
    required = case.get("required_capabilities")
    if (not isinstance(required, list) or set(capabilities) != set(required)
            or any(value not in ("supported_and_verified", "supported_not_verified", "unsupported")
                   for value in capabilities.values())):
        raise ClosureError("catalog admission capability inputs differ")
    replay = apache_catalog_selection(case, capabilities, admission["selection_profile"])
    if (replay.get("selection_status") != "NOT_APPLICABLE"
            or replay.get("selection_reason") != "requires connector ['apache']"
            or json.dumps(admission["selection"], sort_keys=True) != json.dumps(replay, sort_keys=True)):
        raise ClosureError("catalog admission does not match actual selector rejection")


def validate_apache_catalog_structural(
        root: Path, artifacts: Mapping[str, Any], row: Mapping[str, Any],
        expected_pins: Mapping[str, str], obligation: Mapping[str, Any]) -> None:
    """Replay source-level connector exclusion; this proves no host execution."""
    case_id, profile = apache_catalog_contract(row, obligation)
    exact_fields(artifacts, ("catalog", "admission"), "Apache structural artifacts")
    catalog_ref = require_object(artifacts["catalog"], "catalog reference")
    admission_ref = require_object(artifacts["admission"], "admission reference")
    for reference in (catalog_ref, admission_ref):
        exact_fields(reference, ("path", "sha256"), "structural artifact reference")
    case = apache_catalog_source(root, catalog_ref, case_id)
    admission = read_artifact(root, admission_ref["path"], admission_ref["sha256"])
    apache_admission_context(admission, row, expected_pins, profile, catalog_ref["sha256"])
    apache_admission_replay(admission, case)



NGINX_ONLY_ADMISSION_CASE_IDS = frozenset({
    "missing_rules_file", "invalid_rule_syntax", "unknown_config_key", "invalid_boolean",
    "invalid_status", "invalid_size", "unsafe_event_path", "phase4_invalid_scope_file",
    "phase4_wildcard_scope_rejected",
})


def nginx_admission_contract(row, obligation):
    """Admit exactly the registered NGINX configuration cases outside Traefik H1."""
    selected = row["identity"]
    profiles = {
        ("traefik-native-uds", "native-uds"): "traefik_native_h1_v1",
        ("traefik-forwardauth", "classic-mrc1-response-observer"): "traefik_mrc1_h1_v1",
    }
    profile = profiles.get((selected["logical_profile"], selected["implementation_variant"]))
    case_id = obligation.get("source_catalog_case_id")
    if (profile is None or case_id not in NGINX_ONLY_ADMISSION_CASE_IDS
            or selected["obligation_id"] != "catalog:" + case_id
            or selected["evidence_layer"] != "catalog-admission" or selected["mode"] != "safe"
            or selected["downstream_protocol"] != "http1" or selected["fixture_variant"] != "no-crs"
            or row["status"] != "NOT_APPLICABLE"
            or obligation.get("structural_condition") != "catalog_case_outside_selected_host_contract"
            or obligation.get("producer_case_id") != case_id):
        raise ClosureError("unsupported NGINX-only catalog admission identity")
    return case_id, profile


def nginx_admission_catalog_source(root, catalog_ref, case_id):
    raw = read_artifact_bytes(root, catalog_ref["path"], catalog_ref["sha256"])
    if raw != current_apache_catalog_bytes():
        raise ClosureError("structural catalog differs from the current checkout bytes")
    catalog = read_artifact(root, catalog_ref["path"], catalog_ref["sha256"])
    cases = catalog.get("cases")
    if not isinstance(cases, list):
        raise ClosureError("structural catalog has no cases")
    matches = [case for case in cases if isinstance(case, dict) and case.get("case_id") == case_id]
    if len(matches) != 1:
        raise ClosureError("NGINX-only admission case is missing or ambiguous")
    return matches[0]


def nginx_admission_selection(case, capabilities, profile):
    """Replay both the closed invocation contract and the selected Traefik route."""
    selector = Path(__file__).resolve().parents[4] / "ci/checks/catalog/no_crs_baseline.py"
    module = runpy.run_path(str(selector), run_name="chat07_nginx_admission_selector")
    module["validate_named_selection"](profile, "traefik", "no_crs_baseline", "full_lifecycle", "http1")
    host = {"traefik_native_h1_v1": "native-middleware",
            "traefik_mrc1_h1_v1": "classic-mrc1-response-observer"}[profile]
    module["validate_selection_host_profile"](profile, host)
    invocations = require_object(case.get("config_invocations"), "configuration invocations")
    if (set(invocations) not in ({"nginx"}, {"nginx", "envoy"}) or case.get("phase") != 0
            or module["config_invocation_contract_errors"](case)
            or module["config_invocation_for_case"](case, "traefik") is not None):
        raise ClosureError("catalog admission is not the fixed non-Traefik invocation contract")
    catalog = json.loads(current_apache_catalog_bytes(), object_pairs_hook=unique_json,
                         parse_constant=reject_json_constant)
    named = module["selected_catalog_cases"](catalog, "no_crs_baseline", profile)
    selected_ids = [record["case_id"] for record in named]
    if case["case_id"] in selected_ids:
        raise ClosureError("NGINX-only admission case entered the named Traefik selection")
    selection = module["select_catalog_case"](case, capabilities, "http1", "traefik")
    if "config_invocation" in selection:
        raise ClosureError("NGINX-only admission acquired a Traefik config invocation")
    return {**selection, "named_selection_case_ids": selected_ids,
            "config_contract_connectors": sorted(invocations),
            "config_contract_validated": True, "traefik_config_invocation_available": False}


def validate_nginx_admission_structural(root, artifacts, row, expected_pins, obligation):
    """Prove this catalog contract is outside the named route, never host behavior."""
    case_id, profile = nginx_admission_contract(row, obligation)
    exact_fields(artifacts, ("catalog", "admission"), "NGINX admission structural artifacts")
    catalog_ref = require_object(artifacts["catalog"], "catalog reference")
    admission_ref = require_object(artifacts["admission"], "admission reference")
    for reference in (catalog_ref, admission_ref):
        exact_fields(reference, ("path", "sha256"), "structural artifact reference")
    case = nginx_admission_catalog_source(root, catalog_ref, case_id)
    admission = read_artifact(root, admission_ref["path"], admission_ref["sha256"])
    apache_admission_context(admission, row, expected_pins, profile, catalog_ref["sha256"])
    capabilities = require_object(admission["capabilities"], "admission capabilities")
    expected_capabilities = dict.fromkeys(case["required_capabilities"], "unsupported")
    if capabilities != expected_capabilities:
        raise ClosureError("NGINX-only admission replay must not claim verified capabilities")
    replay = nginx_admission_selection(case, capabilities, profile)
    if json.dumps(admission["selection"], sort_keys=True) != json.dumps(replay, sort_keys=True):
        raise ClosureError("NGINX-only admission differs from actual closed selector replay")


def validate_catalog_structural(root, artifacts, row, expected_pins, obligation):
    if row["identity"]["evidence_layer"] == "catalog-admission":
        validate_nginx_admission_structural(root, artifacts, row, expected_pins, obligation)
    else:
        validate_apache_catalog_structural(root, artifacts, row, expected_pins, obligation)


def write_structural_artifact(root: Path, name: str, raw: bytes) -> dict[str, str]:
    """Create one private fixed-name artifact without replacing existing evidence."""
    if not TOKEN.fullmatch(name) or len(raw) > MAX_ARTIFACT_BYTES:
        raise ClosureError("structural output name or size is invalid")
    directory = open_artifact_root(root)
    try:
        leaf = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                       0o600, dir_fd=directory)
        with os.fdopen(leaf, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(directory)
    return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}


def produce_apache_catalog_structural(root, obligation, selected_pins, run_id, ruleset_sha256):
    """Record independently replayed Apache-only source/selector exclusion."""
    return produce_catalog_structural(root, obligation, selected_pins, run_id, ruleset_sha256,
                                      nginx_admission=False)


def produce_nginx_admission_structural(root, obligation, selected_pins, run_id, ruleset_sha256):
    """Record a fixed NGINX-only invocation outside the named Traefik H1 route."""
    return produce_catalog_structural(root, obligation, selected_pins, run_id, ruleset_sha256,
                                      nginx_admission=True)


def produce_catalog_structural(root, obligation, selected_pins, run_id, ruleset_sha256,
                               *, nginx_admission):
    """Write original source and actual selector replay, then validate both receipts."""
    validate_obligation_mapping(obligation)
    expected_pins = pins(selected_pins)
    row = {"identity": {name: obligation[name] for name in IDENTITY_FIELDS},
           "pins": expected_pins, "run_id": run_id, "ruleset_sha256": ruleset_sha256,
           "status": "NOT_APPLICABLE", "proofs": {}, "disposition": {
               "condition": "catalog_case_outside_selected_host_contract", "verified": True}}
    identity(row["identity"])
    if (obligation["mapping_state"] != "reviewed" or not isinstance(run_id, str)
            or not TOKEN.fullmatch(run_id) or not isinstance(ruleset_sha256, str)
            or not DIGEST.fullmatch(ruleset_sha256)):
        raise ClosureError("structural producer requires reviewed mapping and exact run context")
    contract = nginx_admission_contract if nginx_admission else apache_catalog_contract
    case_id, profile = contract(row, obligation)
    raw = current_apache_catalog_bytes()
    catalog = json.loads(raw, object_pairs_hook=unique_json, parse_constant=reject_json_constant)
    matches = [case for case in catalog["cases"] if case.get("case_id") == case_id]
    if len(matches) != 1 or (not nginx_admission and matches[0].get("connectors") != ["apache"]):
        raise ClosureError("structural producer requires one fixed source case")
    case = matches[0]
    # These are conservative replay inputs, never a runtime capability claim.
    capabilities = dict.fromkeys(case["required_capabilities"], "unsupported")
    select = nginx_admission_selection if nginx_admission else apache_catalog_selection
    selection = select(case, capabilities, profile)
    prefix = profile + "-" + case_id
    catalog_ref = write_structural_artifact(root, prefix + "-catalog.json", raw)
    admission = {"schema_version": 1, "identity": row["identity"], "pins": expected_pins,
                 "run_id": run_id, "ruleset_sha256": ruleset_sha256,
                 "catalog_sha256": catalog_ref["sha256"], "connector": "traefik",
                 "selection_profile": profile, "artifact_profile": "full_lifecycle",
                 "evidence_stage": "no_crs_baseline", "downstream_protocol": "http1",
                 "capabilities": capabilities, "selection": selection}
    admission_ref = write_structural_artifact(
        root, prefix + "-admission.json", json.dumps(admission, sort_keys=True).encode())
    for kind in ("source", "admission"):
        receipt = {"schema_version": 2, "identity": row["identity"], "pins": expected_pins,
                   "run_id": run_id, "ruleset_sha256": ruleset_sha256,
                   "producer_case_id": case_id, "kind": kind, "status": "PASS",
                   "observed": True, "validated": True,
                   "condition": row["disposition"]["condition"],
                   "artifacts": {"catalog": catalog_ref, "admission": admission_ref}}
        row["proofs"][kind] = write_structural_artifact(
            root, prefix + "-" + kind + "-receipt.json", json.dumps(receipt, sort_keys=True).encode())
    validate_row(row, obligation, root, expected_pins)
    return row


def validate_obligation_mapping(row: Mapping[str, Any]) -> None:
    if row.get("mapping_state") not in ("reviewed", "unresolved"):
        raise ClosureError("invalid producer mapping state")
    if row["mapping_state"] == "reviewed" and not TOKEN.fullmatch(str(row.get("producer_case_id") or "")):
        raise ClosureError("reviewed producer mapping is missing")
    proofs = row.get("required_proofs")
    if not isinstance(proofs, list) or not proofs or len(set(proofs)) != len(proofs):
        raise ClosureError("obligation proof set is invalid")
    if any(not isinstance(kind, str) or not TOKEN.fullmatch(kind) for kind in proofs):
        raise ClosureError("obligation proof kind is invalid")


def registry_obligations(registry: Mapping[str, Any]) -> dict[tuple[str, ...], Mapping[str, Any]]:
    if registry.get("schema_version") != 1 or registry.get("scope") != "chat07-full-closure":
        raise ClosureError("unsupported Chat07 obligation registry")
    if registry.get("identity_fields") != list(IDENTITY_FIELDS):
        raise ClosureError("registry identity contract differs")
    rows = registry.get("obligations")
    if not isinstance(rows, list) or not rows:
        raise ClosureError("registry obligations must be a nonempty list")
    expected: dict[tuple[str, ...], Mapping[str, Any]] = {}
    for raw_row in rows:
        row = require_object(raw_row, "obligation")
        key = identity({name: row.get(name) for name in IDENTITY_FIELDS})
        if key in expected:
            raise ClosureError("duplicate registry obligation")
        validate_obligation_mapping(row)
        expected[key] = row
    return expected


def validate_receipt_context(receipt, row, kind, expected_pins, obligation):
    artifact_receipt = type(receipt.get("schema_version")) is int and receipt["schema_version"] == 2
    extra_fields = ("artifacts",) if artifact_receipt else ()
    exact_fields(receipt, ("schema_version", "identity", "pins", "run_id", "ruleset_sha256",
                           "producer_case_id", "kind", "status", "observed", "validated", "condition") + extra_fields, "receipt")
    if (type(receipt.get("schema_version")) is not int
            or receipt["schema_version"] not in (1, 2) or receipt.get("kind") != kind):
        raise ClosureError("receipt kind or schema differs")
    if identity(receipt["identity"]) != identity(row["identity"]) or pins(receipt["pins"]) != expected_pins:
        raise ClosureError("receipt identity or revisions differ")
    for name in ("run_id", "ruleset_sha256"):
        if receipt.get(name) != row[name]:
            raise ClosureError(f"receipt {name} differs")
    if receipt.get("producer_case_id") != obligation["producer_case_id"]:
        raise ClosureError("receipt producer mapping differs")
    disposition = row["disposition"]
    condition = disposition["condition"] if isinstance(disposition, dict) else None
    if receipt.get("condition") != condition:
        raise ClosureError("receipt structural condition differs")
    if receipt.get("status") != "PASS" or receipt.get("observed") is not True or receipt.get("validated") is not True:
        raise ClosureError("receipt is not an observed and validated PASS")
    return artifact_receipt


def validate_receipt(receipt: Mapping[str, Any], row: Mapping[str, Any], kind: str,
                     expected_pins: Mapping[str, str], obligation: Mapping[str, Any],
                     root: Path) -> None:
    artifact_receipt = validate_receipt_context(receipt, row, kind, expected_pins, obligation)
    adapters = {"client": validate_native_h1_allow_client, "collector": validate_native_h1_allow_collector,
                "upstream": validate_native_h1_allow_upstream, "cleanup": validate_native_h1_allow_cleanup}
    if row["status"] == "NOT_APPLICABLE":
        adapters.update(source=validate_catalog_structural, admission=validate_catalog_structural)
    if artifact_receipt and kind in adapters:
        adapters[kind](root, require_object(receipt["artifacts"], kind + " artifacts"),
                       row, expected_pins, obligation)
        return
    # Other proof kinds and metadata-only receipts remain unverified.
    raise ClosureError(f"independent artifact validation is unavailable for proof kind: {kind}")


def validate_row(row: Mapping[str, Any], obligation: Mapping[str, Any], root: Path,
                 expected_pins: Mapping[str, str]) -> None:
    exact_fields(row, ("identity", "pins", "run_id", "ruleset_sha256", "status", "proofs", "disposition"), "row")
    if pins(row["pins"]) != expected_pins:
        raise ClosureError("row revisions differ from closure pins")
    if not isinstance(row["run_id"], str) or not TOKEN.fullmatch(row["run_id"]):
        raise ClosureError("row run_id must be bounded")
    if not isinstance(row["ruleset_sha256"], str) or not DIGEST.fullmatch(row["ruleset_sha256"]):
        raise ClosureError("row ruleset SHA-256 is missing")
    if obligation["mapping_state"] != "reviewed":
        raise ClosureError("required obligation has an unresolved producer mapping")
    status = row["status"]
    if status not in ("PASS", "NOT_APPLICABLE"):
        raise ClosureError("required obligation was not successfully executed")
    required = obligation["required_proofs"]
    if status == "NOT_APPLICABLE":
        disposition = require_object(row["disposition"], "structural disposition")
        exact_fields(disposition, ("condition", "verified"), "structural disposition")
        if (not obligation.get("structural_condition")
                or disposition["condition"] != obligation["structural_condition"]
                or disposition["verified"] is not True):
            raise ClosureError("structural exclusion is not registered and verified")
        required = ["source", "admission"]
    elif row["disposition"] is not None:
        raise ClosureError("PASS must not carry a structural exclusion")
    proof_map = require_object(row["proofs"], "proofs")
    if set(proof_map) != set(required):
        raise ClosureError("row proof set differs from required dimensions")
    for kind in required:
        reference = require_object(proof_map[kind], "proof reference")
        exact_fields(reference, ("path", "sha256"), "proof reference")
        receipt = read_artifact(root, reference["path"], reference["sha256"])
        validate_receipt(receipt, row, kind, expected_pins, obligation, root)


def validate_bundle(bundle: Mapping[str, Any], root: Path,
                    registry: Mapping[str, Any], selected_pins: Mapping[str, str]) -> dict[str, Any]:
    """Return a bounded summary; every gap keeps the full closure non-PASS."""
    expected = registry_obligations(registry)
    exact_fields(bundle, ("schema_version", "scope", "pins", "registry_sha256", "rows"), "bundle")
    if bundle["schema_version"] != 1 or bundle["scope"] != "chat07-full-closure":
        raise ClosureError("unsupported closure bundle")
    expected_pins = pins(selected_pins)
    if pins(bundle["pins"]) != expected_pins:
        raise ClosureError("bundle revisions differ from the selected closure revisions")
    registry_digest = hashlib.sha256(json.dumps(registry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if bundle["registry_sha256"] != registry_digest:
        raise ClosureError("bundle registry digest differs")
    rows = bundle["rows"]
    if not isinstance(rows, list):
        raise ClosureError("bundle rows must be a list")
    seen: set[tuple[str, ...]] = set()
    errors: list[str] = []
    not_executed = 0
    for index, value in enumerate(rows):
        try:
            row = require_object(value, "row")
            key = identity(row.get("identity"))
            if key in seen:
                raise ClosureError("duplicate closure identity")
            seen.add(key)
            if key not in expected:
                raise ClosureError("unexpected closure identity")
            not_executed += row.get("status") == "NOT_EXECUTED"
            validate_row(row, expected[key], root, expected_pins)
        except (ClosureError, TypeError) as exc:
            errors.append(f"row[{index}]: {exc}")
    missing = len(set(expected) - seen)
    if missing:
        errors.append(f"missing required obligations: {missing}")
    return {"schema_version": 1, "scope": "chat07-full-closure",
            "status": "PASS" if not errors else "BLOCKED",
            "required_obligations": len(expected), "submitted_rows": len(rows),
            "missing_obligations": missing, "not_executed": int(not_executed),
            "errors": errors, "artifact_adapters_ready": False,
            "production_ready": False, "full_matrix_ready": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument(
        "--artifact-root", type=Path, required=True,
        help="existing absolute artifact directory at or below the independently configured BUILD_ROOT",
    )
    parser.add_argument("--parent-sha", required=True)
    parser.add_argument("--framework-sha", required=True)
    parser.add_argument("--mrts-sha", required=True)
    args = parser.parse_args(argv)
    try:
        registry = json.loads(REGISTRY.read_bytes(), object_pairs_hook=unique_json)
        bundle = json.loads(args.bundle.read_bytes(), object_pairs_hook=unique_json)
        selected_pins = dict(zip(PIN_FIELDS, (args.parent_sha, args.framework_sha, args.mrts_sha)))
        result = validate_bundle(require_object(bundle, "bundle"), args.artifact_root, registry, selected_pins)
    except (ClosureError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        result = {"status": "BLOCKED", "errors": [str(exc)]}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
