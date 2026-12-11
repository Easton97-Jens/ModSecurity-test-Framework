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


def read_artifact(root: Path, relative: Any, digest: Any) -> dict[str, Any]:
    raw = read_artifact_bytes(root, relative, digest)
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


def collector_events(root: Path, reference: Mapping[str, Any], run_id: str,
                     source: Mapping[str, Any], expected_pins: Mapping[str, str]) -> set[str]:
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    lines = raw.splitlines()
    count = source.get("event_records")
    if (not lines or len(lines) > 8192 or type(count) is not int or count != len(lines)):
        raise ClosureError("collector event count differs")
    # Reuse the producer's reviewed privacy contract from this checkout.
    # The source-owned path cannot be supplied by a receipt or artifact.
    producer_contract = runpy.run_path(str(Path(__file__).with_name(
        "collect-no-crs-source.py",
    )))
    privacy_check = producer_contract["event_record_violation"]
    project_event = producer_contract["sanitized_event"]
    transactions: set[str] = set()
    records: set[str] = set()
    terminals: dict[str, int] = {}
    for line in lines:
        record = cleanup_event(line, run_id)
        collector_optional_revisions(record, expected_pins)
        if privacy_check(record, "collector-event") is not None:
            raise ClosureError("collector event violates producer privacy contract")
        fingerprint = json.dumps(record, sort_keys=True, separators=(",", ":"))
        projected = json.dumps(project_event(dict(record)), sort_keys=True, separators=(",", ":"))
        if fingerprint != projected:
            raise ClosureError("collector event differs from canonical sanitized projection")
        if fingerprint in records:
            raise ClosureError("collector contains a duplicate event")
        records.add(fingerprint)
        event = record.get("event")
        if not isinstance(event, str) or not TOKEN.fullmatch(event):
            raise ClosureError("collector event kind must be bounded")
        transaction = record["transaction_id"]
        transactions.add(transaction)
        if event == "transaction_cleanup":
            terminals[transaction] = terminals.get(transaction, 0) + 1
    if set(terminals) != transactions or any(count != 1 for count in terminals.values()):
        raise ClosureError("collector transaction terminal inventory differs")
    declared = source.get("transaction_ids")
    if (not isinstance(declared, list) or not declared or len(declared) > 1024
            or any(not isinstance(item, str) or not TOKEN.fullmatch(item) for item in declared)
            or len(declared) != len(set(declared)) or set(declared) != transactions):
        raise ClosureError("collector transaction inventory differs")
    return transactions



def collector_case_inventory(source: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    cases = source.get("cases")
    if not isinstance(cases, list) or not cases or len(cases) > 4096:
        raise ClosureError("collector source cases must be nonempty and bounded")
    result: dict[str, Mapping[str, Any]] = {}
    for case in cases:
        case = require_object(case, "collector source case")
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
    for case in cases.values():
        collector_optional_revisions(case, expected_pins)
        if "run_id" in case and case["run_id"] != run_id:
            raise ClosureError("collector source case run identity differs")
    for observation in observations:
        case_id = observation.get("case_id")
        if not isinstance(case_id, str) or not TOKEN.fullmatch(case_id) or case_id in case_ids:
            raise ClosureError("collector observation case is missing or duplicated")
        case_ids.add(case_id)
        if case_id not in cases:
            raise ClosureError("collector observation has no source case")
        if any(type(observation.get(name)) is not type(value) or observation[name] != value
               for name, value in expected.items()):
            raise ClosureError("collector observation provenance differs")
        collector_case_observation(cases[case_id], observation)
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
    for row in rows:
        row = require_object(row, "obligation")
        key = identity({name: row.get(name) for name in IDENTITY_FIELDS})
        if key in expected:
            raise ClosureError("duplicate registry obligation")
        validate_obligation_mapping(row)
        expected[key] = row
    return expected


def validate_receipt(receipt: Mapping[str, Any], row: Mapping[str, Any], kind: str,
                     expected_pins: Mapping[str, str], obligation: Mapping[str, Any],
                     root: Path) -> None:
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
    if artifact_receipt and kind == "client":
        validate_native_h1_allow_client(
            root, require_object(receipt["artifacts"], "client artifacts"), row,
            expected_pins, obligation,
        )
        return
    if artifact_receipt and kind == "collector":
        validate_native_h1_allow_collector(
            root, require_object(receipt["artifacts"], "collector artifacts"), row,
            expected_pins, obligation,
        )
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
