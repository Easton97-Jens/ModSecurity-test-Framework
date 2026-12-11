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
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ClosureError("artifact is not strict JSON") from exc
    return dict(require_object(result, "artifact"))



def validate_native_h1_normal_transaction_cleanup(
        root: Path, reference: Mapping[str, Any], run_id: str,
        transaction_ids: list[str]) -> None:
    """Check successful P1-P4 and terminal events, without attesting process cleanup.

    Callers must derive transaction_ids independently from their case producer.
    This narrow check does not attest socket ownership, process reaping, ACKs,
    cancellation, or abort cleanup and therefore cannot satisfy a cleanup receipt.
    Engine decisions and intervention events require separate semantic adapters;
    they are rejected by this normal-successful-phase trace checker.
    """
    exact_fields(reference, ("path", "sha256"), "event reference")
    if not isinstance(run_id, str) or not TOKEN.fullmatch(run_id):
        raise ClosureError("cleanup run_id must be bounded")
    if (not isinstance(transaction_ids, list) or not transaction_ids
            or any(not isinstance(item, str) or not TOKEN.fullmatch(item)
                   for item in transaction_ids)
            or len(transaction_ids) != len(set(transaction_ids))):
        raise ClosureError("cleanup transaction IDs must be unique bounded tokens")
    raw = read_artifact_bytes(root, reference["path"], reference["sha256"])
    lines = raw.splitlines()
    if not lines or len(lines) > 8192:
        raise ClosureError("cleanup event stream must be nonempty and bounded")
    selected = set(transaction_ids)
    last_phase: dict[str, int] = {}
    finished: set[str] = set()
    for line in lines:
        text = decode_json_text(line)
        check_json_depth(text)
        try:
            record = require_object(json.loads(
                text, object_pairs_hook=unique_json, parse_constant=reject_json_constant,
            ), "cleanup event")
        except ClosureError:
            raise
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ClosureError("cleanup event stream is not strict JSONL") from exc
        if (record.get("run_id") != run_id or record.get("connector") != "traefik"
                or record.get("integration_mode") != "native-traefik-middleware"):
            raise ClosureError("cleanup event run or Native integration differs")
        transaction = record.get("transaction_id")
        if not isinstance(transaction, str) or not TOKEN.fullmatch(transaction):
            raise ClosureError("cleanup event transaction ID must be bounded")
        if transaction not in selected:
            continue
        if any(name in record and record[name] is not False for name in (
                "cancelled", "client_disconnected", "connection_aborted",
                "upstream_disconnected", "stream_reset", "truncated")):
            raise ClosureError("normal cleanup contradicts a transaction failure event")
        # Host-summary observations may be appended after normalized engine
        # events. They are not chronological lifecycle events; their ordering
        # cannot establish transaction reuse or prove cleanup on its own.
        supplemental = {
            "native_traefik_host_forward": "TRAEFIK_NATIVE_P1_ALLOW",
            "traefik_native_first_byte_barrier": "TRAEFIK_NATIVE_P4_FIRST_BYTE",
            "native_audit_rule_match": "TRAEFIK_NATIVE_AUDIT_SENTINEL",
        }
        event = record.get("event")
        if not isinstance(event, str) or not TOKEN.fullmatch(event):
            raise ClosureError("transaction event kind must be a bounded token")
        if event in supplemental:
            if record.get("message_id") != supplemental[event]:
                raise ClosureError("supplemental host event identity differs")
            lifecycle = False
        elif event in ("phase_complete", "transaction_cleanup"):
            expected_message = {
                "phase_complete": "MSCONN_EVENT_TRANSACTION_PHASE",
                "transaction_cleanup": "MSCONN_EVENT_TRANSACTION_CLEANUP",
            }[event]
            if record.get("message_id") != expected_message:
                raise ClosureError("engine lifecycle event identity differs")
            lifecycle = True
        else:
            raise ClosureError("unsupported transaction event kind")
        if transaction in finished and lifecycle:
            raise ClosureError("transaction has an event after terminal cleanup")
        if record.get("event") == "transaction_cleanup":
            if (last_phase.get(transaction) != 4
                    or record.get("message_id") != "MSCONN_EVENT_TRANSACTION_CLEANUP"
                    or type(record.get("phase")) is not int or record["phase"] != 5
                    or record.get("status") != "ok"
                    or record.get("cleanup_reason") != "normal"
                    or any(record.get(name) is not False for name in (
                        "cancelled", "client_disconnected", "connection_aborted",
                        "upstream_disconnected", "stream_reset", "truncated"))):
                raise ClosureError("transaction normal cleanup event is incomplete")
            finished.add(transaction)
        elif record.get("event") == "phase_complete":
            if (record.get("message_id") != "MSCONN_EVENT_TRANSACTION_PHASE"
                    or type(record.get("phase")) is not int
                    or record["phase"] not in (1, 2, 3, 4)
                    or record.get("status") != "ok"):
                raise ClosureError("transaction phase event is incomplete")
            previous = last_phase.get(transaction, 0)
            if record["phase"] != previous + 1:
                raise ClosureError("transaction phases are missing, duplicated, or out of order")
            last_phase[transaction] = record["phase"]
    if finished != selected:
        raise ClosureError("transaction terminal cleanup is missing")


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
                     expected_pins: Mapping[str, str], obligation: Mapping[str, Any]) -> None:
    exact_fields(receipt, ("schema_version", "identity", "pins", "run_id", "ruleset_sha256",
                           "producer_case_id", "kind", "status", "observed", "validated", "condition"), "receipt")
    if receipt.get("schema_version") != 1 or receipt.get("kind") != kind:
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
    # Hashing a receipt only binds its assertions; it does not independently
    # validate the referenced host/client/source behavior. No proof-kind adapter
    # exists yet, so metadata alone must never promote a row, including N/A.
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
        validate_receipt(receipt, row, kind, expected_pins, obligation)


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
