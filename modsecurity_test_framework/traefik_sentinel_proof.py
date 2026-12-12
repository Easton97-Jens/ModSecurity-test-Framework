"""Join native P4 completion and cleanup to a non-disruptive audit match."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from modsecurity_test_framework.connector_context import test_root
from modsecurity_test_framework.phase4_sentinel_rules import sentinel_audit_overlay

FILES = {"audit": "phase4-audit.log", "rules": "phase4-base-rules.conf", "overlay": "phase4-probe-rules.conf"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit_match(data: bytes, transaction_id: str, rule_id: str = "1100399") -> None:
    matches = []
    for line in data.decode("utf-8", errors="strict").splitlines():
        fields = {}
        for name, value in re.findall(r'\[([a-z_]+) "([^"\r\n]*)"\]', line):
            fields.setdefault(name, []).append(value)
        if rule_id not in fields.get("id", []) or transaction_id not in fields.get("unique_id", []):
            continue
        identity_fields = sum(len(fields.get(key, [])) for key in ("id", "unique_id", "phase"))
        if len(re.findall(r"\[\s*(?:id|unique_id|phase)\b", line)) != identity_fields:
            raise ValueError("malformed native audit identity fields")
        if fields.get("id") != [rule_id] or fields.get("unique_id") != [transaction_id]:
            raise ValueError("ambiguous native sentinel audit fields")
        if "phase" in fields and fields["phase"] != ["4"]:
            raise ValueError("native sentinel audit phase mismatch")
        matches.append(line)
    if len(matches) != 1:
        raise ValueError("native sentinel requires exactly one transaction-bound audit match")


def verified_identity(row: dict) -> dict:
    if row.get("case_id") != "traefik_phase4_allow_sentinel" or row.get("integration_mode") not in {"native-traefik-middleware", "forwardAuth"}:
        raise ValueError("sentinel proof applies only to the selected Traefik adapters")
    proof = row.get("native_sentinel_proof")
    if not isinstance(proof, dict) or proof.get("version") != 1:
        raise ValueError("missing native sentinel proof")
    for name in ("run_id", "source_revision", "request_id", "transaction_id"):
        if not row.get(name) or proof.get(name) != row[name]:
            raise ValueError("native sentinel proof identity mismatch")
    if row["request_id"] != row["transaction_id"]:
        raise ValueError("sentinel request/transaction mismatch")
    return proof


def bounded_artifact(path: Path) -> bytes:
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("sentinel artifact is not a bounded regular file")
    data = path.read_bytes()
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("sentinel artifact exceeded its bound")
    return data


def verified_artifacts(proof: dict, authority: Path) -> dict[str, bytes]:
    root = authority.resolve(strict=True)
    artifacts = {}
    if not isinstance(proof.get("files"), dict) or not isinstance(proof.get("hashes"), dict):
        raise ValueError("missing native sentinel artifact map")
    for name, leaf in FILES.items():
        path = Path(str(proof["files"].get(name, "")))
        if not path.is_absolute() or path.name != leaf:
            raise ValueError("invalid fixed sentinel artifact path")
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current /= part
            if current.is_symlink():
                raise ValueError("sentinel artifact symlink")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ValueError("sentinel artifact outside source authority")
        artifacts[name] = bounded_artifact(path)
        if digest(artifacts[name]) != proof["hashes"].get(name):
            raise ValueError("sentinel artifact digest mismatch")
    return artifacts


def verify_rule_closure(proof: dict, artifacts: dict[str, bytes]) -> None:
    base = test_root() / "tests/rules/no-crs-baseline.conf"
    if artifacts["rules"] != base.read_bytes():
        raise ValueError("sentinel requires the exact canonical no-CRS rules")
    expected_overlay = (f'Include {json.dumps(proof.get("loaded_base_rules"))}\n'
        "SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n"
        "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts H\n"
        f'SecAuditLog {json.dumps(proof.get("loaded_audit_path"))}\n' + sentinel_audit_overlay(base))
    if artifacts["overlay"] != expected_overlay.encode():
        raise ValueError("sentinel effective overlay differs from verified rule closure")


def contradicts_allow(event: dict) -> bool:
    # A later allow completion cannot erase a decision or technical failure
    # already observed for this transaction, even if cleanup reports normal.
    return (event.get("event") in {"engine_decision", "phase4_intervention",
            "rule_block", "rule_redirect", "rule_rate_limit", "enforce",
            "engine_timeout", "engine_unavailable", "invalid_engine_response",
            "connector_error", "protocol_error", "client_cancel", "upstream_disconnect"}
            or event.get("status") in {"blocked", "error"}
            or any(event.get(name) not in (None, "", "none", "allow")
                   for name in ("requested_action", "actual_action", "action"))
            or any(event.get(name) is True for name in ("connection_aborted",
                   "cancelled", "client_disconnected", "upstream_disconnected")))


def verify_native_completion(row: dict, events: list[dict]) -> None:
    own = [event for event in events if event.get("transaction_id") == row["transaction_id"]]
    for event in own:
        if event.get("run_id") != row["run_id"] or event.get("integration_mode") != row["integration_mode"] or event.get("connector") != "traefik":
            raise ValueError("native sentinel event identity mismatch")
        if contradicts_allow(event):
            raise ValueError("native sentinel lifecycle contradicts non-disruptive allow")
    complete = [event for event in own if event.get("event") == "phase_complete" and event.get("phase") in {4, "response_body"}]
    cleanup = [event for event in own if event.get("event") == "transaction_cleanup"]
    if len(complete) != 1 or len(cleanup) != 1:
        raise ValueError("sentinel needs unique native P4 completion and cleanup")
    if (complete[0].get("requested_action") != "allow" or complete[0].get("eos_seen") is not True
            or cleanup[0].get("cleanup_reason") != "normal"
            or complete[0].get("status") != "ok" or cleanup[0].get("status") != "ok"
            or cleanup[0].get("eos_seen") is not True
            or own.index(complete[0]) >= own.index(cleanup[0])):
        raise ValueError("sentinel native completion failed")


def verify_wire(row: dict) -> None:
    wire = row.get("diagnostic_wire_observation", {})
    if not isinstance(wire, dict):
        raise ValueError("missing sentinel wire proof")
    if (wire.get("transaction_id") != row["transaction_id"] or wire.get("sentinel") is not True
            or wire.get("http_status") != 200 or row.get("actual_status") != 200
            or wire.get("terminal") != "complete_http_entity"
            or type(wire.get("body_bytes")) is not int or wire["body_bytes"] <= 0
            or wire["body_bytes"] != wire.get("upstream_body_bytes")
            or not re.fullmatch(r"[0-9a-f]{64}", str(wire.get("body_sha256", "")))
            or wire.get("first_byte_before_upstream_eos") is not True
            or wire.get("followup_transaction_id") != row["transaction_id"] + "-followup"
            or type(wire.get("followup_body_bytes")) is not int or wire["followup_body_bytes"] <= 0
            or wire.get("phase4_mode") != row.get("phase4_mode", "safe")
            or row.get("phase4_mode", "safe") not in {"safe", "off"}
            or (row.get("phase4_mode") == "off" and row.get("integration_mode") != "forwardAuth")
            or wire.get("followup_status") != 200 or wire.get("followup_connection_reused") is not True):
        raise ValueError("sentinel wire entity/recovery proof failed")
    if row.get("integration_mode") == "forwardAuth" and wire.get("upstream_body_sha256") != wire["body_sha256"]:
        raise ValueError("MRC1 sentinel entity digest differs from controlled upstream")


def verify(row: dict, authority: Path, events: list[dict]) -> dict:
    """Return an explicitly audit-derived witness, preserving raw native events.

    Phase comes from the exact canonical no-CRS rules plus its verified overlay;
    native P4 completion and cleanup independently prove execution/lifecycle.
    """
    proof = verified_identity(row)
    artifacts = verified_artifacts(proof, authority)
    verify_rule_closure(proof, artifacts)
    audit_match(artifacts["audit"], row["transaction_id"])
    verify_native_completion(row, events)
    verify_wire(row)
    return {"connector": "traefik", "integration_mode": row["integration_mode"],
            "run_id": row["run_id"], "transaction_id": row["transaction_id"],
            "event": "native_audit_rule_match", "message_id": "TRAEFIK_NATIVE_AUDIT_SENTINEL",
            "phase": 4, "rule_id": "1100399", "status": "ok", "requested_action": "allow",
            "visible_http_status": 200, "eos_seen": True}
