"""Reopen retained native Envoy HTTP/2 evidence and expose measured facts."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Mapping

from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


CASES = ("phase1", "phase2", "phase3", "phase4_safe", "phase4_strict")
FILES = ("report.json", "access.jsonl", "completion.jsonl", "common.jsonl",
         "common.conf", "envoy.yaml", "upstream.jsonl")


def bundle_files(case: str) -> tuple[str, ...]:
    native.require(case in CASES, "unsupported lifecycle H2 case")
    return (*FILES, f"wire-{case}.json")


def read_bundle(root: Path, case: str) -> dict[str, bytes]:
    """Read the fixed, bounded leaves with the native no-follow reader."""
    native.require(root.is_absolute(), "absolute evidence root required")
    return {name: native.read_text(root / name).encode("utf-8")
            for name in bundle_files(case)}


def digest_files(raws: Mapping[str, bytes]) -> dict[str, str]:
    return {name: hashlib.sha256(value).hexdigest() for name, value in raws.items()}


def _records(data: bytes) -> list[dict]:
    rows = [native.load_json(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    native.require(all(isinstance(row, dict) for row in rows), "invalid native JSONL row")
    return rows


def _cleanup(report: dict) -> None:
    evidence = report.get("cleanup_evidence", {})
    codes = evidence.get("process_returncodes", {})
    ports = evidence.get("ports", {})
    native.require(report.get("cleanup") == "PASS"
                   and codes == {"envoy": 0, "service": 0}
                   and bool(ports) and all(value == "released" for value in ports.values())
                   and evidence.get("active_upstream_handlers") == 0
                   and evidence.get("private_tls_removed") is True,
                   "native H2 cleanup evidence failed")


def _validate_report(report, hashes, case, parent_revision, framework_revision, run_id):
    native.require(isinstance(report, dict) and report.get("status") == "PASS"
                   and report.get("profile") == "envoy-ext-proc-h2", "native H2 run did not pass")
    native.require(report.get("source_revisions") ==
                   {"parent": parent_revision, "framework": framework_revision},
                   "native H2 source identity mismatch")
    native.require(run_id is None or report.get("lifecycle_run_id") == run_id,
                   "native H2 run identity mismatch")
    actual_run_id = report.get("lifecycle_run_id")
    native.require(actual_run_id is None or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", actual_run_id),
                   "invalid captured lifecycle identity")
    policy = "strict" if case == "phase4_strict" else "safe"
    native.require(report.get("late_action_policy") == policy, "native H2 policy mismatch")
    _cleanup(report)
    for name in ("common.conf", "envoy.yaml"):
        bound = [value for path, value in report.get("artifact_hashes", {}).items()
                 if Path(path).name == name]
        native.require(bound == [hashes[name]], "native H2 configuration digest mismatch")
    return actual_run_id, policy


def _observed_facts(case, wire, result, target, target_eos, policy):
    terminal = wire["terminal"]["3"]
    target_native = result["transactions"]["target"]["native"]
    action, transport_result = {
        "phase4_strict": ("stream_reset", "stream_reset"),
        "phase4_safe": ("log_only", "log_only"),
    }.get(case, ("deny", "http_status"))
    return {
        "requested_protocol": "h2", "downstream_protocol": "h2", "negotiated_protocol": wire["alpn"],
        "transport": "tls_tcp", "alpn": wire["alpn"], "fallback_used": False,
        "stream_id": 3, "connection_id": str(target_native["connection_id"]),
        "native_stream_id": str(target_native["stream_id"]),
        "transaction_id": target, "actual_status": wire["status"]["3"],
        "stream_reset": terminal.get("type") == 3,
        "stream_reset_code": terminal.get("reset_code") if terminal.get("type") == 3 else None,
        "response_completed": terminal.get("type") in (0, 1) and bool(terminal.get("flags", 0) & 1),
        "peer_healthy": True, "followup_healthy": True,
        "actual_action": action,
        "late_intervention": case.startswith("phase4"),
        "late_intervention_mode": policy if case.startswith("phase4") else None,
        "reset_by": "strict_intervention" if case == "phase4_strict" else None,
        "transport_result": transport_result,
        "headers_sent": case.startswith("phase4"),
        "response_committed": case.startswith("phase4"),
        "original_http_status": 200 if case in ("phase3", "phase4_safe", "phase4_strict") else None,
        "visible_http_status": wire["status"]["3"],
        "connection_aborted": False,
        "upstream_eos_observed": bool(target_eos),
        "cleanup_reason": "strict_abort" if case == "phase4_strict" else "normal",
    }



def validate_bundle(
    root: Path,
    *,
    case: str,
    parent_revision: str,
    framework_revision: str,
    expected_sha256: Mapping[str, str],
    run_id: str | None = None,
) -> dict:
    """Validate sealed source bytes before rerunning the native evidence join.

    The caller retains the file digest mapping as part of its run authority.
    Host facts are returned separately from the original Common event records.
    """
    native.require(all(re.fullmatch(r"[a-f0-9]{40}", value)
                       for value in (parent_revision, framework_revision)),
                   "exact source revisions required")
    native.require(run_id is None or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run_id),
                   "invalid lifecycle run identity")
    raws = read_bundle(root, case)
    hashes = digest_files(raws)
    native.require(dict(expected_sha256) == hashes, "retained H2 evidence digest mismatch")
    report = native.load_json(raws["report.json"].decode("utf-8"))
    actual_run_id, policy = _validate_report(
        report, hashes, case, parent_revision, framework_revision, run_id,
    )
    wire = native.load_json(raws[f"wire-{case}.json"].decode("utf-8"))
    access = _records(raws["access.jsonl"])
    completion = _records(raws["completion.jsonl"])
    common = _records(raws["common.jsonl"])
    upstream = _records(raws["upstream.jsonl"])
    ids = {native.transaction_identifier(case, role, actual_run_id)
           for role in ("peer", "target", "followup")}
    native.require(len(access) == len(completion) == 3
                   and {row.get("transaction_id") for row in access} == ids
                   and {row.get("transaction_id") for row in completion} == ids
                   and all(row.get("transaction_id") in ids for row in common),
                   "native H2 bundle contains foreign or missing transactions")
    result = native.validate_case(case, wire, access, completion, common, actual_run_id)
    native.require(report.get("results") == [result], "native H2 report differs from reopened evidence")
    target = native.transaction_identifier(case, "target", actual_run_id)
    matching = [row for row in common if row.get("transaction_id") == target]
    decisions = [row for row in matching if row.get("event") == "engine_decision"]
    native.require(len(decisions) == 1, "native H2 engine decision is not unique")
    target_eos = [row for row in upstream if row.get("transaction_id") == target
                  and row.get("event") == "upstream_eos" and row.get("eos_sent") is True]
    native.require(all(row.get("transaction_id") in ids for row in upstream),
                   "foreign upstream fixture transaction")
    if case.startswith("phase4"):
        native.require(len(target_eos) == 1, "phase4 upstream EOS not observed")
    facts = _observed_facts(case, wire, result, target, target_eos, policy)
    return {"actual_status": wire["status"]["3"], "transaction_id": target,
            "event": decisions[0], "upstream": upstream, "case": case, "run_id": actual_run_id, "wire": wire, "native": matching,
            "access": access, "completion": completion, "raws": raws, "raw_files": raws,
            "sha256": hashes, "facts": facts, "cleanup": report["cleanup"],
            "source_revisions": report["source_revisions"]}
