#!/usr/bin/env python3
"""Explicit opt-in Traefik local-plugin TLS/H2 lifecycle qualification."""

from __future__ import annotations
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

from tests.runners.native_h2_probe import WireClient, frame
from modsecurity_test_framework.traefik_crs_identity import prepared_crs_identity
from connector_suite.adapters.composite_harness.companion_h2_acceptance import (
    validate_target_eos,
)
from connector_suite.adapters.envoy.harness.envoy_h2_acceptance import (
    Fixture,
    Handler,
    MAX_LOG,
    read_text,
    private_runtime_root,
    read_records,
    require,
    write_json,
)

FRAMEWORK = Path(__file__).resolve().parents[4]
OBSERVER_SOURCE = "native_h2_observer.c"
SENTINEL = b"no-crs-phase4-exec-sentinel"
AUDIT_NAME = "native-phase4-audit.log"
UNSUPPORTED_MODE = "unsupported native H2 P4 mode"
UNKNOWN_RESPONSE_POLICY = "unknown response policy"
BASE_RULES_NAME = "native-h2-rules.conf"
ACCESS_LOG_NAME = "access.jsonl"
UPSTREAM_LOG_NAME = "upstream.jsonl"
RESPONSE_POLICIES = ("baseline", "mime-selected", "mime-excluded", "access-off", "limit-under", "limit-at", "limit-partial", "limit-reject")


def response_policy_rules(policy):
    """Explicit engine directives for opt-in response-inspection controls."""
    require(policy in RESPONSE_POLICIES, UNKNOWN_RESPONSE_POLICY)
    if policy == "baseline":
        return ""
    mime = "application/json" if policy == "mime-excluded" else "text/plain"
    access = "Off" if policy == "access-off" else "On"
    limit = {"limit-partial": 10, "limit-reject": 10, "limit-under": 7 + len(SENTINEL),
             "limit-at": 6 + len(SENTINEL)}.get(policy, 1048576)
    action = "Reject" if policy == "limit-reject" else "ProcessPartial"
    return (f"SecResponseBodyAccess {access}\n"
            f"SecResponseBodyMimeType {mime}\nSecResponseBodyLimit {limit}\n"
            f"SecResponseBodyLimitAction {action}\n")


def materialize_response_policy(base_rules, policy):
    """Replace baseline controls in one fresh rules batch for opt-in policies.

    The pinned engine clears the source MIME set when Clear and MimeType are
    merged together. Replacing the owned baseline directives avoids inheriting
    its MIME list without relying on that same-batch Clear behavior.
    """
    directives = response_policy_rules(policy)
    if policy == "baseline":
        return base_rules
    replaced = {"SecResponseBodyAccess": 0, "SecResponseBodyMimeType": 0,
                "SecResponseBodyLimit": 0, "SecResponseBodyLimitAction": 0}
    retained = []
    for line in base_rules.splitlines(keepends=True):
        fields = line.split()
        name = fields[0] if fields else ""
        require(name not in ("Include", "SecResponseBodyMimeTypesClear"),
                "native H2 policy base must be an explicit uncleared rules batch")
        if name in replaced:
            replaced[name] += 1
        else:
            retained.append(line)
    require(all(replaced[name] == 1 for name in
                ("SecResponseBodyAccess", "SecResponseBodyMimeType", "SecResponseBodyLimit"))
            and replaced["SecResponseBodyLimitAction"] <= 1,
            "native H2 policy baseline directives missing/ambiguous")
    return "".join(retained).rstrip("\n") + "\n" + directives


def validate_policy_sentinel(audit_path, transaction, policy):
    """Keep inspection exclusion distinct from an observed P4 rule execution."""
    require(policy in RESPONSE_POLICIES, UNKNOWN_RESPONSE_POLICY)
    if policy in ("baseline", "mime-selected", "limit-under", "limit-at"):
        return validate_sentinel(audit_path, transaction)
    require(audit_path.is_file(), "response policy audit missing")
    matches = [line for line in read_text(audit_path).splitlines()
               if '[id "1100399"]' in line and f'[unique_id "{transaction}"]' in line]
    require(not matches, "excluded response sentinel unexpectedly evaluated")
    return {"transaction_id": transaction, "rule_id": "1100399", "match_count": 0,
            "audit_sha256": digest(audit_path), "contains_match_value": False,
            "inspection_result": "sentinel_not_observed",
            "configured_policy": policy,
            "phase4_execution_verified": False}


CASES = (
    "allow",
    "phase1",
    "phase2",
    "phase3",
    "phase4_allow",
    "phase4_safe",
    "phase4_strict",
    "client_cancel",
    "upstream_reset",
)
HELD = ("phase4_allow", "phase4_safe", "phase4_strict", "client_cancel", "upstream_reset")



class NativeHandler(Handler):
    """Keep the shared fixture unchanged; only this response carries a sentinel."""

    def do_GET(self):
        if self.path != "/phase4_allow/target":
            return super().do_GET()
        fixture = self.server
        transaction = self.headers.get("x-acceptance-id", "")
        require(int(self.headers.get("content-length", "0")) == 0,
                "sentinel fixture requires an empty request body")
        fixture.record("upstream_request", transaction, request_body_bytes=0)
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        try:
            self.wfile.write(b"6\r\nfirst\n\r\n")
            self.wfile.flush()
            fixture.target_paused.set()
            fixture.record("upstream_paused", transaction, eos_sent=False)
            require(fixture.target_release.wait(10), "sentinel release deadline exceeded")
            self.wfile.write(f"{len(SENTINEL):X}\r\n".encode() + SENTINEL + b"\r\n0\r\n\r\n")
            self.wfile.flush()
            fixture.record("upstream_eos", transaction, eos_sent=True)
        except (BrokenPipeError, ConnectionResetError):
            fixture.record("upstream_disconnected", transaction)

    do_POST = do_GET


def validate_sentinel(audit_path, transaction):
    """Audit part H proves a native non-disruptive rule on this transaction."""
    require(audit_path.is_file(), "native P4 sentinel audit missing")
    matches = [
        line for line in read_text(audit_path).splitlines()
        if '[id "1100399"]' in line and f'[unique_id "{transaction}"]' in line
    ]
    require(len(matches) == 1, "native P4 sentinel rule/transaction match missing/duplicated")
    return {"rule_id": "1100399", "transaction_id": transaction,
            "audit_sha256": digest(audit_path), "match_count": len(matches),
            "derived_from": "native_libmodsecurity_audit_part_h",
            "contains_match_value": False}


def remove_raw_audit(root, *, missing_ok=False):
    audit_path = root / AUDIT_NAME
    present = audit_path.exists() or audit_path.is_symlink()
    require(present or missing_ok, "native audit vanished before privacy cleanup")
    if present:
        audit_path.unlink()
    require(not audit_path.exists() and not audit_path.is_symlink(),
            "native raw audit privacy cleanup failed")
    return {"raw_audit_removed": present, "raw_audit_retained": False,
            "reason": "native audit H can contain synthetic body match values"}


@contextmanager
def raw_audit_lifetime(root):
    """Keep audit available for validation, then remove it on every exit path.

    The runtime's writer-stopping finally must run inside this lifetime so a
    writer cannot recreate the raw audit after privacy cleanup.
    """
    cleanup = {}
    try:
        yield cleanup
    finally:
        cleanup.update(remove_raw_audit(root, missing_ok=True))


def load_smoke():
    path = (
        FRAMEWORK / "connector_suite/adapters/traefik/scripts/runtime_native_smoke.py"
    )
    spec = importlib.util.spec_from_file_location("traefik_native_smoke", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def records(path):
    return read_records(path) if path.exists() else []


def cleanup_for(path, transaction):
    rows = [
        row
        for row in records(path)
        if row.get("transaction_id") == transaction
        and row.get("event") == "transaction_cleanup"
    ]
    require(len(rows) <= 1, "duplicate native transaction cleanup")
    return rows


def exercise(port, ca, root, fixture, case, events):
    for event in (
        fixture.peer_release,
        fixture.target_release,
        fixture.peer_started,
        fixture.target_paused,
    ):
        event.clear()
    ids = {
        role: f"traefik-native-h2-{case}-{role}"
        for role in ("peer", "target", "followup")
    }
    client = WireClient(port, ca, root / f"wire-{case}.json")
    try:
        client.request(1, f"/{case}/peer", ids["peer"])
        client.wait(
            lambda: client.bytes.get(1, 0) > 0 and fixture.peer_started.is_set()
        )
        client.request(
            3,
            f"/{case}/target",
            ids["target"],
            b"no-crs-request-body-marker" if case == "phase2" else b"",
            case == "phase1",
        )
        if case in HELD:
            client.wait(
                lambda: client.bytes.get(3, 0) > 0 and fixture.target_paused.is_set()
            )
            require(
                1 not in client.terminal and 3 not in client.terminal,
                "first byte/EOS isolation failed",
            )
            client.records.append(
                {
                    "type": "first_byte_before_eos",
                    "peer_held": True,
                    "target_eos_held": True,
                    "monotonic_ns": time.monotonic_ns(),
                }
            )
            if case == "client_cancel":
                client.socket.sendall(frame(3, 0, 3, struct.pack("!I", 8)))
                client.records.append(
                    {
                        "type": "client_rst_stream",
                        "stream_id": 3,
                        "reset_code": 8,
                        "monotonic_ns": time.monotonic_ns(),
                    }
                )
            else:
                fixture.target_release.set()
        if case != "client_cancel":
            client.wait(lambda: 3 in client.terminal)
        client.wait(lambda: bool(cleanup_for(events, ids["target"])))
        require(
            1 not in client.terminal and not fixture.peer_release.is_set(),
            "peer released before native target cleanup",
        )
        client.records.append(
            {
                "type": "native_completion_observed",
                "transaction_id": ids["target"],
                "peer_held": True,
                "target_eos_held": not fixture.target_release.is_set(),
                "monotonic_ns": time.monotonic_ns(),
            }
        )
        fixture.target_release.set()
        fixture.peer_release.set()
        client.wait(lambda: 1 in client.terminal)
        client.request(5, f"/{case}/followup", ids["followup"])
        client.wait(lambda: 5 in client.terminal)
        client.wait(lambda: bool(cleanup_for(events, ids["followup"])))
    finally:
        fixture.peer_release.set()
        fixture.target_release.set()
        client.close()
    return case


CRS_CASES = ("crs_allow", "crs_sqli", "crs_bypass")
CRS_QUERIES = {"crs_allow": "42", "crs_sqli": "1%20UNION%20SELECT%20password%20FROM%20users",
               "crs_bypass": "1%20union%20select%20password%20from%20users"}


def exercise_crs(port, ca, root, fixture, case, events):
    """Three real CRS controls, each with a held peer and same-TLS follow-up."""
    for event in (fixture.peer_release, fixture.target_release, fixture.peer_started, fixture.target_paused):
        event.clear()
    ids = {role: f"traefik-native-h2-{case}-{role}" for role in ("peer", "target", "followup")}
    client = WireClient(port, ca, root / f"wire-{case}.json")
    try:
        client.request(1, "/allow/peer", ids["peer"])
        client.wait(lambda: client.bytes.get(1, 0) > 0 and fixture.peer_started.is_set())
        client.request(3, f"/allow/target?id={CRS_QUERIES[case]}", ids["target"])
        client.wait(lambda: 3 in client.terminal)
        client.wait(lambda: bool(cleanup_for(events, ids["target"])))
        require(1 not in client.terminal, "CRS target completed after peer release")
        client.records.append({"type": "native_completion_observed", "transaction_id": ids["target"],
                               "peer_held": True, "monotonic_ns": time.monotonic_ns()})
        fixture.peer_release.set()
        client.wait(lambda: 1 in client.terminal)
        client.request(5, "/allow/followup", ids["followup"])
        client.wait(lambda: 5 in client.terminal)
        client.wait(lambda: bool(cleanup_for(events, ids["followup"])))
    finally:
        fixture.peer_release.set()
        fixture.target_release.set()
        client.close()
    return case


def validate_crs_requests(case, wire, access):
    """Bind all three wire requests to the native access connection and identities."""
    require(case in CRS_CASES, "unknown CRS control")
    require(wire.get("alpn") == "h2" and wire.get("tls_verified") is True
            and wire.get("tls_version") == "TLSv1.3", "CRS requires verified TLS/H2")
    requests = wire.get("requests", [])
    require(len(requests) == 3 and {row.get("stream_id") for row in requests} == {1, 3, 5},
            "CRS requires three actual unique request streams")
    by_role = {}
    for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
        sent = [row for row in requests if row.get("stream_id") == stream]
        path = f"/allow/{role}" + (f"?id={CRS_QUERIES[case]}" if role == "target" else "")
        require(len(sent) == 1 and sent[0].get("transaction_id") == f"traefik-native-h2-{case}-{role}"
                and sent[0].get("path") == path and sent[0].get("method") == "GET"
                and sent[0].get("body_bytes") == 0, "CRS wire request identity/path/entity mismatch")
        by_role[role] = sent[0]
    # Traefik RequestPath retains the query. Bind it to the exact path sent by
    # the independent wire client, including the selected CRS control input.
    case_access = [row for row in access if row.get("request_X-Acceptance-Id", "").startswith(
        f"traefik-native-h2-{case}-")]
    require(len(case_access) == 3 and len({row.get("ClientAddr") for row in case_access}) == 1
            and all(row.get("ClientAddr") for row in case_access), "CRS physical connection missing/changed")
    require(len({row.get("RequestCount") for row in case_access}) == 3
            and all(type(row.get("RequestCount")) is int for row in case_access),
            "CRS native request identities missing/reused")
    for role, request in by_role.items():
        rows = [row for row in case_access if row.get("request_X-Acceptance-Id") == request["transaction_id"]]
        stream = str(request["stream_id"])
        require(len(rows) == 1, "CRS access transaction missing/duplicated")
        row = rows[0]
        require(row.get("RequestPath") == request["path"] and row.get("RequestMethod") == "GET"
                and row.get("RequestContentSize") == 0 and row.get("RequestProtocol") == "HTTP/2.0"
                and row.get("TLSVersion") == "1.3" and row.get("RequestScheme") == "https"
                and row.get("DownstreamStatus") == wire["status"].get(stream)
                and row.get("DownstreamContentSize") == wire["body_bytes"].get(stream, 0),
                "CRS native access/wire mapping mismatch")
    return by_role


def validate_crs_terminals(case, wire):
    """Require complete target, held peer and follow-up HTTP entities."""
    for stream in (1, 5):
        terminal = wire["terminal"].get(str(stream), {})
        require(wire["status"].get(str(stream)) == 200 and wire["body_bytes"].get(str(stream)) == 10
                and wire.get("body_sha256", {}).get(str(stream))
                    == hashlib.sha256(b"first\nend\n").hexdigest()
                and terminal.get("type") in (0, 1) and terminal.get("flags", 0) & 1,
                "CRS peer/follow-up failed")
    target = f"traefik-native-h2-{case}-target"
    expected = 200 if case == "crs_allow" else 403
    end = wire["terminal"].get("3", {})
    require(wire["status"].get("3") == expected and end.get("type") in (0, 1)
            and end.get("flags", 0) & 1, "CRS target status/terminal mismatch")
    return target, expected


def validate_crs_cleanup(case, events):
    """Require one native cleanup event per actual request."""
    for role in ("peer", "target", "followup"):
        closed = [row for row in events if row.get("event") == "transaction_cleanup"
                  and row.get("transaction_id") == f"traefik-native-h2-{case}-{role}"]
        require(len(closed) == 1 and closed[0].get("event_hash", 0) > 0
                and closed[0].get("integration_mode") == "native-traefik-middleware"
                and closed[0].get("connector") == "traefik" and closed[0].get("sequence", 0) > 0,
                "CRS native transaction cleanup missing")


def validate_crs_upstream(case, wire, upstream, by_role, target):
    """Preserve upstream lifecycle and held-peer completion chronology."""
    barrier = [row for row in wire["frames"] if row.get("type") == "native_completion_observed"]
    require(len(barrier) == 1 and barrier[0].get("peer_held") is True
            and barrier[0].get("transaction_id") == target, "CRS peer chronology missing")
    barrier = barrier[0]
    require(0 < by_role["peer"].get("monotonic_ns", 0)
            < by_role["target"].get("monotonic_ns", 0) < barrier.get("monotonic_ns", 0)
            < by_role["followup"].get("monotonic_ns", 0), "CRS request/cleanup chronology missing")
    case_upstream = [row for row in upstream if row.get("transaction_id", "").startswith(
        f"traefik-native-h2-{case}-")]
    require(case_upstream and not any(row.get("event") == "fixture_error" for row in upstream),
            "CRS upstream writer missing/failed")
    require(all(row.get("transaction_id") in {request["transaction_id"] for request in by_role.values()}
                for row in case_upstream), "foreign CRS upstream transaction")
    for role in ("peer", "target", "followup"):
        selected = [row for row in case_upstream if row.get("transaction_id") == by_role[role]["transaction_id"]]
        # Native request streaming can dispatch upstream before the P2 EOS
        # denial. Require and expose this contact rather than claiming P1 denial.
        opened = [row for row in selected if row.get("event") == "upstream_request"]
        expected_events = {"upstream_request", "upstream_eos"}
        if role == "peer":
            expected_events.add("upstream_paused")
        require(len(selected) == len(expected_events)
                and {row.get("event") for row in selected} == expected_events,
                "CRS upstream lifecycle missing/extra records")
        require(len(opened) == 1 and opened[0].get("request_body_bytes") == 0,
                "CRS upstream admission/entity mismatch")
        validate_completed_upstream_role(role, selected, barrier)
        eos = next(row for row in selected if row.get("event") == "upstream_eos")
        require(0 < opened[0].get("monotonic_ns", 0) < eos.get("monotonic_ns", 0),
                "CRS upstream request/EOS chronology missing")
        if role == "target":
            require(eos["monotonic_ns"] < barrier["monotonic_ns"], "CRS target completed after cleanup")
        if role == "followup":
            require(barrier["monotonic_ns"] < opened[0]["monotonic_ns"],
                    "CRS followup preceded target cleanup")


def validate_crs_decision(case, wire, events, audit, target):
    """Join the real P2 decision to the exact audit trigger and response."""
    decisions = [row for row in events if row.get("event") == "engine_decision"
                 and row.get("transaction_id") == target]
    trigger = [line for line in read_text(audit).splitlines()
               if '[id "942270"]' in line and f'[unique_id "{target}"]' in line]
    if case == "crs_allow":
        require(not decisions and not trigger and wire["body_bytes"].get("3") == 10
                and wire.get("body_sha256", {}).get("3")
                    == hashlib.sha256(b"first\nend\n").hexdigest(),
                "CRS legitimate control was disruptive")
    else:
        require(trigger and len(decisions) == 1 and str(decisions[0].get("rule_id")) == "949110"
                and decisions[0].get("phase") == "request_body"
                and decisions[0].get("requested_action") == "deny"
                and decisions[0].get("http_status") == 403
                and decisions[0].get("connector") == "traefik"
                and decisions[0].get("integration_mode") == "native-traefik-middleware"
                and decisions[0].get("method") == "GET"
                and decisions[0].get("body_bytes_seen") == 0
                and decisions[0].get("response_committed") is False,
                "CRS SQLi P2 trigger/intervention/transaction evidence missing")
        require(wire["body_bytes"].get("3") == len(b"request rejected\n")
                and wire.get("body_sha256", {}).get("3")
                    == hashlib.sha256(b"request rejected\n").hexdigest(),
                "CRS P2 denial leaked/replaced original response entity")
    return trigger


def validate_crs(case, wire, events, audit, access, upstream):
    by_role = validate_crs_requests(case, wire, access)
    target, expected = validate_crs_terminals(case, wire)
    validate_crs_cleanup(case, events)
    validate_crs_upstream(case, wire, upstream, by_role, target)
    trigger = validate_crs_decision(case, wire, events, audit, target)
    return {"case_id": f"traefik_native_h2_{case}", "status": "PASS", "transaction_id": target,
            "observed_status": expected, "trigger_rule_id": "942270" if trigger else None,
            "audit_sha256": digest(audit), "evidence_scope": "crs_request_controls",
            "denial_rule_id": "949110" if case != "crs_allow" else None,
            "denial_phase": "request_body" if case != "crs_allow" else None,
            "upstream_contacted": True,
            "upstream_contacted_before_p2_deny": case != "crs_allow",
            "p2_denial_prevents_upstream_dispatch": False if case != "crs_allow" else None,
            "original_response_forwarded": case == "crs_allow",
            "full_phase4_crs_verified": False}


def validate_native_cleanup(case, wire, events):
    requests = wire.get("requests", [])
    require(
        len(requests) == 3 and {row["stream_id"] for row in requests} == {1, 3, 5},
        "three unique actual streams required",
    )
    selected = {}
    for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
        transaction = f"traefik-native-h2-{case}-{role}"
        sent = [row for row in requests if row["stream_id"] == stream]
        require(
            len(sent) == 1
            and sent[0]["transaction_id"] == transaction
            and sent[0]["path"] == f"/{case}/{role}",
            "wire transaction/path mismatch",
        )
        body_size = 26 if role == "target" and case == "phase2" else 0
        require(
            sent[0].get("method") == ("POST" if body_size else "GET")
            and sent[0].get("body_bytes") == body_size,
            "actual wire method/entity mismatch",
        )
        closed = [
            row
            for row in events
            if row.get("transaction_id") == transaction
            and row.get("event") == "transaction_cleanup"
        ]
        require(len(closed) == 1, "missing/duplicate native cleanup")
        require(
            closed[0].get("connector") == "traefik"
            and closed[0].get("integration_mode") == "native-traefik-middleware"
            and closed[0].get("event_hash", 0) > 0
            and closed[0].get("sequence", 0) > 0,
            "native cleanup identity/integrity fields missing",
        )
        selected[role] = closed[0]
    return selected


def validate_terminals(case, wire, response_policy="baseline"):
    for stream in (1, 5):
        terminal = wire["terminal"].get(str(stream), {})
        require(
            wire["status"].get(str(stream)) == 200
            and wire["body_bytes"].get(str(stream)) == 10
            and terminal.get("type") in (0, 1)
            and terminal.get("flags", 0) & 1,
            "active peer/followup isolation failed",
        )
    target = wire["terminal"].get("3", {})
    if case in ("phase4_strict", "upstream_reset") or response_policy == "limit-reject":
        require(
            target.get("type") == 3 and target.get("reset_code") == 2,
            "native server RST_STREAM(INTERNAL_ERROR) required",
        )
    elif case != "client_cancel":
        require(
            target.get("type") in (0, 1) and target.get("flags", 0) & 1,
            "normal target END_STREAM missing",
        )
    require(
        wire["status"].get("3")
        == (403 if case in ("phase1", "phase2", "phase3") else 200),
        "target HTTP status mismatch",
    )


def validate_decision(case, events):
    rules = {
        "phase1": 1100001,
        "phase2": 1100101,
        "phase3": 1100201,
        "phase4_safe": 1100301,
        "phase4_strict": 1100301,
    }
    if case in rules:
        decisions = [
            row
            for row in events
            if row.get("transaction_id") == f"traefik-native-h2-{case}-target"
            and row.get("event") == "engine_decision"
        ]
        phase = {
            "phase1": "request_headers",
            "phase2": "request_body",
            "phase3": "response_headers",
        }.get(case, "response_body")
        require(
            len(decisions) == 1
            and str(decisions[0].get("rule_id")) == str(rules[case])
            and decisions[0].get("phase") == phase
            and decisions[0].get("requested_action") == "deny"
            and decisions[0].get("http_status") == 403
            and decisions[0].get("connector") == "traefik"
            and decisions[0].get("integration_mode") == "native-traefik-middleware"
            and decisions[0].get("uri") == f"/{case}/target"
            and decisions[0].get("method") == ("POST" if case == "phase2" else "GET"),
            "native rule/phase/transaction mapping missing",
        )
        if case == "phase2":
            require(
                decisions[0].get("body_bytes_seen") == 26,
                "native P2 actual entity proof missing",
            )


def validate_barriers(case, wire):
    barriers = [
        row for row in wire["frames"] if row.get("type") == "native_completion_observed"
    ]
    require(
        len(barriers) == 1
        and barriers[0].get("transaction_id") == f"traefik-native-h2-{case}-target"
        and barriers[0].get("peer_held") is True,
        "native cleanup/active peer barrier missing",
    )
    if case == "client_cancel":
        require(
            barriers[0].get("target_eos_held") is True,
            "cancellation cleanup followed upstream EOS",
        )
    expected_bytes = {
        "allow": 10,
        "phase4_allow": 6 + len(SENTINEL),
        "phase4_safe": 33,
        "phase4_strict": 33,
        "client_cancel": 6,
        "upstream_reset": 6,
    }.get(case, 17)
    require(
        wire.get("body_bytes", {}).get("3", 0) == expected_bytes,
        "target bounded response byte count mismatch",
    )
    if case in HELD:
        first = [
            row for row in wire["frames"] if row.get("type") == "first_byte_before_eos"
        ]
        data = [
            row
            for row in wire["frames"]
            if row.get("type") == 0
            and row.get("stream_id") == 3
            and row.get("size", 0) > 0
        ]
        require(
            len(first) == 1
            and first[0].get("peer_held") is True
            and first[0].get("target_eos_held") is True
            and data
            and 0
            < data[0]["monotonic_ns"]
            <= first[0]["monotonic_ns"]
            < barriers[0]["monotonic_ns"],
            "first-byte/EOS/cleanup chronology missing",
        )


def validate_phase4(case, events, selected, mode):
    if case not in ("phase4_safe", "phase4_strict"):
        return
    decisions = [
        row for row in events
        if row.get("transaction_id") == f"traefik-native-h2-{case}-target"
        and row.get("event") == "engine_decision"
    ]
    require(len(decisions) == 1, "native P4 engine decision missing/duplicated")
    interventions = [
        row for row in events
        if row.get("transaction_id") == f"traefik-native-h2-{case}-target"
        and row.get("event") == "phase4_intervention"
    ]
    if mode in ("off", "safe"):
        require(
            len(interventions) == 1
            and interventions[0].get("late_intervention_mode") == mode
            and interventions[0].get("actual_action") == "log_only"
            and interventions[0].get("rule_id") == "1100301",
            "native P4 mode/late log-only acknowledgement missing",
        )
    else:
        require(
            decisions[0].get("late_intervention_mode") in (None, "strict")
            and not interventions,
            "Strict engine mode/host action mismatch",
        )
    if case == "phase4_strict":
        require(
            selected["target"].get("response_committed") is True,
            "Strict native committed state missing",
        )
        require(
            not any(
                row.get("transaction_id") == f"traefik-native-h2-{case}-target"
                and row.get("actual_action") == "log_only"
                for row in events
            ),
            "Strict mislabeled as Safe log_only",
        )
    if case == "phase4_safe":
        require(
            any(
                row.get("transaction_id") == f"traefik-native-h2-{case}-target"
                and row.get("actual_action") == "log_only"
                for row in events
            ),
            "Safe acknowledgement missing",
        )


def validate_access(case, wire, access):
    selected = [
        row for row in access if row.get("RequestPath", "").startswith(f"/{case}/")
    ]
    require(len(selected) == 3, "native access case cardinality mismatch")
    require(
        len({row.get("ClientAddr") for row in selected}) == 1
        and all(row.get("ClientAddr") for row in selected),
        "native physical connection missing/changed",
    )
    require(
        len({row.get("RequestCount") for row in selected}) == 3
        and all(type(row.get("RequestCount")) is int for row in selected),
        "native request identities reused/missing",
    )
    for request in wire["requests"]:
        rows = [row for row in selected if row.get("RequestPath") == request["path"]]
        require(len(rows) == 1, "native role path missing/duplicated")
        row = rows[0]
        require(
            row.get("request_X-Acceptance-Id") == request["transaction_id"]
            and row.get("RequestMethod") == request["method"]
            and row.get("RequestContentSize") == request["body_bytes"],
            "native request identity/method/entity mismatch",
        )
        stream = str(request["stream_id"])
        require(
            row.get("DownstreamStatus") == wire["status"].get(stream)
            and row.get("DownstreamContentSize") == wire["body_bytes"].get(stream, 0),
            "native response status/byte mapping mismatch",
        )
        require(
            row.get("RequestProtocol") == "HTTP/2.0"
            and row.get("TLSVersion") == "1.3"
            and row.get("RequestScheme") == "https",
            "native protocol/TLS witness missing",
        )
    return selected


def validate_native_upstream(case, upstream, wire):
    require(
        upstream and not any(row.get("event") == "fixture_error" for row in upstream),
        "native upstream writer missing/failed",
    )
    expected = {
        f"traefik-native-h2-{case}-{role}" for role in ("peer", "target", "followup")
    }
    require(
        all(row.get("transaction_id") in expected for row in upstream),
        "foreign native upstream request",
    )
    barrier = next(
        row for row in wire["frames"] if row.get("type") == "native_completion_observed"
    )
    for role in ("peer", "target", "followup"):
        selected = [
            row
            for row in upstream
            if row.get("transaction_id") == f"traefik-native-h2-{case}-{role}"
        ]
        # This streaming middleware can open the upstream HTTP request before
        # P2 finishes. Its body denial is not a buffered authorization admission.
        count = 0 if role == "target" and case == "phase1" else 1
        require(
            sum(row.get("event") == "upstream_request" for row in selected) == count,
            "native upstream request mapping/cardinality mismatch",
        )
        if role == "target":
            validate_target_eos("allow" if case == "phase4_allow" else case, selected)
            if case == "upstream_reset":
                require(
                    sum(
                        row.get("event") == "upstream_abort"
                        and row.get("eos_sent") is False
                        for row in selected
                    )
                    == 1,
                    "actual native upstream reset missing",
                )
        else:
            validate_completed_upstream_role(role, selected, barrier)


def validate_completed_upstream_role(role, selected, barrier):
    eos = [
        row
        for row in selected
        if row.get("event") == "upstream_eos" and row.get("eos_sent") is True
    ]
    require(len(eos) == 1, "native peer/followup upstream EOS missing")
    if role == "peer":
        paused = [
            row
            for row in selected
            if row.get("event") == "upstream_paused" and row.get("eos_sent") is False
        ]
        require(
            len(paused) == 1
            and paused[0].get("monotonic_ns", 0)
            < barrier.get("monotonic_ns", 0)
            < eos[0].get("monotonic_ns", 0),
            "native upstream live peer/cleanup chronology missing",
        )


def validate(case, wire, events, upstream, access, mode="strict", audit_path=None, response_policy="baseline"):
    require(case in CASES, "unknown case")
    require(case in selected_cases(mode, response_policy) or response_policy == "baseline",
            "response-policy scenario/mode mismatch")
    require(
        wire.get("alpn") == "h2"
        and wire.get("tls_verified") is True
        and wire.get("tls_version") == "TLSv1.3",
        "actual verified TLS/H2 required",
    )
    selected = validate_native_cleanup(case, wire, events)
    validate_terminals(case, wire, response_policy)
    validate_decision(case, events)
    validate_barriers(case, wire)
    validate_phase4(case, events, selected, mode)
    case_upstream = [
        row
        for row in upstream
        if row.get("transaction_id", "").startswith(f"traefik-native-h2-{case}-")
    ]
    validate_native_upstream(case, case_upstream, wire)
    native_access = validate_access(case, wire, access)
    sentinel = None
    if case == "phase4_allow":
        require(audit_path is not None, "native P4 sentinel audit path missing")
        sentinel = validate_policy_sentinel(audit_path, f"traefik-native-h2-{case}-target", response_policy)
        require(not any(row.get("transaction_id") == sentinel["transaction_id"]
                        and row.get("event") in ("engine_decision", "phase4_intervention")
                        for row in events), "P4 allow sentinel became disruptive")
    reported_case = "phase4_off" if mode == "off" and case == "phase4_safe" else case
    case_id = f"traefik_native_h2_{reported_case}"
    if response_policy != "baseline":
        case_id = f"traefik_native_h2_response_policy_{response_policy}"
    return {
        "case_id": case_id,
        "phase4_mode": mode,
        "fixture_case": case,
        "response_policy": response_policy,
        "native_sentinel": sentinel,
        "status": "PASS",
        "transactions": selected,
        "native_access": native_access,
    }


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_identity(parent):
    paths = {}
    for base in (parent / "common", parent / "connectors/traefik"):
        for path in base.rglob("*"):
            if path.is_file() and path.suffix in (
                ".c",
                ".h",
                ".go",
                ".mod",
                ".sum",
                ".sh",
            ):
                paths["parent:" + str(path.relative_to(parent))] = digest(path)
    paths["parent:connectors/profile_registry.c"] = digest(
        parent / "connectors/profile_registry.c"
    )
    for path in (
        Path(__file__),
        Path(__file__).with_name(OBSERVER_SOURCE),
        Path(__file__).with_name(BASE_RULES_NAME),
        FRAMEWORK / "tests/runners/native_h2_probe.py",
        FRAMEWORK / "connector_suite/adapters/traefik/scripts/runtime_native_smoke.py",
        FRAMEWORK / "modsecurity_test_framework/phase4_sentinel_rules.py",
        FRAMEWORK / "modsecurity_test_framework/traefik_crs_identity.py",
        FRAMEWORK / "ci/lib/common.sh",
        FRAMEWORK / "ci/provisioning/crs-provenance.sh",
        FRAMEWORK / "connector_suite/adapters/envoy/harness/envoy_h2_acceptance.py",
        FRAMEWORK
        / "connector_suite/adapters/composite_harness/companion_h2_acceptance.py",
    ):
        paths["framework:" + str(path.relative_to(FRAMEWORK))] = digest(path)
    return paths


def bind_dynamic_mode(config, mode):
    require(mode in ("off", "safe", "strict"), UNSUPPORTED_MODE)
    lines = config.splitlines(keepends=True)
    matches = [
        index for index, line in enumerate(lines)
        if line.lstrip().startswith("phase4Mode:")
    ]
    require(len(matches) == 1, "native H2 plugin P4 mode binding missing/ambiguous")
    indent = lines[matches[0]][:len(lines[matches[0]]) - len(lines[matches[0]].lstrip())]
    lines[matches[0]] = f"{indent}phase4Mode: {mode}\n"
    return "".join(lines)


def bind_engine_mode(config, mode):
    require(mode in ("off", "safe", "strict"), UNSUPPORTED_MODE)
    lines = config.splitlines(keepends=True)
    matches = [index for index, line in enumerate(lines) if line.startswith("phase4_mode=")]
    require(len(matches) == 1, "native H2 engine P4 mode binding missing/ambiguous")
    lines[matches[0]] = f"phase4_mode={mode}\n"
    return "".join(lines)


def configure_tls(args, artifacts):
    ca, key = args.root / "tls.crt", args.root / "tls.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            str(key),
            "-out",
            str(ca),
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    key.chmod(0o600)
    static = (
        artifacts.static_config.read_text()
        + "accessLog:\n  format: json\n  filePath: "
        + str(args.root / ACCESS_LOG_NAME)
        + "\n  fields:\n    headers:\n      defaultMode: drop\n      names:\n        X-Acceptance-Id: keep\n"
    )
    artifacts.static_config.write_text(static)
    dynamic = artifacts.dynamic_config.read_text().replace(
        "      service: upstream", "      service: upstream\n      tls: {}"
    )
    dynamic = bind_dynamic_mode(dynamic, args.mode).replace(
        "transactionIDHeader: X-Request-Id", "transactionIDHeader: X-Acceptance-Id"
    )
    dynamic += (
        "tls:\n  certificates:\n    - certFile: "
        + str(ca)
        + "\n      keyFile: "
        + str(key)
        + "\n"
    )
    artifacts.dynamic_config.write_text(dynamic)
    audit_path = args.root / AUDIT_NAME
    with audit_path.open("x"):
        # Create an empty audit exclusively; the native writer populates it later.
        pass
    audit_path.chmod(0o600)
    effective_rules = args.root / "native-h2-effective-rules.conf"
    base_rules = Path(__file__).with_name(BASE_RULES_NAME)
    policy = getattr(args, "response_policy", "baseline")
    policy_rules = (f"Include {json.dumps(str(base_rules))}\n" if policy == "baseline"
                    else materialize_response_policy(read_text(base_rules), policy))
    effective_rules.write_text(
        policy_rules
        + (f"Include {json.dumps(str(args.crs_entry))}\n" if getattr(args, "crs_entry", None) else "")
        + "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts H\n"
        f"SecAuditLog {json.dumps(str(args.root / AUDIT_NAME))}\n"
    )
    effective_rules.chmod(0o600)
    config = artifacts.engine_config.read_text()
    lines = config.splitlines(keepends=True)
    bindings = [i for i, line in enumerate(lines) if line.startswith("rules_file=")]
    require(len(bindings) == 1, "native H2 rules binding missing/ambiguous")
    lines[bindings[0]] = f"rules_file={effective_rules}\n"
    artifacts.engine_config.write_text("".join(lines))
    # The real service always emits native decisions; the plugin policy owns
    # the distinction between Safe acknowledgement and Strict host abort.
    artifacts.engine_config.write_text(
        bind_engine_mode(
            artifacts.engine_config.read_text().replace(
                "transaction_id_header=x-request-id",
                "transaction_id_header=x-acceptance-id",
            ),
            args.mode,
        )
    )
    return ca


def await_tls(port, ca):
    # Listener binding precedes asynchronous file-provider TLS loading.
    # Readiness proves verified TLS/ALPN, never changes transport.
    deadline = time.monotonic() + 8
    while True:
        try:
            context = ssl.create_default_context(cafile=str(ca))
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["h2"])
            with context.wrap_socket(
                socket.create_connection(("127.0.0.1", port), 1),
                server_hostname="127.0.0.1",
            ) as connection:
                require(
                    connection.selected_alpn_protocol() == "h2",
                    "TLS readiness did not negotiate H2",
                )
            break
        except OSError:
            require(
                time.monotonic() < deadline,
                "TLS file-provider readiness deadline exceeded",
            )
            time.sleep(0.05)


def compile_observer(args, smoke):
    observer = args.root / "observer.o"
    command = [
        "cc",
        "-std=c17",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(smoke.REPO_ROOT),
        "-I",
        str(smoke.REPO_ROOT / "common/include"),
        "-I",
        str(args.modsecurity_prefix / "include"),
        "-c",
        str(Path(__file__).with_name(OBSERVER_SOURCE)),
        "-o",
        str(observer),
    ]
    completed = subprocess.run(command, check=True)
    write_json(
        args.root / "observer-compile.json",
        {
            "command": command,
            "exit_code": completed.returncode,
            "source_sha256": digest(Path(__file__).with_name(OBSERVER_SOURCE)),
            "object_sha256": digest(observer),
        },
    )
    os.environ["TRAEFIK_ENGINE_SERVICE_LDFLAGS"] = (
        str(observer)
        + " -Wl,--wrap=msconnector_runtime_transaction_begin_request_stream -Wl,--wrap=fputs"
        + " -Wl,--wrap=msconnector_runtime_transaction_finish_response_body"
    )
    return observer


def artifact_identity(args, observer):
    return {
        "traefik": digest(args.traefik),
        "engine": digest(args.root / "engine-build/traefik-engine-service"),
        "observer": digest(observer),
        "libmodsecurity": digest(
            (args.modsecurity_prefix / "lib/libmodsecurity.so").resolve()
        ),
    }


def stop_checked_process(process):
    if process is None:
        return {
            "started": False,
            "stopped": True,
            "returncode": None,
            "forced_kill": False,
        }
    forced = False
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            forced = True
            process.kill()
            process.wait(timeout=5)
    return {
        "started": True,
        "stopped": process.poll() is not None,
        "returncode": process.returncode,
        "forced_kill": forced,
    }


def require_healthy_writers(terminal):
    require(
        all(
            value["started"]
            and value["stopped"]
            and value["returncode"] == 0
            and not value["forced_kill"]
            for value in terminal.values()
        ),
        "native host/engine writer exited unsuccessfully",
    )


def collect_results(cases, root, event_path, mode, response_policy="baseline"):
    access, events, upstream = (
        records(root / ACCESS_LOG_NAME),
        records(event_path),
        records(root / UPSTREAM_LOG_NAME),
    )
    expected = {
        f"traefik-native-h2-{case}-{role}"
        for case in cases
        for role in ("peer", "target", "followup")
    }
    require(
        cases and len(cases) == len(set(cases)),
        "missing/duplicate native case selection",
    )
    require(len(access) == len(expected), "native access cardinality mismatch")
    require(
        events and all(row.get("transaction_id") in expected for row in events),
        "foreign/empty native transaction evidence",
    )
    require(
        upstream and all(row.get("transaction_id") in expected for row in upstream),
        "foreign/empty native upstream evidence",
    )
    results = []
    for case in cases:
        wire = json.loads((root / f"wire-{case}.json").read_text())
        results.append(validate(case, wire, events, upstream, access, mode, root / AUDIT_NAME, response_policy))
    if response_policy == "limit-reject":
        validate_limit_observation(root, events)
    return results


def validate_limit_observation(root, events):
    path = root / "native-response-limit.jsonl"
    require(path.is_file() and not path.is_symlink(), "native limit receipt missing")
    rows = records(path)
    run = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:32]
    target = "traefik-native-h2-phase4_allow-target"
    selected = [row for row in rows if row.get("transaction_id") == target]
    require(len(selected) == 1 and selected[0].get("body_limit") is True
            and selected[0].get("run_id") == run
            and selected[0].get("event") == "native_response_eos_observed",
            "native Reject requires correlated actual engine body-limit cause")
    require(not any(row.get("transaction_id") == target
                    and row.get("event") == "phase4_intervention"
                    and row.get("actual_action") == "log_only" for row in events),
            "technical Reject was acknowledged as Safe log-only")


def selected_cases(mode, response_policy="baseline"):
    require(response_policy in RESPONSE_POLICIES, UNKNOWN_RESPONSE_POLICY)
    if response_policy != "baseline":
        require(mode == "safe", "response-policy controls require explicit Safe mode")
        selected = ["phase4_allow"]
    elif mode == "strict":
        selected = ["phase4_allow", "phase4_strict"]
    elif mode == "off":
        selected = ["phase4_allow", "phase4_safe"]
    else:
        require(mode == "safe", UNSUPPORTED_MODE)
        selected = [case for case in CASES if case != "phase4_strict"]
    return tuple(selected)


def verify_source_heads(identities):
    for identity in identities.values():
        require(
            subprocess.check_output(
                ["git", "-C", identity["root"], "rev-parse", "HEAD"], text=True
            ).strip()
            == identity["head"],
            "source HEAD changed during run/cleanup",
        )


def selected_crs_identity(args):
    """Validate complete opt-in CRS inputs before staging a runtime."""
    crs_identity = None
    if any((args.crs_entry, args.crs_source_root, args.crs_runtime_root)):
        require(all((args.crs_entry, args.crs_source_root, args.crs_runtime_root)), "CRS requires entry/source/runtime roots")
        require(args.mode == "safe" and args.response_policy == "baseline", "CRS controls require Safe baseline")
        crs_identity = prepared_crs_identity(args.crs_entry, framework_root=FRAMEWORK,
                                            source_root=args.crs_source_root, runtime_root=args.crs_runtime_root)
    return crs_identity


def source_heads(parent, args):
    """Capture and check the independent Parent and Framework revisions."""
    identities = {}
    for label, source, expected in (
        ("parent", parent, args.expect_parent),
        ("framework", FRAMEWORK, args.expect_framework),
    ):
        head = subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True
        ).strip()
        require(
            expected is None or expected == head, "unexpected committed source head"
        )
        dirty = subprocess.check_output(
            [
                "git",
                "-C",
                str(source),
                "status",
                "--porcelain",
                "--untracked-files=all",
            ],
            text=True,
        )
        require(
            not args.require_clean or not dirty,
            "final-pair qualification requires clean sources",
        )
        identities[label] = {
            "root": str(source),
            "head": head,
            "clean": not bool(dirty),
        }
    return identities


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--traefik", type=Path, required=True)
    parser.add_argument("--modsecurity-prefix", type=Path, required=True)
    parser.add_argument("--socket-parent", type=Path, required=True)
    parser.add_argument("--require-clean", action="store_true")
    parser.add_argument("--fault-event-writer", action="store_true")
    parser.add_argument("--expect-parent")
    parser.add_argument("--expect-framework")
    parser.add_argument("--mode", choices=("off", "safe", "strict"), required=True)
    parser.add_argument("--crs-entry", type=Path)
    parser.add_argument("--crs-source-root", type=Path)
    parser.add_argument("--crs-runtime-root", type=Path)
    parser.add_argument("--response-policy", choices=RESPONSE_POLICIES, default="baseline")
    args = parser.parse_args()
    selected_cases(args.mode, args.response_policy)
    crs_identity = selected_crs_identity(args)
    smoke = load_smoke()
    os.environ["MSCONNECTOR_RULES_FILE"] = str(
        FRAMEWORK / "connector_suite/adapters/traefik/harness/native-h2-rules.conf"
    )
    identities = source_heads(smoke.REPO_ROOT, args)
    before = source_identity(smoke.REPO_ROOT)
    args.root = private_runtime_root(args.root)
    os.environ.update(
        TRAEFIK_NATIVE_RUNTIME_ROOT=str(args.root),
        TRAEFIK_ENGINE_SOCKET_PARENT=str(args.socket_parent),
        TRAEFIK_BIN=str(args.traefik),
        MODSECURITY_INCLUDE_DIR=str(args.modsecurity_prefix / "include"),
        MODSECURITY_LIB_DIR=str(args.modsecurity_prefix / "lib"),
    )
    inputs = smoke.collect_native_runtime_inputs()
    artifacts = smoke.stage_native_runtime(inputs)
    os.environ["TRAEFIK_NATIVE_H2_OBSERVER_RUN_ID"] = hashlib.sha256(
        str(args.root).encode("utf-8")
    ).hexdigest()[:32]
    os.environ["TRAEFIK_NATIVE_H2_FAULT_EVENT_WRITER"] = (
        "1" if args.fault_event_writer else "0"
    )
    if args.response_policy == "limit-reject":
        limit_receipt = args.root / "native-response-limit.jsonl"
        limit_receipt.open("x").close()
        limit_receipt.chmod(0o600)
        os.environ["TRAEFIK_NATIVE_H2_LIMIT_OBSERVATIONS"] = str(limit_receipt)
    else:
        os.environ.pop("TRAEFIK_NATIVE_H2_LIMIT_OBSERVATIONS", None)
    observer = compile_observer(args, smoke)
    setup = None
    fixture = None
    processes = smoke.NativeProcesses()
    results = []
    built_artifacts = None
    with raw_audit_lifetime(args.root) as audit_cleanup:
        try:
            setup = smoke.start_native_runtime_setup(inputs, artifacts)
            preflight = subprocess.run(
                [
                    sys.executable,
                    "-P",
                    "-m",
                    "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                    "--execution-context-only",
                    "--connector",
                    "traefik",
                    "--profile",
                    "traefik-native-h2",
                    "--runtime-root",
                    str(args.root),
                    "--output-dir",
                    str(args.root / "preflight"),
                    "--uds-path",
                    str(setup.engine_socket),
                    "--uds-root",
                    str(args.socket_parent),
                ],
                check=False,
            )
            require(preflight.returncode == 0, "actual launcher context preflight failed")
            setup.upstream.shutdown()
            setup.upstream.server_close()
            fixture = Fixture(
                ("127.0.0.1", setup.upstream_port), args.root / UPSTREAM_LOG_NAME
            )
            fixture.RequestHandlerClass = NativeHandler
            thread = threading.Thread(target=fixture.serve_forever, daemon=True)
            thread.start()
            ca = configure_tls(args, artifacts)
            with smoke.running_traefik_host(
                inputs,
                artifacts,
                setup,
                processes,
                engine_description="native H2 engine",
                host_description="native TLS/H2 Yaegi host",
            ):
                built_artifacts = artifact_identity(args, observer)
                await_tls(setup.traefik_port, ca)
                for case in (CRS_CASES if crs_identity else selected_cases(args.mode, args.response_policy)):
                    results.append(
                        (exercise_crs if crs_identity else exercise)(
                            setup.traefik_port,
                            ca,
                            args.root,
                            fixture,
                            case,
                            artifacts.event_path,
                        )
                    )
        finally:
            terminal = {
                "traefik": stop_checked_process(processes.traefik),
                "engine": stop_checked_process(processes.engine),
            }
            stopped = [value["stopped"] for value in terminal.values()]
            if fixture is not None:
                fixture.peer_release.set()
                fixture.target_release.set()
                fixture.shutdown()
                fixture.server_close()
                thread.join(3)
            socket_clean = smoke.remove_private_engine_socket_dir(
                setup.engine_socket_dir if setup else None, inputs.engine_socket_parent
            )
            fixture_clean = fixture is None or (
                not thread.is_alive() and not fixture.handlers
            )
            write_json(
                args.root / "cleanup.json",
                {
                    "processes": stopped,
                    "socket": socket_clean,
                    "fixture": fixture_clean,
                    "terminal_states": terminal,
                },
            )
            require(
                all(stopped) and socket_clean and fixture_clean,
                "task-owned process/socket/fixture cleanup failed",
            )
        require_healthy_writers(terminal)
        final_artifacts = artifact_identity(args, observer)
        require(
            built_artifacts == final_artifacts,
            "native built artifact changed during run/cleanup",
        )
        require(
            before == source_identity(smoke.REPO_ROOT),
            "source/build input changed during run/cleanup",
        )
        verify_source_heads(identities)
        if crs_identity:
            require(crs_identity == prepared_crs_identity(args.crs_entry, framework_root=FRAMEWORK,
                    source_root=args.crs_source_root, runtime_root=args.crs_runtime_root), "CRS include identity changed during host run")
            validated = [validate_crs(case, json.loads((args.root / f"wire-{case}.json").read_text()),
                                     records(artifacts.event_path), args.root / AUDIT_NAME,
                                     records(args.root / ACCESS_LOG_NAME), records(args.root / UPSTREAM_LOG_NAME))
                         for case in results]
        else:
            validated = collect_results(results, args.root, artifacts.event_path, args.mode, args.response_policy)
    result_payload = {
        "native_audit_cleanup": audit_cleanup,
        "status": "PASS",
        "mode": args.mode,
        "response_policy": args.response_policy,
        "crs_identity": crs_identity,
        "effective_response_policy_directives": response_policy_rules(args.response_policy),
        "rules_sha256": {"base": digest(Path(__file__).with_name(BASE_RULES_NAME)),
                         "effective": digest(args.root / "native-h2-effective-rules.conf")},
        "cases": validated,
        "source": identities,
        "source_sha256": before,
        "artifacts": final_artifacts,
        "terminal_states": terminal,
    }
    result_payload["raw_sha256"] = {
        str(path.relative_to(args.root)): digest(path)
        for path in args.root.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and (path.suffix in (".json", ".jsonl", ".yaml", ".conf", ".crt", ".log"))
    }
    write_json(args.root / "acceptance.json", result_payload)


if __name__ == "__main__":
    main()
