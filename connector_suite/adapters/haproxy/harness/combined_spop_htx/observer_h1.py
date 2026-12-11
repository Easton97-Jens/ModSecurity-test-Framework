#!/usr/bin/env python3
"""Explicit on-demand H1 test-observer proof for the SPOP response companion.

This entry preserves the original observer manifests and raw H1 wires. It does
not import H2 protocol assertions or promote the ordinary Combined summary.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from modsecurity_test_framework import haproxy_h2_bundle as evidence
from modsecurity_test_framework.connector_context import load_source, test_root
from connector_suite.adapters.haproxy.harness import haproxy_h2_acceptance as host
from connector_suite.adapters.haproxy.harness import haproxy_spop_h2_acceptance as owner

PREPARED = load_source(Path(__file__).with_name("prepared_artifacts.py"))
REQUEST_CASES = ("phase1", "phase2")
TERMINAL_CASES = ("phase4_strict", "phase4_reject")
STREAMING_CASES = ("phase4_safe", "phase4_off", *TERMINAL_CASES)
CASES = (*REQUEST_CASES, "phase3", *STREAMING_CASES)
REQUEST_MARKER = b"no-crs-request-body-marker"
BODY = b"bounded-h1-request"
RESPONSE = b"combined-response-body\n"
FOLLOWUP = b"legitimate-h1-followup\n"
FIRST_PREFIX = b"combined-"
REJECT_RESPONSE = FIRST_PREFIX + b"marker-free-engine-limit-" * 128
PROFILE = "haproxy_spop_htx_h1_observer"
CLIENT_FILE = 'client.json'
ACCESS_FILE = 'access.log'
NATIVE_FILE = 'native.log'
AGENT_LOG_FILE = 'agent.log'
RULES_FILE = 'rules.conf'
CLEANUP_FILE = 'cleanup.json'
SPOE_FILE = 'spoe.cfg'
ROLES_FILE = 'roles.json'
UPSTREAM_FILE = 'upstream.json'
HAPROXY_FILE = 'haproxy.cfg'
AGENT_CONFIG_FILE = 'agent.conf'
RECEIPT_FILE = 'h1-observer.json'
DECISION_FILE = 'decision.jsonl'
PREFLIGHT_STATUS_FILE = 'preflight/status.json'
LEAVES = frozenset(("request-0.bin", "request-1.bin", "response-0.bin", "response-1.bin",
                    CLIENT_FILE, ACCESS_FILE, NATIVE_FILE, AGENT_LOG_FILE, DECISION_FILE,
                    UPSTREAM_FILE, CLEANUP_FILE, ROLES_FILE, RULES_FILE, SPOE_FILE,
                    AGENT_CONFIG_FILE, HAPROXY_FILE, "config-check.log", PREFLIGHT_STATUS_FILE))
SOURCES = ("observer_h1.py", "prepared_artifacts.py")
require = evidence.require


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    with path.open("x") as output:
        json.dump(value, output, sort_keys=True, indent=2)
        output.write("\n")


def parse_message(raw, *, request=False, expected_body=BODY):
    require(isinstance(raw, bytes) and len(raw) <= 1024 * 1024 and b"\r\n\r\n" in raw,
            "bounded complete original H1 message required")
    headers, body = raw.split(b"\r\n\r\n", 1)
    lines = headers.decode("iso-8859-1").split("\r\n")
    fields = {}
    for line in lines[1:]:
        require(":" in line and not line.startswith((" ", "\t")), "invalid H1 header")
        key, value = line.split(":", 1)
        fields.setdefault(key.lower(), []).append(value.strip())
    require("transfer-encoding" not in fields and len(fields.get("content-length", [])) == 1,
            "one explicit H1 Content-Length required")
    length = fields["content-length"][0]
    require(re.fullmatch(r"0|[1-9](?a:\d)*", length) is not None and int(length) == len(body),
            "H1 body incomplete or has trailing data")
    if request:
        match = re.fullmatch(r"POST (/[^ ]*) HTTP/1\.1", lines[0])
        require(match is not None and body == expected_body, "original bounded POST body missing")
        return {"path": match[1], "body_sha256": digest(body)}
    match = re.fullmatch(r"HTTP/1\.[01] ((?a:\d{3})) [^\r\n]*", lines[0])
    require(match is not None, "invalid original H1 status line")
    return {"status": int(match[1]), "body": body, "body_sha256": digest(body)}



def chunked_prefix(raw):
    """Decode only bounded original chunk framing, retaining incomplete EOS."""
    body = bytearray()
    while raw:
        if b"\r\n" not in raw:
            require(re.fullmatch(rb"[0-9a-fA-F]{1,8}\r?", raw) is not None,
                    "invalid incomplete H1 chunk size")
            return bytes(body), False
        size, raw = raw.split(b"\r\n", 1)
        require(re.fullmatch(rb"[0-9a-fA-F]{1,8}", size) is not None,
                "invalid H1 chunk size")
        length = int(size, 16)
        require(length <= 1024 * 1024, "bounded H1 chunk required")
        if length == 0:
            require(raw in (b"", b"\r", b"\r\n"), "H1 trailers or trailing data unsupported")
            return bytes(body), raw == b"\r\n"
        body.extend(raw[:length])
        require(len(body) <= 1024 * 1024, "bounded H1 chunked entity required")
        if len(raw) < length + 2:
            require(len(raw) <= length or b"\r\n".startswith(raw[length:]),
                    "invalid incomplete H1 chunk delimiter")
            return bytes(body), False
        require(raw[length:length + 2] == b"\r\n", "invalid H1 chunk delimiter")
        raw = raw[length + 2:]
    return bytes(body), False


def terminal_entity(raw):
    require(isinstance(raw, bytes) and len(raw) <= 1024 * 1024
            and b"\r\n\r\n" in raw, "bounded original H1 response headers required")
    headers, wire_body = raw.split(b"\r\n\r\n", 1)
    lines = headers.split(b"\r\n")
    require(re.fullmatch(rb"HTTP/1\.[01] 200 [\x20-\x7e\x80-\xff]*", lines[0]) is not None,
            "postcommit original HTTP 200 required")
    fields = {}
    for line in lines[1:]:
        require(re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t\x20-\x7e\x80-\xff]*", line)
                is not None, "invalid original H1 terminal header")
        name, value = line.split(b":", 1)
        fields.setdefault(name.lower(), []).append(value.strip(b" \t"))
    if b"transfer-encoding" in fields:
        require(fields[b"transfer-encoding"] == [b"chunked"] and b"content-length" not in fields,
                "one unambiguous H1 chunked encoding required")
        body, complete = chunked_prefix(wire_body)
        return body, complete, "chunked", None
    require(len(fields.get(b"content-length", [])) == 1,
            "one explicit terminal H1 Content-Length required")
    length = fields[b"content-length"][0]
    require(re.fullmatch(rb"[1-9](?a:\d){0,6}", length) is not None
            and int(length) <= 1024 * 1024, "bounded terminal H1 entity required")
    require(len(wire_body) <= int(length), "H1 terminal response has trailing data")
    return wire_body, len(wire_body) == int(length), "content_length", int(length)


def parse_incomplete_response(raw, *, terminal):
    """Describe a bounded postcommit H1 entity; this grants no intervention PASS."""
    require(terminal in ("peer_eof", "connection_reset"), "observed H1 peer terminal required")
    body, complete, framing, declared = terminal_entity(raw)
    require(body and not complete, "incomplete postcommit H1 entity required")
    return {"status": 200, "body": body, "body_sha256": digest(body),
            "received_body_bytes": len(body), "declared_body_bytes": declared,
            "framing": framing, "terminal": terminal, "complete": False,
            "intervention_verified": False}


def response_entity(case):
    return REJECT_RESPONSE if case == "phase4_reject" else RESPONSE


def rules(case):
    require(case in CASES, "unknown H1 rules")
    if case in REQUEST_CASES:
        predicate = ('SecRule REQUEST_HEADERS:X-Modsec-Smoke "@streq block" "id:1100001,phase:1,deny,status:403,log,t:none"\n'
                     if case == "phase1" else
                     'SecRule REQUEST_BODY "@contains no-crs-request-body-marker" "id:1100101,phase:2,deny,status:403,log,t:none"\n')
        return ("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n"
                "SecResponseBodyMimeType text/plain\nSecResponseBodyLimit 1048576\nSecResponseBodyLimitAction Reject\n" + predicate)
    if case == "phase4_reject":
        return ("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n"
                "SecResponseBodyMimeType text/plain\nSecResponseBodyLimit 32\nSecResponseBodyLimitAction Reject\n")
    return ("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n"
            "SecResponseBodyMimeType text/plain\nSecResponseBodyLimit 1048576\nSecResponseBodyLimitAction Reject\n"
            'SecRule RESPONSE_HEADERS:X-Modsec-Upstream "@streq block" "id:1100201,phase:3,deny,status:403,log,t:none"\n'
            'SecRule RESPONSE_BODY "@contains combined-response-body" "id:1100301,phase:4,deny,status:403,log,t:none"\n')


def configuration(root, port, upstream, agent_port, socket_path, *, case=None):
    mode = "strict" if case == "phase4_strict" else "off" if case == "phase4_off" else "safe"
    return f"""global
    log stdout format raw local0
    nbthread 1
    tune.bufsize 65536
defaults
    mode http
    log global
    timeout connect 2s
    timeout client 10s
    timeout server 10s
frontend combined_h1_observer
    bind 127.0.0.1:{port}
    log-format \"{{\\\"uri\\\":\\\"%HPO\\\",\\\"status\\\":%ST,\\\"transaction_id\\\":\\\"haproxy-htx-%rt\\\",\\\"spop_transaction_id\\\":\\\"%ID\\\",\\\"client_port\\\":%cp,\\\"http_major\\\":%[fc_http_major]}}\"
    unique-id-format %[uuid()]
    option http-buffer-request
    filter spoe engine modsecurity config {root}/spoe.cfg
    filter modsecurity-htx response-companion-socket {socket_path} response-companion-timeout-ms 2000 response-companion-uid {os.geteuid()} response-companion-gid {os.getegid()} phase4-mode {mode}
    http-request send-spoe-group modsecurity request-check
    http-request deny status 403 if {{ var(txn.modsec.blocked) -m bool }}
    default_backend app
backend app
    server app 127.0.0.1:{upstream}
backend be_spoa
    mode spop
    timeout connect 1s
    timeout server 3s
    server agent 127.0.0.1:{agent_port}
"""


def validate_readiness(access, client, endpoints):
    readiness = client["readiness"]
    require(isinstance(readiness, dict)
            and set(readiness) == {"transport", "host_port", "client_port", "bytes_sent"}
            and readiness.get("transport") == "tcp_connect_close"
            and type(readiness.get("host_port")) is int and readiness["host_port"] == endpoints["host"]
            and type(readiness.get("client_port")) is int and 1 <= readiness["client_port"] <= 65535
            and type(readiness.get("bytes_sent")) is int and readiness["bytes_sent"] == 0,
            "original zero-byte H1 readiness connection missing")
    require(all(type(access[0].get(key)) is int for key in ("status", "client_port", "http_major"))
            and access[0] == {"uri": "<BADREQ>", "status": 400, "transaction_id": "haproxy-htx-0",
                          "spop_transaction_id": "-", "client_port": readiness["client_port"], "http_major": 1},
            "native H1 readiness connection mismatch")
    access = access[1:]
    require(all(row.get("client_port") != readiness["client_port"] for row in access),
            "H1 readiness connection reused for a request")
    return access


def validate_process_identity(roles):
    processes = roles.get("processes", {})
    require(set(processes) == {"agent", "haproxy"}, "missing H1 native processes")
    require(all(type(row.get("pid")) is int and row["pid"] > 1
                and type(row.get("uid")) is int and row["uid"] == os.geteuid()
                and evidence._positive_process_starttime(row.get("starttime"))
                for row in processes.values())
            and len({row["pid"] for row in processes.values()}) == 2,
            "invalid H1 native process identity")


def validate_inputs(raw, case, case_root, roles):
    endpoints = roles.get("endpoints", {})
    require(set(endpoints) == {"host", "agent", "upstream", "socket"}
            and all(type(endpoints[key]) is int and 1024 <= endpoints[key] <= 65535
                    for key in ("host", "agent", "upstream"))
            and len({endpoints[key] for key in ("host", "agent", "upstream")}) == 3,
            "invalid H1 endpoint identity")
    require(raw[RULES_FILE].decode() == rules(case)
            and raw[SPOE_FILE].decode() == owner.spoe_configuration()
            and raw[AGENT_CONFIG_FILE].decode() == owner.agent_configuration(
                case_root, endpoints["agent"], Path(endpoints["socket"]))
            and raw[HAPROXY_FILE].decode() == configuration(
                case_root, endpoints["host"], endpoints["upstream"], endpoints["agent"], Path(endpoints["socket"]), case=case),
            "effective H1 host/engine inputs mismatch")
    return endpoints


def validate_operation(raw, index, role, paths, access, client, case, upstream):
    request = parse_message(raw[f"request-{index}.bin"], request=True)
    terminal_target = case in TERMINAL_CASES and role == "target"
    operation = client["requests"][index]
    if terminal_target:
        terminal = operation.get("terminal_observation", {})
        response = parse_incomplete_response(raw[f"response-{index}.bin"], terminal=terminal.get("terminal"))
    else:
        response = parse_message(raw[f"response-{index}.bin"])
    require(request["path"] == paths[role], "original request belongs to another operation")
    candidates = [row for row in access if row.get("uri") == paths[role]]
    require(len(candidates) == 1, "missing/duplicate H1 native request")
    value = candidates[0]
    require(value.get("http_major") == 1 and type(value.get("client_port")) is int
            and 1 <= value["client_port"] <= 65535, "native H1 client identity missing")
    expected_operation = {"path": paths[role], "client_port": value["client_port"],
                          "request_sha256": digest(raw[f"request-{index}.bin"]),
                          "response_sha256": digest(raw[f"response-{index}.bin"])}
    if terminal_target:
        expected_terminal = {key: value for key, value in response.items() if key != "body"}
        expected_terminal.update({"run_id": client["run_id"], "case": case, "role": role,
            "path": paths[role], "client_port": value["client_port"],
            "request_sha256": expected_operation["request_sha256"],
            "response_sha256": expected_operation["response_sha256"]})
        expected_operation["terminal_observation"] = expected_terminal
    if case in STREAMING_CASES and role == "target":
        expected_operation["first_byte"] = validate_first_byte(
            operation.get("first_byte"), upstream.get("first_byte"), paths[role], value["client_port"])
    require(operation == expected_operation, "original H1 wire/native client binding mismatch")
    require(re.fullmatch(r"haproxy-htx-(?a:\d+)", value.get("transaction_id", "")) is not None
            and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", value.get("spop_transaction_id", "")) is not None,
            "native transaction identity missing")
    return value, response


def validate_complete_request_body_snapshot(row, transaction, body):
    """Require the successful live P2 snapshot projected by the SPOP owner."""
    expected = {"connector": "haproxy", "integration_mode": "spoe-spop-agent", "status": "ok",
                "request_id": transaction, "transaction_id": transaction, "phase": 2,
                "eos_seen": True, "body_truncated": False,
                "body_bytes_seen": len(body), "body_bytes_inspected": len(body),
                "modsecurity_processed": True, "request_headers_seen": True, "request_body_seen": True,
                "live_executed": True, "runtime_mode": "production", "disruptive": False,
                "http_status": 200, "decision": "pass", "rule_id": 0}
    require(all(type(row.get(key)) is type(value) and row.get(key) == value
                for key, value in expected.items()),
            "incomplete, partial or foreign original native P2 snapshot")


def validate_request_owner(value, decisions, case, role, native, agent):
    transaction = value["spop_transaction_id"]
    p2 = [row for row in decisions if row.get("transaction_id") == transaction
          and row.get("phase") == 2 and row.get("modsecurity_processed") is True
          and row.get("request_headers_seen") is True and row.get("request_body_seen") is True
          and row.get("request_id") == transaction and row.get("live_executed") is True
          and row.get("runtime_mode") == "production" and row.get("disruptive") is False
          and row.get("http_status") == 200 and row.get("decision") == "pass"]
    require(len(p2) == 1, "same-transaction P1/P2 request evaluation missing/duplicated")
    validate_complete_request_body_snapshot(p2[0], transaction, request_body(case, role))
    owner._validate_response_owner(case, role, value, native, agent)
    require(len(re.findall(r"spop-h2-test: event=cleanup transaction_id=" + re.escape(transaction)
                           + r" native_cleanup_returned=1 contract_cleared=1\b", agent)) == 1,
            "same-transaction SPOP cleanup missing/duplicated")


def validate_response(value, response, case, role, upstream, paths):
    expected_status = 403 if case == "phase3" and role == "target" else 200
    require(response["status"] == value.get("status") == expected_status,
            "H1 wire/native target status mismatch")
    if case in TERMINAL_CASES and role == "target":
        require(response_entity(case).startswith(response["body"]) and len(response["body"]) >= len(FIRST_PREFIX),
                "H1 terminal response is not the original upstream entity prefix")
    elif expected_status == 200:
        require(response["body"] == (RESPONSE if role == "target" else FOLLOWUP),
                "H1 response entity incomplete or changed")
    observed_upstream = upstream.get("requests", {}).get(paths[role], {})
    require(observed_upstream.get("count") == 1
            and observed_upstream.get("method") == "POST"
            and observed_upstream.get("body_sha256") == digest(BODY)
            and observed_upstream.get("status") == 200,
            "same-operation upstream request/response missing")


def validate_companion_join(selected, agent, native, decisions):
    require(len({row["transaction_id"] for row in selected.values()}) == 2
            and len({row["spop_transaction_id"] for row in selected.values()}) == 2,
            "native transaction reused across requests")
    handoffs = re.findall(r"spop-h2-test: event=handoff transaction_id=([^ \r\n]+) handle_sha256=([a-f0-9]{64}) lease=((?a:\d+))(?=\r?\n|$)", agent)
    require(len(handoffs) == 2 and {row[0] for row in handoffs}
            == {row["spop_transaction_id"] for row in selected.values()}
            and len({row[1] for row in handoffs}) == 2,
            "foreign/reused response handle")
    leases = {transaction: lease for transaction, _, lease in handoffs}
    require(all(re.fullmatch(r"[1-9](?a:\d{0,19})", lease) is not None
                and int(lease) < 18446744073709551615 for lease in leases.values())
            and int(leases[selected["target"]["spop_transaction_id"]])
                < int(leases[selected["followup"]["spop_transaction_id"]]),
            "invalid/reused native owner lease")
    owner_cleanup = re.findall(r"spop-h2-test: event=cleanup transaction_id=([^ ]+) native_cleanup_returned=([01]) contract_cleared=([01])(?=\r?\n|$)", agent)
    require(len(owner_cleanup) == agent.count("spop-h2-test: event=cleanup ") == 2
            and set(owner_cleanup) == {(row["spop_transaction_id"], "1", "1") for row in selected.values()},
            "foreign/contradictory SPOP cleanup")
    handoff_hashes = {transaction: handle for transaction, handle, _ in handoffs}
    expected_native_claims = {(row["transaction_id"], handoff_hashes[row["spop_transaction_id"]])
                              for row in selected.values()}
    native_claims = re.findall(r"modsecurity-htx-test: claim transaction_id=([^ ]+) handle_sha256=([a-f0-9]{64})(?=\r?\n|$)", native)
    require(len(native_claims) == native.count("modsecurity-htx-test: claim ") == 2
            and set(native_claims) == expected_native_claims, "foreign/duplicate native HTX claim")
    native_cleanup = re.findall(r"modsecurity-htx-test: cleanup transaction_id=([^ ]+) native_released=([01]) companion_closed=([01])(?=\r?\n|$)", native)
    require(len(native_cleanup) == native.count("modsecurity-htx-test: cleanup ") == 2
            and set(native_cleanup) == {(row["transaction_id"], "1", "1") for row in selected.values()},
            "foreign/contradictory native HTX cleanup")
    require(agent.count("spop-h2-test: event=handoff ") == 2, "unparsed original handoff")
    owner_claims = re.findall(r"spop-h2-test: event=claim transaction_id=none handle_sha256=([a-f0-9]{64}) lease=((?a:\d+))(?=\r?\n|$)", agent)
    require(len(owner_claims) == agent.count("spop-h2-test: event=claim ") == 2
            and set(owner_claims) == {(row[1], row[2]) for row in handoffs},
            "foreign/duplicate MRC1 owner claim")
    require({row.get("transaction_id") for row in decisions}
            == {row["spop_transaction_id"] for row in selected.values()}, "foreign engine decision")


def validate_terminal_intervention(case, selected, native, agent, decisions):
    """Join a real native action to the original owner, never a client-only EOF."""
    target = selected["target"]["spop_transaction_id"]
    host_target = selected["target"]["transaction_id"]
    require(len({row["client_port"] for row in selected.values()}) == 2,
            "terminal target reused its connection for a legitimate followup")
    if case == "phase4_strict":
        owner._validate_rule(case, selected, native, agent, decisions)
        marker = "response-companion phase-4 intervention;"
        actions = re.findall(re.escape(marker) + r" transaction_id=([^ \r\n]+) rule_id=([^ \r\n]*)"
                             r" requested=([^ \r\n]+) host_action=([^ \r\n]+)(?=\r?\n|$)", native)
        require(len(actions) == native.count(marker) == 1
                and actions == [(host_target, "", "deny", "abort_connection")],
                "foreign, duplicate or contradictory original Strict host action")
        require("response-body late intervention observed;" not in native
                and "response-companion phase-4 native body-limit intervention;" not in native,
                "foreign native intervention cannot prove a companion Strict action")
        require("fail-closed postcommit" not in native,
                "technical fail-closed path cannot prove a healthy Strict intervention")
        require(all(row.get("rule_id") in (None, 0, "", "0") for row in decisions),
                "unobserved Strict outcome cannot substitute its native action")
    else:
        limits = [row for row in decisions if row.get("message_id") == "MSCONN_EVENT_BODY_LIMIT"]
        require(len(limits) == 1 and limits[0].get("transaction_id") == target,
                "one original target native body-limit event required")
        limit = limits[0]
        required = {"connector": "haproxy", "status": "blocked", "requested_action": "deny",
                    "http_status": 403, "body_limit_outcome": "reject",
                    # The final Common JSONL protocol view sets this typed cause.
                    "reason": "response_body_limit_exceeded",
                    "body_bytes_seen": len(REJECT_RESPONSE),
                    "body_bytes_inspected": len(REJECT_RESPONSE)}
        require(all(type(limit.get(key)) is type(value) and limit.get(key) == value
                    for key, value in required.items())
                and (type(limit.get("phase")) is int and limit["phase"] == 4
                     or limit.get("phase") == "response_body"),
                "native Reject cause, outcome or original offered-byte counts mismatch")
        marker = "response-companion phase-4 native body-limit intervention;"
        actions = re.findall(re.escape(marker) + r" transaction_id=([^ \r\n]+) requested=([^ \r\n]+)"
                             r" host_action=([^ \r\n]+) body_limit=([01])(?=\r?\n|$)", native)
        require(len(actions) == native.count(marker) == 1
                and actions == [(host_target, "deny", "abort_connection", "1")],
                "foreign, duplicate or contradictory typed native Reject host action")
        require("fail-closed postcommit" not in native
                and "response-companion phase-4 intervention;" not in native
                and "response-body late intervention observed;" not in native,
                "technical failure or marker-rule action cannot prove a native Reject")
        require(all(row.get("rule_id") in (None, 0, "", "0") for row in decisions),
                "marker-rule intervention cannot prove an Engine Reject limit")
    eos = re.findall(r"spop-h2-test: event=owner_eos transaction_id=([^ ]+) phase=((?a:\d+)) rule_id=((?a:\d+)) status=((?a:\d+)) disruptive=([01])(?=\r?\n|$)", agent)
    expected = {(selected["followup"]["spop_transaction_id"], "4", "0", "200", "0")}
    if case == "phase4_strict":
        expected.add((target, "4", "1100301", "403", "1"))
    require(len(eos) == agent.count("spop-h2-test: event=owner_eos ") == len(expected)
            and set(eos) == expected, "foreign/duplicate original terminal EOS decision")


def validate_intervention(case, selected, native, agent, decisions):
    if case in TERMINAL_CASES:
        return validate_terminal_intervention(case, selected, native, agent, decisions)
    owner._validate_rule(case, selected, native, agent, decisions)
    target = selected["target"]["spop_transaction_id"]
    interventions = [row for row in decisions if row.get("rule_id") not in (None, 0, "", "0")]
    if case == "phase4_off":
        require(len({row["client_port"] for row in selected.values()}) == 1,
                "Off legitimate followup replaced the original H1 connection")
        require(not interventions, "Off unexpectedly recorded an intervention outcome")
        require("response-companion phase-4 intervention;" not in native
                and "fail-closed postcommit" not in native,
                "Off unexpectedly applied a terminal host action")
    else:
        require(len(interventions) == 1 and interventions[0].get("transaction_id") == target
                and str(interventions[0].get("rule_id")) == ("1100201" if case == "phase3" else "1100301")
                and interventions[0].get("http_status") == 403
                and interventions[0].get("requested_action") == "deny", "original owner intervention mismatch")
        if case == "phase4_safe":
            required = {"phase": "response_body", "actual_action": "log_only", "visible_http_status": 200,
                        "original_http_status": 200, "headers_sent": True, "body_started": True,
                        "response_committed": True, "eos_seen": True, "connection_aborted": False,
                        "body_bytes_seen": len(RESPONSE), "body_bytes_inspected": len(RESPONSE)}
            require(all(type(interventions[0].get(key)) is type(value) and interventions[0].get(key) == value
                        for key, value in required.items()), "incomplete original Safe EOS decision")
        else:
            required = {"actual_action": "deny", "original_http_status": 200, "visible_http_status": 403,
                        "headers_sent": False, "response_committed": False, "transport_result": "http_status"}
            require(all(type(interventions[0].get(key)) is type(value) and interventions[0].get(key) == value
                        for key, value in required.items()), "incomplete original precommit P3 decision")
    eos = re.findall(r"spop-h2-test: event=owner_eos transaction_id=([^ ]+) phase=((?a:\d+)) rule_id=((?a:\d+)) status=((?a:\d+)) disruptive=([01])(?=\r?\n|$)", agent)
    followup = selected["followup"]["spop_transaction_id"]
    expected_eos = {(followup, "4", "0", "200", "0")}
    if case in STREAMING_CASES:
        expected_eos.add((target, "4", "1100301", "403", "1"))
    require(len(eos) == agent.count("spop-h2-test: event=owner_eos ") == len(expected_eos)
            and set(eos) == expected_eos, "foreign/duplicate original EOS decision")


def validate_original_host_logs(native, agent):
    """Keep structured Common events in their dedicated decision original.

    This producer's healthy host/agent witnesses are the bounded text records
    checked below. No structured event kind is admitted in these two logs.
    Decode an object even behind a HAProxy prefix, so its status, escaping or
    duplicate keys cannot make an extra technical event disappear.
    """
    def unique_object(pairs):
        require(len({key for key, _ in pairs}) == len(pairs),
                "duplicate original host JSON field")
        return dict(pairs)
    for text in (native, agent):
        for line in text.splitlines():
            opening = line.find("{")
            if opening >= 0:
                value = json.loads(line[opening:], object_pairs_hook=unique_object)
                require(type(value) is dict and not value,
                        "unexpected structured native host/agent event")
            elif line.lstrip().startswith("["):
                # HAProxy's [NOTICE]/[WARNING] prefixes are ordinary text;
                # a complete JSON array is structured data, never a witness.
                try:
                    value = json.loads(line, object_pairs_hook=unique_object)
                except json.JSONDecodeError:
                    continue
                require(type(value) is list and not value,
                        "unexpected structured native host/agent event")


def validate_original_decision_taxonomy(case, decisions):
    """Accept only the native manual/request or final Common JSONL writer pair.

    Common event_jsonl canonicalizes through event_protocol before writing;
    technical, unsupported, cancellation and unknown codes cannot stand in for
    any successful request/response decision in this bounded observer run.
    """
    for row in decisions:
        phase = row.get("phase")
        if type(phase) is int and phase in (1, 2):
            # The SPOP production request observation is a manual JSON row.
            # It does not carry a Common event identity.
            expected = (None, None)
            require(row.get("status") in (None, "", "ok")
                    and (row.get("status") != "ok" or phase == 2),
                    "foreign/technical native request status")
        elif case == "phase3" and phase == "response_headers":
            expected = ("MSCONN_EVENT_RESPONSE_BLOCKED", "phase3_intervention")
        elif case == "phase4_safe" and phase == "response_body":
            expected = ("MSCONN_EVENT_PHASE4_LATE_INTERVENTION", "phase4_intervention")
        elif case == "phase4_reject" and (type(phase) is int and phase == 4 or phase == "response_body"):
            expected = ("MSCONN_EVENT_BODY_LIMIT", "body_limit")
        else:
            require(False, "foreign/technical native decision kind")
        require((row.get("message_id"), row.get("event")) == expected,
                "foreign/technical native decision event taxonomy")
        if expected != (None, None):
            require(row.get("status") == "blocked", "foreign/technical native response status")


def validate_case(case, run_id, raw, *, case_root):
    require(case in CASES, "unknown H1 observer case")
    if case in REQUEST_CASES:
        return validate_request_case(case, run_id, raw, case_root=case_root)
    evidence.validate_run_id(run_id)
    require(set(raw) == LEAVES, "closed H1 original evidence set required")
    access = evidence._rows(raw[ACCESS_FILE], access_log=True)
    decisions = evidence._rows(raw[DECISION_FILE])
    require(all("connector" not in row
                or type(row["connector"]) is str and row["connector"] == "haproxy"
                for row in decisions), "foreign native decision connector")
    native, agent = raw[NATIVE_FILE].decode(), raw[AGENT_LOG_FILE].decode()
    validate_original_host_logs(native, agent)
    validate_original_decision_taxonomy(case, decisions)
    client, upstream = evidence._json(raw[CLIENT_FILE]), evidence._json(raw[UPSTREAM_FILE])
    cleanup, roles = evidence._json(raw[CLEANUP_FILE]), evidence._json(raw[ROLES_FILE])
    evidence.validate_runtime_cleanup(cleanup, companion=True)
    preflight = evidence._json(raw[PREFLIGHT_STATUS_FILE])
    require(preflight.get("status") == "PASS" and preflight.get("connector") == "haproxy"
            and preflight.get("profile") == "haproxy-spoe-spop-h1-observer"
            and preflight.get("evidence_kind") == "preflight", "H1 execution preflight missing")
    require(roles.get("run_id") == run_id and roles.get("case") == case
            and roles.get("profile") == PROFILE, "foreign H1 process roles")
    validate_process_identity(roles)
    require(upstream.get("driver_error") is None and len(access) == 3,
            "upstream error or incomplete native H1 access")
    expected_decisions = 2 if case in ("phase4_off", "phase4_strict") else 3
    require(len(decisions) == expected_decisions
            and all(row.get("event") in (None, "phase3_intervention", "phase4_intervention", "body_limit")
                    and row.get("status") in (None, "", "ok", "blocked")
                    and not any(row.get(key) for key in ("error", "error_code", "technical_cause", "debug_failure"))
                    for row in decisions), "foreign/technical owner decision")
    paths = {role: f"/h1-observer/{run_id}-{case}/{role}" for role in ("target", "followup")}
    require(set(upstream.get("requests", {})) == set(paths.values()), "foreign upstream request")
    endpoints = validate_inputs(raw, case, case_root, roles)
    require(set(client) == {"run_id", "case", "requests", "readiness"}
            and client.get("run_id") == run_id and client.get("case") == case
            and len(client.get("requests", [])) == 2, "foreign H1 client operation")
    access = validate_readiness(access, client, endpoints)
    selected = {}
    for index, role in enumerate(("target", "followup")):
        value, response = validate_operation(raw, index, role, paths, access, client, case, upstream)
        validate_request_owner(value, decisions, case, role, native, agent)
        validate_response(value, response, case, role, upstream, paths)
        selected[role] = value
    validate_companion_join(selected, agent, native, decisions)
    validate_intervention(case, selected, native, agent, decisions)
    terminal_result = {}
    if case in TERMINAL_CASES:
        observed = client["requests"][0]["terminal_observation"]
        terminal_result = {"target_phase": 4, "target_rule_id": 1100301 if case == "phase4_strict" else 0,
            "target_http_status": 200, "target_host_action": "abort_connection",
            "target_client_observation": "truncated_response", "target_terminal": observed["terminal"],
            "target_framing": observed["framing"], "target_received_body_bytes": observed["received_body_bytes"],
            "target_declared_body_bytes": observed["declared_body_bytes"],
            "target_engine_reason": "rule_intervention" if case == "phase4_strict" else "response_body_limit_exceeded"}
    return {"case_id": PROFILE + "_" + case, "status": "PASS", "run_id": run_id,
            **terminal_result, "same_transaction_companion_join": True, "transactions": selected,
            "legitimate_followup_status": 200,
            "same_tcp_connection": len({row["client_port"] for row in selected.values()}) == 1,
            "request_body_contract": "host_buffered",
            "first_byte_before_eos": True if case in STREAMING_CASES else "NOT_MEASURED",
            "effective_phase4_mode": "strict" if case == "phase4_strict" else "off" if case == "phase4_off" else "safe",
            "generic_catalog_promotion": "not_performed"}


def validate_first_byte(observation, upstream, path, client_port):
    """Reopen the original target prefix and the independent upstream barrier."""
    fields = {"path", "client_port", "observed_ns", "body_bytes", "body_sha256"}
    require(isinstance(observation, dict) and set(observation) == fields
            and observation.get("path") == path
            and type(observation.get("client_port")) is int
            and observation["client_port"] == client_port
            and type(observation.get("body_bytes")) is int
            and observation["body_bytes"] == len(FIRST_PREFIX)
            and observation.get("body_sha256") == digest(FIRST_PREFIX),
            "original target First Byte observation missing or foreign")
    require(isinstance(upstream, dict)
            and set(upstream) == {"path", "prefix_sha256", "prefix_bytes", "prefix_sent_ns",
                                 "client_observation", "release_ns", "eos_sent_ns"}
            and upstream.get("path") == path
            and type(upstream.get("prefix_bytes")) is int
            and upstream["prefix_bytes"] == len(FIRST_PREFIX)
            and upstream.get("prefix_sha256") == digest(FIRST_PREFIX)
            and upstream.get("client_observation") == observation,
            "original upstream First Byte barrier missing or foreign")
    times = (upstream["prefix_sent_ns"], observation["observed_ns"],
             upstream["release_ns"], upstream["eos_sent_ns"])
    require(all(type(value) is int and value > 0 for value in times)
            and times[0] <= times[1] < times[2] <= times[3],
            "First Byte was not observed before upstream release/EOS")
    return observation


def _request_envelope(case, run_id, raw, case_root):
    require(case in REQUEST_CASES, "unknown H1 request-control case")
    evidence.validate_run_id(run_id)
    require(set(raw) == LEAVES, "closed H1 original evidence set required")
    access = evidence._rows(raw["access.log"], access_log=True)
    decisions = evidence._rows(raw[DECISION_FILE])
    require(all("connector" not in row
                or type(row["connector"]) is str and row["connector"] == "haproxy"
                for row in decisions), "foreign native decision connector")
    native, agent = raw["native.log"].decode(), raw["agent.log"].decode()
    validate_original_host_logs(native, agent)
    validate_original_decision_taxonomy(case, decisions)
    client, upstream = evidence._json(raw["client.json"]), evidence._json(raw["upstream.json"])
    cleanup, roles = evidence._json(raw["cleanup.json"]), evidence._json(raw["roles.json"])
    evidence.validate_runtime_cleanup(cleanup, companion=True)
    preflight = evidence._json(raw[PREFLIGHT_STATUS_FILE])
    require(preflight.get("status") == "PASS" and preflight.get("connector") == "haproxy"
            and preflight.get("profile") == "haproxy-spoe-spop-h1-observer"
            and preflight.get("evidence_kind") == "preflight", "H1 execution preflight missing")
    require(roles.get("run_id") == run_id and roles.get("case") == case
            and roles.get("profile") == PROFILE, "foreign H1 process roles")
    processes = roles.get("processes", {})
    require(set(processes) == {"agent", "haproxy"}
            and all(type(row.get("pid")) is int and row["pid"] > 1
                    and type(row.get("uid")) is int and row["uid"] == os.geteuid()
                    and evidence._positive_process_starttime(row.get("starttime"))
                    for row in processes.values())
            and len({row["pid"] for row in processes.values()}) == 2,
            "invalid H1 native process identity")
    endpoints = roles.get("endpoints", {})
    require(set(endpoints) == {"host", "agent", "upstream", "socket"}
            and all(type(endpoints[key]) is int and 1024 <= endpoints[key] <= 65535
                    for key in ("host", "agent", "upstream"))
            and len({endpoints[key] for key in ("host", "agent", "upstream")}) == 3,
            "invalid H1 endpoint identity")
    require(raw["rules.conf"].decode() == rules(case)
            and raw["spoe.cfg"].decode() == owner.spoe_configuration()
            and raw["agent.conf"].decode() == owner.agent_configuration(
                case_root, endpoints["agent"], Path(endpoints["socket"]))
            and raw["haproxy.cfg"].decode() == configuration(
                case_root, endpoints["host"], endpoints["upstream"], endpoints["agent"], Path(endpoints["socket"]), case=case),
            "effective H1 host/engine inputs mismatch")
    require(len(access) == 3 and set(client) == {"run_id", "case", "requests", "readiness"}
            and client.get("run_id") == run_id and client.get("case") == case
            and len(client.get("requests", [])) == 2, "foreign H1 client operation")
    access = validate_readiness(access, client, endpoints)
    paths = {role: f"/h1-observer/{run_id}-{case}/{role}" for role in ("target", "followup")}
    require(upstream.get("driver_error") is None
            and set(upstream.get("requests", {})) == {paths["followup"]},
            "denied target reached upstream or legitimate upstream control missing")
    followup_upstream = upstream["requests"][paths["followup"]]
    require(followup_upstream == {"count": 1, "method": "POST", "body_sha256": digest(BODY), "status": 200},
            "original legitimate upstream control mismatch")
    require(len(decisions) == 2 and all(row.get("event") is None
            and row.get("status") in (None, "", "ok")
            and not any(row.get(key) for key in ("error", "error_code", "technical_cause", "debug_failure"))
            for row in decisions), "foreign/technical request-control decision")
    return {"access": access, "decisions": decisions, "native": native, "agent": agent,
            "client": client, "paths": paths}


def _request_operation(case, role, index, raw, context):
    access, decisions = context["access"], context["decisions"]
    native, agent, client, paths = (context[key] for key in ("native", "agent", "client", "paths"))
    request = raw[f"request-{index}.bin"]
    require(request == request_message(paths[role], case=case, role=role),
            "original H1 request-control input differs")
    parse_message(request, request=True, expected_body=request_body(case, role))
    response = parse_message(raw[f"response-{index}.bin"])
    candidates = [row for row in access if row.get("uri") == paths[role]]
    require(len(candidates) == 1, "missing/duplicate H1 native request")
    value = candidates[0]
    expected_status = 403 if role == "target" else 200
    require(type(value.get("http_major")) is int and value["http_major"] == 1
            and type(value.get("client_port")) is int
            and 1 <= value["client_port"] <= 65535
            and response["status"] == value.get("status") == expected_status,
            "H1 request-control wire/native identity or status mismatch")
    require(client["requests"][index] == {"path": paths[role], "client_port": value["client_port"],
            "request_sha256": digest(request), "response_sha256": digest(raw[f"response-{index}.bin"])},
            "original H1 wire/native client binding mismatch")
    require(re.fullmatch(r"haproxy-htx-(?a:\d)+", value.get("transaction_id", "")) is not None
            and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
                             value.get("spop_transaction_id", "")) is not None,
            "native transaction identity missing")
    transaction = value["spop_transaction_id"]
    rows = [row for row in decisions if row.get("transaction_id") == transaction]
    require(len(rows) == 1, "missing/duplicate original request decision")
    decision = rows[0]
    expected_phase = int(case[-1]) if role == "target" else 2
    target_rule = 1100001 if case == "phase1" else 1100101
    expected_rule = target_rule if role == "target" else 0
    required = {"request_id": transaction, "phase": expected_phase, "modsecurity_processed": True,
                "request_headers_seen": True, "request_body_seen": True, "live_executed": True,
                "runtime_mode": "production", "disruptive": role == "target",
                "http_status": expected_status, "decision": "deny" if role == "target" else "pass",
                "rule_id": expected_rule}
    require(all(type(decision.get(key)) is type(expected) and decision.get(key) == expected
                for key, expected in required.items()), "original H1 request phase/rule/decision mismatch")
    if role == "followup":
        validate_complete_request_body_snapshot(decision, transaction, request_body(case, role))
    else:
        require(decision.get("status") in (None, "")
                and not any(key in decision for key in ("eos_seen", "body_bytes_seen", "body_bytes_inspected")),
                "early denied request cannot borrow a complete P2 snapshot")
    owner._validate_response_owner(case, role, value, native, agent)
    if role == "followup":
        require(response["body"] == FOLLOWUP, "legitimate H1 followup response incomplete or changed")
    return value


def _request_owner_witnesses(selected, native, agent):
    target, followup = (selected[role]["spop_transaction_id"] for role in ("target", "followup"))
    handoffs = re.findall(r"spop-h2-test: event=handoff transaction_id=([^ \r\n]+) handle_sha256=([a-f0-9]{64}) lease=((?a:\d)+)(?=\r?\n|$)", agent)
    require(len(handoffs) == agent.count("spop-h2-test: event=handoff ") == 1
            and handoffs[0][0] == followup
            and re.fullmatch(r"[1-9](?a:\d){0,19}", handoffs[0][2]) is not None
            and int(handoffs[0][2]) < 18446744073709551615,
            "early denial has foreign/duplicate response lease")
    _, handle, lease = handoffs[0]
    claims = re.findall(r"spop-h2-test: event=claim transaction_id=none handle_sha256=([a-f0-9]{64}) lease=((?a:\d)+)(?=\r?\n|$)", agent)
    require(len(claims) == agent.count("spop-h2-test: event=claim ") == 1 and claims == [(handle, lease)],
            "foreign/duplicate H1 followup owner claim")
    native_claims = re.findall(r"modsecurity-htx-test: claim transaction_id=([^ ]+) handle_sha256=([a-f0-9]{64})(?=\r?\n|$)", native)
    require(len(native_claims) == native.count("modsecurity-htx-test: claim ") == 1
            and native_claims == [(selected["followup"]["transaction_id"], handle)],
            "foreign/duplicate H1 followup native claim")
    owner_cleanup = re.findall(r"spop-h2-test: event=cleanup transaction_id=([^ ]+) native_cleanup_returned=([01]) contract_cleared=([01])(?=\r?\n|$)", agent)
    require(len(owner_cleanup) == agent.count("spop-h2-test: event=cleanup ") == 2
            and set(owner_cleanup) == {(target, "1", "1"), (followup, "1", "1")},
            "foreign/contradictory SPOP cleanup")
    # An early request denial never initializes the response lifecycle ID, but
    # the native detach observer still records its cleanup before the stream ID.
    native_cleanup = list(re.finditer(r"modsecurity-htx-test: cleanup transaction_id=([^ \r\n]*) native_released=([01]) companion_closed=([01])(?=\r?\n|$)", native))
    require(len(native_cleanup) == native.count("modsecurity-htx-test: cleanup ") == 2
            and [match.groups() for match in native_cleanup]
                == [("", "1", "0"), (selected["followup"]["transaction_id"], "1", "1")],
            "foreign/contradictory native request cleanup")
    detached = list(re.finditer(r"modsecurity-htx-test: context_detached host_stream_id=((?a:\d)+) handle_present=([01]) native_released=([01]) companion_closed=([01])(?=\r?\n|$)", native))
    expected_detached = [(selected["target"]["transaction_id"].removeprefix("haproxy-htx-"), "0", "1", "0"),
                         (selected["followup"]["transaction_id"].removeprefix("haproxy-htx-"), "1", "1", "1")]
    require(len(detached) == native.count("modsecurity-htx-test: context_detached ") == 2
            and [match.groups() for match in detached] == expected_detached
            and native_cleanup[0].end() < detached[0].start()
            and detached[0].end() < native_cleanup[1].start()
            and native_cleanup[1].end() < detached[1].start(),
            "foreign/contradictory early-denial context detach")
    eos = re.findall(r"spop-h2-test: event=owner_eos transaction_id=([^ ]+) phase=((?a:\d)+) rule_id=((?a:\d)+) status=((?a:\d)+) disruptive=([01])(?=\r?\n|$)", agent)
    require(len(eos) == agent.count("spop-h2-test: event=owner_eos ") == 1
            and eos == [(followup, "4", "0", "200", "0")],
            "foreign/duplicate original followup EOS")


def validate_request_case(case, run_id, raw, *, case_root):
    """Prove early denial without manufacturing a response-owner target lease."""
    context = _request_envelope(case, run_id, raw, case_root)
    selected = {role: _request_operation(case, role, index, raw, context)
                for index, role in enumerate(("target", "followup"))}
    require(len({row["transaction_id"] for row in selected.values()}) == 2
            and len({row["spop_transaction_id"] for row in selected.values()}) == 2
            and len({row["client_port"] for row in selected.values()}) == 2,
            "request-control native transaction or transport reused")
    _request_owner_witnesses(selected, context["native"], context["agent"])
    return {"case_id": PROFILE + "_" + case, "status": "PASS", "run_id": run_id,
            "request_deny_with_legitimate_control": True, "same_transaction_companion_join": False,
            "legitimate_followup_companion_join": True, "transactions": selected,
            "target_phase": int(case[-1]), "target_rule_id": 1100001 if case == "phase1" else 1100101,
            "target_upstream_absent": True, "target_response_lease_absent": True,
            "legitimate_followup_status": 200, "same_tcp_connection": False,
            "request_body_contract": "host_buffered", "first_byte_before_eos": "NOT_MEASURED",
            "generic_catalog_promotion": "not_performed"}


def source_hashes(framework):
    base = Path(__file__).parent
    return {str((base / name).relative_to(framework)): PREPARED.digest(base / name) for name in SOURCES}


def validate_run(root, *, parent, framework, run_id, expected_receipt_sha256=None, selected_admission=None,
                 retained_origin=None):
    evidence._root(root)
    receipt_raw = evidence._regular_bytes(root / RECEIPT_FILE)
    if expected_receipt_sha256 is not None:
        require(digest(receipt_raw) == expected_receipt_sha256, "H1 receipt changed")
    receipt = evidence._json(receipt_raw)
    require(set(receipt) == {"schema_version", "profile", "run_id", "admission", "source_sha256", "cases"}
            and type(receipt["schema_version"]) is int and receipt["schema_version"] == 1
            and receipt["profile"] == PROFILE and receipt["run_id"] == run_id,
            "invalid H1 observer receipt")
    admission = receipt["admission"]
    if selected_admission is not None:
        require(admission == selected_admission, "selected H1 build pair differs from retained producer")
    require(admission.get("source_identities") == evidence.source_identities(parent, framework)
            and receipt["source_sha256"] == source_hashes(framework), "H1 source revision changed")
    manifests = admission.get("build_manifests", {})
    require(set(manifests) == {"haproxy", "spoa"}, "missing H1 observer manifests")
    configuration_root = root
    selected_manifests = {name: Path(manifests[name]["path"]) for name in manifests}
    if retained_origin is not None:
        require(set(retained_origin) == {"producer_root"}, "invalid retained H1 origin")
        configuration_root = Path(retained_origin["producer_root"])
        require(configuration_root.is_absolute() and ".." not in configuration_root.parts,
                "invalid retained H1 producer root")
        for name in manifests:
            retained_manifest = evidence._regular_bytes(root / "build" / (name + ".json"))
            require(digest(retained_manifest) == manifests[name]["sha256"],
                    "retained H1 build manifest changed")
    current = PREPARED.validate_observer_pair(parent, framework, selected_manifests["haproxy"],
                                              selected_manifests["spoa"])
    require(current == admission, "H1 admitted pair changed")
    require(set(receipt["cases"]) == set(CASES), "incomplete H1 observer selection")
    results = []
    for case in CASES:
        hashes = receipt["cases"][case]
        require(set(hashes) == LEAVES, "incomplete H1 original hashes")
        raw = {name: evidence._regular_bytes(root / case / name) for name in LEAVES}
        require(sum(len(value) for value in raw.values()) <= evidence.TOTAL_LIMIT,
                "H1 original evidence total bound exceeded")
        require(all(digest(raw[name]) == hashes[name] for name in LEAVES), "H1 original evidence changed")
        results.append(validate_case(case, run_id, raw, case_root=configuration_root / case))
    return {"profile": PROFILE, "run_id": run_id, "status": "PASS", "results": results,
            "producer_identity": "test_only_observer", "active_inventory_promotion": "not_performed"}


def request_body(case, role):
    return REQUEST_MARKER if case == "phase2" and role == "target" else BODY


def request_message(path, *, case=None, role=None):
    body = request_body(case, role)
    marker = "X-Modsec-Smoke: block\r\n" if case == "phase1" and role == "target" else ""
    return (f"POST {path} HTTP/1.1\r\nHost: localhost\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n" + marker
            + f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n").encode() + body


class H1Client:
    def __init__(self, port):
        self.socket = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.socket.settimeout(5)
        self.port = self.socket.getsockname()[1]

    def request(self, path, *, case=None, role=None, observe_first_byte=None):
        request = request_message(path, case=case, role=role)
        self.socket.sendall(request)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            data = self.socket.recv(65536)
            require(data and len(raw) + len(data) <= 1024 * 1024, "bounded H1 response headers missing")
            raw.extend(data)
        headers, body = bytes(raw).split(b"\r\n\r\n", 1)
        lengths = re.findall(rb"(?im)^content-length: *((?a:\d+))\r?$", headers)
        require(len(lengths) == 1 and int(lengths[0]) <= 1024 * 1024, "bounded H1 response length missing")
        length = int(lengths[0])
        observed = False
        def observe():
            nonlocal observed
            if len(body) >= len(FIRST_PREFIX) and not observed and observe_first_byte is not None:
                observed = True
                observe_first_byte({"path": path, "client_port": self.port,
                                    "observed_ns": time.monotonic_ns(), "body_bytes": len(body),
                                    "body_sha256": digest(body)})
        observe()
        while len(body) < length:
            data = self.socket.recv(min(65536, length - len(body)))
            require(data, "H1 response closed before declared entity")
            body += data
            observe()
        response = headers + b"\r\n\r\n" + body
        parse_message(response)
        return request, response

    def request_incomplete(self, path, *, case=None, role=None, observe_first_byte=None):
        """Collect one original peer-terminated entity, then retire its connection.

        This explicit operation records transport observations only. Native action
        witnesses and a separate fresh-connection follow-up remain required.
        """
        raw, observed = bytearray(), False
        deadline = time.monotonic() + 5
        try:
            require(case in ("phase4_strict", "phase4_reject") and role == "target",
                    "explicit H1 terminal target required")
            match = re.fullmatch(r"/h1-observer/([A-Za-z0-9][A-Za-z0-9._-]*)-" + case + r"/target", path)
            require(match is not None, "H1 terminal target identity mismatch")
            request = request_message(path, case=case, role=role)
            # A send failure cannot establish a peer terminal for a response.
            self.socket.sendall(request)
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "H1 terminal response deadline exceeded")
                self.socket.settimeout(remaining)
                try:
                    data = self.socket.recv(min(65536, 1024 * 1024 + 1 - len(raw)))
                except ConnectionResetError:
                    terminal = "connection_reset"
                    break
                if not data:
                    terminal = "peer_eof"
                    break
                raw.extend(data)
                require(len(raw) <= 1024 * 1024, "bounded H1 terminal response exceeded")
                if b"\r\n\r\n" in raw:
                    body = terminal_entity(bytes(raw))[0]
                    if len(body) >= len(FIRST_PREFIX) and not observed and observe_first_byte is not None:
                        observed = True
                        observe_first_byte({"path": path, "client_port": self.port,
                            "observed_ns": time.monotonic_ns(), "body_bytes": len(body),
                            "body_sha256": digest(body)})
            response = bytes(raw)
            parsed = parse_incomplete_response(response, terminal=terminal)
            observation = {key: value for key, value in parsed.items() if key != "body"}
            observation.update({"run_id": match[1], "case": case, "role": role,
                "path": path, "client_port": self.port,
                "request_sha256": digest(request), "response_sha256": digest(response)})
            return request, response, observation
        finally:
            # Even a failed/complete/ambiguous observation cannot be reused as a
            # legitimate follow-up on this terminated or uncertain connection.
            self.close()

    def close(self):
        self.socket.close()


class Upstream(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self, case, paths):
        self.case, self.paths = case, paths
        self.proof = {"driver_error": None, "requests": {}}
        self.lock = threading.Lock()
        self.release_tail = threading.Event()
        super().__init__(("127.0.0.1", 0), Handler)

    def observe_first_byte(self, observation):
        with self.lock:
            require(self.case in STREAMING_CASES and observation["path"] == self.paths["target"]
                    and "client_observation" not in self.proof.get("first_byte", {}),
                    "unexpected or duplicate First Byte callback")
            self.proof["first_byte"]["client_observation"] = observation
            self.proof["first_byte"]["release_ns"] = time.monotonic_ns()
        self.release_tail.set()

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        state = self.server
        if self.path not in state.paths.values():
            state.proof["driver_error"] = "foreign upstream operation"
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length != len(BODY):
            state.proof["driver_error"] = "unexpected upstream request body length"
            self.send_error(400)
            return
        body = self.rfile.read(length)
        with state.lock:
            previous = state.proof["requests"].get(self.path, {}).get("count", 0)
            state.proof["requests"][self.path] = {
                "count": previous + 1, "method": "POST", "body_sha256": digest(body), "status": 200}
        target = self.path == state.paths["target"]
        response = response_entity(state.case) if target else FOLLOWUP
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        if target and state.case in TERMINAL_CASES:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(response)))
        self.send_header("X-Modsec-Upstream", "block" if target and state.case == "phase3" else "allow")
        self.end_headers()
        try:
            if target and state.case in STREAMING_CASES:
                with state.lock:
                    state.proof["first_byte"] = {"path": self.path,
                        "prefix_sha256": digest(FIRST_PREFIX), "prefix_bytes": len(FIRST_PREFIX),
                        "prefix_sent_ns": time.monotonic_ns()}
                self.wfile.write((f"{len(FIRST_PREFIX):x}\r\n".encode() + FIRST_PREFIX + b"\r\n")
                                 if state.case in TERMINAL_CASES else FIRST_PREFIX)
                self.wfile.flush()
                if not state.release_tail.wait(timeout=4):
                    state.proof["driver_error"] = "client did not observe prefix before EOS release"
                    return
                tail = response[len(FIRST_PREFIX):]
                self.wfile.write((f"{len(tail):x}\r\n".encode() + tail + b"\r\n0\r\n\r\n")
                                 if state.case in TERMINAL_CASES else tail)
                self.wfile.flush()
                with state.lock:
                    state.proof["first_byte"]["eos_sent_ns"] = time.monotonic_ns()
            else:
                self.wfile.write(response)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            if not target or state.case not in ("phase3", *TERMINAL_CASES):
                state.proof["driver_error"] = "unexpected upstream disconnect"

    def log_message(self, _format, *_args):
        return


def wait_for(predicate, processes, message):
    deadline = time.monotonic() + 5
    while not predicate():
        require(time.monotonic() < deadline and all(process.poll() is None for _, process in processes), message)
        time.sleep(0.02)


def record_readiness(port, original):
    """Record the one successful zero-byte TCP probe and its native client port."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2) as probe:
            original.update(transport="tcp_connect_close", host_port=port,
                            client_port=probe.getsockname()[1], bytes_sent=0)
        return True
    except OSError:
        return False


def start_native_processes(args, case, root, upstream, roles, processes):
    endpoints = roles["endpoints"]
    port, agent_port, socket_path = endpoints["host"], endpoints["agent"], Path(endpoints["socket"])
    (root / RULES_FILE).write_text(rules(case))
    (root / SPOE_FILE).write_text(owner.spoe_configuration())
    (root / AGENT_CONFIG_FILE).write_text(owner.agent_configuration(root, agent_port, socket_path))
    (root / HAPROXY_FILE).write_text(configuration(root, port, upstream.server_port, agent_port, socket_path, case=case))
    subprocess.run([str(args.haproxy), "-c", "-f", str(root / HAPROXY_FILE)], check=True,
                   stdout=(root / "config-check.log").open("xb"), stderr=subprocess.STDOUT)
    for name, command in (("agent", [str(args.spoa), "--config", str(root / AGENT_CONFIG_FILE)]),
                          ("haproxy", [str(args.haproxy), "-db", "-f", str(root / HAPROXY_FILE)])):
        with (root / (ACCESS_FILE if name == "haproxy" else "agent.stdout.log")).open("xb") as output, \
                (root / (NATIVE_FILE if name == "haproxy" else AGENT_LOG_FILE)).open("xb") as log:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=log)
        processes.append((name, process))
        if name == "agent":
            wait_for(socket_path.is_socket, processes, "H1 MRC1 listener missing")


def record_process_roles(processes, roles):
    for name, process in processes:
        info = host.HOST.process_info(process.pid)
        require(info is not None, "H1 native process disappeared")
        roles["processes"][name] = {"pid": process.pid, "uid": info[0], "starttime": info[3]}


def stop_native_processes(processes):
    forced = False
    for _, process in reversed(processes):
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
            forced = True
    return forced


def exchange_requests(port, case, paths, root, operations, upstream):
    client = None
    try:
        for index, role in enumerate(("target", "followup")):
            if client is None:
                client = H1Client(port)
            observation = {}
            def observe_first_byte(value, observation=observation):
                observation.update(value)
                upstream.observe_first_byte(value)
            terminal = None
            callback = observe_first_byte if case in STREAMING_CASES and role == "target" else None
            if case in TERMINAL_CASES and role == "target":
                request, response, terminal = client.request_incomplete(paths[role], case=case, role=role,
                                                                       observe_first_byte=callback)
            else:
                request, response = client.request(paths[role], case=case, role=role,
                                                   observe_first_byte=callback)
            (root / f"request-{index}.bin").write_bytes(request)
            (root / f"response-{index}.bin").write_bytes(response)
            operation = {"path": paths[role], "client_port": client.port,
                         "request_sha256": digest(request), "response_sha256": digest(response)}
            if observation:
                operation["first_byte"] = observation
            if terminal is not None:
                operation["terminal_observation"] = terminal
            operations.append(operation)
            if case in (*REQUEST_CASES, "phase3", *TERMINAL_CASES):
                client.close()
                client = None
    finally:
        if client:
            client.close()


def run_case(args, case, root, socket_root):
    root.mkdir(mode=0o700)
    socket_root.mkdir(mode=0o700)
    socket_path = socket_root / "m.sock"
    require(len(os.fsencode(socket_path)) < 100, "private H1 UDS path too long")
    subprocess.run([sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                    "--execution-context-only", "--connector", "haproxy", "--profile", "haproxy-spoe-spop-h1-observer",
                    "--runtime-root", str(root), "--output-dir", str(root / "preflight"),
                    "--uds-root", str(socket_root), "--uds-path", str(socket_path)], check=True,
                   stdout=(root / "preflight.log").open("xb"), stderr=subprocess.STDOUT)
    paths = {role: f"/h1-observer/{args.run_id}-{case}/{role}" for role in ("target", "followup")}
    upstream = Upstream(case, paths)
    thread = threading.Thread(target=upstream.serve_forever, daemon=False)
    port, agent_port = owner.free_port(), owner.free_port()
    while agent_port == port:
        agent_port = owner.free_port()
    processes, error = [], None
    roles = {"profile": PROFILE, "run_id": args.run_id, "case": case, "processes": {},
             "endpoints": {"host": port, "agent": agent_port, "upstream": upstream.server_port, "socket": str(socket_path)}}
    operations, readiness = [], {}
    thread.start()
    try:
        start_native_processes(args, case, root, upstream, roles, processes)
        wait_for(lambda: record_readiness(port, readiness), processes, "H1 HAProxy listener missing")
        record_process_roles(processes, roles)
        exchange_requests(port, case, paths, root, operations, upstream)
        wait_for(lambda: all(owner.native_completed(root, case, role) for role in ("target", "followup")),
                 processes, "H1 same-transaction native cleanup missing")
    except (OSError, ValueError, subprocess.SubprocessError) as exception:
        error = str(exception)
    finally:
        forced = stop_native_processes(processes)
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=3)
        cleanup = {"verified": all(process.poll() is not None for _, process in processes) and not thread.is_alive(),
                   "process_returncodes": {name: process.returncode for name, process in processes},
                   "forced_kill": forced, "upstream_stopped": not thread.is_alive(),
                   "listeners_closed": not host.HOST.listener_open(port) and not host.HOST.listener_open(agent_port),
                   "socket_removed": not socket_path.exists(),
                   "tls_removed": not any((root / name).exists() for name in ("tls.pem", "tls.crt", "tls.key"))}
        write(root / CLEANUP_FILE, cleanup)
        write(root / ROLES_FILE, roles)
        upstream.proof["driver_error"] = error or upstream.proof["driver_error"]
        write(root / UPSTREAM_FILE, upstream.proof)
        write(root / CLIENT_FILE, {"run_id": args.run_id, "case": case, "requests": operations,
                                     "readiness": readiness})
        if not socket_path.exists():
            socket_root.rmdir()
    require(error is None, error or "H1 host failed")
    raw = {name: evidence._regular_bytes(root / name) for name in LEAVES}
    result = validate_case(case, args.run_id, raw, case_root=root)
    write(root / "result.json", result)
    return {name: digest(raw[name]) for name in LEAVES}


def produce_run(args, admission):
    args.haproxy, args.spoa = (Path(admission["binaries"][name]) for name in ("haproxy", "spoa"))
    root, sockets = args.runtime_root.absolute(), args.socket_root.absolute()
    require(root != sockets and not root.is_relative_to(sockets) and not sockets.is_relative_to(root),
            "distinct H1 run/socket roots required")
    for directory in (root, sockets):
        owner.reserve_runtime_root(directory)
    receipt = {"schema_version": 1, "profile": PROFILE, "run_id": args.run_id,
               "admission": admission, "source_sha256": source_hashes(args.framework_root), "cases": {}}
    for case in CASES:
        receipt["cases"][case] = run_case(args, case, root / case, sockets / case)
    if not any(sockets.iterdir()):
        sockets.rmdir()
    write(root / RECEIPT_FILE, receipt)
    result = validate_run(root, parent=args.connector_root, framework=args.framework_root, run_id=args.run_id,
                          expected_receipt_sha256=PREPARED.digest(root / RECEIPT_FILE), selected_admission=admission)
    write(root / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "socket-root", "haproxy-provenance", "spoa-provenance"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--validate", action="store_true", help="reopen the retained original H1 evidence")
    parser.add_argument("--receipt-sha256")
    args = parser.parse_args()
    args.run_id = evidence.validate_run_id(args.run_id)
    require(args.framework_root == test_root() and args.framework_root == Path(__file__).resolve().parents[5],
            "H1 Framework checkout mismatch")
    admission = PREPARED.validate_observer_pair(args.connector_root, args.framework_root,
                                               args.haproxy_provenance, args.spoa_provenance)
    if args.validate:
        result = validate_run(args.runtime_root, parent=args.connector_root, framework=args.framework_root,
                              run_id=args.run_id, expected_receipt_sha256=args.receipt_sha256, selected_admission=admission)
    else:
        require(args.receipt_sha256 is None, "receipt hash is only accepted for validation")
        result = produce_run(args, admission)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exception:
        print("H1 observer proof failed: " + str(exception), file=sys.stderr)
        raise SystemExit(1)
