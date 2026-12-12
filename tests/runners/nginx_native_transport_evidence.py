"""Verify retained native H1 transport observations without manufacturing events."""
from __future__ import annotations

import hashlib
import json
import math
import re

MODE = "native-nginx-http-module"
OPERATION = "native_h1_transport"
MAX_CAPTURE = 128 * 1024
MAX_EVENTS = 1024 * 1024
CONTROL_BODY = b"ordinary-transport-control\n"
BODY_PREFIX = b"ordinary-origin-first-chunk\n"
CASES = frozenset({
    "transport_client_abort", "transport_upstream_abort",
    "client_disconnect_before_request_body_eos", "client_disconnect_during_request_body",
    "client_disconnect_after_response_headers", "client_disconnect_after_first_response_chunk",
    "client_disconnect_before_response_eos", "client_cancelled_during_request_body",
    "upstream_reset_before_headers", "upstream_reset_after_headers", "upstream_reset_during_body",
    "upstream_close_without_eos", "upstream_content_length_short", "upstream_timeout",
    "client_idle_timeout",
})
P2_CASES = frozenset({
    "client_disconnect_before_request_body_eos", "client_disconnect_during_request_body",
    "client_cancelled_during_request_body",
})
CLIENT_RESPONSE_CASES = frozenset({
    "transport_client_abort", "client_disconnect_after_response_headers",
    "client_disconnect_after_first_response_chunk", "client_disconnect_before_response_eos",
})
PREHEADER_CASES = frozenset({"transport_upstream_abort", "upstream_reset_before_headers"})
RESET_CASES = frozenset({
    "upstream_reset_before_headers", "upstream_reset_after_headers", "upstream_reset_during_body",
})
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON object key")
        result[key] = value
    return result


def decode(raw):
    def nonfinite(_value):
        raise ValueError("nonfinite JSON value")
    def finite(value):
        parsed = float(value)
        require(math.isfinite(parsed), "nonfinite JSON value")
        return parsed
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=nonfinite, parse_float=finite)


def capture(raw, receipt, leaf, limit=MAX_CAPTURE):
    value = raw.get(leaf)
    require(type(value) is bytes and len(value) <= limit, "missing or excessive transport capture: " + leaf)
    seals = receipt.get("raw_sha256")
    require(isinstance(seals, dict) and seals.get(leaf) == digest(value),
            "transport capture digest differs: " + leaf)
    return value


def json_capture(raw, receipt, leaf):
    return decode(capture(raw, receipt, leaf))


def lines_capture(raw, receipt, leaf, limit=MAX_CAPTURE):
    data = capture(raw, receipt, leaf, limit)
    rows = [decode(line) for line in data.splitlines() if line.strip()]
    require(all(isinstance(row, dict) for row in rows), "object transport JSONL records required")
    return rows


def chunked_body(data):
    cursor, body = 0, bytearray()
    while cursor < len(data):
        end = data.find(b"\r\n", cursor)
        if end < 0:
            return bytes(body), False
        token = data[cursor:end]
        require(re.fullmatch(rb"[0-9A-Fa-f]{1,8}", token) is not None, "closed chunk size required")
        size = int(token, 16)
        cursor = end + 2
        if size == 0:
            return bytes(body), data[cursor:] == b"\r\n"
        if len(data) - cursor < size + 2:
            body.extend(data[cursor:cursor + min(size, len(data) - cursor)])
            return bytes(body), False
        body.extend(data[cursor:cursor + size])
        require(data[cursor + size:cursor + size + 2] == b"\r\n", "chunk terminator differs")
        cursor += size + 2
    return bytes(body), False


def wire_response(wire):
    head, separator, encoded = wire.partition(b"\r\n\r\n")
    if not separator:
        require(not wire, "partial unparsed response header is not a closed observation")
        return {"status": None, "headers_received": False, "body_bytes": 0,
                "content_length": None, "transfer_encoding": "", "framing_complete": False,
                "body_sha256": digest(b"")}
    status_line, *lines = head.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9][0-9]) [^\r\n]*", status_line)
    require(match is not None, "actual HTTP/1 response status required")
    headers = {}
    for line in lines:
        name, separator, value = line.partition(b":")
        require(separator and name.lower() not in headers, "unique original response fields required")
        headers[name.lower()] = value.strip()
    length = headers.get(b"content-length")
    encoding = headers.get(b"transfer-encoding", b"").lower()
    require(not (length is not None and encoding), "ambiguous response framing")
    if length is not None:
        require(re.fullmatch(rb"0|[1-9][0-9]{0,8}", length) is not None, "bounded content length required")
        body, complete, expected = encoded, len(encoded) == int(length), int(length)
        require(len(encoded) <= expected, "response exceeds its content length")
    else:
        require(encoding == b"chunked", "positive framing obligation required")
        body, complete = chunked_body(encoded)
        expected = None
    return {"status": int(match[1]), "headers_received": True, "body_bytes": len(body),
            "content_length": expected, "transfer_encoding": encoding.decode("ascii"),
            "framing_complete": complete, "body_sha256": digest(body)}


def verify_client(label, value, raw, receipt):
    require(isinstance(value, dict), "target/control client observation required")
    wire = capture(raw, receipt, label + "-response.bin")
    parsed = wire_response(wire)
    for field in ("status", "headers_received", "body_bytes", "content_length",
                  "transfer_encoding", "framing_complete"):
        require(value.get(field) == parsed[field], "original client response differs: " + field)
    require(value.get("wire_bytes") == len(wire) and value.get("wire_sha256") == digest(wire),
            "original client wire digest/length differs")
    if parsed["headers_received"]:
        require(value.get("body_sha256") == parsed["body_sha256"], "decoded client body digest differs")
    require(type(value.get("client_port")) is int and 0 < value["client_port"] < 65536,
            "actual client port required")
    require(type(value.get("elapsed_ms")) is int and 0 <= value["elapsed_ms"] <= 10000,
            "bounded actual client duration required")
    request = capture(raw, receipt, label + "-request.bin")
    head, separator, body = request.partition(b"\r\n\r\n")
    require(separator, "original client request header required")
    method, path, version = head.split(b"\r\n")[0].split(b" ")
    require(version == b"HTTP/1.1" and method in {b"GET", b"POST"}, "closed ordinary request required")
    require(value.get("uri") == path.decode("ascii") and value.get("method") == method.decode("ascii"),
            "actual client request identity differs")
    require(value.get("sent_request_body_bytes") == len(body), "actual request bytes differ")
    lengths = re.findall(rb"(?im)^Content-Length: ([0-9]+)\r?$", head)
    declared = int(lengths[0]) if len(lengths) == 1 else 0
    require(len(lengths) <= 1 and value.get("declared_request_body_bytes") == declared,
            "actual declared request length differs")
    require(len(body) <= declared, "request bytes exceed declared size")
    return parsed


def bind_native(client, access, events):
    matches = [row for row in access if row.get("uri") == client["uri"]]
    require(len(matches) == 1, "one actual access record per request required")
    host = matches[0]
    tx = host.get("transaction_id")
    require(isinstance(tx, str) and TOKEN.fullmatch(tx), "bounded actual native transaction required")
    require(str(host.get("remote_port")) == str(client["client_port"]), "client/access socket differs")
    require(isinstance(host.get("connection"), str) and host["connection"], "actual host connection required")
    require(type(host.get("status")) is int and 100 <= host["status"] <= 599, "actual host status required")
    scoped = [row for row in events if row.get("transaction_id") == tx]
    require(scoped and all(row.get("uri") == client["uri"] for row in scoped),
            "original native URI/transaction binding differs")
    cleanup = [row for row in scoped if row.get("event") == "transaction_cleanup"]
    require(len(cleanup) == 1 and scoped[-1] == cleanup[0], "exactly one final native cleanup required")
    final = cleanup[0]
    require(final.get("phase") == "logging" and final.get("message_id") == "MSCONN_TRANSACTION_CLEANUP"
            and final.get("status") == "ok" and final.get("action") == "allow"
            and final.get("actual_action") == "allow", "native cleanup outcome differs")
    reason = final.get("cleanup_reason")
    require(reason in {"normal", "phase_sequence", "client_cancel", "upstream_disconnect"},
            "unexpected native terminal cleanup cause")
    error = "none" if reason == "normal" else reason
    require(final.get("reason") ==
            "common_return=0;common_complete=1;native_cleanup_completed=1;error_class=" + error,
            "original exactly-once native release receipt missing")
    p1 = [row for row in scoped if row.get("event") == "request_headers_complete"]
    require(len(p1) == 1 and p1[0].get("phase") == "request_headers"
            and p1[0].get("status") == "ok", "actual Phase 1 completion required")
    return host, scoped, final


def origin_action(rows, name):
    matches = [row for row in rows if row.get("action") == name]
    require(len(matches) == 1 and type(matches[0].get("monotonic_ns")) is int,
            "one timestamped origin action required: " + name)
    return matches[0]


def validate_roles(raw, receipt, run_id):
    roles = json_capture(raw, receipt, "roles.json")
    cleanup = json_capture(raw, receipt, "cleanup.json")
    require(roles == receipt.get("roles") and cleanup == receipt.get("cleanup"),
            "original host roles/cleanup differ from receipt")
    require(roles.get("run_id") == run_id and type(roles.get("master_uid")) is int
            and roles["master_uid"] == 0 and type(roles.get("worker_uid")) is int
            and roles["worker_uid"] == 65534, "root master/nobody worker required")
    pids = [roles.get("master_pid"), roles.get("worker_pid")]
    require(all(type(pid) is int and pid > 0 for pid in pids) and len(set(pids)) == 2,
            "distinct actual host process identities required")
    expected = {"run_id": run_id, "master_pid": pids[0], "worker_pid": pids[1],
                "verified": True, "master_running": False, "worker_running": False, "listener_open": False}
    require(all(type(cleanup.get(key)) is type(value) and cleanup.get(key) == value for key, value in expected.items()),
            "native host process cleanup is unverified")
    return roles, cleanup


def field_origin(raw, leaf, pointer):
    return {"kind": "host_observation", "invocation": "main", "artifact": leaf,
            "artifact_sha256": digest(raw[leaf]), "source_pointer": pointer}


def observation_origins(raw, target, origins, accesses, host, diagnostic):
    """Point to the actual retained target records, not an empty root path.

    JSON arrays use their original indices. JSONL and text use original line
    indices and hashes, as do the existing native-event provenance records.
    """
    evidence = [field_origin(raw, "client-observations.json", "/target")]
    for index, row in enumerate(origins):
        if row.get("uri") == target["uri"]:
            evidence.append(field_origin(raw, "origin-observations.json", f"/{index}/action"))
    for index, line in enumerate(raw["native-access.jsonl"].splitlines()):
        if line.strip() and json.loads(line) == host:
            evidence.append({**field_origin(raw, "native-access.jsonl", f"/lines/{index}/status"),
                             "line_index": index, "line_sha256": digest(line)})
    if diagnostic:
        for index, line in enumerate(raw["nginx-error.log"].splitlines()):
            text = line.decode("utf-8")
            if target["uri"] in text and diagnostic in text:
                evidence.append({**field_origin(raw, "nginx-error.log", f"/lines/{index}"),
                                 "line_index": index, "line_sha256": digest(line)})
    return evidence


def validate_transport(*, case_id, run_id, raw, receipt):
    require(case_id in CASES and isinstance(run_id, str) and TOKEN.fullmatch(run_id),
            "closed native H1 transport identity required")
    expected = {"schema_version": 1, "case_id": case_id, "run_id": run_id, "operation": OPERATION,
                "connector": "nginx", "integration_mode": MODE, "configtest_exit_code": 0,
                "native_observation_valid": True, "driver_error": None}
    require(all(type(receipt.get(key)) is type(value) and receipt.get(key) == value for key, value in expected.items()),
            "actual successful native transport invocation required")
    roles, cleanup = validate_roles(raw, receipt, run_id)
    observations = json_capture(raw, receipt, "client-observations.json")
    require(isinstance(observations, dict) and set(observations) == {"target", "control"},
            "one target and one legitimate client control required")
    target, control = observations["target"], observations["control"]
    target_wire = verify_client("target", target, raw, receipt)
    control_wire = verify_client("control", control, raw, receipt)
    require(control_wire["status"] == 200 and control_wire["framing_complete"]
            and control_wire["body_sha256"] == digest(CONTROL_BODY),
            "complete legitimate control response required")
    require(control.get("method") == "GET" and control.get("client_action") in (None, ""),
            "legitimate control must complete without cancellation")
    require(target["uri"] != control["uri"] and target["client_port"] != control["client_port"],
            "target/control must use distinct request/socket identities")
    token = digest((run_id + ":" + case_id).encode())[:32]
    for label, client in observations.items():
        uri = "/no-crs/transport/" + token + "/" + label
        require(client.get("uri") == uri and receipt.get(label + "_uri") == uri,
                "transport request must bind the actual case and run")
    accesses = lines_capture(raw, receipt, "native-access.jsonl")
    events = lines_capture(raw, receipt, "phase1-events.jsonl", MAX_EVENTS)
    require(len(accesses) == 2, "exact target/control access count required")
    for row in events:
        require(row.get("connector") == "nginx" and row.get("integration_mode") == MODE
                and isinstance(row.get("rule_id"), str), "original native event identity required")
    host, scoped, final = bind_native(target, accesses, events)
    control_host, control_events, control_final = bind_native(control, accesses, events)
    transactions = [host["transaction_id"], control_host["transaction_id"]]
    require(len(set(transactions)) == 2 and all(row.get("transaction_id") in transactions for row in events),
            "foreign or reused native transaction")
    require(control_final["cleanup_reason"] == "normal" and
            len([row for row in control_events if row.get("event") == "phase4_completion"]) == 1,
            "legitimate control must complete its original ModSecurity lifecycle")
    origins = json_capture(raw, receipt, "origin-observations.json")
    require(isinstance(origins, list) and all(isinstance(row, dict) for row in origins),
            "original timestamped origin actions required")
    origin = [row for row in origins if row.get("uri") == target["uri"]]
    control_origin = [row for row in origins if row.get("uri") == control["uri"]]
    origin_action(control_origin, "request_received")
    diagnostics = capture(raw, receipt, "nginx-error.log").decode("utf-8")
    config = capture(raw, receipt, "nginx.conf")
    phase = "response_body"
    cause = "upstream_disconnected"
    timeout = ""
    if case_id in PREHEADER_CASES:
        phase = "response_headers"
        require(host["status"] == 502 and target_wire["status"] == 502
                and target_wire["framing_complete"], "complete native 502 response required")
        require(final["cleanup_reason"] == "normal"
                and len([row for row in scoped if row.get("event") == "phase4_completion"]) == 1,
                "preheader fault must preserve the successfully completed response lifecycle")
        action = "abortive_socket_closed" if case_id in RESET_CASES else "close_before_headers"
        origin_action(origin, action)
        diagnostic = "Connection reset by peer" if case_id in RESET_CASES else "upstream prematurely closed connection"
    elif case_id in P2_CASES or case_id == "client_idle_timeout":
        phase = "request_body"
        require(target["method"] == "POST" and target["declared_request_body_bytes"] == 16
                and target["sent_request_body_bytes"] == 8,
                "actual interrupted ordinary request-body boundary required")
        require(target_wire["status"] is None and not target_wire["headers_received"],
                "no HTTP response was received on the interrupted request")
        require(not origin, "incomplete request body must not reach the origin")
        expected_status = 408 if case_id == "client_idle_timeout" else 400
        require(host["status"] == expected_status, "actual internal request-body final status differs")
        require(not any(row.get("event") == "request_body_complete" for row in scoped),
                "interrupted request body cannot claim Phase 2 EOS completion")
        cause = "timeout" if case_id == "client_idle_timeout" else "client_disconnected"
        timeout = "request_body" if case_id == "client_idle_timeout" else ""
        if timeout:
            require(b"client_body_timeout 200ms;" in config and 150 <= target["elapsed_ms"] < 3000,
                    "actual client request-body timeout window required")
            diagnostic = None
        else:
            action = ("close_after_eight_of_sixteen_body_bytes"
                      if case_id == "client_cancelled_during_request_body"
                      else "half_close_after_eight_of_sixteen_body_bytes")
            require(target.get("client_action") == action,
                    "actual client body interruption required")
            diagnostic = "client prematurely closed"
        if case_id in P2_CASES:
            progress = [row for row in scoped if row.get("phase") == "request_body"
                        and row.get("event") == "request_body_append"]
            require(progress, "native request-body incremental ingestion was not observed before interruption")
            clocks = [target.get(field) for field in (
                "began_ns", "phase1_admitted_ns", "native_append_observed_ns", "boundary_ns", "ended_ns")]
            require(all(type(value) is int and value > 0 for value in clocks)
                    and clocks[0] <= clocks[1] <= clocks[2] < clocks[3] <= clocks[4],
                    "native Phase 2 append must be observed before the client interruption")
            sent = target["sent_request_body_bytes"]
            require(all(type(row.get("body_bytes_seen")) is int
                        and type(row.get("body_bytes_inspected")) is int
                        and 0 < row["body_bytes_seen"] == row["body_bytes_inspected"] <= sent
                        and row.get("eos_seen") is False and row.get("status") == "ok"
                        for row in progress)
                    and max(row["body_bytes_seen"] for row in progress) == sent,
                    "actual native Phase 2 prefix counters differ from the interrupted request")
            cancelled = [row for row in scoped if row.get("event") == "client_cancelled"
                         and row.get("phase") == "request_body"]
            require(len(cancelled) == 1 and cancelled[0].get("eos_seen") is False
                    and final["cleanup_reason"] == "client_cancel"
                    and scoped.index(progress[-1]) < scoped.index(cancelled[0]) < len(scoped) - 1,
                    "actual native Phase 2 cancellation must precede its exactly-once cleanup")
    else:
        require(host["status"] == 200 and target_wire["status"] == 200
                and target_wire["headers_received"] and not target_wire["framing_complete"],
                "already-committed incomplete native HTTP 200 response required")
        require(not any(row.get("event") == "phase4_completion" for row in scoped),
                "interrupted response cannot claim Phase 4 EOS completion")
        if case_id in CLIENT_RESPONSE_CASES:
            cause = "client_disconnected"
            at_headers = case_id == "client_disconnect_after_response_headers"
            action = "close_after_headers" if at_headers else "close_after_first_chunk"
            require(target.get("client_action") == action and type(target.get("boundary_ns")) is int,
                    "actual client cancellation boundary required")
            require(target_wire["body_bytes"] == (0 if at_headers else len(BODY_PREFIX)),
                    "actual client cancellation body boundary differs")
            diagnostic = "client prematurely closed"
        elif case_id in RESET_CASES:
            ack = origin_action(origin, "client_boundary_acknowledged")
            reset = origin_action(origin, "abortive_socket_closed")
            require(ack.get("observed") is True and type(target.get("boundary_ns")) is int
                    and target["boundary_ns"] <= ack["monotonic_ns"] < reset["monotonic_ns"],
                    "upstream reset must follow its observed downstream boundary")
            at_headers = case_id == "upstream_reset_after_headers"
            require(ack.get("boundary") == ("headers" if at_headers else "first_chunk")
                    and target_wire["body_bytes"] == (0 if at_headers else len(BODY_PREFIX)),
                    "actual upstream reset body boundary differs")
            diagnostic = "Connection reset by peer"
        elif case_id == "upstream_timeout":
            cause, timeout = "timeout", "response_body"
            require(b"proxy_read_timeout 200ms;" in config and 150 <= target["elapsed_ms"] < 3000,
                    "actual upstream response timeout window required")
            origin_action(origin, "first_chunk_flushed")
            diagnostic = "upstream timed out"
        elif case_id == "upstream_close_without_eos":
            require(target_wire["transfer_encoding"] == "chunked",
                    "original incomplete chunked response framing required")
            origin_action(origin, "close_incomplete_body")
            diagnostic = "upstream prematurely closed connection"
        else:
            require(case_id == "upstream_content_length_short" and target_wire["content_length"] == 4096
                    and target_wire["body_bytes"] == len(BODY_PREFIX),
                    "original short Content-Length response required")
            origin_action(origin, "close_incomplete_body")
            diagnostic = "upstream prematurely closed connection"
    if case_id not in CLIENT_RESPONSE_CASES | P2_CASES:
        require(target.get("peer_eof") is True or target.get("peer_reset") is True,
                "actual peer termination after the bounded host outcome required")
    if target_wire["body_bytes"] > 0 and not target_wire["framing_complete"]:
        require(target_wire["body_sha256"] == digest(BODY_PREFIX),
                "actual incomplete response body prefix differs")
    if diagnostic:
        require(any(target["uri"] in line and diagnostic in line for line in diagnostics.splitlines()),
                "original NGINX diagnostic does not establish requested transport cause")
    p4_appends = [row for row in scoped if row.get("event") == "phase4_append"]
    if target_wire["body_bytes"] > 0 and not target_wire["framing_complete"]:
        require(p4_appends and max(row.get("body_bytes_seen", 0) for row in p4_appends) > 0,
                "actual native response body ingestion required")
    fields = {
        "run_id": [run_id], "integration_mode": [MODE], "transaction_id": [host["transaction_id"]],
        "transport_case_id": [case_id], "connection_id": [host["connection"]],
        "transport_protocol": ["http1"],
        "transport_result": ["completed" if target_wire["framing_complete"] else cause],
        "client_disconnected": [cause == "client_disconnected"],
        "client_aborted": [cause == "client_disconnected"],
        "upstream_disconnected": [case_id.startswith("upstream_") or case_id == "transport_upstream_abort"],
        "upstream_aborted": [case_id.startswith("upstream_") or case_id == "transport_upstream_abort"],
        "cancelled": [case_id == "client_cancelled_during_request_body"],
        "response_committed": [target_wire["headers_received"]], "body_started": [bool(p4_appends)],
        "client_first_byte_received": [target_wire["body_bytes"] > 0],
        "eos_seen": [target_wire["framing_complete"]], "cleanup_reason": [final["cleanup_reason"]],
        "transfer_encoding": [target_wire["transfer_encoding"] or "content-length"],
    }
    if timeout:
        fields["timeout_stage"] = [timeout]
    evidence = observation_origins(raw, target, origins, accesses, host, diagnostic)
    field_origins = {name: list(evidence) for name in fields}
    final_index = events.index(final)
    field_origins["cleanup_reason"] = [{
        "kind": "native_event", "invocation": "main", "artifact": "phase1-events.jsonl",
        "artifact_sha256": digest(raw["phase1-events.jsonl"]),
        "source_pointer": "/events/" + str(final_index) + "/cleanup_reason",
        "event_index": final_index, "transaction_id": host["transaction_id"],
    }]
    return {"events": events, "transaction_ids": transactions, "actual_status": target_wire["status"],
            "primary_transaction_id": host["transaction_id"], "host_status": host["status"],
            "transport_phase": phase, "native_release_count": 1,
            "transport_fields": fields, "transport_origins": field_origins,
            "observation": {"requests": [target, control], "native_access": accesses,
                            "origin": origins, "roles": roles, "cleanup": cleanup},
            "response_complete": target_wire["framing_complete"]}
