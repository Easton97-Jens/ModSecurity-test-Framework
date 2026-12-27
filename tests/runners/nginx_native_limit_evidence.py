"""Validate retained native NGINX header and request-body limit evidence."""
from __future__ import annotations

import hashlib
import json


HEADER_CASES = {
    "header_count_at_limit": (200, 256, 1552),
    "header_count_over_limit": (431, 257, 1558),
    "total_header_bytes_at_limit": (200, 10, 65536),
    "total_header_bytes_over_limit": (431, 10, 65537),
}
P2_CASES = {
    "phase2_at_limit": ("Reject", 16, 200, 16, None),
    "phase2_over_limit": ("Reject", 17, 403, 16, "reject"),
    "phase2_truncated": ("ProcessPartial", 17, 200, 16, "process_partial"),
}
MODE = "native-nginx-http-module"
HEADER_BODY = b"native-header-boundary-control\n"
P2_BODY = b"native-p2-control\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate native evidence key")
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError("non-finite native evidence value")


def decode(value):
    try:
        return json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid native evidence JSON") from error


def capture(raw, receipt, leaf):
    value = raw.get(leaf)
    require(isinstance(value, bytes), "native limit capture is missing")
    bound = 98304 if leaf.endswith("-request.bin") else 65536
    require(len(value) <= bound, "native limit capture exceeds its bound")
    require(receipt.get("raw_sha256", {}).get(leaf) == digest(value),
            "native limit capture digest differs")
    return value


def common_evidence(case_id, run_id, raw, receipt, operation):
    require(receipt.get("case_id") == case_id and receipt.get("run_id") == run_id
            and receipt.get("connector") == "nginx"
            and receipt.get("integration_mode") == MODE
            and receipt.get("operation") == operation,
            "native limit receipt identity differs")
    roles = decode(capture(raw, receipt, "roles.json"))
    cleanup = decode(capture(raw, receipt, "cleanup.json"))
    require(isinstance(roles, dict) and isinstance(cleanup, dict),
            "native limit process records must be objects")
    require(roles.get("run_id") == run_id
            and type(roles.get("master_uid")) is int and roles["master_uid"] == 0
            and type(roles.get("worker_uid")) is int and roles["worker_uid"] == 65534
            and all(type(roles.get(key)) is int and roles[key] > 0
                    for key in ("master_pid", "worker_pid"))
            and roles["master_pid"] != roles["worker_pid"],
            "native limit process roles differ")
    require(cleanup.get("run_id") == run_id and cleanup.get("verified") is True
            and all(cleanup.get(key) is False
                    for key in ("master_running", "worker_running", "listener_open"))
            and all(cleanup.get(key) == roles[key] for key in ("master_pid", "worker_pid")),
            "native limit cleanup is incomplete")
    events = [decode(line) for line in capture(raw, receipt, "phase1-events.jsonl").splitlines()
              if line.strip()]
    require(events and all(isinstance(event, dict) and event.get("connector") == "nginx"
            and event.get("integration_mode") == MODE for event in events),
            "native limit events are absent or foreign")
    return events, roles, cleanup


def cleanup_event(events, path, error_class):
    cleanups = [event for event in events if event.get("event") == "transaction_cleanup"]
    expected = "common_return=0;common_complete=1;native_cleanup_completed=1;error_class=" + error_class
    require(len(cleanups) == 1 and events[-1] == cleanups[0]
            and cleanups[0].get("uri") == path
            and cleanups[0].get("message_id") == "MSCONN_TRANSACTION_CLEANUP"
            and cleanups[0].get("phase") == "logging"
            and cleanups[0].get("status") == "ok"
            and cleanups[0].get("reason") == expected,
            "native limit transaction cleanup differs")


def header_request(case_id, path):
    if case_id.startswith("header_count_"):
        count = 254 if case_id.endswith("at_limit") else 255
        extra = [(f"X-{index:03}", "a") for index in range(count)]
    else:
        size = 8124 if case_id.endswith("at_limit") else 8125
        extra = [(f"X-P{index:02}", "x" * 8192) for index in range(7)]
        extra.append(("X-P07", "x" * size))
    fields = [("Host", "127.0.0.1"), ("Connection", "close"), *extra]
    return (f"GET {path} HTTP/1.1\r\n" + "".join(
        f"{name}: {value}\r\n" for name, value in fields) + "\r\n").encode("ascii")


def header_observation(label, expected, raw, receipt, accesses, events, case_id):
    observation = receipt.get("requests", {}).get(label)
    require(isinstance(observation, dict), "native header observation is absent")
    path = observation.get("path")
    require(isinstance(path, str) and path.startswith("/no-crs/headers/")
            and path.endswith("/" + label) and "\r" not in path and "\n" not in path,
            "native header request path differs")
    wire = capture(raw, receipt, label + "-request.bin")
    control = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
    require(wire == (header_request(case_id, path) if label == "probe" else control),
            "native header wire input differs from its closed case")
    response = capture(raw, receipt, label + "-response.bin")
    status_line, separator, remainder = response.partition(b"\r\n")
    parts = status_line.split(b" ", 2)
    require(separator and len(parts) == 3 and parts[0] == b"HTTP/1.1"
            and parts[1] == str(expected[0]).encode("ascii"),
            "native header wire status differs")
    head, separator, body = remainder.partition(b"\r\n\r\n")
    require(separator, "native header wire response is incomplete")
    fields = [line.split(b":", 1) for line in wire.split(b"\r\n")[1:-2]]
    actual = (expected[0], len(fields), sum(len(name) + len(value.strip()) for name, value in fields))
    require(actual == expected and observation.get("observed_http_status") == expected[0]
            and observation.get("field_count") == expected[1]
            and observation.get("field_bytes") == expected[2]
            and observation.get("response_bytes") == len(body)
            and observation.get("response_sha256") == digest(body)
            and observation.get("client_exit_code") == 0
            and observation.get("static_control_received") is (expected[0] == 200)
            and (body == HEADER_BODY) is (expected[0] == 200),
            "native header observation differs from captured response")
    matching = [row for row in accesses if row.get("uri") == path]
    require(len(matching) == 1, "native header access binding is ambiguous")
    access = matching[0]
    transaction = access.get("transaction_id")
    require(isinstance(transaction, str) and transaction
            and access.get("status") == expected[0]
            and type(access.get("remote_port")) is int
            and access["remote_port"] == observation.get("client_port")
            and isinstance(access.get("connection"), str) and access["connection"]
            and access["connection"] == observation.get("connection_id")
            and transaction == observation.get("transaction_id"),
            "native header access identity differs")
    selected = [event for event in events if event.get("transaction_id") == transaction]
    require(selected, "native header transaction events are absent")
    completions = [event for event in selected if event.get("event") == "request_headers_complete"]
    if expected[0] == 200:
        require(len(completions) == 1
                and completions[0].get("phase") == "request_headers"
                and completions[0].get("message_id") == "MSCONN_PHASE1_COMPLETE"
                and completions[0].get("status") == "ok",
                "native header acceptance completion differs")
    else:
        rejected = [event for event in selected if event.get("event") == "protocol_error"]
        require(not completions and len(rejected) == 1
                and rejected[0].get("phase") == "request_headers"
                and rejected[0].get("http_status") == 431
                and rejected[0].get("status") == "error"
                and rejected[0].get("uri") == "",
                "native header rejection cause differs")
    cleanup_event(selected, path, "none" if expected[0] == 200 else "protocol_error")
    return transaction


def validate_header_limits(*, case_id, run_id, raw, receipt):
    require(case_id in HEADER_CASES, "unknown native header-limit case")
    events, roles, cleanup = common_evidence(case_id, run_id, raw, receipt, "native_h1_header_limits")
    require(receipt.get("host_observation_valid") is True and receipt.get("failure") is None
            and receipt.get("process_started") is True and receipt.get("configtest_exit_code") == 0
            and receipt.get("limits") == {"header_count": 256, "total_header_bytes": 65536,
                                          "header_value_bytes": 8192}
            and set(receipt.get("requests", {})) == {"probe", "control"},
            "native header receipt is incomplete")
    accesses = [decode(line) for line in capture(raw, receipt, "access.jsonl").splitlines()
                if line.strip()]
    require(len(accesses) == 2 and all(isinstance(row, dict) for row in accesses),
            "native header access records differ")
    transactions = {
        label: header_observation(label, expected, raw, receipt, accesses, events, case_id)
        for label, expected in (("probe", HEADER_CASES[case_id]), ("control", (200, 2, 28)))
    }
    require(len(set(transactions.values())) == 2, "native header control transaction was reused")
    require(all(event.get("transaction_id") in transactions.values() for event in events),
            "native header capture contains a foreign transaction")
    return {"events": events, "transaction_ids": transactions, "actual_status": HEADER_CASES[case_id][0],
            "header_limits": receipt["limits"], "header_observations": receipt["requests"],
            "roles": roles, "cleanup": cleanup}


def p2_transaction(events, path, size, retained, outcome):
    selected = [event for event in events if event.get("uri") == path]
    require(selected and all(event.get("method") == "POST" for event in selected),
            "native P2 request identity differs")
    transactions = {event.get("transaction_id") for event in selected}
    require(len(transactions) == 1 and all(isinstance(value, str) and value for value in transactions),
            "native P2 transaction binding differs")
    completions = [event for event in selected if event.get("event") == "request_body_complete"]
    require(len(completions) == 1, "native P2 completion is missing or ambiguous")
    completion = completions[0]
    reason = (f"native_return=1;common_completed=1;engine_retained_bytes={retained};"
              f"append_calls=1;append_return_zero={int(outcome == 'process_partial')}")
    require(completion.get("phase") == "request_body"
            and completion.get("message_id") == "MSCONN_PHASE2_COMPLETE"
            and type(completion.get("body_bytes_seen")) is int and completion["body_bytes_seen"] == size
            and type(completion.get("body_bytes_inspected")) is int and completion["body_bytes_inspected"] == size
            and completion.get("body_truncated") is (outcome is not None)
            and completion.get("body_limit_outcome") == outcome
            and completion.get("status") == ("blocked" if outcome == "reject" else "ok")
            and completion.get("reason") == reason,
            "native P2 engine observation differs")
    limits = [event for event in selected if event.get("event") == "body_limit"]
    if outcome == "reject":
        require(len(limits) == 1 and limits[0].get("phase") == "request_body"
                and limits[0].get("message_id") == "MSCONN_EVENT_BODY_LIMIT"
                and limits[0].get("body_limit_outcome") == "reject"
                and limits[0].get("body_truncated") is True
                and type(limits[0].get("body_bytes_seen")) is int and limits[0]["body_bytes_seen"] == size
                and type(limits[0].get("body_bytes_inspected")) is int and limits[0]["body_bytes_inspected"] == size
                and limits[0].get("http_status") == 403
                and limits[0].get("reason") == "request_body_limit_exceeded",
                "native P2 Reject event differs")
    else:
        require(not limits, "native P2 accepted request has an unexpected limit error")
    cleanup_event(selected, path, "body_limit" if outcome == "reject" else "none")
    return transactions.pop()


def validate_p2_limits(*, case_id, run_id, raw, receipt):
    require(case_id in P2_CASES, "unknown native P2-limit case")
    policy, size, status, retained, outcome = P2_CASES[case_id]
    events, roles, cleanup = common_evidence(case_id, run_id, raw, receipt, "native_p2_body_limit")
    require(receipt.get("native_observation_valid") is True and receipt.get("driver_error") is None
            and cleanup.get("upstream_stopped") is True
            and receipt.get("roles") == roles and receipt.get("cleanup") == cleanup
            and receipt.get("native_events") == events
            and receipt.get("request_body_limit") == 16
            and receipt.get("request_body_limit_action") == policy
            and receipt.get("request_body_bytes") == size
            and receipt.get("expected_engine_retained_bytes") == retained
            and receipt.get("request_method") == "POST",
            "native P2 receipt differs from its closed case")
    retained_requests = decode(capture(raw, receipt, "request-result.json"))
    require(isinstance(retained_requests, dict)
            and all(retained_requests.get(key) == receipt.get(key)
                    for key in ("requests", "upstream", "transaction_ids")),
            "native P2 request captures differ from receipt")
    requests = receipt.get("requests", {})
    require(set(requests) == {"target", "control"}, "native P2 request pair differs")
    transactions = {}
    for label, request_size, expected_status, prefix, result in (
        ("target", size, status, retained, outcome), ("control", 16, 200, 16, None)
    ):
        observed = requests[label]
        expected_path = "/no-crs/p2/" + run_id + ("-control" if label == "control" else "")
        require(isinstance(observed, dict) and observed.get("path") == expected_path
                and observed.get("method") == "POST"
                and observed.get("request_body_bytes") == request_size
                and observed.get("request_body_sha256") == digest(b"x" * request_size)
                and observed.get("observed_http_status") == expected_status,
                "native P2 HTTP observation differs")
        if expected_status == 200:
            require(observed.get("response_bytes_received") == len(P2_BODY)
                    and observed.get("response_sha256") == digest(P2_BODY),
                    "native P2 legitimate response differs")
        transactions[label] = p2_transaction(events, expected_path, request_size, prefix, result)
    require(transactions == receipt.get("transaction_ids") and len(set(transactions.values())) == 2,
            "native P2 target/control transactions differ")
    require(all(event.get("transaction_id") in transactions.values() for event in events),
            "native P2 capture contains a foreign transaction")
    upstream = receipt.get("upstream")
    expected = [requests["control"]] if outcome == "reject" else list(requests.values())
    require(isinstance(upstream, list) and len(upstream) == len(expected),
            "native P2 upstream request count differs")
    by_path = {row.get("path"): row for row in upstream if isinstance(row, dict)}
    require(len(by_path) == len(upstream), "native P2 upstream binding is ambiguous")
    for observed in expected:
        row = by_path.get(observed["path"], {})
        require(row.get("body_bytes_received") == observed["request_body_bytes"]
                and row.get("body_sha256") == observed["request_body_sha256"],
                "native P2 upstream bytes differ")
    return {"events": events, "transaction_ids": transactions, "actual_status": status,
            "request_body_limit": 16, "request_body_limit_action": policy,
            "request_body_bytes": size, "expected_engine_retained_bytes": retained,
            "body_limit_outcome": outcome, "roles": roles, "cleanup": cleanup}


P2_SPLIT_CASE = "phase2_marker_split_across_chunks"
P2_SPLIT_FIRST = b"ordinary prefix p2-benign-"
P2_SPLIT_SECOND = b"marker ordinary suffix"
P2_SPLIT_MARKER = "p2-benign-marker"
P2_SPLIT_RULE = "1100101"


def p2_split_wire(label, path, body, raw, receipt, observed, expected_status):
    head = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n").encode("ascii")
    require(capture(raw, receipt, label + "-request.bin") == head + body,
            "native split-marker original request bytes differ")
    wire = capture(raw, receipt, label + "-response.bin")
    headers, separator, response = wire.partition(b"\r\n\r\n")
    require(separator, "native split-marker response headers missing")
    rows = headers.split(b"\r\n")
    require(rows[0].startswith(f"HTTP/1.1 {expected_status} ".encode("ascii")),
            "native split-marker actual HTTP status differs")
    fields = {}
    for row in rows[1:]:
        name, separator, value = row.partition(b":")
        require(separator and name.lower() not in fields, "duplicate or malformed HTTP response field")
        fields[name.lower()] = value.strip()
    require(b"transfer-encoding" not in fields
            and fields.get(b"content-length") == str(len(response)).encode("ascii")
            and observed.get("observed_http_status") == expected_status
            and observed.get("response_complete") is True
            and observed.get("response_bytes_received") == len(response)
            and observed.get("response_sha256") == digest(response),
            "native split-marker original response completeness differs")
    if expected_status == 200:
        require(response == P2_BODY, "native split-marker healthy response body differs")


def p2_split_transaction(events, path):
    selected = [event for event in events if event.get("uri") == path]
    require(selected and all(event.get("method") == "POST" for event in selected),
            "native split-marker transaction request differs")
    transactions = {event.get("transaction_id") for event in selected}
    require(len(transactions) == 1 and all(isinstance(value, str) and value for value in transactions),
            "native split-marker target identity differs")
    total = len(P2_SPLIT_FIRST + P2_SPLIT_SECOND)
    appends = [event for event in selected if event.get("event") == "request_body_append"]
    require(len(appends) == 2, "native split-marker requires two engine append callbacks")
    for index, (append, size) in enumerate(zip(appends, (len(P2_SPLIT_FIRST), total)), 1):
        require(append.get("message_id") == "MSCONN_PHASE2_APPEND"
                and append.get("phase") == "request_body" and append.get("status") == "ok"
                and type(append.get("body_bytes_seen")) is int and append["body_bytes_seen"] == size
                and type(append.get("body_bytes_inspected")) is int and append["body_bytes_inspected"] == size
                and append.get("eos_seen") is False
                and append.get("reason") ==
                    f"engine_retained_bytes={size};append_calls={index};host_body_complete={index - 1}",
                "native split-marker decoded engine input differs")
    complete = [event for event in selected if event.get("event") == "request_body_complete"]
    require(len(complete) == 1 and complete[0].get("message_id") == "MSCONN_PHASE2_COMPLETE"
            and complete[0].get("phase") == "request_body" and complete[0].get("status") == "blocked"
            and type(complete[0].get("body_bytes_seen")) is int and complete[0]["body_bytes_seen"] == total
            and type(complete[0].get("body_bytes_inspected")) is int and complete[0]["body_bytes_inspected"] == total
            and complete[0].get("body_truncated") is False
            and complete[0].get("body_limit_outcome") is None
            and complete[0].get("reason") ==
                f"native_return=1;common_completed=1;engine_retained_bytes={total};append_calls=2;append_return_zero=0",
            "native split-marker complete body evaluation differs")
    decisions = [event for event in selected if event.get("event") == "engine_decision"]
    require(len(decisions) == 1 and decisions[0].get("phase") == "request_body"
            and decisions[0].get("message_id") == "MSCONN_EVENT_ENGINE_DECISION"
            and decisions[0].get("status") == "blocked" and decisions[0].get("requested_action") == "deny"
            and decisions[0].get("rule_id") == P2_SPLIT_RULE
            and type(decisions[0].get("http_status")) is int and decisions[0]["http_status"] == 403
            and decisions[0].get("reason") == "request_body_before_handler"
            and selected.index(appends[0]) < selected.index(appends[1])
                < selected.index(complete[0]) < selected.index(decisions[0]),
            "native split-marker Phase2 rule decision order differs")
    require(not any(event.get("event") == "body_limit" for event in selected),
            "native split-marker cannot be satisfied by a limit rejection")
    cleanup_event(selected, path, "none")
    return transactions.pop()


def validate_p2_split_marker(*, case_id, run_id, raw, receipt):
    require(case_id == P2_SPLIT_CASE, "unknown native split-marker case")
    events, roles, cleanup = common_evidence(case_id, run_id, raw, receipt, "native_p2_split_marker")
    total = len(P2_SPLIT_FIRST + P2_SPLIT_SECOND)
    require(receipt.get("native_observation_valid") is True and receipt.get("driver_error") is None
            and cleanup.get("upstream_stopped") is True
            and receipt.get("native_events") == events and receipt.get("roles") == roles
            and receipt.get("cleanup") == cleanup
            and receipt.get("request_body_limit") == 128
            and receipt.get("request_body_limit_action") == "Reject"
            and receipt.get("request_body_bytes") == total
            and receipt.get("expected_engine_retained_bytes") == total
            and receipt.get("request_method") == "POST"
            and receipt.get("split_marker") == {"rule_id": P2_SPLIT_RULE, "marker": P2_SPLIT_MARKER,
                "first_fragment_bytes": len(P2_SPLIT_FIRST), "second_fragment_bytes": len(P2_SPLIT_SECOND)},
            "native split-marker receipt differs from closed case")
    rule = ("SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 128\n"
            "SecRequestBodyNoFilesLimit 128\nSecRequestBodyLimitAction Reject\nSecAuditEngine Off\n"
            f'SecRule REQUEST_BODY "@contains {P2_SPLIT_MARKER}" '
            f'"id:{P2_SPLIT_RULE},phase:2,deny,status:403,log,msg:\'ordinary split body marker\'"\n').encode()
    require(capture(raw, receipt, "no-crs-baseline.conf") == rule,
            "native split-marker rule configuration differs")
    requests = receipt.get("requests", {})
    require(isinstance(requests, dict) and set(requests) == {"target", "control"},
            "native split-marker target/control observations differ")
    retained_requests = decode(capture(raw, receipt, "request-result.json"))
    require(isinstance(retained_requests, dict)
            and all(retained_requests.get(key) == receipt.get(key)
                    for key in ("requests", "upstream", "transaction_ids")),
            "native split-marker sealed request observations differ")
    accesses = [decode(line) for line in capture(raw, receipt, "access.jsonl").splitlines() if line.strip()]
    require(len(accesses) == 2 and all(isinstance(row, dict) for row in accesses),
            "native split-marker host access observations differ")
    transactions = {}
    for label, body, status in (("target", P2_SPLIT_FIRST + P2_SPLIT_SECOND, 403),
                                 ("control", b"x" * 16, 200)):
        observed = requests[label]
        path = "/no-crs/p2/" + run_id + ("-control" if label == "control" else "")
        require(isinstance(observed, dict) and observed.get("path") == path
                and observed.get("method") == "POST"
                and observed.get("request_body_bytes") == len(body)
                and observed.get("request_body_sha256") == digest(body),
                "native split-marker client input observation differs")
        p2_split_wire(label, path, body, raw, receipt, observed, status)
        transactions[label] = (p2_split_transaction(events, path) if label == "target"
                               else p2_transaction(events, path, 16, 16, None))
        matching = [row for row in accesses if row.get("uri") == path]
        require(len(matching) == 1 and matching[0].get("status") == status
                and matching[0].get("transaction_id") == transactions[label]
                and type(observed.get("client_port")) is int
                and matching[0].get("remote_port") == observed["client_port"],
                "native split-marker host/client transaction binding differs")
    target = requests["target"]
    clocks = [target.get(key) for key in ("began_ns", "native_append_observed_ns",
                                        "last_fragment_sent_ns", "ended_ns")]
    require(all(type(value) is int and value > 0 for value in clocks)
            and clocks[0] <= clocks[1] < clocks[2] <= clocks[3]
            and target.get("first_fragment_bytes") == len(P2_SPLIT_FIRST),
            "native split-marker final send must follow the engine append barrier")
    require(len(set(transactions.values())) == 2 and transactions == receipt.get("transaction_ids")
            and all(event.get("transaction_id") in transactions.values() for event in events),
            "native split-marker original transaction set differs")
    upstream = receipt.get("upstream")
    require(isinstance(upstream, list) and len(upstream) == 1
            and upstream[0].get("path") == requests["control"]["path"]
            and upstream[0].get("body_bytes_received") == 16
            and upstream[0].get("body_sha256") == digest(b"x" * 16),
            "native split-marker target must be denied before upstream dispatch")
    return {"events": events, "transaction_ids": transactions, "actual_status": 403,
            "request_body_bytes": total, "expected_engine_retained_bytes": total,
            "append_calls": 2, "split_marker": receipt["split_marker"],
            "roles": roles, "cleanup": cleanup}
