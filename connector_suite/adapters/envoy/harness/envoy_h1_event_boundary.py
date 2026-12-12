"""Native Envoy event-boundary requests with correlated ModSecurity audit evidence."""

import argparse
from contextlib import closing
import http.client
import json
from pathlib import Path
import re
import ssl
from types import SimpleNamespace

from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1
from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle as strict
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


EVENT_JSON_BYTES = 4096
URI_BYTES = 256
RULE_ID = 1100402
CASES = {
    "event_metadata_truncation": ("long_non_sensitive_metadata", "event_metadata_truncated", ("long-query",)),
    "event_json_limit": ("event_at_and_over_configured_limit", "event_bounded_or_truncated", ("at255", "over256")),
}
FILES = (*phase1.FILES, "common.jsonl")


def request_path(variant):
    size = {"long-query": 512, "at255": URI_BYTES - 1, "over256": URI_BYTES}[variant]
    prefix = f"/no-crs/event/{variant}/"
    path = prefix + "x" * (size - len(prefix))
    return path + "?probe=non-sensitive" if variant == "long-query" else path


def probe(root, port, cert, run_id, variants):
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols([phase1.H1_ALPN])
    rows = []
    for variant in variants:
        path = request_path(variant)
        with closing(http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)) as client:
            client.putrequest("GET", path)
            client.putheader(phase1.TRANSACTION_HEADER, f"{run_id}-{variant}")
            client.putheader("X-Modsec-Smoke", "log-only")
            client.putheader("Connection", "close")
            client.endheaders()
            alpn = client.sock.selected_alpn_protocol()
            result = strict.read_wire(client.getresponse())
            rows.append({"variant": variant, "path": path, "alpn": alpn,
                         "http_status": result["status"], "complete": result["terminal"] == "end_of_message"})
    native.write_json(root / phase1.WIRE_FILE, {"run_id": run_id, "requests": rows})


def read_lines(raw):
    return [native.load_json(line.decode()) for line in raw.splitlines()]


def event_rows(raw, run_id, transactions):
    lines = raw.splitlines(keepends=True)
    native.require(all(line.endswith(b"\n") and len(line) <= EVENT_JSON_BYTES for line in lines),
                   "native JSON line exceeds the configured writer limit")
    rows = {tx: [] for tx in transactions}
    for line in lines:
        event = native.load_json(line.decode())
        tx = event.get("transaction_id")
        native.require(tx in rows and event.get("run_id") == run_id and event.get("connector") == "envoy"
                       and event.get("integration_mode") == "ext_proc"
                       and b"non-sensitive" not in line and b"probe=" not in line,
                       "unexpected native event or unredacted query")
        rows[tx].append(event)
    return rows


def validate_transaction(events, audit, completion, path, tx, truncated):
    first = [event for event in events if event.get("event") == "phase_complete"
             and event.get("phase") == "request_headers"]
    finished = [event for event in events if event.get("event") == "transaction_cleanup"]
    native.require(len(first) == len(finished) == 1 and finished[0].get("cleanup_reason") == "normal"
                   and finished[0].get("status") == "ok" and finished[0].get("eos_seen") is True,
                   "missing native request phase or normal end-of-stream cleanup")
    event = first[0]
    native.require(event.get("method") == "GET" and event.get("status") == "ok"
                   and event.get("action") == "allow" and event.get("uri") == path[:URI_BYTES - 1]
                   and event.get("truncated") is truncated
                   and type(event.get("body_bytes_seen")) is int and event["body_bytes_seen"] == 0
                   and type(event.get("body_bytes_inspected")) is int and event["body_bytes_inspected"] == 0,
                   "native request event does not prove the URI boundary")
    request, response = audit["request"], audit["response"]
    matches = [message for message in audit["messages"] if message["details"]["ruleId"] == str(RULE_ID)]
    native.require(request["method"] == "GET" and request["uri"] == path and response["http_code"] == 200
                   and not {"headers", "body"} & (set(request) | set(response))
                   and audit.get("is_interrupted") is False and len(matches) == 1,
                   "ModSecurity audit does not prove the complete request and original rule")
    native.require(completion.get("event") == "ext_proc_stream_complete"
                   and completion.get("integration_mode") == "ext_proc"
                   and completion.get("rule_evaluation") == "libmodsecurity"
                   and completion.get("close_reason") == "response_end_of_stream"
                   and completion.get("transaction_id") == tx,
                   "native ext_proc completion differs from the original audit")
    return event


def index_transactions(rows, key, transactions):
    indexed = {row[key]: row for row in rows}
    native.require(len(rows) == len(indexed) and set(indexed) == transactions,
                   "evidence must contain exactly one entry per expected transaction")
    return indexed


def validate_case(root, case_id, *, run_id, parent_revision, framework_revision, expected_sha256=None):
    raws, hashes = phase1.sealed_files(root, expected_sha256, files=FILES)
    report = native.load_json(raws["report.json"].decode())
    cleanup = report.get("cleanup_evidence", {})
    native.require(report.get("status") == report.get("cleanup") == "PASS"
                   and report.get("run_id") == run_id and report.get("scenario") == case_id
                   and report.get("source_revisions") == {"parent": parent_revision, "framework": framework_revision}
                   and cleanup.get("private_tls_removed") is True and cleanup.get("active_upstream_handlers") == 0
                   and cleanup.get("process_returncodes") == {"envoy": 0, "service": 0}
                   and len(cleanup.get("ports", {})) == 4
                   and set(cleanup["ports"].values()) == {"released"},
                   "host cleanup or source identity differs from the declared audit run")
    config = raws["common.conf"].decode().splitlines()
    rules = raws[phase1.PHASE1_RULES_FILE].decode().splitlines()
    service = native.load_json(raws["service.json"].decode())
    native.require([line for line in config if line.startswith("max_event_json_bytes=")]
                   == [f"max_event_json_bytes={EVENT_JSON_BYTES}"]
                   and config.count(f"transaction_id_header={phase1.TRANSACTION_HEADER}") == 1
                   and service.get("transaction_id_header") == phase1.TRANSACTION_HEADER
                   and "SecAuditLogParts AHZ" in rules,
                   "runtime writer or transaction correlation configuration differs")
    _, result, variants = CASES[case_id]
    wire = native.load_json(raws[phase1.WIRE_FILE].decode())
    expected_wire = [{"variant": variant, "path": request_path(variant), "alpn": phase1.H1_ALPN,
                      "http_status": 200, "complete": True} for variant in variants]
    native.require(wire.get("run_id") == run_id and wire.get("requests") == expected_wire,
                   "client did not receive complete HTTP/1.1 responses for the boundary variants")
    transactions = {f"{run_id}-{variant}" for variant in variants}
    audit = index_transactions([row["transaction"] for row in read_lines(raws["audit.jsonl"])],
                               "unique_id", transactions)
    completions = index_transactions(read_lines(raws["completion.jsonl"]), "transaction_id", transactions)
    events = event_rows(raws["common.jsonl"], run_id, transactions)
    for variant in variants[:-1]:
        tx = f"{run_id}-{variant}"
        validate_transaction(events[tx], audit[tx], completions[tx], request_path(variant), tx, False)
    last = variants[-1]
    tx = f"{run_id}-{last}"
    event = validate_transaction(events[tx], audit[tx], completions[tx], request_path(last), tx, True)
    return {
        "raws": raws, "sha256": hashes, "event": event, "actual_status": 200, "transaction_id": tx,
        "observed_result": result,
        "facts": {"rule_id": RULE_ID, "phase": 1, "requested_protocol": "http1",
                  "downstream_protocol": "http1", "negotiated_protocol": "http1",
                  "alpn": phase1.H1_ALPN, "transport": "tls_tcp", "fallback_used": False},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("connector-revision", "framework-revision", "host-sha256", "run-id"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--scenario", choices=CASES, required=True)
    args = parser.parse_args()
    native.require(re.fullmatch(r"[A-Za-z0-9._-]{1,80}", args.run_id), "invalid event run identifier")
    root = native.private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"run_id": args.run_id, "status": "FAIL", "cleanup": "NOT_RUN", "scenario": args.scenario}
    try:
        env = native.prepare_environment(args, root, report)
        rules = args.rules.read_text(encoding="utf-8")
        args.rules = root / phase1.PHASE1_RULES_FILE
        args.rules.write_text(f"{rules}\nSecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogFormat JSON\n"
                              f"SecAuditLogParts AHZ\nSecAuditLog {root / 'audit.jsonl'}\n")
        cert, key = native.prepare_tls(root)
        native.start_fixture(state, cert, key, root)
        listen, service, admin = (native.free_port() for _ in range(3))
        state.ports.extend((listen, service, admin))
        command, child_env, host, host_env = strict.configure(
            args, root, env, (listen, service, admin, state.fixture.server_port),
            transaction_id_header=phase1.TRANSACTION_HEADER,
        )
        with (root / "common.conf").open("a", encoding="utf-8") as config:
            config.write(f"max_event_json_bytes={EVENT_JSON_BYTES}\n")
        child_env["MSCONNECTOR_ENVOY_NATIVE_RUN_ID"] = args.run_id
        native.start_process(state.processes, root, "service", command, child_env)
        native.wait_host_listener(service, state.processes)
        native.start_process(state.processes, root, "envoy", host, host_env)
        native.wait_host_listener(listen, state.processes)
        probe(root, listen, cert, args.run_id, CASES[args.scenario][2])
        native.flush_native_writers(state.processes)
        report["status"] = "PASS"
    except (OSError, ValueError, RuntimeError) as error:
        report["error"] = str(error)
    finally:
        native.cleanup_run(root, state, report)
    print(json.dumps({"status": report["status"], "cleanup": report["cleanup"], "error": report.get("error")}))
    return 0 if report["status"] == report["cleanup"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
