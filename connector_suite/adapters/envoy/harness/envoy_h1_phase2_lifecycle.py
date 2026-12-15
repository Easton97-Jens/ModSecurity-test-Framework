"""Native TLS HTTP/1.1 evidence for a request marker spanning body chunks."""

import argparse
from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import time
from types import SimpleNamespace

import yaml

from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle as strict
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


WIRE_FILE = "wire.json"
RULES_FILE = "phase2-rules.conf"
COMMON_FILE = "common.jsonl"
REPORT_FILE = "report.json"
REQUEST_PATH = "/no-crs/full-lifecycle/request-chunks"
REQUEST_CONTENT_TYPE = "text/plain"
REQUEST_PARTS = (b"no-crs-request-", b"body-marker")
REQUEST_BODY = b"".join(REQUEST_PARTS)
BODY_SHA256 = sha256(REQUEST_BODY).hexdigest()
SEND_DELAY_SECONDS = 0.20
BUNDLE_LIMIT = 4 * 1024 * 1024
BASE_FILES = (WIRE_FILE, COMMON_FILE, native.COMPLETION_LOG, "common.conf",
              "host.yaml", strict.SERVICE_FILE, RULES_FILE)
EXPECTED_RULE = (
    'SecRule REQUEST_BODY "@contains no-crs-request-body-marker" '
    '"id:1100101,phase:2,deny,status:403,log,t:none,msg:\'no-crs phase-2 deny\'"'
)


def read_client(root, port, cert, run_id):
    """Send the closed, harmless fixture through verified loopback TLS."""
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols([strict.H1_ALPN])
    transaction = run_id + "-target"
    wire = {"run_id": run_id, "transaction_id": transaction, "method": "POST",
            "path": REQUEST_PATH, "content_type": REQUEST_CONTENT_TYPE, "sent_parts": []}
    try:
        with closing(http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=6)) as client:
            client.putrequest("POST", REQUEST_PATH)
            client.putheader("Content-Type", REQUEST_CONTENT_TYPE)
            client.putheader("Content-Length", str(len(REQUEST_BODY)))
            client.putheader(strict.STRICT_TRANSACTION_HEADER, transaction)
            client.putheader("Connection", "close")
            client.endheaders()
            wire["alpn"] = client.sock.selected_alpn_protocol()
            wire["connection"] = list(client.sock.getsockname())
            for index, part in enumerate(REQUEST_PARTS):
                started = time.monotonic_ns()
                client.send(part)
                wire["sent_parts"].append({"bytes": len(part), "sha256": sha256(part).hexdigest(),
                                           "started_monotonic_ns": started,
                                           "finished_monotonic_ns": time.monotonic_ns()})
                if index == 0:
                    time.sleep(SEND_DELAY_SECONDS)
            response = client.getresponse()
            native.require(response.version == 11, "P2 response is not HTTP/1.1")
            wire["response"] = strict.read_wire(response)
            wire["request_body_bytes"] = len(REQUEST_BODY)
            wire["request_body_sha256"] = BODY_SHA256
            wire["finished_monotonic_ns"] = time.monotonic_ns()
    finally:
        native.write_json(root / WIRE_FILE, wire)


def records(raw):
    return [native.load_json(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def validate_rules(raw):
    """Admit only the complete fixed marker predicate with its unchanged ID."""
    lines = raw.decode("utf-8").replace("\\\n", " ").splitlines()
    statements = [" ".join(line.split()) for line in lines if line.strip() and not line.lstrip().startswith("#")]
    native.require(statements.count(EXPECTED_RULE) == 1
                   and sum("id:1100101," in line for line in statements) == 1
                   and statements.count("SecRuleEngine On") == 1
                   and statements.count("SecRequestBodyAccess On") == 1,
                   "P2 loaded rules differ from the complete marker contract")


def validate_client(wire, run_id):
    transaction = run_id + "-target"
    native.require(wire.get("run_id") == run_id and wire.get("transaction_id") == transaction
                   and wire.get("method") == "POST" and wire.get("path") == REQUEST_PATH
                   and wire.get("content_type") == REQUEST_CONTENT_TYPE and wire.get("alpn") == strict.H1_ALPN,
                   "P2 client request identity differs")
    native.require(wire.get("request_body_bytes") == len(REQUEST_BODY)
                   and wire.get("request_body_sha256") == BODY_SHA256,
                   "P2 client did not send the exact marker entity")
    parts = wire.get("sent_parts")
    native.require(isinstance(parts, list) and len(parts) == len(REQUEST_PARTS),
                   "P2 client chunk observations are incomplete")
    previous_end = 0
    for part, expected in zip(parts, REQUEST_PARTS, strict=True):
        start, end = part.get("started_monotonic_ns"), part.get("finished_monotonic_ns")
        native.require(part.get("bytes") == len(expected) and part.get("sha256") == sha256(expected).hexdigest()
                       and type(start) is int and type(end) is int and previous_end < start <= end,
                       "P2 client chunk size, digest or order differs")
        previous_end = end
    native.require(parts[1]["started_monotonic_ns"] - parts[0]["finished_monotonic_ns"]
                   >= int(SEND_DELAY_SECONDS * 1_000_000_000),
                   "P2 chunk writes lack the measured interval")
    response = wire.get("response", {})
    native.require(response.get("status") == 403 and response.get("terminal") == "end_of_message"
                   and type(wire.get("finished_monotonic_ns")) is int
                   and wire["finished_monotonic_ns"] > previous_end,
                   "P2 client did not receive a completed HTTP 403")
    connection = wire.get("connection")
    native.require(isinstance(connection, list) and len(connection) == 2 and connection[0] == "127.0.0.1"
                   and type(connection[1]) is int and 0 < connection[1] < 65536,
                   "P2 client connection evidence is invalid")
    return transaction


def validate_native(raws, transaction):
    completion, = records(raws[native.COMPLETION_LOG])
    native.require(completion.get("transaction_id") == transaction
                   and completion.get("event") == "ext_proc_stream_complete"
                   and completion.get("integration_mode") == "ext_proc"
                   and completion.get("rule_evaluation") == "libmodsecurity"
                   and completion.get("close_reason") == "request_immediate_response"
                   and completion.get("late_action") == "none"
                   and type(completion.get("request_body_bytes")) is int
                   and completion["request_body_bytes"] == len(REQUEST_BODY),
                   "P2 native completion does not attest the complete request")
    common = records(raws[COMMON_FILE])
    interventions = [event for event in common if event.get("event") == "phase2_intervention"
                     and event.get("transaction_id") == transaction]
    native.require(len(interventions) == 1, "P2 native intervention is missing or ambiguous")
    event = interventions[0]
    native.require(str(event.get("rule_id")) == "1100101" and event.get("phase") in (2, "2", "request_body")
                   and event.get("uri") == REQUEST_PATH and event.get("requested_action") == "deny"
                   and event.get("actual_action") == "deny" and event.get("visible_http_status") == 403
                   and event.get("response_committed") is False,
                   "P2 native rule or local response differs")
    return event, completion


def host_request_body_mode(raw):
    """Read the selected ext_proc mode from the sealed Envoy configuration."""
    config = yaml.safe_load(raw.decode("utf-8"))
    pending, visited, processors = [config], set(), []
    while pending:
        value = pending.pop()
        if isinstance(value, (dict, list)):
            native.require(id(value) not in visited, "P2 host configuration contains shared or cyclic nodes")
            visited.add(id(value))
        if isinstance(value, dict):
            if value.get("@type") == "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor":
                processors.append(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    native.require(len(processors) == 1, "P2 host ext_proc configuration is missing or ambiguous")
    processing = processors[0].get("processing_mode")
    mode = processing.get("request_body_mode") if isinstance(processing, dict) else None
    native.require(mode in ("BUFFERED", "STREAMED"), "P2 host request-body mode is unsupported or missing")
    return mode


def validate_observations(raws, run_id, runtime_root):
    validate_rules(raws[RULES_FILE])
    native.require(isinstance(runtime_root, str), "P2 original runtime directory missing")
    original_root = Path(runtime_root)
    native.require(original_root.is_absolute() and ".." not in original_root.parts
                   and str(original_root) == runtime_root, "P2 original runtime directory is not canonical")
    config = raws["common.conf"].decode("utf-8").splitlines()
    for key, leaf in (("rules_file", RULES_FILE), ("event_path", COMMON_FILE)):
        entries = [line.partition("=")[2].strip() for line in config
                   if line.partition("=")[0].strip() == key]
        native.require(entries == [str(original_root / leaf)], f"P2 native {key} binding differs")
    native.require(config.count("request_body_mode=streaming") == 1
                   and config.count("transaction_id_header=" + strict.STRICT_TRANSACTION_HEADER) == 1,
                   "P2 runtime is not configured for the declared chunk fixture")
    mode = host_request_body_mode(raws["host.yaml"])
    wire = native.load_json(raws[WIRE_FILE].decode("utf-8"))
    transaction = validate_client(wire, run_id)
    event, completion = validate_native(raws, transaction)
    native.require("request_body_nonempty_chunks" in completion,
                   "native completion is missing request_body_nonempty_chunks")
    positive, total = completion["request_body_nonempty_chunks"], completion.get("request_body_chunks")
    if mode == "BUFFERED":
        native.require(type(positive) is int and type(total) is int
                       and positive == 1 and positive <= total,
                       "P2 buffered native body did not use one complete nonempty callback")
    else:
        native.require(type(positive) is int and type(total) is int
                       and 2 <= positive <= total and positive <= len(REQUEST_BODY),
                       "P2 native body did not span multiple nonempty callbacks")
    return event, wire


def validate_cleanup(report):
    cleanup = report.get("cleanup_evidence", {})
    codes, ports = cleanup.get("process_returncodes"), cleanup.get("ports")
    native.require(isinstance(codes, dict) and set(codes) == {"service", "envoy"}
                   and all(type(value) is int for value in codes.values())
                   and isinstance(ports, dict) and len(ports) == 4
                   and all(value == "released" for value in ports.values())
                   and cleanup.get("private_tls_removed") is True
                   and cleanup.get("active_upstream_handlers") == 0,
                   "P2 cleanup left live or unobserved resources")


def validate_bundle(root, *, run_id, parent_revision, framework_revision, expected_sha256=None):
    """Reopen sealed native bytes before deriving the inspection observation."""
    root = Path(root)
    native.require(root.is_dir() and root.resolve() == root, "unsafe P2 evidence directory")
    raws = {}
    for leaf in (*BASE_FILES, REPORT_FILE):
        path = root / leaf
        native.require(path.is_file() and not path.is_symlink() and path.stat().st_size <= BUNDLE_LIMIT,
                       "unsafe or oversized P2 evidence file")
        raws[leaf] = path.read_bytes()
    hashes = {leaf: sha256(value).hexdigest() for leaf, value in raws.items()}
    report = native.load_json(raws[REPORT_FILE].decode("utf-8"))
    native.require(report.get("status") == report.get("cleanup") == "PASS"
                   and report.get("run_id") == run_id
                   and report.get("source_revisions") == {"parent": parent_revision, "framework": framework_revision},
                   "P2 report source, run or status differs")
    native.require(report.get("evidence_sha256") == {leaf: hashes[leaf] for leaf in BASE_FILES},
                   "P2 original evidence digest changed")
    if expected_sha256 is not None:
        native.require(hashes == expected_sha256, "retained P2 evidence digest changed")
    validate_cleanup(report)
    event, wire = validate_observations(raws, run_id, report.get("runtime_root"))
    facts = {
        "requested_protocol": "http1", "downstream_protocol": "http1", "negotiated_protocol": "http1",
        "alpn": strict.H1_ALPN, "transport": "tls_tcp", "fallback_used": False,
        "marker_split_across_chunks": True, "end_of_stream_evaluation": True,
        "body_bytes_seen": len(REQUEST_BODY), "body_bytes_inspected": len(REQUEST_BODY),
        "visible_http_status": 403, "actual_action": "deny", "response_committed": False,
        "cleanup_reason": "normal",
    }
    return {"raws": raws, "sha256": hashes, "event": event, "facts": facts,
            "actual_status": 403, "transaction_id": wire["transaction_id"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("connector-revision", "framework-revision", "host-sha256", "run-id"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    native.require(re.fullmatch(r"[A-Za-z0-9._-]{1,80}", args.run_id), "invalid P2 run identifier")
    root = native.private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"profile": "envoy-ext-proc-h1-phase2-split", "run_id": args.run_id,
              "status": "FAIL", "cleanup": "NOT_RUN", "runtime_root": str(root)}
    try:
        args.envoy = strict.trusted_envoy(args.envoy, os.environ)
        env = native.prepare_environment(args, root, report)
        rules = args.rules.read_bytes()
        validate_rules(rules)
        args.rules = root / RULES_FILE
        args.rules.write_bytes(rules)
        cert, key = native.prepare_tls(root)
        native.start_fixture(state, cert, key, root)
        listen, service, admin = (native.free_port() for _ in range(3))
        state.ports.extend((listen, service, admin))
        command, child_env, host, host_env = strict.configure(
            args, root, env, (listen, service, admin, state.fixture.server_port))
        native.start_process(state.processes, root, "service", command, child_env)
        native.wait_host_listener(service, state.processes)
        native.start_process(state.processes, root, "envoy", host, host_env)
        native.wait_host_listener(listen, state.processes)
        read_client(root, listen, cert, args.run_id)
        native.flush_native_writers(state.processes)
        report["evidence_sha256"] = {leaf: strict.digest(root / leaf) for leaf in BASE_FILES}
        validate_observations({leaf: (root / leaf).read_bytes() for leaf in BASE_FILES},
                              args.run_id, str(root))
        report["status"] = "PASS"
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        native.cleanup_run(root, state, report)
    print(json.dumps({"status": report["status"], "cleanup": report["cleanup"], "error": report.get("error")}))
    return 0 if report["status"] == report["cleanup"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
