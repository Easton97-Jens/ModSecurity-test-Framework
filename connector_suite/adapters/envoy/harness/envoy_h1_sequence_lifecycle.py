"""Native TLS HTTP/1.1 allow/deny sequence and shutdown evidence for Envoy."""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import time
from types import SimpleNamespace

from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle as strict
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


WIRE_FILE = "wire.json"
H1_ALPN = "http/1.1"
ALLOW_PATH = "/allow/target"
COMMON_FILE = "common.jsonl"
SHUTDOWN_FILE = "shutdown.json"


BUNDLE_LIMIT = 4 * 1024 * 1024
BASE_FILES = (WIRE_FILE, native.COMPLETION_LOG, "upstream.jsonl",
              "host.yaml", "common.conf", "service.json")
EXPECTED_BODY_SHA256 = hashlib.sha256(b"first\nend\n").hexdigest()
SCENARIOS = {"single": (200,), "sequence": (200, 403, 200)}


def read_json(root, leaf):
    return native.load_json(native.read_text(root / leaf))


def read_client(root, port, cert, run_id, scenario):
    """Complete each request before beginning the next, retaining only metadata."""
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols([H1_ALPN])
    wire = {"run_id": run_id, "scenario": scenario, "requests": []}
    try:
        for index, expected in enumerate(SCENARIOS[scenario]):
            transaction = f"{run_id}-{index}"
            connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=6, context=context)
            started = time.monotonic_ns()
            try:
                connection.connect()
                native.require(connection.sock.selected_alpn_protocol() == H1_ALPN,
                               "sequence listener did not negotiate HTTP/1.1")
                local_address = list(connection.sock.getsockname())
                headers = {"x-acceptance-id": transaction, "x-request-id": transaction}
                if expected == 403:
                    headers["x-modsec-smoke"] = "block"
                connection.request("GET", ALLOW_PATH, headers=headers)
                response = connection.getresponse()
                native.require(response.version == 11, "sequence response is not HTTP/1.1")
                observation = strict.read_wire(response)
                observation.update(transaction_id=transaction, path=ALLOW_PATH,
                                   started_monotonic_ns=started, ended_monotonic_ns=time.monotonic_ns(),
                                   connection=local_address, alpn=H1_ALPN)
                wire["requests"].append(observation)
                native.require(observation["status"] == expected
                               and observation["terminal"] == "end_of_message",
                               "sequence response did not complete with its expected status")
            finally:
                connection.close()
    finally:
        native.write_json(root / WIRE_FILE, wire)


def validate_client_request(request, transaction, status, previous_end):
    native.require(request.get("transaction_id") == transaction
                   and request.get("path") == ALLOW_PATH
                   and request.get("status") == status
                   and request.get("terminal") == "end_of_message"
                   and request.get("alpn") == H1_ALPN,
                   "sequence client request changed")
    start, end = request.get("started_monotonic_ns"), request.get("ended_monotonic_ns")
    native.require(type(start) is int and type(end) is int and previous_end < start < end,
                   "client requests overlap or have invalid observation times")
    connection = request.get("connection")
    native.require(isinstance(connection, list) and len(connection) == 2
                   and connection[0] == "127.0.0.1"
                   and type(connection[1]) is int and 0 < connection[1] < 65536,
                   "sequence client connection identity absent")
    return end


def validate_sequence_completion(completions, transaction):
    matches = [row for row in completions if row.get("transaction_id") == transaction]
    native.require(len(matches) == 1, "sequence transaction has no unique completion")
    completion = matches[0]
    native.require(completion.get("event") == "ext_proc_stream_complete"
                   and completion.get("integration_mode") == "ext_proc"
                   and completion.get("rule_evaluation") == "libmodsecurity"
                   and completion.get("late_action") == "none",
                   "sequence completion has another runtime or late action")
    return completion


def validate_allow_completion(request, completion, received, upstream, transaction):
    native.require(completion.get("close_reason") == "response_end_of_stream"
                   and request.get("body_bytes") == 10
                   and request.get("sha256") == EXPECTED_BODY_SHA256
                   and len(received) == 1 and received[0].get("request_body_bytes") == 0,
                   "allow request was not completely forwarded and finished")
    eos = [row for row in upstream if row.get("transaction_id") == transaction
           and row.get("event") == "upstream_eos" and row.get("eos_sent") is True]
    native.require(len(eos) == 1, "allowed upstream transaction did not reach EOS")


def validate_deny_completion(completion, received, common, transaction):
    native.require(completion.get("close_reason") == "request_immediate_response"
                   and not received, "denied request was forwarded or did not finish")
    denied = [row for row in common if row.get("transaction_id") == transaction
              and row.get("event") == "phase1_intervention"
              and str(row.get("rule_id")) == "1100001"]
    native.require(len(denied) == 1, "denial has no unique native P1 intervention")
    decision = denied[0]
    native.require(decision.get("requested_action") == "deny"
                   and decision.get("actual_action") == "deny"
                   and decision.get("visible_http_status") == 403
                   and decision.get("response_committed") is False,
                   "P1 denial did not produce the observed local response")
    return decision


def validate_observations(root, run_id, scenario):
    """Bind the completed client sequence to unmodified processor and upstream logs."""
    wire = read_json(root, WIRE_FILE)
    native.require(wire.get("run_id") == run_id and wire.get("scenario") == scenario,
                   "sequence client identity mismatch")
    requests = wire.get("requests")
    expected = SCENARIOS[scenario]
    native.require(isinstance(requests, list) and len(requests) == len(expected),
                   "sequence has missing or extra client requests")
    completions = native.read_records(root / native.COMPLETION_LOG)
    upstream = native.read_records(root / "upstream.jsonl")
    common = native.read_records(root / COMMON_FILE) if (root / COMMON_FILE).exists() else []
    native.require(len(completions) == len(expected), "sequence has missing or extra native completions")
    previous_end = 0
    selected_event = None
    for index, status in enumerate(expected):
        request = requests[index]
        transaction = f"{run_id}-{index}"
        previous_end = validate_client_request(request, transaction, status, previous_end)
        completion = validate_sequence_completion(completions, transaction)
        received = [row for row in upstream if row.get("transaction_id") == transaction
                    and row.get("event") == "upstream_request"]
        if status == 200:
            validate_allow_completion(request, completion, received, upstream, transaction)
            if selected_event is None:
                selected_event = completion
        else:
            selected_event = validate_deny_completion(completion, received, common, transaction)
    native.require(selected_event is not None, "native sequence witness absent")
    return {"event": selected_event, "requests": requests,
            "transaction_id": selected_event["transaction_id"], "actual_status": 200}


def validate_shutdown(report, shutdown, run_id, scenario):
    """Use actual driver completion and process/resource observations for shutdown."""
    native.require(report.get("status") == report.get("cleanup") == "PASS"
                   and report.get("run_id") == run_id and report.get("scenario") == scenario,
                   "sequence report did not complete")
    cleanup = report.get("cleanup_evidence")
    native.require(isinstance(cleanup, dict)
                   and shutdown.get("run_id") == run_id and shutdown.get("scenario") == scenario
                   and type(shutdown.get("operation_exit_code")) is int
                   and shutdown["operation_exit_code"] == 0
                   and shutdown.get("cleanup_evidence") == cleanup,
                   "shutdown operation has no matching resource receipt")
    codes, ports = cleanup.get("process_returncodes"), cleanup.get("ports")
    native.require(isinstance(codes, dict) and set(codes) == {"service", "envoy"}
                   and all(type(value) is int for value in codes.values())
                   and isinstance(ports, dict) and len(ports) == 4
                   and all(value == "released" for value in ports.values())
                   and cleanup.get("active_upstream_handlers") == 0
                   and cleanup.get("private_tls_removed") is True,
                   "sequence cleanup has live or unobserved resources")
    native.require(type(shutdown.get("finished_monotonic_ns")) is int,
                   "shutdown completion time absent")
    return cleanup


def validate_bundle(root, *, run_id, parent_revision, framework_revision,
                    expected_sha256=None, scenario="single"):
    """Reopen retained originals for the declared single or sequential scenario."""
    native.require(scenario in SCENARIOS, "unknown sequence scenario")
    root = Path(root)
    native.require(root.is_dir() and not root.is_symlink(), "invalid sequence bundle directory")
    report = read_json(root, "report.json")
    native.require(report.get("source_revisions") == {"parent": parent_revision, "framework": framework_revision},
                   "sequence source identity mismatch")
    files = BASE_FILES + ((COMMON_FILE,) if report.get("common_event_log_present") is True else ())
    native.require(set(report.get("evidence_sha256", {})) == set(files),
                   "sequence evidence file inventory changed")
    names = (*files, SHUTDOWN_FILE, "report.json")
    raws = {}
    for leaf in names:
        path = root / leaf
        native.require(path.is_file() and not path.is_symlink()
                       and path.stat().st_size <= BUNDLE_LIMIT, "unsafe or oversized sequence artifact")
        raws[leaf] = path.read_bytes()
    hashes = {leaf: hashlib.sha256(raw).hexdigest() for leaf, raw in raws.items()}
    native.require(all(hashes[leaf] == report["evidence_sha256"][leaf] for leaf in files),
                   "sequence artifact digest changed")
    if expected_sha256 is not None:
        native.require(hashes == expected_sha256, "retained sequence bundle changed")
    shutdown = native.load_json(raws[SHUTDOWN_FILE].decode("utf-8"))
    validate_shutdown(report, shutdown, run_id, scenario)
    observations = validate_observations(root, run_id, scenario)
    native.require(shutdown["finished_monotonic_ns"] > observations["requests"][-1]["ended_monotonic_ns"],
                   "shutdown predates the final client response")
    facts = {"requested_protocol": "http1", "downstream_protocol": "http1",
             "negotiated_protocol": "http1", "alpn": H1_ALPN, "transport": "tls_tcp",
             "fallback_used": False, "cleanup_reason": "normal",
             "sequence_statuses": list(SCENARIOS[scenario]),
             "sequence_complete": True, "shutdown_operation_exit": 0,
             "processes_stopped": True, "ports_released": True,
             "active_upstream_handlers": 0, "private_tls_removed": True}
    return {"raws": raws, "sha256": hashes, "event": observations["event"], "facts": facts,
            "transaction_id": observations["transaction_id"], "actual_status": observations["actual_status"],
            "operation_exit_code": shutdown["operation_exit_code"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("connector-revision", "framework-revision", "host-sha256", "run-id"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--scenario", choices=tuple(SCENARIOS), required=True)
    args = parser.parse_args()
    native.require(re.fullmatch(r"[A-Za-z0-9._-]{1,80}", args.run_id), "invalid sequence run identity")
    root = native.private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"profile": "envoy-ext-proc-h1-sequence", "run_id": args.run_id,
              "scenario": args.scenario, "status": "FAIL", "cleanup": "NOT_RUN"}
    try:
        env = native.prepare_environment(args, root, report)
        native.require(strict.digest(args.envoy) == args.host_sha256, "Envoy digest mismatch")
        report["artifact_sha256"] = {str(path): strict.digest(path) for path in
                                    (args.envoy, args.service, args.rules)}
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
        read_client(root, listen, cert, args.run_id, args.scenario)
        native.flush_native_writers(state.processes)
        validate_observations(root, args.run_id, args.scenario)
        report["common_event_log_present"] = (root / COMMON_FILE).exists()
        files = BASE_FILES + ((COMMON_FILE,) if report["common_event_log_present"] else ())
        report["evidence_sha256"] = {leaf: strict.digest(root / leaf) for leaf in files}
        report["status"] = "PASS"
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        native.cleanup_run(root, state, report)
    operation_exit = 0 if report["status"] == report["cleanup"] == "PASS" else 1
    native.write_json(root / SHUTDOWN_FILE,
                      {"run_id": args.run_id, "scenario": args.scenario,
                       "operation_exit_code": operation_exit,
                       "finished_monotonic_ns": time.monotonic_ns(),
                       "cleanup_evidence": report["cleanup_evidence"]})
    print(json.dumps({"status": report["status"], "cleanup": report["cleanup"],
                      "operation_exit_code": operation_exit, "error": report.get("error")}))
    return operation_exit


if __name__ == "__main__":
    raise SystemExit(main())
