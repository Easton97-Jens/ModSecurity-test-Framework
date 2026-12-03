"""Native TLS HTTP/1.1 evidence for Envoy strict post-commit P4."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
from types import SimpleNamespace

from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


FILES = ("wire.json", "common.jsonl", native.COMPLETION_LOG, "upstream.jsonl",
         "host.yaml", "common.conf", "service.json")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_wire(response, prefix=b""):
    body = bytearray(prefix)
    terminal = "end_of_message"
    try:
        while byte := response.read(1):
            body.extend(byte)
    except http.client.IncompleteRead as error:
        body.extend(error.partial)
        terminal = "incomplete_message"
    except ConnectionResetError:
        terminal = "connection_reset"
    return {"status": response.status, "body_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
            "terminal": terminal, "chunked": bool(response.chunked)}


def read_client(root, fixture, port, cert, run_id):
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["http/1.1"])
    peer = http.client.HTTPSConnection("127.0.0.1", port, timeout=6, context=context)
    target = http.client.HTTPSConnection("127.0.0.1", port, timeout=6, context=context)
    wire = {"run_id": run_id, "first_byte_before_eos": False, "requests": {}}

    def request(connection, role):
        identity = run_id + "-" + role
        connection.request("GET", "/phase4_strict/" + role,
                           headers={"x-acceptance-id": identity, "x-request-id": identity})
        response = connection.getresponse()
        native.require(response.version == 11, "HTTP/1.1 response required")
        wire["requests"][role] = {"transaction_id": identity, "path": "/phase4_strict/" + role}
        return response

    try:
        peer.connect()
        target.connect()
        native.require(peer.sock.selected_alpn_protocol() == target.sock.selected_alpn_protocol() == "http/1.1",
                       "TLS ALPN did not select HTTP/1.1")
        wire["client_alpn"] = "http/1.1"
        wire["target_and_peer_connections_distinct"] = peer.sock.getsockname() != target.sock.getsockname()
        wire["target_connection"] = list(target.sock.getsockname())
        wire["peer_connection"] = list(peer.sock.getsockname())
        control = request(peer, "peer")
        prefix_peer = control.read(1)
        native.require(prefix_peer and fixture.peer_started.wait(2), "peer did not reach held response")
        response = request(target, "target")
        prefix_target = response.read(1)
        native.require(prefix_target and fixture.target_paused.wait(2) and not fixture.target_release.is_set(),
                       "target first byte before upstream EOS not witnessed")
        wire["first_byte_before_eos"] = True
        wire["first_byte_monotonic_ns"] = time.monotonic_ns()
        fixture.target_release.set()
        wire["target"] = read_wire(response, prefix_target)
        fixture.peer_release.set()
        wire["peer"] = read_wire(control, prefix_peer)
        wire["followup"] = read_wire(request(peer, "followup"))
        return wire
    finally:
        fixture.target_release.set()
        fixture.peer_release.set()
        target.close()
        peer.close()
        native.write_json(root / "wire.json", wire)


def validate_observations(root, run_id):
    wire = native.load_json(native.read_text(root / "wire.json"))
    native.require(wire.get("run_id") == run_id and wire.get("client_alpn") == "http/1.1",
                   "H1 wire identity mismatch")
    native.require(wire.get("target_and_peer_connections_distinct") is True
                   and wire.get("first_byte_before_eos") is True, "H1 concurrency or first-byte proof absent")
    target = wire["target"]
    native.require(target.get("status") == 200 and target.get("body_bytes") == 33
                   and target.get("sha256") == hashlib.sha256(b"first\nno-crs-response-body-marker").hexdigest()
                   and target.get("terminal") in ("incomplete_message", "connection_reset"),
                   "target did not abort after expected committed entity")
    expected_control = hashlib.sha256(b"first\nend\n").hexdigest()
    for role in ("peer", "followup"):
        control = wire[role]
        native.require(control.get("status") == 200 and control.get("body_bytes") == 10
                       and control.get("sha256") == expected_control
                       and control.get("terminal") == "end_of_message",
                       "healthy H1 peer/follow-up absent")
    transactions = {role: run_id + "-" + role for role in ("target", "peer", "followup")}
    for role, transaction in transactions.items():
        native.require(wire["requests"][role] == {"transaction_id": transaction, "path": "/phase4_strict/" + role},
                       "wire request identity changed")
    common = native.read_records(root / "common.jsonl")
    decisions = [row for row in common if row.get("event") == "engine_decision"
                 and str(row.get("rule_id")) == "1100301"]
    native.require(len(decisions) == 1, "unique target rule decision absent")
    decision = decisions[0]
    native.require(decision.get("transaction_id") == transactions["target"]
                   and decision.get("phase") == "response_body"
                   and decision.get("requested_action") == "deny"
                   and decision.get("response_committed") is True
                   and decision.get("uri") == "/phase4_strict/target", "P4 decision identity/commit mismatch")
    completions = native.read_records(root / native.COMPLETION_LOG)
    for role, transaction in transactions.items():
        selected = [row for row in completions if row.get("transaction_id") == transaction]
        native.require(len(selected) == 1, "unique native stream completion absent")
        completion = selected[0]
        native.require(completion.get("event") == "ext_proc_stream_complete"
                       and completion.get("integration_mode") == "ext_proc"
                       and completion.get("rule_evaluation") == "libmodsecurity",
                       "native completion profile mismatch")
        if role == "target":
            native.require(completion.get("late_action") == "strict_immediate_response_sent"
                           and completion.get("close_reason") == "late_immediate_response",
                           "strict ImmediateResponse send absent")
        else:
            native.require(completion.get("close_reason") == "response_end_of_stream"
                           and completion.get("late_action") == "none", "healthy native stream did not finish")
    upstream = native.read_records(root / "upstream.jsonl")
    for transaction in transactions.values():
        native.require(len([row for row in upstream if row.get("transaction_id") == transaction
                            and row.get("event") == "upstream_request"]) == 1, "upstream identity absent")
    paused = [row for row in upstream if row.get("transaction_id") == transactions["target"]
              and row.get("event") == "upstream_paused" and row.get("eos_sent") is False]
    eos = [row for row in upstream if row.get("transaction_id") == transactions["target"]
           and row.get("event") == "upstream_eos" and row.get("eos_sent") is True]
    native.require(len(paused) == len(eos) == 1
                   and paused[0]["monotonic_ns"] < wire["first_byte_monotonic_ns"] < eos[0]["monotonic_ns"],
                   "upstream pause/first byte/EOS order mismatch")
    return {"run_id": run_id, "transaction_id": transactions["target"],
            "requested_protocol": "http1", "negotiated_protocol": "http1",
            "client_first_byte_before_eos": True, "visible_http_status": 200,
            "target_terminal": target["terminal"], "target_body_bytes": 33,
            "target_sha256": target["sha256"], "peer_healthy": True, "followup_healthy": True,
            "grpc_strict_action_observed": True, "native_decision": decision}


def validate_bundle(root, *, run_id, parent_revision, framework_revision, expected_sha256=None):
    root = Path(root)
    native.require(root.is_dir() and not root.is_symlink(), "invalid strict evidence root")
    report = native.load_json(native.read_text(root / "report.json"))
    native.require(report.get("status") == report.get("cleanup") == "PASS"
                   and report.get("run_id") == run_id
                   and report.get("source_revisions") == {"parent": parent_revision, "framework": framework_revision},
                   "strict source or cleanup admission failed")
    cleanup = report["cleanup_evidence"]
    native.require(cleanup.get("private_tls_removed") is True
                   and cleanup.get("active_upstream_handlers") == 0
                   and all(value == "released" for value in cleanup["ports"].values())
                   and all(value is not None for value in cleanup["process_returncodes"].values()),
                   "strict cleanup facts incomplete")
    for name in FILES:
        path = root / name
        native.require(path.is_file() and not path.is_symlink()
                       and digest(path) == report["evidence_sha256"].get(name), "strict evidence digest mismatch")
    names = (*FILES, "report.json")
    raws = {name: (root / name).read_bytes() for name in names}
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in raws.items()}
    if expected_sha256 is not None:
        native.require(hashes == expected_sha256, "retained strict bundle changed")
    result = validate_observations(root, run_id)
    wire = json.loads(raws["wire.json"])
    native.require(isinstance(wire["target_connection"], list)
                   and len(wire["target_connection"]) == 2
                   and wire["target_connection"][0] == "127.0.0.1"
                   and type(wire["target_connection"][1]) is int,
                   "H1 target connection identity absent")
    facts = {
        "requested_protocol": "http1", "downstream_protocol": "http1",
        "negotiated_protocol": "http1", "alpn": "http/1.1", "transport": "tls_tcp",
        "fallback_used": False, "response_committed": True, "headers_sent": True,
        "body_started": True, "connection_aborted": True,
        "transport_result": "connection_aborted", "actual_action": "abort_connection",
        "late_intervention": True, "late_intervention_mode": "strict",
        "original_http_status": 200, "visible_http_status": 200,
        "connection_id": ":".join(map(str, wire["target_connection"])),
        "client_first_byte_received": True, "first_byte_before_response_end": True,
        "upstream_eos_observed": True, "cleanup_reason": "strict_abort",
        "peer_healthy": True, "followup_healthy": True, "host_survives": True,
        "client_terminal": result["target_terminal"], "response_body_bytes": 33,
        "response_body_sha256": result["target_sha256"],
    }
    return {"raws": raws, "sha256": hashes, "event": result["native_decision"],
            "facts": facts, "actual_status": 200, "transaction_id": result["transaction_id"]}


def configure(args, root, env, ports, *, transaction_id_header="x-acceptance-id"):
    listen, service, admin, upstream = ports
    runtime = root / "common.conf"
    runtime.write_text(f"enabled=on\nrules_file={args.rules}\ntransaction_id_header={transaction_id_header}\n"
                       "request_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode=strict\n"
                       "default_block_status=403\ndefault_error_status=500\nuse_error_log=off\n"
                       f"event_path={root / 'common.jsonl'}\n")
    config = root / "host.yaml"
    subprocess.run(["sh", str(args.connector_root / "connectors/envoy/config/prepare_envoy_ext_proc_config.sh")],
                   env=env | {"OUTPUT_CONFIG": str(config), "BUILD_ROOT": str(root / "build"),
                              "LISTEN_PORT": str(listen), "UPSTREAM_PORT": str(upstream),
                              "EXT_PROC_PORT": str(service), "ADMIN_PORT": str(admin),
                              "EXT_PROC_DOWNSTREAM_PROTOCOL": "http1",
                              "TLS_CERTIFICATE": str(root / native.TLS_CERTIFICATE),
                              "TLS_PRIVATE_KEY": str(root / native.TLS_PRIVATE_KEY)},
                   check=True, stdout=subprocess.DEVNULL)
    service_config = json.loads((args.connector_root / "connectors/envoy/config/envoy-ext-proc-service.json").read_text())
    service_config.update(listen_address=f"127.0.0.1:{service}", late_action_policy="strict",
                          transaction_id_header=transaction_id_header)
    native.write_json(root / "service.json", service_config)
    child_env = env | {"EXT_PROC_BIN": str(args.service), "EXT_PROC_CONFIG": str(root / "service.json"),
                       "EXT_PROC_RUNTIME_CONFIG": str(runtime), "EVENT_LOG_PATH": str(root / native.COMPLETION_LOG),
                       "LISTEN_ADDRESS": "127.0.0.1", "LISTEN_PORT": str(service)}
    command = ["sh", str(args.connector_root / "connectors/envoy/scripts/serve_envoy_ext_proc.sh")]
    host = [str(args.envoy), "-c", str(config), "--disable-hot-restart", "--concurrency", "2", "--log-level", "error"]
    with (root / "validate.log").open("wb") as stream:
        subprocess.run([str(args.envoy), "--mode", "validate", "-c", str(config), "--disable-hot-restart"],
                       check=True, stdout=stream, stderr=subprocess.STDOUT)
    return command, child_env, host


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("connector-revision", "framework-revision", "host-sha256", "run-id"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    native.require(re.fullmatch(r"[A-Za-z0-9._-]{1,80}", args.run_id), "invalid run identity")
    root = native.private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"profile": "envoy-ext-proc-h1-strict", "run_id": args.run_id, "status": "FAIL", "cleanup": "NOT_RUN"}
    try:
        env = native.prepare_environment(args, root, report)
        native.require(digest(args.envoy) == args.host_sha256, "Envoy digest mismatch")
        report["artifact_sha256"] = {str(path): digest(path) for path in (args.envoy, args.service, args.rules)}
        with (root / "preflight.log").open("wb") as stream:
            subprocess.run([sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                            "--execution-context-only", "--connector", "envoy", "--profile", "envoy-ext-proc-h1-strict",
                            "--runtime-root", str(root), "--output-dir", str(root / "preflight")],
                           env=env, check=True, stdout=stream, stderr=subprocess.STDOUT)
        cert, key = native.prepare_tls(root)
        native.start_fixture(state, cert, key, root)
        listen, service, admin = (native.free_port() for _ in range(3))
        state.ports.extend((listen, service, admin))
        command, child_env, host = configure(args, root, env, (listen, service, admin, state.fixture.server_port))
        native.start_process(state.processes, root, "service", command, child_env)
        native.wait_host_listener(service, state.processes)
        native.start_process(state.processes, root, "envoy", host, env)
        native.wait_host_listener(listen, state.processes)
        read_client(root, state.fixture, listen, cert, args.run_id)
        native.flush_native_writers(state.processes)
        validate_observations(root, args.run_id)
        report["evidence_sha256"] = {name: digest(root / name) for name in FILES}
        report["status"] = "PASS"
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        native.cleanup_run(root, state, report)
    print(json.dumps({"status": report["status"], "cleanup": report["cleanup"], "error": report.get("error")}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
