"""Private native Envoy P1 requests with ModSecurity audit rule witnesses."""

import argparse
from contextlib import closing
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import ssl
from types import SimpleNamespace

from connector_suite.adapters.envoy.harness import envoy_h1_strict_lifecycle as strict
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


TRANSACTION_HEADER = "x-modsec-transaction-id"
TRANSACTION_ID = "no-crs-tx-0001"
WIRE_FILE = "wire.json"
PHASE1_RULES_FILE = "phase1-rules.conf"
H1_ALPN = "http/1.1"
CASES = {
    "transaction_id_present": (
        "/no-crs/transaction-id", ((TRANSACTION_HEADER, TRANSACTION_ID),), 1100003, "allow_with_event",
    ),
    "transaction_id_generated_or_fallback": (
        "/no-crs/generated-transaction-id", (), 1100502, "allow_with_transaction_id",
    ),
    "multiple_headers": (
        "/no-crs/headers/multiple", (("X-No-Crs-A", "one"), ("X-No-Crs-B", "two")), 1100501, "allow",
    ),
    "duplicate_header_names": (
        "/no-crs/headers/duplicate", (("X-No-Crs-Duplicate", "one"), ("X-No-Crs-Duplicate", "two")),
        1100504, "allow_or_documented_host_normalization",
    ),
    "empty_header_value": (
        "/no-crs/headers/empty", (("X-No-Crs-Empty", ""),), 1100503, "allow",
    ),
    "log_only": (
        "/no-crs/log-only", (("X-Modsec-Smoke", "log-only"),), 1100402, "log_only",
    ),
}
RULES = """SecRule REQUEST_HEADERS:X-No-Crs-A "@streq one" "id:1100501,phase:1,pass,log,t:none,chain"
    SecRule REQUEST_HEADERS:X-No-Crs-B "@streq two" "t:none"
SecRule REQUEST_URI "@streq /no-crs/generated-transaction-id" "id:1100502,phase:1,pass,log,t:none"
SecRule REQUEST_HEADERS:X-No-Crs-Empty "@rx ^$" "id:1100503,phase:1,pass,log,t:none"
SecRule REQUEST_HEADERS:X-No-Crs-Duplicate "@rx ^one(?:, ?two)?$" "id:1100504,phase:1,pass,log,t:none,chain"
    SecRule REQUEST_HEADERS:X-No-Crs-Duplicate "@rx ^(?:one, ?)?two$" "t:none"
"""
FILES = (WIRE_FILE, "audit.jsonl", "completion.jsonl", "common.conf", "host.yaml",
         PHASE1_RULES_FILE, "service.json", "report.json")
LIMIT = 4 * 1024 * 1024


def probe(root, port, cert, run_id):
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols([H1_ALPN])
    rows = []
    for case_id, (path, headers, _, _) in CASES.items():
        with closing(http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)) as client:
            client.putrequest("GET", path)
            for name, value in headers:
                client.putheader(name, value)
            client.putheader("Connection", "close")
            client.endheaders()
            alpn = client.sock.selected_alpn_protocol()
            response = client.getresponse()
            result = strict.read_wire(response)
            rows.append({"case_id": case_id, "path": path, "alpn": alpn,
                         "sent_transaction_header": any(name == TRANSACTION_HEADER for name, _ in headers),
                         "http_status": result["status"], "complete": result["terminal"] == "end_of_message"})
    native.write_json(root / WIRE_FILE, {"run_id": run_id, "requests": rows})


def sealed_files(root, expected_sha256, *, files=FILES):
    native.require(root.is_dir() and root.resolve() == root, "unsafe P1 bundle directory")
    raws = {}
    for leaf in files:
        path = root / leaf
        native.require(path.is_file() and not path.is_symlink() and path.stat().st_size <= LIMIT,
                       "invalid P1 evidence file")
        raws[leaf] = path.read_bytes()
    hashes = {leaf: sha256(value).hexdigest() for leaf, value in raws.items()}
    if expected_sha256 is not None:
        native.require(hashes == expected_sha256, "retained P1 bundle digest changed")
    return raws, hashes


def audit_rows(raw):
    rows = {}
    for line in raw.decode().splitlines():
        transaction = native.load_json(line)["transaction"]
        request, response = transaction["request"], transaction["response"]
        native.require(not {"headers", "body"} & (set(request) | set(response))
                       and request["method"] == "GET" and request["uri"] not in rows,
                       "P1 audit contains unexpected or ambiguous request data")
        rows[request["uri"]] = transaction
    native.require(set(rows) == {case[0] for case in CASES.values()}, "P1 audit has unexpected paths")
    return rows


def validate_case(root, case_id, *, run_id, parent_revision, framework_revision, expected_sha256=None):
    """Match one independently measured HTTP response, rule and native completion."""
    raws, hashes = sealed_files(root, expected_sha256)
    report = native.load_json(raws["report.json"].decode())
    native.require(report.get("status") == report.get("cleanup") == "PASS"
                   and report.get("run_id") == run_id
                   and report.get("source_revisions") == {"parent": parent_revision, "framework": framework_revision},
                   "P1 report differs from the intended run or source")
    config = raws["common.conf"].decode().splitlines()
    native.require(config.count("transaction_id_header=" + TRANSACTION_HEADER) == 1,
                   "P1 transaction header configuration is missing")
    service_config = native.load_json(raws["service.json"].decode())
    native.require(service_config.get("transaction_id_header") == TRANSACTION_HEADER
                   and RULES in raws[PHASE1_RULES_FILE].decode()
                   and "SecAuditLogParts AHZ" in raws[PHASE1_RULES_FILE].decode().splitlines(),
                   "P1 rules or service configuration differ from the fixture")
    path, headers, rule_id, result = CASES[case_id]
    wire = native.load_json(raws[WIRE_FILE].decode())
    native.require(wire.get("run_id") == run_id, "P1 client run differs")
    relevant = [row for row in wire["requests"] if row.get("case_id") == case_id]
    expected_wire = {
        "case_id": case_id, "path": path, "alpn": H1_ALPN, "http_status": 200, "complete": True,
        "sent_transaction_header": any(name == TRANSACTION_HEADER for name, _ in headers),
    }
    native.require(relevant == [expected_wire], "P1 client did not prove the exact case")
    transaction = audit_rows(raws["audit.jsonl"])[path]
    tx = transaction["unique_id"]
    native.require(isinstance(tx, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", tx)
                   and (tx == TRANSACTION_ID) == expected_wire["sent_transaction_header"]
                   and transaction.get("is_interrupted") is False
                   and transaction["response"]["http_code"] == 200,
                   "P1 audit has unexpected transaction or response")
    matches = [
        message["details"] for message in transaction["messages"]
        if message["details"]["ruleId"] == str(rule_id)
    ]
    native.require(len(matches) == 1, "P1 audit lacks a unique matching rule")
    completions = [native.load_json(line) for line in raws["completion.jsonl"].decode().splitlines()]
    matching = [event for event in completions if event.get("transaction_id") == tx]
    native.require(len(matching) == 1 and matching[0].get("event") == "ext_proc_stream_complete"
                   and matching[0].get("integration_mode") == "ext_proc"
                   and matching[0].get("rule_evaluation") == "libmodsecurity"
                   and matching[0].get("close_reason") == "response_end_of_stream",
                   "P1 request lacks a normal native completion")
    return {
        "raws": raws, "sha256": hashes, "event": matching[0],
        "facts": {"rule_id": rule_id, "phase": 1, "requested_protocol": "http1",
                  "downstream_protocol": "http1", "negotiated_protocol": "http1",
                  "alpn": H1_ALPN, "transport": "tls_tcp", "fallback_used": False},
        "transaction_id": tx, "actual_status": 200, "observed_result": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("connector-root", "framework-root", "runtime-root", "envoy", "service", "rules"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("connector-revision", "framework-revision", "host-sha256", "run-id"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    native.require(re.fullmatch(r"[A-Za-z0-9._-]{1,80}", args.run_id), "invalid P1 run identifier")
    root = native.private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"run_id": args.run_id, "status": "FAIL", "cleanup": "NOT_RUN"}
    try:
        env = native.prepare_environment(args, root, report)
        native.require(strict.digest(args.envoy) == args.host_sha256, "Envoy digest mismatch")
        rules = args.rules.read_text(encoding="utf-8")
        args.rules = root / PHASE1_RULES_FILE
        args.rules.write_text(f"{rules}\n{RULES}\nSecAuditEngine On\nSecAuditLogType Serial\n"
                              f"SecAuditLogFormat JSON\nSecAuditLogParts AHZ\nSecAuditLog {root / 'audit.jsonl'}\n")
        cert, key = native.prepare_tls(root)
        native.start_fixture(state, cert, key, root)
        listen, service, admin = (native.free_port() for _ in range(3))
        state.ports.extend((listen, service, admin))
        command, child_env, host, host_env = strict.configure(
            args, root, env, (listen, service, admin, state.fixture.server_port),
            transaction_id_header=TRANSACTION_HEADER,
        )
        native.start_process(state.processes, root, "service", command, child_env)
        native.wait_host_listener(service, state.processes)
        native.start_process(state.processes, root, "envoy", host, host_env)
        native.wait_host_listener(listen, state.processes)
        probe(root, listen, cert, args.run_id)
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
