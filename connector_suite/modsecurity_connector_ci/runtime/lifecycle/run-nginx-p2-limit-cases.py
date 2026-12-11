#!/usr/bin/env python3
"""Retain closed native H1 request-body limit observations and a healthy control."""
from __future__ import annotations

import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

from modsecurity_test_framework.connector_context import load_source

HERE = Path(__file__).resolve().parent
HOST = load_source(HERE / "run-nginx-valid-rules.py")
CASES = {
    "phase2_at_limit": ("Reject", 16, 200, 16, None),
    "phase2_over_limit": ("Reject", 17, 403, 0, "reject"),
    "phase2_truncated": ("ProcessPartial", 17, 200, 16, "process_partial"),
}
REPLY = b"native-p2-control\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Origin(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self):
        self.received = []
        self.failure = None
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            require(self.headers.get("Content-Length") in {"16", "17"},
                    "origin request length differs")
            size = int(self.headers["Content-Length"])
            body = self.rfile.read(size)
            require(body == b"x" * size, "origin request body differs")
            self.server.received.append({
                "path": self.path, "body_bytes_received": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest(),
            })
            self.send_response(200)
            self.send_header("Content-Length", str(len(REPLY)))
            self.end_headers()
            self.wfile.write(REPLY)
        except (OSError, ValueError) as error:
            self.server.failure = str(error)
            self.close_connection = True

    def log_message(self, _format, *arguments):
        return


def post(port, path, size):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        connection.request("POST", path, body=b"x" * size,
                           headers={"Content-Type": "text/plain", "Connection": "close"})
        response = connection.getresponse()
        body = response.read(4097)
        require(len(body) <= 4096, "client response exceeds capture limit")
        return {"method": "POST", "path": path, "request_body_bytes": size,
                "request_body_sha256": hashlib.sha256(b"x" * size).hexdigest(),
                "observed_http_status": response.status,
                "response_bytes_received": len(body),
                "response_sha256": hashlib.sha256(body).hexdigest()}
    finally:
        connection.close()


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate native event key")
        value[key] = item
    return value


def transaction_events(events, path):
    selected = [event for event in events if event.get("uri") == path]
    require(selected and all(event.get("connector") == "nginx"
            and event.get("integration_mode") == "native-nginx-http-module"
            and event.get("method") == "POST" for event in selected),
            "native request identity differs")
    transactions = {event.get("transaction_id") for event in selected}
    require(len(transactions) == 1 and all(isinstance(value, str) and value
                                          for value in transactions),
            "native transaction missing or ambiguous")
    return transactions.pop(), selected


def validate_transaction(events, path, size, retained, outcome):
    transaction, selected = transaction_events(events, path)
    completions = [event for event in selected if event.get("event") == "request_body_complete"]
    require(len(completions) == 1, "one native P2 completion is required")
    completion = completions[0]
    require(completion.get("message_id") == "MSCONN_PHASE2_COMPLETE"
            and completion.get("phase") == "request_body"
            and type(completion.get("body_bytes_seen")) is int
            and completion["body_bytes_seen"] == size
            and type(completion.get("body_bytes_inspected")) is int
            and completion["body_bytes_inspected"] == size
            and completion.get("body_truncated") is (outcome is not None)
            and completion.get("body_limit_outcome") == outcome
            and completion.get("status") == ("blocked" if outcome == "reject" else "ok"),
            "typed native P2 boundary differs")
    expected = (f"native_return=1;common_completed=1;engine_retained_bytes={retained};"
                f"append_calls=1;append_return_zero={int(outcome == 'process_partial')}")
    require(completion.get("reason") == expected, "native engine retained prefix differs")
    limits = [event for event in selected if event.get("event") == "body_limit"]
    if outcome == "reject":
        require(len(limits) == 1, "one native Reject body-limit event is required")
        limit = limits[0]
        require(limit.get("message_id") == "MSCONN_EVENT_BODY_LIMIT"
                and limit.get("phase") == "request_body"
                and limit.get("body_limit_outcome") == "reject"
                and limit.get("body_truncated") is True
                and type(limit.get("body_bytes_seen")) is int
                and limit["body_bytes_seen"] == size
                and type(limit.get("body_bytes_inspected")) is int
                and limit["body_bytes_inspected"] == size
                and type(limit.get("http_status")) is int and limit["http_status"] == 403
                and limit.get("reason") == "request_body_limit_exceeded",
                "typed native Reject event differs")
    else:
        require(not limits, "unexpected body-limit error for accepted request")
    cleanups = [event for event in selected if event.get("event") == "transaction_cleanup"]
    require(len(cleanups) == 1, "one native transaction cleanup is required")
    cleanup = cleanups[0]
    error = "body_limit" if outcome == "reject" else "none"
    require(cleanup.get("message_id") == "MSCONN_TRANSACTION_CLEANUP"
            and cleanup.get("phase") == "logging" and cleanup.get("status") == "ok"
            and cleanup.get("reason") ==
                "common_return=0;common_complete=1;native_cleanup_completed=1;error_class=" + error,
            "native transaction cleanup differs")
    return transaction


def configuration(output, port, upstream_port, policy, run_id):
    rules = (f"SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 16\n"
             f"SecRequestBodyNoFilesLimit 16\nSecRequestBodyLimitAction {policy}\nSecAuditEngine Off\n")
    (output / HOST.BASELINE_RULES_NAME).write_text(rules)
    text = HOST.config_template(output, port, str(output))
    location = "location / { try_files $uri /index.html; }"
    require(text.count(location) == 1 and text.count("  access_log off;") == 1,
            "native startup configuration template differs")
    return text.replace(location,
        f"location / {{ proxy_pass http://127.0.0.1:{upstream_port}; proxy_http_version 1.1; }}"
    ).replace("  access_log off;",
              f'  access_log off;\n  modsecurity_transaction_id "{run_id}-$request_id";')


def preflight(output):
    arguments = [sys.executable, "-P", "-m",
                 "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                 "--execution-context-only", "--connector", "nginx",
                 "--profile", "nginx-native-p2-limits-h1", "--runtime-root", str(output),
                 "--output-dir", str(output / "preflight"),
                 "--worker-user", "nobody", "--worker-group", "nogroup",
                 "--require-root-master", "--require-chown"]
    with (output / "preflight.log").open("xb") as stream:
        return subprocess.run(arguments, stdout=stream, stderr=subprocess.STDOUT,
                              timeout=20, check=False).returncode


def run(args):
    binary, module, output = HOST.BASE.validate_inputs(args)
    require(Path(args.framework_root).resolve() == HERE.parents[3],
            "Framework selection must match the executing driver")
    policy, size, expected_status, retained, outcome = CASES[args.case_id]
    os.umask(0o077)
    output.mkdir(mode=0o700)
    if preflight(output) != 0:
        HOST.write_json(output / "source-result.json", {
            "case_id": args.case_id, "run_id": args.run_id,
            "contract_validation_pending": True, "native_observation_valid": False,
            "driver_error": "execution-context preflight failed"})
        return 77
    (output / "logs").mkdir(mode=0o700)
    binary_sha = HOST.BASE.snapshot_artifact(binary, output / "nginx-binary", executable=True)
    module_sha = HOST.BASE.snapshot_artifact(module, output / "nginx-module.so", executable=False)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    environment = HOST.BASE.configtest_environment(args.library_dir)
    origin = Origin()
    thread = threading.Thread(target=origin.serve_forever)
    config = output / "nginx.conf"
    parser_receipt = HOST.BASE.empty_invocation_receipt()
    startup_receipt = HOST.BASE.empty_invocation_receipt()
    process = None
    roles, handles, requests = {}, {}, {}
    failure = None
    thread.start()
    try:
        config.write_text(configuration(output, port, origin.server_port, policy, args.run_id))
        argv = [str(output / "nginx-binary"), "-e", "stderr", "-c", str(config),
                "-p", str(output) + "/"]
        code, stdout, stderr, error = HOST.BASE.invoke(
            argv + ["-t"], environment, invocation_receipt=parser_receipt)
        (output / "configtest.stdout").write_bytes(stdout)
        (output / "configtest.stderr").write_bytes(stderr)
        require(code == 0 and error is None, "native P2 configtest failed")
        with (output / "startup.stdout").open("xb") as out, (output / "startup.stderr").open("xb") as err:
            process = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err)
            startup_receipt.update(HOST.BASE.started_invocation_receipt(process, os.getcwd()))
            roles = HOST.observe_roles(process, args.run_id, port, output, handles)
            startup_receipt["readiness_observed"] = True
            path = "/no-crs/p2/" + args.run_id
            requests["target"] = post(port, path, size)
            requests["control"] = post(port, path + "-control", 16)
    except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as error:
        failure = str(error)
    finally:
        cleanup = HOST.stop_owned_master(process, roles, port, args.run_id, handles)
        origin.shutdown()
        thread.join(timeout=3)
        origin.server_close()
    HOST.retain_startup_completion(process, output, startup_receipt)
    cleanup["upstream_stopped"] = not thread.is_alive()
    raw = HOST.bounded_capture(output / HOST.NATIVE_EVENTS_NAME) if (output / HOST.NATIVE_EVENTS_NAME).exists() else b""
    events = [json.loads(line, object_pairs_hook=unique_object) for line in raw.splitlines() if line.strip()]
    require(all(isinstance(event, dict) for event in events), "native JSONL must contain objects")
    transactions = {}
    try:
        require(failure is None, failure or "native execution failed")
        require(cleanup["verified"] and cleanup["upstream_stopped"] and origin.failure is None,
                "owned process or upstream cleanup failed")
        target, control = requests["target"], requests["control"]
        require(target["observed_http_status"] == expected_status,
                "target HTTP result differs")
        require(control["observed_http_status"] == 200
                and control["response_bytes_received"] == len(REPLY)
                and control["response_sha256"] == hashlib.sha256(REPLY).hexdigest(),
                "legitimate control response differs")
        if expected_status == 200:
            require(target["response_bytes_received"] == len(REPLY)
                    and target["response_sha256"] == hashlib.sha256(REPLY).hexdigest(),
                    "accepted target response differs")
        expected_paths = {control["path"]}
        if outcome != "reject":
            expected_paths.add(target["path"])
        require(len(origin.received) == len(expected_paths)
                and {item["path"] for item in origin.received} == expected_paths,
                "origin observations differ from target/control disposition")
        transactions["target"] = validate_transaction(events, target["path"], size, retained, outcome)
        transactions["control"] = validate_transaction(events, control["path"], 16, 16, None)
        require(transactions["target"] != transactions["control"],
                "target and control share a native transaction")
    except (ValueError, KeyError) as error:
        failure = str(error)
    HOST.write_json(output / "request-result.json",
                    {"requests": requests, "upstream": origin.received, "transaction_ids": transactions})
    HOST.write_json(output / "roles.json", roles)
    HOST.write_json(output / "cleanup.json", cleanup)
    leaves = ("nginx.conf", HOST.BASELINE_RULES_NAME, "configtest.stdout", "configtest.stderr",
              "startup.stdout", "startup.stderr", HOST.NATIVE_EVENTS_NAME, "nginx-error.log",
              "request-result.json", "roles.json", "cleanup.json", "preflight.log")
    captures = {name: HOST.BASE.digest(HOST.bounded_capture(output / name))
                for name in leaves if (output / name).exists()}
    receipt = {
        "case_id": args.case_id, "run_id": args.run_id, "operation": "native_p2_body_limit",
        "connector": "nginx", "integration_mode": "native-nginx-http-module",
        "parent_sha": args.parent_sha, "framework_sha": args.framework_sha, "mrts_sha": args.mrts_sha,
        "driver_sha256": HOST.BASE.digest(Path(__file__).read_bytes()),
        "binary_sha256": binary_sha, "module_sha256": module_sha,
        "native_parser_invocation": parser_receipt, "native_startup_invocation": startup_receipt,
        "request_body_limit": 16, "request_body_limit_action": policy,
        "request_body_bytes": size, "expected_engine_retained_bytes": retained,
        "request_method": "POST", "requests": requests, "transaction_ids": transactions,
        "listen_port": port, "upstream": origin.received, "native_events": events,
        "roles": roles, "cleanup": cleanup, "raw_sha256": captures,
        "driver_error": failure, "native_observation_valid": failure is None,
        "contract_validation_pending": True,
    }
    HOST.write_json(output / "source-result.json", receipt)
    if failure:
        print("native P2 limit failure: " + failure, file=sys.stderr)
    return 0 if failure is None else 1


def main(argv=None):
    parser = HOST.BASE.argument_parser()
    parser.description = __doc__
    for action in parser._actions:
        if action.dest == "case_id":
            action.choices = tuple(CASES)
    parser.add_argument("--framework-root", required=True)
    args = parser.parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("native P2 limit input failure: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
