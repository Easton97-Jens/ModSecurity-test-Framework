#!/usr/bin/env python3
"""Observe closed NGINX H1 aggregate header limits and a legitimate control.

Receipts retain original native artifacts and measured HTTP outcomes. Canonical
acceptance belongs to the source-bound collector and its independent validator.
"""
from __future__ import annotations

from modsecurity_test_framework.connector_context import load_source

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
HOST = load_source(HERE / "run-nginx-valid-rules.py")
BASE = HOST.BASE
RESPONSE = load_source(HERE.parents[3] / "tests/runners/nginx_raw_h1.py")
CASES = {
    "header_count_at_limit": (200, 256, 1552),
    "header_count_over_limit": (431, 257, 1558),
    "total_header_bytes_at_limit": (200, 10, 65536),
    "total_header_bytes_over_limit": (431, 10, 65537),
}
BODY = b"native-header-boundary-control\n"
RULES = b"SecRuleEngine On\nSecRequestBodyAccess Off\nSecAuditEngine Off\n"
WIRE_LIMIT = 96 * 1024
OPERATION = "native_h1_header_limits"
MODE = "native-nginx-http-module"


def headers_for_case(case_id):
    if case_id not in CASES:
        raise ValueError("unrecognized closed H1 header-limit case")
    if case_id.startswith("header_count_"):
        count = 254 if case_id.endswith("at_limit") else 255
        return [(f"X-{index:03}", "a") for index in range(count)]
    last_size = 8124 if case_id.endswith("at_limit") else 8125
    return [(f"X-P{index:02}", "x" * 8192) for index in range(7)] + [
        ("X-P07", "x" * last_size),
    ]


def request_bytes(path, extra):
    fields = [("Host", "127.0.0.1"), ("Connection", "close"), *extra]
    wire = (f"GET {path} HTTP/1.1\r\n" + "".join(
        f"{name}: {value}\r\n" for name, value in fields) + "\r\n").encode("ascii")
    if len(wire) > WIRE_LIMIT:
        raise ValueError("closed header request exceeds its wire bound")
    return wire, len(fields), sum(len(name) + len(value) for name, value in fields)


def retained_capture(path, *, wire=False):
    if not wire:
        return HOST.bounded_capture(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > WIRE_LIMIT:
            raise ValueError("request capture must be a bounded regular file")
        raw = stream.read(WIRE_LIMIT + 1)
    if len(raw) > WIRE_LIMIT:
        raise ValueError("request capture grew beyond its bound")
    return raw


def exchange(port, request):
    deadline = time.monotonic() + 5
    response = bytearray()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
        client_port = client.getsockname()[1]
        client.sendall(request)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("header response deadline exceeded")
            client.settimeout(remaining)
            chunk = client.recv(8192)
            if not chunk:
                return bytes(response), client_port
            response.extend(chunk)
            if len(response) > BASE.CAPTURE_LIMIT:
                raise ValueError("header response capture bound exceeded")


def configuration(output, port, projection):
    text = HOST.config_template(output, port, str(projection)).replace(
        "location / { try_files $uri /index.html; }",
        "location / { try_files /index.html =404; }",
    )
    log = ('  log_format header_case escape=json \'{"uri":"$request_uri","status":$status,'
           '"transaction_id":"$request_id","connection":"$connection",'
           '"remote_port":$remote_port}\';\n'
           f'  access_log "{output}/access.jsonl" header_case;\n'
           '  large_client_header_buffers 16 16k;\n'
           '  modsecurity_transaction_id "$request_id";')
    return text.replace("  access_log off;", log).encode()


def prepare_assets(args, binary, module, output):
    framework = BASE.absolute_path(args.framework_root)
    parent = BASE.absolute_path(args.projection_parent)
    output.mkdir(mode=0o700)
    (output / "logs").mkdir(mode=0o700)
    artifacts = {
        "nginx-binary": BASE.snapshot_artifact(binary, output / "nginx-binary", executable=True),
        "nginx-module.so": BASE.snapshot_artifact(module, output / "nginx-module.so", executable=False),
    }
    (output / HOST.BASELINE_RULES_NAME).write_bytes(RULES)
    source = output / "docroot"
    source.mkdir(mode=0o700)
    for name in HOST.PROJECTION.PROJECTED_FILENAMES:
        (source / name).write_bytes(BODY)
    token = BASE.digest((args.run_id + ":" + args.case_id).encode())[:24]
    projection = HOST.PROJECTION.prepare_projection(
        source_docroot=source, private_root=output, projection_parent=parent,
        projection_root=parent / ("headers-" + token), worker_gid=65534,
        avoid_roots=[output, BASE.PARENT_ROOT, framework],
    )
    return artifacts, projection, token


def request_observation(output, label, port, path, headers):
    wire, count, size = request_bytes(path, headers)
    (output / (label + "-request.bin")).write_bytes(wire)
    response, client_port = exchange(port, wire)
    (output / (label + "-response.bin")).write_bytes(response)
    parsed_status = RESPONSE.response_status(response)
    body = response.partition(b"\r\n\r\n")[2]
    return {"path": path, "client_port": client_port, "client_exit_code": 0,
            "observed_http_status": parsed_status, "field_count": count, "field_bytes": size,
            "response_bytes": len(body), "response_sha256": BASE.digest(body),
            "static_control_received": body == BODY}


def bind_native_request(request, accesses, events, expected_status):
    rows = [row for row in accesses if row.get("uri") == request["path"]]
    if len(rows) != 1:
        raise ValueError("one native access row must bind each header request")
    access = rows[0]
    transaction = access.get("transaction_id")
    if (access.get("status") != expected_status or access.get("remote_port") != request["client_port"]
            or not isinstance(transaction, str) or not transaction or not access.get("connection")):
        raise ValueError("native header access/status/connection identity mismatch")
    native = [event for event in events if event.get("transaction_id") == transaction]
    if not native or any(event.get("connector") != "nginx" or event.get("integration_mode") != MODE
                         for event in native):
        raise ValueError("native header transaction events are absent or foreign")
    cleanup = [event for event in native if event.get("event") == "transaction_cleanup"]
    if (len(cleanup) != 1 or cleanup[0].get("phase") != "logging"
            or cleanup[0].get("message_id") != "MSCONN_TRANSACTION_CLEANUP"
            or cleanup[0].get("status") != "ok" or native[-1] != cleanup[0]
            or cleanup[0].get("uri") != request["path"]
            or "native_cleanup_completed=1" not in str(cleanup[0].get("reason", ""))):
        raise ValueError("one completed native cleanup must end each header transaction")
    completions = [event for event in native if event.get("event") == "request_headers_complete"]
    if expected_status == 200:
        if (len(completions) != 1 or completions[0].get("phase") != "request_headers"
                or completions[0].get("message_id") != "MSCONN_PHASE1_COMPLETE"
                or completions[0].get("status") != "ok"):
            raise ValueError("accepted header request lacks its native P1 completion")
    else:
        rejected = [event for event in native if event.get("event") == "protocol_error"
                    and event.get("phase") == "request_headers" and event.get("http_status") == 431]
        if (completions or len(rejected) != 1 or rejected[0].get("status") != "error"
                or rejected[0].get("uri") != ""):
            raise ValueError("aggregate header rejection lacks its native HTTP431 cause")
    request.update(transaction_id=transaction, connection_id=access["connection"])


def validate_observations(args, requests, output, cleanup):
    if set(requests) != {"probe", "control"} or not cleanup["verified"]:
        raise ValueError("header request/control pair and verified host cleanup are required")
    accesses = [json.loads(line) for line in HOST.bounded_capture(output / "access.jsonl").splitlines() if line.strip()]
    events = [json.loads(line) for line in HOST.bounded_capture(output / HOST.NATIVE_EVENTS_NAME).splitlines() if line.strip()]
    if len(accesses) != 2 or any(not isinstance(row, dict) for row in accesses + events):
        raise ValueError("two native header access rows and object events are required")
    for label, expected in (("probe", CASES[args.case_id]), ("control", (200, 2, 28))):
        request = requests[label]
        observed = (request["observed_http_status"], request["field_count"], request["field_bytes"])
        if observed != expected or request["static_control_received"] != (expected[0] == 200):
            raise ValueError("actual header boundary or legitimate control differs from its closed input")
        bind_native_request(request, accesses, events, expected[0])
    if requests["probe"]["transaction_id"] == requests["control"]["transaction_id"]:
        raise ValueError("header probe and control must have independent transactions")


def run(args):
    binary, module, output = BASE.validate_inputs(args)
    if os.geteuid() != 0:
        raise ValueError("native header probe requires a root master and nobody worker")
    artifacts, projection, token = prepare_assets(args, binary, module, output)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = configuration(output, port, projection)
    (output / "nginx.conf").write_bytes(config)
    argv = [str(output / "nginx-binary"), "-e", "stderr", "-c", str(output / "nginx.conf"), "-p", str(output) + "/"]
    environment = BASE.configtest_environment(args.library_dir)
    code, stdout, stderr, failure = BASE.invoke(argv + ["-t"], environment)
    (output / "stdout.log").write_bytes(stdout)
    (output / "stderr.log").write_bytes(stderr)
    process, handles, requests = None, {}, {}
    roles = {"master_pid": 0, "worker_pid": 0, "master_uid": -1, "worker_uid": -1}
    try:
        if code != 0 or failure:
            raise ValueError("native header configuration acceptance is required")
        with (output / "startup.stdout").open("xb") as out, (output / "startup.stderr").open("xb") as err:
            process = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            roles = HOST.observe_roles(process, args.run_id, port, output, handles)
            for label, headers in (("probe", headers_for_case(args.case_id)), ("control", [])):
                path = f"/no-crs/headers/{token}/{label}"
                requests[label] = request_observation(output, label, port, path, headers)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        failure = str(exc)
    finally:
        cleanup = HOST.stop_owned_master(process, roles, port, args.run_id, handles)
    try:
        if failure is None:
            validate_observations(args, requests, output, cleanup)
    except (OSError, ValueError) as exc:
        failure = str(exc)
    for leaf, value in (("roles.json", roles), ("cleanup.json", cleanup)):
        HOST.write_json(output / leaf, value)
    for leaf in (HOST.BASELINE_RULES_NAME, "nginx.conf", "stdout.log", "stderr.log", "startup.stdout",
                 "startup.stderr", "access.jsonl", "nginx-error.log", HOST.NATIVE_EVENTS_NAME,
                 "probe-request.bin", "probe-response.bin", "control-request.bin", "control-response.bin",
                 "roles.json", "cleanup.json"):
        if (output / leaf).exists():
            artifacts[leaf] = BASE.digest(retained_capture(output / leaf, wire=leaf.endswith("-request.bin")))
    valid = failure is None and cleanup["verified"] and HOST.valid_roles(roles)
    receipt = {"schema_version": 1, "case_id": args.case_id, "run_id": args.run_id,
               "connector": "nginx", "integration_mode": MODE, "operation": OPERATION,
               "parent_sha": args.parent_sha, "framework_sha": args.framework_sha, "mrts_sha": args.mrts_sha,
               "driver_sha256": BASE.digest(Path(__file__).read_bytes()),
               "binary_sha256": artifacts["nginx-binary"],
               "module_sha256": artifacts["nginx-module.so"],
               "limits": {"header_count": 256, "total_header_bytes": 65536, "header_value_bytes": 8192},
               "raw_sha256": artifacts, "configtest_exit_code": code, "requests": requests,
               "process_started": process is not None, "docroot_projection_parent": args.projection_parent,
               "docroot_projection_root": str(projection), "host_observation_valid": valid, "failure": failure}
    HOST.write_json(output / "source-result.json", receipt)
    HOST.write_json(output / "source-result.jsonl", receipt)
    if failure:
        print("native H1 header observation failed: " + failure, file=sys.stderr)
    return valid


def main(argv=None):
    parser = BASE.argument_parser()
    parser.description = __doc__
    for action in parser._actions:
        if action.dest == "case_id":
            action.choices = tuple(CASES)
    parser.add_argument("--framework-root", required=True)
    parser.add_argument("--projection-parent", required=True)
    args = parser.parse_args(argv)
    try:
        return 0 if run(args) else 1
    except (OSError, ValueError) as exc:
        parser.exit(2, "native H1 header boundary rejected: " + str(exc) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
