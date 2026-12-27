#!/usr/bin/env python3
"""Measure one native NGINX H1 transport cause and a healthy control."""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
from threading import Event, Lock, Thread
import time

from modsecurity_test_framework.connector_context import load_source
from modsecurity_connector_ci.runtime.common.hostruntime_preflight import main as hostruntime_preflight

HERE = Path(__file__).resolve().parent
HOST = load_source(HERE / "run-nginx-valid-rules.py")
BASE = HOST.BASE
OPERATION = "native_h1_transport"
MODE = "native-nginx-http-module"
BODY = b"ordinary-transport-control\n"
PREFIX = b"ordinary-origin-first-chunk\n"
MAX_WIRE = 128 * 1024
CASES = {
    "transport_client_abort": ("client_chunk", 5),
    "transport_upstream_abort": ("header_eof", 5),
    "client_disconnect_before_request_body_eos": ("post_eof", 2),
    "client_disconnect_during_request_body": ("post_eof_after_admission", 2),
    "client_cancelled_during_request_body": ("post_cancel", 2),
    "client_disconnect_after_response_headers": ("client_headers", 4),
    "client_disconnect_after_first_response_chunk": ("client_chunk", 4),
    "client_disconnect_before_response_eos": ("client_before_eos", 4),
    "upstream_reset_before_headers": ("header_reset", 3),
    "upstream_reset_after_headers": ("headers_reset", 4),
    "upstream_reset_during_body": ("body_reset", 4),
    "upstream_close_without_eos": ("chunked_short", 4),
    "upstream_content_length_short": ("length_short", 4),
    "upstream_timeout": ("body_timeout", 4),
    "client_idle_timeout": ("post_timeout", 5),
}
RULES = (b"SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n"
         b"SecResponseBodyMimeType text/plain text/html\nSecAuditEngine Off\n")
CAPTURES = frozenset({
    "nginx.conf", "no-crs-baseline.conf", "configtest.stdout", "configtest.stderr",
    "startup.stdout", "startup.stderr", "nginx-error.log", "native-access.jsonl",
    "phase1-events.jsonl", "roles.json", "cleanup.json", "client-observations.json",
    "origin-observations.json", "target-response.bin", "control-response.bin",
    "target-request.bin", "control-request.bin", "barrier-events.jsonl", "preflight.log",
})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")


def capture(path, limit=MAX_WIRE):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                and metadata.st_size <= limit, "bounded regular capture required")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "capture exceeded its bound")
    return raw


def decode_wire(wire):
    head, separator, body = wire.partition(b"\r\n\r\n")
    fields = {"status": None, "headers_received": False, "body_bytes": 0,
              "content_length": None, "transfer_encoding": "", "framing_complete": False,
              "wire_bytes": len(wire), "wire_sha256": digest(wire), "body_sha256": digest(b"")}
    if not separator:
        return fields
    lines = head.split(b"\r\n")
    headers = dict(line.split(b":", 1) for line in lines[1:] if b":" in line)
    headers = {key.lower(): value.strip() for key, value in headers.items()}
    content_length = headers.get(b"content-length")
    transfer = headers.get(b"transfer-encoding", b"").decode("ascii")
    complete = int(content_length) == len(body) if content_length is not None else False
    body_wire_bytes = len(body)
    if transfer.lower() == "chunked":
        decoded, remaining, complete = bytearray(), body, False
        while remaining:
            size_line, separator, payload = remaining.partition(b"\r\n")
            require(separator and b";" not in size_line, "closed chunk size line required")
            size = int(size_line, 16)
            if size == 0:
                require(payload == b"\r\n", "closed chunk terminal required")
                complete = True
                break
            if len(payload) < size + 2:
                decoded.extend(payload[:size])
                break
            require(payload[size:size + 2] == b"\r\n", "closed chunk separator required")
            decoded.extend(payload[:size])
            remaining = payload[size + 2:]
        body = bytes(decoded)
    fields["body_wire_bytes"] = body_wire_bytes
    fields.update(status=int(lines[0].split()[1]), headers_received=True, body_bytes=len(body),
                  content_length=int(content_length) if content_length is not None else None,
                  transfer_encoding=transfer, framing_complete=complete, body_sha256=digest(body))
    return fields


def preflight(output, projection=None):
    arguments = ["--connector", "nginx", "--profile", "nginx-native-transport-h1",
                 "--execution-context-only", "--runtime-root", str(output),
                 "--output-dir", str(output / ("preflight-access" if projection else "preflight-identity")),
                 "--worker-user", "nobody", "--worker-group", "nogroup",
                 "--require-root-master", "--require-chown"]
    if projection is not None:
        arguments += ["--worker-read", str(projection / "index.html"), "--worker-deny", str(output)]
    with (output / "preflight.log").open("a", encoding="utf-8") as stream, redirect_stdout(stream):
        return hostruntime_preflight(arguments)


class Origin(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, path, variant):
        super().__init__(("127.0.0.1", 0), Handler)
        self.path, self.variant = path, variant
        self.records, self.barriers = [], []
        self.lock, self.stop, self.client_boundary = Lock(), Event(), Event()

    def note(self, path, action, **fields):
        with self.lock:
            self.records.append({"uri": path, "action": action,
                                 "monotonic_ns": time.monotonic_ns(), **fields})

    def barrier(self, path, boundary):
        reached = self.client_boundary.wait(1)
        item = {"uri": path, "boundary": boundary, "observed": reached,
                "monotonic_ns": time.monotonic_ns()}
        with self.lock:
            self.barriers.append(item)
        self.note(path, "client_boundary_acknowledged", observed=reached, boundary=boundary)
        return reached


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def abort_socket(self):
        self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.server.note(self.path, "abortive_socket_closed")
        self.close_connection = True
        self.connection.close()

    def do_GET(self):
        origin = self.server
        variant = origin.variant if self.path == origin.path else "control"
        origin.note(self.path, "request_received")
        if variant == "header_eof":
            origin.note(self.path, "close_before_headers")
            self.close_connection = True
            return
        if variant == "header_reset":
            self.abort_socket()
            return
        streaming = variant != "control"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        if variant == "chunked_short":
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(4096 if streaming else len(BODY)))
        self.end_headers()
        self.wfile.flush()
        origin.note(self.path, "headers_flushed", content_length=None if variant == "chunked_short"
                    else 4096 if streaming else len(BODY))
        try:
            if variant == "headers_reset":
                if origin.barrier(self.path, "headers"):
                    self.abort_socket()
                return
            if variant == "client_headers":
                origin.stop.wait(0.35)
            if variant == "control":
                self.wfile.write(BODY)
                self.wfile.flush()
                return
            chunk = f"{len(PREFIX):x}\r\n".encode() + PREFIX + b"\r\n" if variant == "chunked_short" else PREFIX
            self.wfile.write(chunk)
            self.wfile.flush()
            origin.note(self.path, "first_chunk_flushed", bytes=len(PREFIX))
            if variant == "body_reset":
                if origin.barrier(self.path, "first_chunk"):
                    self.abort_socket()
            elif variant in {"length_short", "chunked_short"}:
                origin.note(self.path, "close_incomplete_body", framing="chunked" if variant == "chunked_short" else "content_length")
            else:
                origin.stop.wait(0.65)
                origin.note(self.path, "end_wait")
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            origin.note(self.path, "downstream_closed")
            self.close_connection = True

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        body = self.rfile.read(size)
        self.server.note(self.path, "post_received", declared_bytes=size, body_bytes=len(body))
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, _format, *args):
        return


def wait_native_event(output, path, event, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        source = output / HOST.NATIVE_EVENTS_NAME
        if source.exists():
            for line in capture(source).splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    continue
                row = json.loads(line)
                if row.get("uri") == path and row.get("event") == event:
                    return time.monotonic_ns()
        time.sleep(0.005)
    return None


def exchange(output, label, port, path, variant, origin):
    partial = variant in {"post_eof", "post_eof_after_admission", "post_cancel", "post_timeout"}
    request = (f"{'POST' if partial else 'GET'} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               "Connection: close\r\n").encode()
    if partial:
        request += b"Content-Type: text/plain\r\nContent-Length: 16\r\n\r\n" + b"a" * 8
    else:
        request += b"\r\n"
    began = time.monotonic_ns()
    wire = bytearray()
    result = {"uri": path, "method": "POST" if partial else "GET", "began_ns": began,
              "declared_request_body_bytes": 16 if partial else 0,
              "sent_request_body_bytes": 8 if partial else 0,
              "client_action": None, "boundary_ns": None,
              "peer_eof": False, "peer_reset": False, "read_timeout": False}
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.settimeout(3)
        result["client_port"] = client.getsockname()[1]
        delayed_body = variant == "post_eof_after_admission"
        client.sendall(request[:-8] if delayed_body else request)
        if partial:
            admitted = wait_native_event(output, path, "request_headers_complete", 1)
            require(admitted is not None, "partial request lacks native phase-1 admission")
            result["phase1_admitted_ns"] = admitted
            if delayed_body:
                client.sendall(request[-8:])
            if variant != "post_timeout":
                result["native_append_observed_ns"] = wait_native_event(output, path, "request_body_append", 0.1)
            if variant == "post_timeout":
                result["client_action"] = "hold_open_after_eight_of_sixteen_body_bytes"
            elif variant == "post_cancel":
                result["client_action"] = "close_after_eight_of_sixteen_body_bytes"
                result["boundary_ns"] = time.monotonic_ns()
                client.close()
            else:
                result["client_action"] = "half_close_after_eight_of_sixteen_body_bytes"
                result["boundary_ns"] = time.monotonic_ns()
                client.shutdown(socket.SHUT_WR)
        while variant != "post_cancel" and len(wire) <= MAX_WIRE:
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                result["read_timeout"] = True
                break
            except ConnectionResetError:
                result["peer_reset"] = True
                break
            if not chunk:
                result["peer_eof"] = True
                break
            wire.extend(chunk)
            _, separator, body = bytes(wire).partition(b"\r\n\r\n")
            reset_boundary = separator and (variant == "headers_reset"
                              or variant == "body_reset" and len(body) >= len(PREFIX))
            if reset_boundary and not origin.client_boundary.is_set():
                result["boundary_ns"] = time.monotonic_ns()
                result["body_bytes_at_boundary"] = len(body)
                origin.client_boundary.set()
            close_boundary = separator and (variant == "client_headers"
                             or variant in {"client_chunk", "client_before_eos"} and len(body) >= len(PREFIX))
            if close_boundary:
                result["client_action"] = "close_after_headers" if variant == "client_headers" else "close_after_first_chunk"
                result["boundary_ns"] = time.monotonic_ns()
                break
        else:
            require(len(wire) <= MAX_WIRE, "wire capture exceeded bound")
    raw = bytes(wire)
    (output / (label + "-request.bin")).write_bytes(request)
    (output / (label + "-response.bin")).write_bytes(raw)
    ended = time.monotonic_ns()
    return {**result, **decode_wire(raw), "ended_ns": ended,
            "elapsed_ms": round((ended - began) / 1000000)}


def configuration(output, port, projection, upstream_port):
    return f"""load_module "{output}/nginx-module.so";
user nobody nogroup;
worker_processes 1;
daemon off;
pid "{output}/nginx.pid";
error_log "{output}/nginx-error.log" info;
events {{}}
http {{
  log_format transport escape=json '{{"uri":"$request_uri","status":$status,"transaction_id":"$request_id","connection":"$connection","remote_port":$remote_port,"upstream_status":"$upstream_status","bytes_sent":$bytes_sent}}';
  access_log "{output}/native-access.jsonl" transport;
  server {{
    listen 127.0.0.1:{port};
    root "{projection}";
    modsecurity on;
    modsecurity_rules_file "{output}/no-crs-baseline.conf";
    modsecurity_transaction_id "$request_id";
    modsecurity_phase4_log "{output}/phase1-events.jsonl";
    client_body_timeout 200ms;
    proxy_read_timeout 200ms;
    proxy_next_upstream off;
    proxy_buffering off;
    proxy_http_version 1.1;
    location / {{ proxy_pass http://127.0.0.1:{upstream_port}; }}
  }}
}}
"""


def run(args):
    binary, module, output = BASE.validate_inputs(args)
    require(os.geteuid() == 0, "native transport requires root master and nobody worker")
    framework = BASE.absolute_path(args.framework_root)
    projection_parent = BASE.absolute_path(args.projection_parent)
    output.mkdir(mode=0o700)
    (output / "logs").mkdir(mode=0o700)
    if preflight(output):
        return 77
    hashes = {
        "binary_sha256": BASE.snapshot_artifact(binary, output / "nginx-binary", executable=True),
        "module_sha256": BASE.snapshot_artifact(module, output / "nginx-module.so", executable=False),
    }
    (output / "no-crs-baseline.conf").write_bytes(RULES)
    docroot = output / "docroot"
    docroot.mkdir(mode=0o700)
    for name in HOST.PROJECTION.PROJECTED_FILENAMES:
        (docroot / name).write_bytes(BODY)
    token = digest((args.run_id + ":" + args.case_id).encode())[:32]
    projection = HOST.PROJECTION.prepare_projection(
        source_docroot=docroot, private_root=output, projection_parent=projection_parent,
        projection_root=projection_parent / ("transport-" + token), worker_gid=65534,
        avoid_roots=[output, BASE.PARENT_ROOT, framework])
    if preflight(output, projection):
        return 77
    target = "/no-crs/transport/" + token + "/target"
    control = "/no-crs/transport/" + token + "/control"
    variant, phase = CASES[args.case_id]
    origin = Origin(target, variant)
    origin_thread = Thread(target=origin.serve_forever)
    origin_thread.start()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = configuration(output, port, projection, origin.server_port).encode()
    (output / "nginx.conf").write_bytes(config)
    environment = BASE.configtest_environment(args.library_dir)
    argv = [str(output / "nginx-binary"), "-e", "stderr", "-c", str(output / "nginx.conf"), "-p", str(output) + "/"]
    parser_receipt, startup_receipt = BASE.empty_invocation_receipt(), BASE.empty_invocation_receipt()
    process, roles, handles, observations, failure = None, {}, {}, {}, None
    code = None
    try:
        code, stdout, stderr, failure = BASE.invoke(argv + ["-t"], environment, invocation_receipt=parser_receipt)
        (output / "configtest.stdout").write_bytes(stdout)
        (output / "configtest.stderr").write_bytes(stderr)
        require(code == 0 and failure is None, "native transport configuration failed")
        with (output / "startup.stdout").open("xb") as stdout, (output / "startup.stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            startup_receipt.update(BASE.started_invocation_receipt(process, os.getcwd()))
            roles = HOST.observe_roles(process, args.run_id, port, output, handles)
            startup_receipt["readiness_observed"] = True
            observations["target"] = exchange(output, "target", port, target, variant, origin)
            observations["control"] = exchange(output, "control", port, control, "control", origin)
            time.sleep(0.25)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        failure = str(error)
    finally:
        origin.stop.set()
        origin.shutdown()
        origin_thread.join(timeout=3)
        origin.server_close()
        cleanup = HOST.stop_owned_master(process, roles, port, args.run_id, handles)
    HOST.retain_startup_completion(process, output, startup_receipt)
    write_json(output / "roles.json", roles)
    write_json(output / "cleanup.json", cleanup)
    write_json(output / "client-observations.json", observations)
    write_json(output / "origin-observations.json", origin.records)
    (output / "barrier-events.jsonl").write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in origin.barriers))
    require(not origin_thread.is_alive(), "origin thread survived shutdown")
    raw_hashes = {leaf: digest(capture(output / leaf)) for leaf in sorted(CAPTURES) if (output / leaf).exists()}
    receipt = {
        "schema_version": 1, "case_id": args.case_id, "run_id": args.run_id,
        "operation": OPERATION, "connector": "nginx", "integration_mode": MODE,
        "parent_sha": args.parent_sha, "framework_sha": args.framework_sha, "mrts_sha": args.mrts_sha,
        **hashes, "driver_sha256": digest(Path(__file__).read_bytes()),
        "native_parser_invocation": parser_receipt, "native_startup_invocation": startup_receipt,
        "configtest_exit_code": code, "roles": roles, "cleanup": cleanup,
        "projection_parent": str(projection_parent), "projection_root": str(projection),
        "transport_variant": variant, "affected_phase": phase,
        "target_uri": target, "control_uri": control, "listen_port": port,
        "native_observation_valid": failure is None and cleanup.get("verified") is True
                                    and len(observations) == 2,
        "driver_error": failure, "contract_validation_pending": True, "raw_sha256": raw_hashes,
    }
    write_json(output / "source-result.json", receipt)
    if failure:
        print("native transport failed: " + failure, file=sys.stderr)
    return 0 if receipt["native_observation_valid"] else 1


def main():
    parser = BASE.argument_parser()
    parser.description = __doc__
    for action in parser._actions:
        if action.dest == "case_id":
            action.choices = tuple(CASES)
    parser.add_argument("--framework-root", required=True)
    parser.add_argument("--projection-parent", required=True)
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError) as error:
        parser.exit(2, "native H1 transport input failure: " + str(error) + "\n")


if __name__ == "__main__":
    sys.exit(main())
