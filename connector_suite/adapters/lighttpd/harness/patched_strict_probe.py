#!/usr/bin/env python3
"""Bounded H1 Strict fixture and payload-free client observations.

Runs only when invoked by the admitted patched lifecycle runner. Socket tests
of this helper are fixture checks; they do not qualify a Lighttpd host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import time
from pathlib import Path

from adapters.lighttpd.harness.safe_runtime_output import (
    read_runtime_input_text, safe_input_path, verified_runtime_output_root,
    write_text_atomic,
)

# The postcommit witness must exceed the native 64 KiB hold.
PREFIX = b"bounded-first-segment-" + b"x" * (80 * 1024)
TAIL = b"no-crs-response-body-marker\n"
ENTITY_SIZE = len(PREFIX) + len(TAIL)
FOLLOWUP = b"bounded-followup-ok\n"
HEADER_LIMIT = 65536
TRANSACTION_HEADER = "x-msconnector-host-transaction-id"
TRANSACTION_ID_PATTERN = re.compile(r"lighttpd-[1-9]\d*-[1-9]\d*", re.ASCII)
PAUSED_FILE = "paused.json"


def publish(root: Path, name: str, value: dict) -> None:
    write_text_atomic(root, root / name, json.dumps(value, sort_keys=True) + "\n", name)


def remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("Strict fixture deadline expired")
    return value


def read_headers(connection: socket.socket, deadline: float) -> tuple[int, dict[str, str], bytes]:
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(1)
        if not chunk or len(raw) >= HEADER_LIMIT:
            raise ValueError("Strict client did not receive bounded response headers")
        raw.extend(chunk)
    lines = bytes(raw[:-4]).decode("ascii").split("\r\n")
    status = lines.pop(0).split(" ")
    if len(status) < 2 or status[0] != "HTTP/1.1" or not status[1].isdigit():
        raise ValueError("Strict client requires an HTTP/1.1 status line")
    headers = {}
    for line in lines:
        name, separator, value = line.partition(":")
        name = name.lower()
        if not separator or name in headers:
            raise ValueError("Strict client received invalid or duplicate headers")
        headers[name] = value.strip()
    return int(status[1]), headers, bytes(raw)


def transaction_id(headers: dict[str, str]) -> str:
    value = headers.get(TRANSACTION_HEADER, "")
    if not TRANSACTION_ID_PATTERN.fullmatch(value):
        raise ValueError("Strict response lacks a host-generated transaction ID")
    return value


def read_request(connection: socket.socket, deadline: float, expected: bytes) -> None:
    request = bytearray()
    while b"\r\n\r\n" not in request:
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(1)
        if not chunk or len(request) >= HEADER_LIMIT:
            raise ValueError("Strict fixture received an incomplete request")
        request.extend(chunk)
    if not bytes(request).startswith(expected):
        raise ValueError("Strict fixture received an unexpected request")


def serve(root: Path, timeout: float) -> None:
    if (root / "release").exists():
        raise ValueError("Strict fixture release already exists")
    deadline = time.monotonic() + timeout
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        publish(root, "ready.json", {"upstream_port": server.getsockname()[1]})
        server.settimeout(remaining(deadline))
        connection, _ = server.accept()
        with connection:
            read_request(connection, deadline, b"GET /p4/barrier/strict HTTP/1.")
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(ENTITY_SIZE).encode("ascii") + b"\r\nConnection: close\r\n\r\n" + PREFIX
            )
            publish(root, PAUSED_FILE, {"prefix_sent": True, "prefix_bytes": len(PREFIX)})
            while not (root / "release").exists():
                time.sleep(min(0.01, remaining(deadline)))
            if read_runtime_input_text(root, safe_input_path(root, root / "release", "release"), "release") != "prefix-observed\n":
                raise ValueError("Strict fixture release is not the client acknowledgement")
            connection.settimeout(remaining(deadline))
            connection.sendall(TAIL)
        server.settimeout(remaining(deadline))
        followup, _ = server.accept()
        with followup:
            read_request(followup, deadline, b"GET /p4/barrier/followup HTTP/1.")
            followup.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + str(len(FOLLOWUP)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n" + FOLLOWUP
            )
        publish(root, "backend.json", {
            "prefix_bytes": len(PREFIX), "entity_bytes": ENTITY_SIZE,
            "prefix_sent": True, "release_observed": True, "tail_sent": True,
            "followup_served": True, "followup_requests": 1,
            "followup_entity_bytes": len(FOLLOWUP),
            "followup_body_sha256": hashlib.sha256(FOLLOWUP).hexdigest(),
            "body_payload_persisted": False,
        })


def read_prefix(connection: socket.socket, deadline: float) -> bytearray:
    body = bytearray()
    while len(body) < len(PREFIX):
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(len(PREFIX) - len(body))
        if not chunk:
            raise ValueError("Strict client ended before the synchronized prefix")
        body.extend(chunk)
    if bytes(body) != PREFIX:
        raise ValueError("Strict client received an unexpected prefix")
    return body


def acknowledge_prefix(root: Path, deadline: float) -> None:
    while not (root / PAUSED_FILE).exists():
        time.sleep(min(0.01, remaining(deadline)))
    paused = json.loads(read_runtime_input_text(root, root / PAUSED_FILE, "paused"))
    if paused != {"prefix_sent": True, "prefix_bytes": len(PREFIX)}:
        raise ValueError("Strict upstream pause does not match the client prefix")
    write_text_atomic(root, root / "release", "prefix-observed\n", "Strict prefix acknowledgement")


def read_body_to_eof(connection: socket.socket, deadline: float,
                     body: bytearray, limit: int, error: str) -> None:
    while True:
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(2048)
        if not chunk:
            return
        body.extend(chunk)
        if len(body) > limit:
            raise ValueError(error)


def probe(root: Path, port: int, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    with socket.create_connection(("127.0.0.1", port), timeout=remaining(deadline)) as connection:
        connection.sendall(b"GET /p4/barrier/strict HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n")
        status, headers, _ = read_headers(connection, deadline)
        if status != 200 or headers.get("content-length") != str(ENTITY_SIZE) or "transfer-encoding" in headers:
            raise ValueError("Strict client requires the fixture's declared identity entity")
        identity = transaction_id(headers)
        body = read_prefix(connection, deadline)
        acknowledge_prefix(root, deadline)
        read_body_to_eof(connection, deadline, body, ENTITY_SIZE,
                         "Strict client received more than the declared entity")
    # EOF and byte counts are observations, including a full entity on failure.
    # The result writer decides whether they satisfy the Strict contract.
    with socket.create_connection(("127.0.0.1", port), timeout=remaining(deadline)) as followup:
        followup.sendall(b"GET /p4/barrier/followup HTTP/1.1\r\nHost: strict.test\r\nConnection: close\r\n\r\n")
        follow_status, follow_headers, _ = read_headers(followup, deadline)
        follow_identity = transaction_id(follow_headers)
        follow_body = bytearray()
        read_body_to_eof(followup, deadline, follow_body, 1024,
                         "Strict followup exceeded its bounded fixture")
        if (
            follow_status != 200 or bytes(follow_body) != FOLLOWUP
            or follow_identity == identity
            or "transfer-encoding" in follow_headers
            or follow_headers.get("content-length") != str(len(FOLLOWUP))
        ):
            raise ValueError("Strict host did not serve the independent followup")
    observation = {
        "schema_version": 1, "evidence_type": "lighttpd_patched_strict_client",
        "transaction_id": identity, "visible_http_status": status,
        "declared_body_bytes": ENTITY_SIZE, "observed_body_bytes": len(body),
        "prefix_observed_before_release": True, "eof_observed": True,
        "followup_status": follow_status, "followup_transaction_id": follow_identity,
        "followup_eof_observed": True, "followup_body_bytes": len(follow_body),
        "followup_declared_body_bytes": int(follow_headers["content-length"]),
        "followup_body_sha256": hashlib.sha256(follow_body).hexdigest(),
        "body_payload_persisted": False,
    }
    publish(root, "client.json", observation)
    return observation


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "probe"))
    parser.add_argument("--runtime-output-root", required=True, type=Path)
    parser.add_argument("--port", type=int)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    if not 0 < args.timeout <= 60:
        parser.error("timeout must be in (0, 60]")
    root = verified_runtime_output_root(args.runtime_output_root)
    if args.mode == "serve":
        serve(root, args.timeout)
    else:
        if args.port is None or not 1 <= args.port <= 65535:
            parser.error("probe requires a valid port")
        probe(root, args.port, args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
