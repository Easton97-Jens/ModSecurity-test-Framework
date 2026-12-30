"""Bounded persistent HTTP/3 client; requires the explicit optional client venv.

Receipts contain synthetic paths, byte counts/hashes and original event metadata.
No payload, TLS secrets, packet trace or QUIC connection identifier is retained.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import time

PACKAGES = (
    "aioquic",
    "attrs",
    "certifi",
    "cffi",
    "cryptography",
    "pycparser",
    "pylsqpack",
    "pyopenssl",
    "service-identity",
)
TLS13_CIPHERS = frozenset((0x1301, 0x1302, 0x1303))
MAX_BODY = 256 * 1024
MAX_EVENTS = 4096


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def client_identity():
    from aioquic.asyncio import client, protocol
    from aioquic.h3 import connection as h3
    from aioquic.quic import connection as quic
    from aioquic import tls

    files = [
        Path(module.__file__).resolve(strict=True)
        for module in (client, protocol, h3, quic, tls)
    ]
    return {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "packages": {name: importlib.metadata.version(name) for name in PACKAGES},
        "source_sha256": {
            str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files
        },
    }


def protocol_type():
    """Import the optional dependency only for the explicit client execution."""
    from aioquic.asyncio import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection, MessageError
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.events import (
        ConnectionTerminated,
        HandshakeCompleted,
        StreamReset,
    )

    class MethodAwareH3Connection(H3Connection):
        def __init__(self, quic, request_methods):
            super().__init__(quic)
            self.request_methods = request_methods

        def _check_content_length(self, stream):
            # HEAD's Content-Length describes the GET representation. Header
            # syntax still uses the original parser; the response body is empty.
            if self.request_methods.get(stream.stream_id) == "HEAD":
                if stream.content_length != 0:
                    raise MessageError("HEAD response contains DATA")
                return
            super()._check_content_length(stream)

    class Protocol(QuicConnectionProtocol):
        def __init__(self, *args, alias, **kwargs):
            super().__init__(*args, **kwargs)
            self.request_methods = {}
            self.http = MethodAwareH3Connection(self._quic, self.request_methods)
            self.changed = asyncio.Event()
            self.hashes = {}
            self.pending = set()
            self.receipt = {
                "schema_version": 1,
                "transport": "quic_udp",
                "connection_alias": alias,
                "handshakes": 0,
                "events": [],
                "requests": [],
                "response_status": {},
                "response_location": {},
                "terminal": {},
                "body_bytes": {},
                "body_sha256": {},
                "cleanup": {},
            }
            self.datagrams_received = 0
            self.failure = None

        def datagram_received(self, data, addr):
            self.datagrams_received += 1
            super().datagram_received(data, addr)

        def record(self, kind, stream_id, **values):
            require(
                len(self.receipt["events"]) < MAX_EVENTS, "client event bound exceeded"
            )
            event = dict(
                kind=kind,
                stream_id=stream_id,
                monotonic_ns=time.monotonic_ns(),
                **values,
            )
            self.receipt["events"].append(event)
            return event

        def terminal(self, stream_id, event):
            key = str(stream_id)
            require(
                stream_id in self.pending and key not in self.receipt["terminal"],
                "unsolicited or duplicate response terminal",
            )
            self.receipt["terminal"][key] = event
            self.receipt["body_sha256"][key] = self.hashes[key].hexdigest()
            self.pending.remove(stream_id)

        def quic_event_received(self, event):
            try:
                if isinstance(event, HandshakeCompleted):
                    require(event.alpn_protocol == "h3", "actual ALPN is not h3")
                    require(
                        int(event.cipher_suite) in TLS13_CIPHERS,
                        "actual negotiated cipher is not TLS1.3",
                    )
                    require(
                        not event.session_resumed
                        and not event.early_data_accepted
                        and bool(event.peer_certificates),
                        "fresh certificate handshake required",
                    )
                    self.receipt.update(
                        alpn=event.alpn_protocol,
                        tls_version="TLSv1.3",
                        tls_cipher_suite=int(event.cipher_suite),
                        tls_version_source="HandshakeCompleted TLS1.3 cipher suite",
                        tls_verified=self._quic.configuration.verify_mode
                        == ssl.CERT_REQUIRED,
                    )
                    self.receipt["handshakes"] += 1
                if isinstance(event, StreamReset):
                    observed = self.record(
                        "StreamReset", event.stream_id, error_code=event.error_code
                    )
                    self.terminal(event.stream_id, observed)
                if isinstance(event, ConnectionTerminated):
                    self.receipt["connection_terminal"] = {
                        "error_code": event.error_code,
                        "monotonic_ns": time.monotonic_ns(),
                    }
                    if self.pending:
                        self.failure = (
                            "QUIC connection ended before original stream terminals"
                        )
                for item in self.http.handle_event(event):
                    if isinstance(item, HeadersReceived):
                        location = None
                        status = [
                            value for name, value in item.headers if name == b":status"
                        ]
                        if status and int(status[0]) >= 200:
                            key = str(item.stream_id)
                            require(
                                key not in self.receipt["response_status"],
                                "duplicate final response headers",
                            )
                            self.receipt["response_status"][key] = int(status[0])
                            locations = [
                                value
                                for name, value in item.headers
                                if name == b"location"
                            ]
                            require(len(locations) <= 1, "duplicate response Location")
                            if locations:
                                require(
                                    len(locations[0]) <= 2048,
                                    "response Location capacity exceeded",
                                )
                                location = {
                                    "bytes": len(locations[0]),
                                    "sha256": hashlib.sha256(locations[0]).hexdigest(),
                                }
                                self.receipt["response_location"][key] = location
                        observed = self.record(
                            "HeadersReceived",
                            item.stream_id,
                            stream_ended=item.stream_ended,
                            **({"location": location} if location is not None else {}),
                        )
                        if item.stream_ended:
                            self.terminal(item.stream_id, observed)
                    elif isinstance(item, DataReceived):
                        key = str(item.stream_id)
                        require(
                            item.stream_id in self.pending,
                            "DATA outside original request",
                        )
                        total = self.receipt["body_bytes"][key] + len(item.data)
                        require(total <= MAX_BODY, "client response capacity exceeded")
                        self.receipt["body_bytes"][key] = total
                        self.hashes[key].update(item.data)
                        observed = self.record(
                            "DataReceived",
                            item.stream_id,
                            bytes=len(item.data),
                            stream_ended=item.stream_ended,
                        )
                        if item.stream_ended:
                            self.terminal(item.stream_id, observed)
            except (ValueError, KeyError) as error:
                self.failure = str(error)
            self.changed.set()

        async def request(self, case, port):
            require(len(self.receipt["requests"]) < 64, "client request count exceeded")
            method, path, name = case["method"], case["path"], case["name"]
            require(
                method in ("GET", "POST", "HEAD")
                and path.startswith("/")
                and path.isascii()
                and name.isascii()
                and not any(char in path + name for char in "\r\n\0"),
                "invalid synthetic request",
            )
            payload = base64.b64decode(case.get("body_base64", ""), validate=True)
            require(len(payload) <= 64 * 1024, "request fixture capacity exceeded")
            stream = self._quic.get_next_available_stream_id()
            require(
                stream % 4 == 0, "client request must use a bidirectional client stream"
            )
            key = str(stream)
            self.request_methods[stream] = method
            self.pending.add(stream)
            self.hashes[key] = hashlib.sha256()
            self.receipt["body_bytes"][key] = 0
            self.receipt["requests"].append(
                {
                    "stream_id": stream,
                    "path": path,
                    "method": method,
                    "transaction_id": name,
                    "monotonic_ns": time.monotonic_ns(),
                    "connection_alias": self.receipt["connection_alias"],
                }
            )
            headers = [
                (b":method", method.encode()),
                (b":scheme", b"https"),
                (b":authority", f"localhost:{port}".encode()),
                (b":path", path.encode()),
                (b"content-length", str(len(payload)).encode()),
                (b"content-type", b"application/x-www-form-urlencoded"),
            ]
            for name, value in case.get("headers", []):
                require(
                    name.isascii()
                    and value.isascii()
                    and not any(char in name + value for char in "\r\n\0"),
                    "invalid fixture header",
                )
                headers.append((name.lower().encode(), value.encode()))
            self.http.send_headers(stream, headers, end_stream=not payload)
            if payload:
                split = case.get("split_body", False)
                if split:
                    require(
                        len(payload) > 1024,
                        "split fixture must exercise the file body path",
                    )
                    self.http.send_data(stream, payload[:1024], end_stream=False)
                    self.transmit()
                    await asyncio.sleep(0.05)
                self.http.send_data(
                    stream, payload[1024:] if split else payload, end_stream=True
                )
            self.transmit()
            return stream

        async def wait_streams(self, streams):
            async with asyncio.timeout(5):
                while any(stream in self.pending for stream in streams):
                    if self.failure:
                        raise ValueError(self.failure)
                    self.changed.clear()
                    await self.changed.wait()
            require(self.failure is None, self.failure or "client event failure")

    return Protocol


async def probe(args, plan, identity):
    from aioquic.asyncio.client import connect
    from aioquic.quic.configuration import QuicConfiguration

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        verify_mode=ssl.CERT_REQUIRED,
        server_name="localhost",
    )
    configuration.load_verify_locations(cafile=str(args.certificate))
    protocol = None
    transport = None
    observed_socket = None
    created = []

    def create_protocol(*args_, **kwargs):
        value = protocol_type()(*args_, alias=args.alias, **kwargs)
        created.append(value)
        return value

    try:
        async with asyncio.timeout(60):
            async with connect(
                "127.0.0.1",
                args.port,
                configuration=configuration,
                create_protocol=create_protocol,
            ) as protocol:
                transport = protocol._transport
                observed_socket = transport.get_extra_info("socket")
                require(observed_socket is not None, "actual UDP socket is unavailable")
                protocol.receipt["udp_socket"] = {
                    "family": int(observed_socket.family),
                    "type": observed_socket.getsockopt(
                        socket.SOL_SOCKET, socket.SO_TYPE
                    ),
                    "protocol": observed_socket.getsockopt(
                        socket.SOL_SOCKET, socket.SO_PROTOCOL
                    ),
                    "local_port": observed_socket.getsockname()[1],
                    "peer_port": args.port,
                }
                protocol.receipt["client_identity"] = identity
                for group in plan:
                    streams = [
                        await protocol.request(case, args.port) for case in group
                    ]
                    await protocol.wait_streams(streams)
    finally:
        if protocol is None and created:
            protocol = created[0]
            transport = protocol._transport
            observed_socket = (
                transport.get_extra_info("socket") if transport is not None else None
            )
        if protocol is not None:
            for _ in range(10):
                if observed_socket is None or observed_socket.fileno() < 0:
                    break
                await asyncio.sleep(0)
            protocol.receipt.setdefault("udp_socket", {})["datagrams_received"] = (
                protocol.datagrams_received
            )
            protocol.receipt["cleanup"] = {
                "connection_closed": protocol._closed.is_set(),
                "udp_transport_closed": transport is not None
                and observed_socket is not None
                and transport.is_closing()
                and observed_socket.fileno() < 0,
                "pending_requests": len(protocol.pending),
            }
            args.receipt = protocol.receipt
    return protocol.receipt


def write_receipt(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2) + "\n"
    require(len(raw) <= 1024 * 1024, "wire receipt capacity exceeded")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", action="store_true")
    parser.add_argument("--port", type=int)
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--alias")
    args = parser.parse_args(argv)
    if args.identity:
        print(json.dumps(client_identity(), sort_keys=True))
        return 0
    require(
        args.port is not None
        and 1 <= args.port <= 65535
        and all(
            value is not None
            for value in (args.certificate, args.plan, args.output, args.alias)
        ),
        "explicit port/certificate/plan/output/alias required",
    )
    raw = args.plan.read_bytes()
    require(len(raw) <= 128 * 1024, "client plan capacity exceeded")
    plan = json.loads(raw)
    require(
        isinstance(plan, list)
        and 1 <= len(plan) <= 16
        and all(isinstance(group, list) and 1 <= len(group) <= 16 for group in plan),
        "bounded request groups required",
    )
    code = 0
    args.receipt = {"schema_version": 1, "status": "FAIL"}
    try:
        asyncio.run(probe(args, plan, client_identity()))
        args.receipt["status"] = "OBSERVATIONS_COMPLETE"
    except (ValueError, OSError, TimeoutError, ConnectionError) as error:
        code = 1
        args.receipt.update(status="FAIL", reason=type(error).__name__)
    finally:
        write_receipt(args.output, args.receipt)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
