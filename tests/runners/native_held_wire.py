"""Loopback HTTP/2 physical-connection witness for held response policy.

A stream reset, GOAWAY or timeout alone never satisfies Strict. The peer must
close the TCP connection while a second, known in-flight stream is held at
the backend. Safe must finish both streams and a follow-up on that connection.
"""
from __future__ import annotations

import socket
import time

MARKER = b"MSC_HELD_P4_RULE_MARKER"
ORDINARY = b"healthy original response"


def frame(kind, flags, stream, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def headers(stream, path):
    target, authority = path.encode("ascii"), b"127.0.0.1"
    if len(target) >= 127:
        raise ValueError("test path exceeds the literal HPACK length")
    block = b"\x82\x86\x04" + bytes((len(target),)) + target
    block += b"\x01" + bytes((len(authority),)) + authority
    return frame(1, 5, stream, block)


def read_exact(client, count, *, allow_boundary_close=False):
    data = b""
    while len(data) < count:
        try:
            part = client.recv(count - len(data))
        except ConnectionResetError as error:
            if data or not allow_boundary_close:
                raise ValueError("reset inside an HTTP/2 frame") from error
            raise
        if not part:
            if data or not allow_boundary_close:
                raise ValueError("EOF inside an HTTP/2 frame")
            raise EOFError("physical connection closed at a frame boundary")
        data += part
    return data


def read_frame(client):
    head = read_exact(client, 9, allow_boundary_close=True)
    size = int.from_bytes(head[:3], "big")
    if size > 65536:
        raise ValueError("oversized HTTP/2 test frame")
    kind, flags = head[3], head[4]
    stream = int.from_bytes(head[5:], "big") & 0x7fffffff
    payload = read_exact(client, size)
    if kind == 4 and not flags & 1:
        client.sendall(frame(4, 1, 0))
    if kind == 6 and not flags & 1:
        client.sendall(frame(6, 1, 0, payload))
    if kind == 0 and flags & 8:
        if not payload or payload[0] >= len(payload):
            raise ValueError("invalid padded DATA frame")
        padding = payload[0]
        payload = payload[1:len(payload) - padding] if padding else payload[1:]
    return kind, flags, stream, payload


def check(port, mode, hold_seen, release_hold):
    if mode not in ("safe", "strict"):
        raise ValueError("neighbour witness requires Safe or Strict")
    hold_seen.clear()
    release_hold.clear()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=4) as client:
            client.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
                           + headers(1, "/hold"))
            if not hold_seen.wait(4):
                raise AssertionError("H2 neighbour did not reach backend")
            client.sendall(headers(3, "/deny"))
            seen, data, ended = [], {1: b"", 3: b"", 5: b""}, set()
            closed, follow_sent = False, False
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    kind, flags, stream, payload = read_frame(client)
                except (EOFError, ConnectionResetError):
                    closed = True
                    break
                seen.append((kind, stream))
                if kind == 0:
                    data[stream] = data.get(stream, b"") + payload
                if kind in (0, 1) and flags & 1:
                    ended.add(stream)
                if mode == "safe" and 3 in ended and not follow_sent:
                    if data[3] != MARKER or 1 in ended:
                        raise AssertionError("Safe changed body or lost in-flight neighbour")
                    release_hold.set()
                    client.sendall(headers(5, "/allow"))
                    follow_sent = True
                if mode == "safe" and follow_sent and {1, 5} <= ended:
                    break
            if mode == "strict":
                if not closed:
                    raise AssertionError("RST_STREAM/GOAWAY alone is not physical closure")
                if any(stream == 3 and kind in (0, 1) for kind, stream in seen):
                    raise AssertionError("Strict leaked held response headers or bytes")
            elif (closed or not follow_sent or not {1, 3, 5} <= ended
                  or data[1] != ORDINARY or data[5] != ORDINARY):
                raise AssertionError("Safe did not preserve the physical connection")
            return {"case": "h2-neighbour-" + mode, "physical_closed": closed,
                    "deny_original_bytes": len(data[3]), "pass": True}
    finally:
        release_hold.set()
