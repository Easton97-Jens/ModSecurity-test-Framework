"""Apache response-abort evidence from received frames on one TLS connection."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tests.runners.native_h2_probe import WireClient, require, write_json


STREAMS = {"peer": 1, "target": 3, "followup": 5}
PREFIX = b"acceptance-prefix-"
COMPLETE = PREFIX + b"complete"
STRICT_BODY = PREFIX + b"no-crs-response-body-marker"
LIMIT_BODY = b"first-byte-prefixno-crs-response-body-marker"
LIMIT_SCENARIOS = {"limit_reject", "limit_partial", "limit_at", "limit_under"}
RESET_SCENARIOS = {"strict", "upstream_reset", "limit_reject"}
WIRE_SCENARIOS = {"off", "safe", "phase1_header"} | RESET_SCENARIOS | LIMIT_SCENARIOS


class ApacheWireClient(WireClient):
    def __init__(self, port, ca, output, backend, paths):
        super().__init__(port, ca, output)
        self.backend = backend
        self.paths = paths
        self.hashes = {}
        self.first_data = set()
        self.local_port = self.socket.getsockname()[1]

    def request(self, stream, path, transaction, **kwargs):
        super().request(stream, path, transaction, **kwargs)
        self.sent[-1]["headers"] = [list(pair) for pair in kwargs.get("headers", ())]
        name = next(name for name, value in STREAMS.items() if value == stream)
        self.backend.observe(dict(self.sent[-1], event="request_started", name=name))

    def _data(self, flags, stream, size, payload):
        super()._data(flags, stream, size, payload)
        end = len(payload) - payload[0] if flags & 8 else len(payload)
        entity = payload[1:end] if flags & 8 else payload
        self.hashes.setdefault(stream, hashlib.sha256()).update(entity)
        self.records[-1]["entity_bytes"] = len(entity)

    def _observe_frame(self, kind, flags, stream, payload):
        previous_status = self.status.get(stream)
        super()._observe_frame(kind, flags, stream, payload)
        row = self.records[-1]
        row["direction"] = "received"
        if previous_status is None and stream in self.status:
            row["status"] = self.status[stream]
        if stream not in STREAMS.values():
            return
        name = next(name for name, value in STREAMS.items() if value == stream)
        event = dict(row, name=name)
        if kind == 0 and row["entity_bytes"] and stream not in self.first_data:
            self.first_data.add(stream)
            self.backend.observe(dict(event, event="first_data", bytes=self.bytes[stream]))
        if kind == 3:
            self.backend.observe(dict(event, event="server_reset"))
        if self.terminal.get(stream) is row:
            self.backend.observe(dict(event, event="completed", status=self.status.get(stream),
                                      bytes=self.bytes.get(stream, 0)))

    def close(self):
        tls_version = self.socket.version()
        alpn = self.socket.selected_alpn_protocol()
        self.socket.close()
        self.decoder.close()
        write_json(self.output, {
            "alpn": alpn, "tls_verified": True, "tls_version": tls_version,
            "connection_count": 1, "local_port": self.local_port, "peer_port": self.port,
            "frames": self.records, "requests": self.sent, "status": self.status,
            "terminal": self.terminal, "body_bytes": self.bytes,
            "body_sha256": {stream: value.hexdigest() for stream, value in self.hashes.items()},
        })


def run_wire(port, ca, output, backend, paths, scenario):
    """Observe a target reset, native cleanup and healthy streams on one socket."""
    require(scenario in WIRE_SCENARIOS, "Apache wire scenario required")
    client = ApacheWireClient(port, ca, Path(output) / "wire.json", backend, paths)
    try:
        client.request(1, paths["peer"], paths["peer"])

        def peer_arrived():
            with backend.lock:
                return paths["peer"] in backend.proof["paths"]

        client.wait(peer_arrived)
        client.request(3, paths["target"], paths["target"],
                       headers=(("x-modsec-p1", "deny"),) if scenario == "phase1_header" else ())
        client.wait(lambda: 3 in client.terminal)
        if scenario in RESET_SCENARIOS:
            require(client.terminal[3]["type"] == 3 and client.terminal[3].get("reset_code", 0) > 0,
                    "target did not receive RST_STREAM")
        client.wait(lambda: 1 in client.terminal)
        client.request(5, paths["followup"], paths["followup"])
        client.wait(lambda: 5 in client.terminal)
    finally:
        client.close()
    return validate_wire(output, paths, scenario)


def read_wire(output, scenario):
    path = Path(output) / "wire.json"
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 8 * 1024 * 1024,
            "missing or unsafe Apache wire evidence")
    wire = json.loads(path.read_text())
    require(scenario in WIRE_SCENARIOS, "Apache wire scenario required")
    require(wire.get("alpn") == "h2" and wire.get("tls_verified") is True and
            wire.get("tls_version") == "TLSv1.3" and wire.get("connection_count") == 1,
            "verified single TLS H2 connection required")
    require(all(type(wire.get(key)) is int and 0 < wire[key] <= 65535
                for key in ("local_port", "peer_port")), "wire socket endpoints missing")
    requests, frames = wire.get("requests"), wire.get("frames")
    require(isinstance(requests, list) and len(requests) == 3 and isinstance(frames, list) and frames,
            "three wire requests and received frames required")
    require(len(frames) <= 8192 and [row.get("stream_id") for row in requests] == [1, 3, 5],
            "wire request stream mapping changed")
    return wire, requests, frames


def request_rows(requests, paths):
    rows = []
    for name, stream in STREAMS.items():
        request = next(row for row in requests if row["stream_id"] == stream)
        require(request.get("path") == paths[name] and request.get("transaction_id") == paths[name]
                and type(request.get("monotonic_ns")) is int, "foreign wire request identity")
        rows.append(dict(request, name=name, event="request_started"))
    return rows


def validate_frame_fields(frame, previous):
    timestamp, stream, kind = (frame.get(key) for key in ("monotonic_ns", "stream_id", "type"))
    require(type(timestamp) is int and timestamp > previous and frame.get("direction") == "received",
            "wire frame direction or ordering invalid")
    require(type(stream) is int and stream >= 0 and type(kind) is int and 0 <= kind <= 9
            and type(frame.get("flags")) is int and type(frame.get("size")) is int
            and 0 <= frame["size"] <= 65536 and kind != 7, "invalid or closed wire connection")
    return timestamp, stream, kind


def observe_stream_frame(frame, requests, terminal, first_data, rows):
    stream, kind = frame["stream_id"], frame["type"]
    require(stream in STREAMS.values(), "foreign wire response stream")
    name = next(name for name, value in STREAMS.items() if value == stream)
    request = next(row for row in requests if row["stream_id"] == stream)
    require(frame["monotonic_ns"] > request["monotonic_ns"] and stream not in terminal,
            "wire response outside request lifetime")
    if kind == 0:
        count = frame.get("entity_bytes")
        require(type(count) is int and 0 <= count <= frame["size"], "wire entity count missing")
        if count and stream not in first_data:
            first_data.add(stream)
            rows.append(dict(frame, name=name, event="first_data", bytes=count))
    if kind == 3 or kind in (0, 1) and frame["flags"] & 1:
        terminal[stream] = frame
        rows.append(dict(frame, name=name, event="completed"))


def received_frame_rows(frames, requests, rows):
    terminal, first_data, previous = {}, set(), 0
    for frame in frames:
        timestamp, stream, _ = validate_frame_fields(frame, previous)
        previous = timestamp
        if stream:
            observe_stream_frame(frame, requests, terminal, first_data, rows)
    return terminal


def validate_terminal_order(wire, requests, terminal, reset_scenario):
    require(set(terminal) == set(STREAMS.values()), "wire stream termination incomplete")
    require(wire.get("terminal") == {str(stream): row for stream, row in terminal.items()},
            "wire terminal summary differs from received frames")
    target_terminal = terminal[3]
    if reset_scenario:
        require(target_terminal["type"] == 3 and target_terminal["size"] == 4
                and type(target_terminal.get("reset_code")) is int and target_terminal["reset_code"] > 0,
                "positive received target reset required")
    require(max(requests[0]["monotonic_ns"], requests[1]["monotonic_ns"]) < target_terminal["monotonic_ns"]
            < terminal[1]["monotonic_ns"] < requests[2]["monotonic_ns"] < terminal[5]["monotonic_ns"],
            "wire peer/reset/follow-up sequence invalid")


def expected_stream_entity(name, scenario):
    expected = b"0123456" if scenario in LIMIT_SCENARIOS else COMPLETE
    if name == "target":
        expected = {"safe": STRICT_BODY, "strict": STRICT_BODY, "upstream_reset": PREFIX,
                    "limit_partial": LIMIT_BODY, "limit_reject": LIMIT_BODY,
                    "limit_at": b"01234567", "limit_under": b"0123456"}.get(scenario, COMPLETE)
    return expected


def validate_stream_entity(wire, frames, name, scenario, reset_scenario, denied):
    stream = STREAMS[name]
    count = wire.get("body_bytes", {}).get(str(stream), 0)
    require(type(count) is int and count == sum(frame.get("entity_bytes", 0) for frame in frames
            if frame["stream_id"] == stream and frame["type"] == 0), "wire body count mismatch")
    expected = expected_stream_entity(name, scenario)
    if denied:
        require(count <= 65536, "oversized native deny response")
    elif name == "target" and reset_scenario:
        require((7 if scenario == "limit_reject" else len(PREFIX)) <= count <=
                (7 if scenario == "limit_reject" else len(expected)), "wire response prefix missing")
    else:
        require(count == len(expected), "complete wire response entity missing")
    require(denied or wire.get("body_sha256", {}).get(str(stream)) == hashlib.sha256(expected[:count]).hexdigest(),
            "wire response entity digest mismatch")
    return count


def completed_stream(wire, frames, terminal, name, scenario, reset_scenario):
    stream = STREAMS[name]
    final = terminal[stream]
    if name != "target" or not reset_scenario:
        require(final["type"] in (0, 1) and final["flags"] & 1,
                "allowed wire stream did not receive END_STREAM")
    denied = name == "target" and scenario == "phase1_header"
    count = validate_stream_entity(wire, frames, name, scenario, reset_scenario, denied)
    status = wire.get("status", {}).get(str(stream))
    status_frames = [frame for frame in frames if frame["stream_id"] == stream and "status" in frame]
    require(len(status_frames) == 1 and status_frames[0]["type"] in (1, 9)
            and status_frames[0]["flags"] & 4 and status_frames[0]["status"] == status == (403 if denied else 200),
            "wire response status lacks its received header observation")
    return dict(final, stream_id=stream, status=status, bytes=count,
                body_sha256=wire["body_sha256"][str(stream)],
                transport_end="reset" if final["type"] == 3 else "end_stream")


def validate_wire(output, paths, scenario):
    """Reopen received-frame evidence and return terminal and barrier records."""
    wire, requests, frames = read_wire(output, scenario)
    if scenario == "phase1_header":
        require(all(request.get("headers") == ([["x-modsec-p1", "deny"]] if request["stream_id"] == 3 else [])
                    for request in requests), "P1 target header and legitimate controls differ")
    rows = request_rows(requests, paths)
    terminal = received_frame_rows(frames, requests, rows)
    reset_scenario = scenario in RESET_SCENARIOS
    validate_terminal_order(wire, requests, terminal, reset_scenario)
    completed = {name: completed_stream(wire, frames, terminal, name, scenario, reset_scenario)
                 for name in STREAMS}
    reset = dict(terminal[3], event="server_reset", name="target") if reset_scenario else None
    rows.sort(key=lambda row: row["monotonic_ns"])
    return completed, reset, rows
