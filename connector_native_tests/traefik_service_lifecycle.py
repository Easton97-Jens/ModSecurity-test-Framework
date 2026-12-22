"""Bounded real product CLI admission/signal checks; no Traefik host claim."""
from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import struct
import subprocess
import time

from connector_native_tests.native_common import NativeLaneError, _loaded_artifacts, _private_file
from connector_native_tests import rust_invoke
from modsecurity_test_framework.event_integrity import event_integrity_hash


def service_report(output: str) -> dict:
    import re
    pattern = (r"^connector=traefik integration_mode=forwardAuth status=stopped "
               r"accepted=(\d+) completed=(\d+) failed=(\d+) observers=(\d+) "
               r"observer_frames=(\d+) observer_errors=(\d+) forced_shutdown=(\d+)$")
    matches = re.findall(pattern, output, re.M)
    if len(matches) != 1:
        raise NativeLaneError("service shutdown accounting is missing or ambiguous")
    return dict(zip(("accepted", "completed", "failed", "observers", "observer_frames", "observer_errors", "forced_shutdown"), map(int, matches[0])))


def verify_forced_cleanup(rows: list[dict], owner: int) -> dict:
    if type(owner) is not int or owner <= 0 or len(rows) != 4:
        raise NativeLaneError("forced shutdown owner/event count differs")
    previous = 0
    for sequence, row in enumerate(rows, 1):
        required = {"run_id": "service-signal", "transport_case_id": "pending-response", "connection_id": "service-signal-connection",
                    "connection_reused": False, "transaction_id": f"mtp-{owner}-1", "connector": "traefik", "integration_mode": "forwardAuth",
                    "sequence": sequence, "previous_event_hash": previous}
        if any(type(row.get(key)) is not type(value) or row.get(key) != value for key, value in required.items()):
            raise NativeLaneError("forced shutdown native identity/sequence differs")
        observed = row.get("event_hash")
        if type(observed) is not int or not 0 < observed < 2**64 or event_integrity_hash(row, previous) != observed:
            raise NativeLaneError("forced shutdown Common event hash differs")
        previous = observed
    if [row.get("event") for row in rows] != ["phase_complete", "phase_complete", "connector_error", "transaction_cleanup"]:
        raise NativeLaneError("forced shutdown did not finish its original native transaction")
    if [row.get("phase") for row in rows[:2]] != ["request_headers", "request_body"]:
        raise NativeLaneError("forced shutdown lost native request phases")
    cleanup = rows[-1]
    required = {"phase": "logging", "status": "error", "cleanup_reason": "transaction_error", "cancelled": False,
                "client_disconnected": False, "upstream_disconnected": False}
    if any(type(cleanup.get(key)) is not type(value) or cleanup.get(key) != value for key, value in required.items()):
        raise NativeLaneError("local shutdown manufactured a host disconnect or lost cleanup")
    return {"transactions": 1, "events": 4, "native_cleanup": True, "local_connector_error": True}


def _frame(peer, magic, operation, payload=b""):
    frame = bytearray(magic + bytes((3 if magic == b"MRC1" else 1, operation, 0, 0)) + struct.pack("!I", len(payload)))
    frame.extend(payload)
    try:
        peer.sendall(frame)
    finally:
        frame[:] = b"\0" * len(frame)


def _exact(peer, output):
    offset = 0
    while offset < len(output):
        size = peer.recv_into(memoryview(output)[offset:])
        if not size:
            raise NativeLaneError("bounded private reply ended early")
        offset += size


def _result(peer, magic, size):
    header = bytearray(12)
    _exact(peer, header)
    if header != magic + bytes((3 if magic == b"MRC1" else 1, 128, 0, 0)) + struct.pack("!I", size):
        raise NativeLaneError("private result framing differs")
    output = bytearray(size)
    try:
        _exact(peer, output)
        return output
    except BaseException:
        output[:] = b"\0" * len(output)
        raise


def _http(peer):
    output = bytearray(2049)
    used = 0
    try:
        while True:
            if used == len(output):
                raise NativeLaneError("authorization reply exceeds its bound")
            size = peer.recv_into(memoryview(output)[used:])
            if not size:
                return output, used
            used += size
    except BaseException:
        output[:] = b"\0" * len(output)
        raise


def _launch(lane, binary, name, maximum, timeout, provenance):
    if lane.process is not None and (lane.process.poll() is None or os.path.exists(f"/proc/{lane.process.pid}")):
        raise NativeLaneError("previous product owner survived before the next case")
    private = lane.worker_root / name
    private.mkdir(mode=0o700)
    configuration = private / "runtime.conf"
    _private_file(configuration, f"enabled=on\nrules_file={lane.worker_root}/rules.conf\nrequest_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode=safe\nevent_path={private}/events.jsonl\n")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    lane.stage("preflight-" + name, [os.environ["PYTHON"], "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
               "--execution-context-only", "--connector", "traefik", "--profile", lane.context.profile,
               "--runtime-root", str(private), "--output-dir", str(private / "preflight"),
               "--uds-root", str(private), "--uds-path", str(private / "probe.sock")])
    environment = dict(lane.environment, MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET=str(private / "mrc.sock"),
                       MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET=str(private / "mtp.sock") if provenance else "")
    command = [str(binary), "--serve", "--config", str(configuration), "--listen", f"127.0.0.1:{port}",
               "--max-requests", str(maximum), "--max-connections", "1", "--connection-timeout-ms", str(timeout)]
    lane.bindings()
    with rust_invoke._open_log(lane.directory / f"{name}.stdout") as out:
        with rust_invoke._open_log(lane.directory / f"{name}.stderr") as err:
            lane.process = subprocess.Popen(command, cwd=lane.directory, env=environment, stdin=subprocess.DEVNULL,
                                            stdout=out, stderr=err, start_new_session=True)
    end = time.monotonic() + 8
    expected = f"connector=traefik integration_mode=forwardAuth listen=127.0.0.1:{port} status=ready"
    while expected not in (lane.directory / f"{name}.stdout").read_text().splitlines():
        if lane.process.poll() is not None or time.monotonic() >= end:
            raise NativeLaneError("lifecycle service did not reach readiness")
        time.sleep(0.01)
    mapped = _loaded_artifacts(lane.process.pid, {"module": lane.receipt["artifacts"]["rust_peer"],
                               "libmodsecurity": lane.receipt["artifacts"]["libmodsecurity"]})
    lane.receipt.setdefault("lifecycle_processes", []).append({"name": name, "argv": command, **mapped})
    return private, port, lane.process.pid


def _finish(lane, name, private, expected):
    lane.process.wait(timeout=5)
    if lane.process.returncode != 0:
        raise NativeLaneError("lifecycle product owner failed")
    observed = service_report((lane.directory / f"{name}.stdout").read_text())
    if observed != expected or any((private / path).exists() for path in ("mtp.sock", "mrc.sock", "probe.sock")):
        raise NativeLaneError("lifecycle counters or endpoint cleanup differs")
    lane.copy_output(private / "events.jsonl", lane.directory / f"{name}.events.jsonl")
    return observed


def run_lifecycle(lane, binary):
    private, port, _owner = _launch(lane, binary, "admission", 1, 100, False)
    with contextlib.ExitStack() as stack:
        first = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
        first.sendall(b"POST /slow HTTP/1.1\r\nHost: example.test\r\n")
        second = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
        second.sendall(b"GET /queued HTTP/1.1\r\nHost: example.test\r\n\r\n")
        reply, used = _http(first)
        try:
            if not reply.startswith(b"HTTP/1.1 408 Request Timeout\r\n", 0, used):
                raise NativeLaneError("incomplete header did not retain its absolute deadline")
            try:
                queued = second.recv(1)
            except ConnectionResetError:
                queued = b""
            if queued:
                raise NativeLaneError("queued peer escaped the one-connection/max-request admission")
        finally:
            reply[:] = b"\0" * len(reply)
    admission = _finish(lane, "admission", private, dict(accepted=1, completed=1, failed=0, observers=0,
                         observer_frames=0, observer_errors=0, forced_shutdown=0))
    if (private / "events.jsonl").read_text():
        raise NativeLaneError("incomplete/queued head started a native transaction")

    private, port, owner = _launch(lane, binary, "signal", 1, 200, True)
    buffers = []
    try:
        with contextlib.ExitStack() as stack:
            mtp = stack.enter_context(socket.socket(socket.AF_UNIX))
            mtp.settimeout(2)
            mtp.connect(str(private / "mtp.sock"))
            payload = bytearray()
            for value in (b"service-signal", b"pending-response", b"service-signal-connection"):
                payload.extend(struct.pack("!H", len(value)))
                payload.extend(value)
            payload.append(0)
            _frame(mtp, b"MTP1", 1, payload)
            reserved = _result(mtp, b"MTP1", 65)
            buffers.append(reserved)
            if reserved[0] != 0:
                raise NativeLaneError("actual service reservation failed")
            http = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=2))
            request = bytearray(b"GET /pending HTTP/1.1\r\nHost: example.test\r\nX-Msconnector-Trusted-Reservation: ")
            request.extend(memoryview(reserved)[1:])
            request.extend(f"\r\nX-Request-Id: mtp-{owner}-1\r\nContent-Length: 0\r\n\r\n".encode())
            buffers.append(request)
            http.sendall(request)
            reply, used = _http(http)
            buffers.append(reply)
            marker = b"x-msconnector-response-handle: "
            start = reply.find(marker, 0, used)
            if start < 0:
                raise NativeLaneError("service native handle header is missing")
            end = reply.find(b"\r\n", start, used)
            start += len(marker)
            if not reply.startswith(b"HTTP/1.1 200 OK\r\n", 0, used) or end-start != 64:
                raise NativeLaneError("service did not return its original native handle")
            capability = memoryview(reply)[start:end]
            _frame(mtp, b"MTP1", 2)
            confirmed = _result(mtp, b"MTP1", 67)
            buffers.append(confirmed)
            if confirmed[:3] != b"\0\0\xc8" or memoryview(confirmed)[3:] != capability:
                raise NativeLaneError("private completion did not confirm the same native handle")
            mtp.close()
            mrc = stack.enter_context(socket.socket(socket.AF_UNIX))
            mrc.settimeout(2)
            mrc.connect(str(private / "mrc.sock"))
            _frame(mrc, b"MRC1", 1, capability)
            claimed = _result(mrc, b"MRC1", 12)
            buffers.append(claimed)
            if claimed[:2] != b"\1\0":
                raise NativeLaneError("private observer did not claim the actual native transaction")
            os.killpg(owner, signal.SIGTERM)
            signal_report = _finish(lane, "signal", private, dict(accepted=1, completed=1, failed=0,
                observers=1, observer_frames=1, observer_errors=0, forced_shutdown=1))
            rows = [json.loads(line) for line in (private / "events.jsonl").read_text().splitlines()]
            cleanup = verify_forced_cleanup(rows, owner)
    finally:
        for buffer in buffers:
            buffer[:] = b"\0" * len(buffer)
    lane.receipt["lifecycle"] = {"admission": admission, "signal": signal_report, "signal_events": cleanup}
