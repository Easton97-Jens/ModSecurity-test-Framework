"""Shared source, event, physical-client and lifecycle guards for native HTX.

Host execution is selected explicitly by haproxy_direct_native. This module
provides no standalone agent, response observer or authorization fallback.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import struct
import threading
import time

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact,
)
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "haproxy-rust-htx-direct-native"
PREFIX = b"first:"
TAIL = b"native-phase-4"
ORDINARY = b"ordinary-response\n"
RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction Reject
SecAction "id:884000,phase:1,pass,nolog,setvar:tx.native_owner=original"
SecRule REQUEST_HEADERS:X-Stage "@streq 1" "id:884001,phase:1,deny,status:403"
SecRule ARGS:stage "@streq 2" "id:884002,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:X-Stage "@streq 3" "id:884003,phase:3,deny,status:403,chain"
SecRule TX:native_owner "@streq original" ""
SecRule RESPONSE_BODY "@contains native-phase-4" "id:884004,phase:4,deny,status:403,chain"
SecRule TX:native_owner "@streq original" ""
SecRule RESPONSE_HEADERS:X-Redirect "@streq 1" "id:884006,phase:3,redirect:https://example.test/next,status:302,chain"
SecRule TX:native_owner "@streq original" ""
'''


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def verify_review(review, binding, contract, builder_digest):
    if review.get("schema_version") != 1 or review.get("version") != contract["version"] or \
            review.get("archive_sha256") != contract["sha256"] or \
            review.get("source_url") != contract["source_url"] or \
            review.get("rust_source_sha256") != binding["connector_rust_source_sha256"] or \
            review.get("builder_sha256") != builder_digest or \
            review.get("c_plugin_copied") is not False or \
            review.get("source_patched") is not False or review.get("http_executed") is not False:
        raise NativeLaneError("native host-build review differs from selected source/ownership")
    flags = review.get("clang_args", [])
    if not isinstance(flags, list) or "-DUSE_THREAD" not in flags or "-DUSE_OPENSSL" not in flags:
        raise NativeLaneError("native host build lacks matched ABI capabilities")


def verify_physical(observed, *, status=200, body=None, late=False, incomplete=False, location=None):
    if type(observed.get("message_framing_complete")) is not bool or \
            observed.get("status") != status or observed["message_framing_complete"] is incomplete:
        raise NativeLaneError("actual client status or message framing differs")
    if location is not None and observed.get("location") != location:
        raise NativeLaneError("actual host redirect location differs")
    if late and (observed.get("first_byte_before_eos") is not True or \
            observed.get("first_prefix_bytes") != len(PREFIX)):
        raise NativeLaneError("late response lacks a client-before-upstream-EOS barrier")
    payload = observed.get("body")
    if not isinstance(payload, bytes):
        raise NativeLaneError("actual client bytes are missing")
    if body is not None and ((incomplete and not body.startswith(payload)) or \
            (not incomplete and body != payload)):
        raise NativeLaneError("actual client payload differs")
    if late and not payload.startswith(PREFIX):
        raise NativeLaneError("actual late response lacks its observed prefix")


def verify_events(rows, *, run_id, host_pid, expected,
                  integration_mode="native-htx-filter", transaction_pattern=None,
                  connector="haproxy"):
    groups = {}
    previous = 0
    for row in rows:
        identity = row.get("transaction_id", "")
        if not re.fullmatch(transaction_pattern or r"haproxy-htx-[0-9]+", identity) or \
                row.get("connector") != connector or \
                row.get("integration_mode") != integration_mode or row.get("run_id") != run_id:
            raise NativeLaneError("original native event provenance differs")
        chain = groups.setdefault(identity, [])
        if type(row.get("sequence")) is not int or row["sequence"] != len(chain) + 1 or \
                row.get("previous_event_hash") != previous or \
                type(row.get("event_hash")) is not int or not 0 < row["event_hash"] < 2**64 or \
                event_integrity_hash(row, previous) != row["event_hash"]:
            raise NativeLaneError("original Common event chain differs")
        previous = row["event_hash"]
        chain.append(row)
    if set(groups) != set(expected):
        raise NativeLaneError("native transactions differ from actual host request associations")
    results = []
    for identity, events in groups.items():
        case = expected[identity]
        native_error = case.get("error", False)
        peer_error = native_error if native_error in ("client_cancel", "upstream_disconnect") else None
        cleanup = [row for row in events if row.get("event") == "transaction_cleanup"]
        if len(cleanup) != 1 or cleanup[0] is not events[-1] or \
                cleanup[0].get("phase") != "logging" or \
                cleanup[0].get("cleanup_reason") != (peer_error or ("transaction_error" if native_error else "normal")) or \
                cleanup[0].get("status") != ("error" if native_error else "ok"):
            raise NativeLaneError("native context did not clean up once with its original cause")
        if native_error and not any(row.get("event") == native_error and row.get("phase") == case.get("error_phase", "response_body") for row in events):
            raise NativeLaneError("native failure lost its original typed event or phase")
        if case.get("unfinished_response") and any(row.get("phase") == "response_body" and row.get("eos_seen") for row in events):
            raise NativeLaneError("unfinished native response invented EOS")
        phases = []
        for row in events:
            phase = row.get("phase")
            if phase in ("request_headers", "request_body", "response_headers", "response_body") and \
                    (not phases or phases[-1] != phase):
                phases.append(phase)
            for flag, cause in (("client_disconnected", "client_cancel"), ("upstream_disconnected", "upstream_disconnect")):
                if type(row.get(flag)) is not bool or (row[flag] and native_error != cause):
                    raise NativeLaneError("native fixture invents or misattributes a peer cancellation")
        if peer_error and cleanup[0].get("client_disconnected" if peer_error == "client_cancel" else "upstream_disconnected") is not True:
            raise NativeLaneError("native peer cancellation lost its original peer flag")
        if phases != case["phases"]:
            raise NativeLaneError("original native phase order differs")
        response_events = [row for row in events if row.get("phase") == "response_body"]
        request_events = [row for row in events if row.get("phase") == "request_body"]
        if case.get("request_bytes") is not None and (not request_events or any(
                type(row.get("body_bytes_seen")) is not int or row["body_bytes_seen"] != case["request_bytes"]
                or type(row.get("body_bytes_inspected")) is not int or row["body_bytes_inspected"] != case.get("request_inspected", 0)
                for row in request_events)):
            raise NativeLaneError(f"original request byte accounting differs for {identity}")
        if case.get("response_bytes") is not None and (not response_events or any(
                type(row.get("body_bytes_seen")) is not int or row["body_bytes_seen"] != case["response_bytes"]
                or type(row.get("body_bytes_inspected")) is not int or row["body_bytes_inspected"] != case["response_bytes"]
                for row in response_events)):
            raise NativeLaneError("original response byte accounting differs from observed fixture data")
        if case["rule"] is not None and not any(str(row.get("rule_id")) == case["rule"] for row in events):
            raise NativeLaneError("original native rule/TX-variable observation is absent")
        actions = [row for row in events if row.get("actual_action")]
        if case["action"] is None:
            if actions:
                raise NativeLaneError("allowed transaction invents a physical enforcement action")
        elif len(actions) != 1 or actions[0].get("actual_action") != case["action"] or \
                actions[0].get("visible_http_status") != case["visible"] or \
                actions[0].get("connection_aborted") is not (case["action"] == "abort_connection"):
            raise NativeLaneError("native outcome differs from the actual host action")
        results.append({"transaction_id": identity, "case": case["name"],
            "phases": phases, "original_event_count": len(events),
            "original_hashes_verified": True, "cleanup_count": 1})
    return results


class Barrier:
    def __init__(self):
        self.release = threading.Event()
        self.eos = threading.Event()
        self.finish = threading.Event()




class Origin(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.barriers = {}
        self.header_barriers = {}
        self.observed = []
        self.errors = []
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        pass

    def respond(self):
        self.connection.settimeout(4)
        name = self.headers.get("X-Rust-Case", "")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 65536:
                raise ValueError("fixture request bound")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("fixture incomplete request")
            with self.server.lock:
                self.server.observed.append({"case": name, "body_length": len(body),
                    "body_sha256": sha256(body), "original_request_id": self.headers.get("X-Request-ID")})
            if self.path == "/p2-wait":
                # Direct HTX inspects streaming input. An application may see
                # request bytes before the original P2 decision, but it must
                # not race that decision with an unrelated response/EOF.
                barrier = self.server.barriers.get(name)
                if barrier is None or not barrier.finish.wait(4):
                    raise TimeoutError("native request-body decision observation")
                self.close_connection = True
                return
            if self.path == "/interim-coalesced":
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\nConnection: close\r\nContent-Length: "
                    + str(len(ORDINARY)).encode() + b"\r\n\r\n" + ORDINARY)
                self.wfile.flush()
                self.close_connection = True
                return
            if self.path.startswith("/interim"):
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                self.wfile.flush()
                # Exercise a separate host wakeup, rather than relying on
                # coalesced interim/final headers in one kernel read.
                time.sleep(.05)
            status = {"/204": 204, "/304": 304}.get(self.path, 200)
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            if self.path in ("/p3", "/interim-p3"):
                self.send_header("X-Stage", "3")
            if self.path == "/redirect":
                self.send_header("X-Redirect", "1")
            header_barrier = self.server.header_barriers.get(name)
            if header_barrier:
                # Direct native P3 may terminate this backend as soon as its
                # headers arrive. Keep the promised entity pending until the
                # client outcome, rather than racing that outcome with a body
                # write to the deliberately closed upstream connection.
                self.send_header("Content-Length", str(len(ORDINARY)))
                self.end_headers()
                if not header_barrier.finish.wait(4):
                    raise TimeoutError("native response-header decision observation")
                self.close_connection = True
                return
            barrier = self.server.barriers.get(name)
            if barrier:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"6\r\nfirst:\r\n")
                self.wfile.flush()
                if not barrier.release.wait(4):
                    raise TimeoutError("client first-byte barrier")
                if self.path == "/client-cancel":
                    # This fixture explicitly enables abortonclose on the
                    # host backend so it monitors the finished request's
                    # client connection while the response stays open.
                    # Send no more DATA: the observed prefix is the exact
                    # native byte count. Keep upstream open until the native
                    # owner confirms ClientCancel, rather than causing EOF.
                    if not barrier.finish.wait(4):
                        raise TimeoutError("native client-cancel observation")
                    self.close_connection = True
                    return
                if self.path == "/upstream-close":
                    self.close_connection = True
                    return
                self.wfile.write(f"{len(TAIL):x}\r\n".encode() + TAIL + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                barrier.eos.set()
            else:
                payload = b"ok" if self.path == "/health" else ORDINARY
                if status not in (204, 304):
                    self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if status not in (204, 304) and self.command != "HEAD":
                    self.wfile.write(payload)
            self.close_connection = True
        except (ValueError, OSError, TimeoutError) as error:
            with self.server.lock:
                self.server.errors.append({"case": name, "error": type(error).__name__})
            self.close_connection = True

    do_GET = respond
    do_HEAD = respond
    do_POST = respond


def exchange(port, name, path, *, body=b"", stage=None, method="GET", barrier=None, after_prefix=None, client_cancel=False):
    if re.fullmatch(r"[a-z][a-z0-9-]{0,63}", name) is None:
        raise NativeLaneError("fixture case identity is invalid")
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    response = http.client.HTTPResponse(client, method=method)
    headers = [f"{method} {path} HTTP/1.1", "Host: example.test", "Connection: close",
        f"Content-Length: {len(body)}", "Content-Type: application/x-www-form-urlencoded",
        f"X-Rust-Case: {name}", "X-Request-ID: original-header"]
    if stage is not None:
        headers.append(f"X-Stage: {stage}")
    complete = True
    prefix = b""
    before_eos = False
    try:
        client.sendall(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
        response.begin()
        if barrier:
            prefix = response.read(len(PREFIX))
            before_eos = prefix == PREFIX and not barrier.release.is_set() and not barrier.eos.is_set()
            if not before_eos:
                raise NativeLaneError("client did not receive prefix before upstream EOS")
            if client_cancel:
                client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                response.close()
                client.close()
                time.sleep(.1)
                return {"status": response.status, "body": prefix, "location": None,
                    "message_framing_complete": False, "first_byte_before_eos": before_eos,
                    "first_prefix_bytes": len(prefix)}
            if after_prefix is not None:
                after_prefix()
            barrier.release.set()
        remaining = response.length
        try:
            payload = response.read(65537)
            if remaining is not None and len(payload) < remaining:
                complete = False
        except http.client.IncompleteRead as error:
            payload, complete = error.partial, False
        if len(prefix) + len(payload) > 65536:
            raise NativeLaneError("fixture response bound")
        return {"status": response.status, "body": prefix + payload,
            "location": response.getheader("Location"), "message_framing_complete": complete,
            "first_byte_before_eos": before_eos, "first_prefix_bytes": len(prefix)}
    finally:
        if barrier:
            barrier.release.set()
        response.close()
        client.close()


class Lane(NativeLane):
    def __init__(self, args, *, profile=PROFILE, prefix="haproxy-native-"):
        super().__init__(args, profile=profile, prefix=prefix, stop_signal=signal.SIGUSR1)
        self.children = []
        self.native_pids = {}
        self.origin = None
        self.origin_thread = None
        self.socket_root = None
        self.counter = 0
        self.receipt.update(hosts=[], scenarios=[], http_observations=[])

    def stage(self, name, command, timeout=60):
        return super().stage(name, list(map(str, command)), timeout)

    def input(self, path):
        record = _artifact(path)
        self.inputs[path] = record["sha256"]
        self.receipt.setdefault("inputs", {})[str(path)] = record
        return path

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            if _artifact(path)["sha256"] != digest:
                raise NativeLaneError("native input/artifact changed during invocation")

    def launch(self, name, command, environment=None):
        self.bindings()
        with rust_invoke._open_log(self.directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(self.directory / f"{name}.stderr") as err:
                process = subprocess.Popen([*map(str, command)],
                    cwd=self.context.connector, env=environment or self.environment,
                    stdout=out, stderr=err, start_new_session=True)
        self.children.append((name, process))
        return process

    def stop(self, name, process, sig):
        if process.poll() is None:
            native = self.native_pids.get(process.pid)
            if native is None or os.getpgid(native) != process.pid:
                raise NativeLaneError("owned native child identity was not established")
            os.kill(native, sig)
            process.wait(timeout=6)
        if process.returncode != 0 or active._process_group_exists(process.pid):
            raise NativeLaneError("native owned process did not stop cleanly")
        return {"name": name, "exit_code": process.returncode, "process_group_gone": True}

    def native_pid(self, process, expected):
        # Verify the actual executable within the bounded owned process group;
        # a claimed filename alone does not establish host identity.
        pending = [process.pid]
        matched = []
        seen = set()
        while pending:
            pid = pending.pop()
            if pid in seen or len(seen) >= 8 or os.getpgid(pid) != process.pid:
                raise NativeLaneError("native process tree escaped its bounded owned group")
            seen.add(pid)
            if Path(f"/proc/{pid}/exe").resolve(strict=True) == expected:
                matched.append(pid)
            pending.extend(int(value) for value in Path(f"/proc/{pid}/task/{pid}/children").read_text().split())
        if len(matched) != 1:
            raise NativeLaneError("actual selected native executable is missing or repeated")
        self.native_pids[process.pid] = matched[0]
        return matched[0]

    def ready(self, process, port, name, *, service=False):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise NativeLaneError(f"{name} exited before readiness")
            if service:
                if "status=ready\n" in (self.directory / f"{name}.stdout").read_text():
                    return
            else:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        return
                except OSError:
                    pass
            time.sleep(.01)
        raise NativeLaneError(f"{name} readiness deadline")




    def cleanup(self):
        results = []
        for name, process in reversed(self.children):
            if process.poll() is None:
                sig = signal.SIGUSR1 if name.endswith("-host") else signal.SIGTERM
                try:
                    results.append(self.stop(name, process, sig))
                except (OSError, ValueError, subprocess.SubprocessError):
                    active._terminate_process_group(process)
                    results.append({"name": name, "forced": True})
        if self.origin is not None:
            for barrier in self.origin.barriers.values():
                barrier.release.set()
                barrier.finish.set()
            for barrier in self.origin.header_barriers.values():
                barrier.finish.set()
            self.origin.shutdown()
            self.origin.server_close()
        if self.origin_thread is not None:
            self.origin_thread.join(timeout=5)
        self.receipt["cleanup"].update(process_groups_gone=all(not active._process_group_exists(p.pid) for _, p in self.children),
            no_forced_cleanup=not any(r.get("forced") for r in results),
            origin_thread_gone=self.origin_thread is None or not self.origin_thread.is_alive())
        if self.socket_root is not None:
            if list(self.socket_root.iterdir()):
                self.receipt["cleanup"]["private_socket_root_empty"] = False
            else:
                self.socket_root.rmdir()
                self.receipt["cleanup"]["private_socket_root_empty"] = True
        if not all(self.receipt["cleanup"].values()):
            raise NativeLaneError("actual native resources survived or required forced cleanup")


def main(argv=None, *, lane_factory=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--haproxy-build-review", type=Path, required=True)
    parser.add_argument("--haproxy-build-review-sha256", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    args = parser.parse_args(argv)
    if lane_factory is None:
        parser.error("select the explicit haproxy_direct_native caller")
    lane = None
    code = 1
    previous = signal.signal(signal.SIGTERM, active._termination_requested)

    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("actual Rust HAProxy lane", 600)

    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    try:
        lane = lane_factory(args)
        code = lane.execute()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        if lane:
            lane.receipt.update(status="FAIL", reason=type(error).__name__, diagnostic_detail=str(error)[:512])
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
                lane.bindings()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                code = 1
                lane.receipt.update(status="FAIL", cleanup_error=type(error).__name__)
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native Rust HAProxy lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL,
                max(.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
