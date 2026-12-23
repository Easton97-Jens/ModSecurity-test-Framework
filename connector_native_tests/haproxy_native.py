"""On-demand actual Rust HAProxy HTX / SPOP / private MRC1 / native SDK lane.

This current-identity HTTP/1 fixture does not qualify pure native HTX, H2/H3,
CPU workers, hard-hang isolation, complete CLI/configuration parity or load.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import struct
import sys
import tempfile
import threading
import time

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file,
)
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "haproxy-rust-spop-htx-native"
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
                  integration_mode="spoe-spop-agent", transaction_pattern=None,
                  connector="haproxy"):
    groups = {}
    previous = 0
    for row in rows:
        identity = row.get("transaction_id", "")
        if not re.fullmatch(transaction_pattern or rf"hpx-{host_pid}-[0-9]+", identity) or \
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


class TransparentRelay:
    """Bounded private byte relay; no MRC1 decoder, engine or fabricated reply.

    The fixture pauses forwarding only after the actual HTTP client receives
    native-inspected prefix bytes. EOF still closes the original upstream peer.
    """
    def __init__(self, path, upstream):
        self.path, self.upstream = path, upstream
        self.stall = threading.Event()
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.pairs = set()
        self.threads = []
        self.suppressed_bytes = 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        path.chmod(0o600)
        info = path.lstat()
        self.identity = (info.st_dev, info.st_ino)
        self.listener.listen(8)
        self.listener.settimeout(.1)
        self.thread = threading.Thread(target=self.accept, name="haproxy-native-relay")
        self.thread.start()

    def accept(self):
        while not self.stopped.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                if len(self.pairs) >= 16:
                    client.close()
                    continue
                self.pairs.add(client)
            worker = threading.Thread(target=self.forward, args=(client,), name="haproxy-native-relay-peer")
            self.threads.append(worker)
            worker.start()

    def forward(self, client):
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.settimeout(1)
            upstream.connect(str(self.upstream))
            client.settimeout(1)
            with self.lock:
                self.pairs.add(upstream)
            while not self.stopped.is_set():
                readable, _, _ = select.select([client, upstream], [], [], .1)
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    if self.stall.is_set():
                        with self.lock:
                            self.suppressed_bytes += len(data)
                    else:
                        (upstream if source is client else client).sendall(data)
        except OSError:
            # The real host deadline, peer close and shutdown paths can close
            # either side. Native event/client checks determine their outcome.
            pass
        finally:
            client.close()
            upstream.close()
            with self.lock:
                self.pairs.discard(client)
                self.pairs.discard(upstream)

    def close(self):
        self.stopped.set()
        self.listener.close()
        with self.lock:
            peers = list(self.pairs)
        for peer in peers:
            try:
                peer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.thread.join(timeout=3)
        for worker in self.threads:
            worker.join(timeout=3)
        if self.thread.is_alive() or any(worker.is_alive() for worker in self.threads):
            raise NativeLaneError("private relay thread survived cleanup")
        if self.path.exists():
            info = self.path.lstat()
            if (info.st_dev, info.st_ino) != self.identity:
                raise NativeLaneError("private relay socket identity changed")
            self.path.unlink()
        return {"threads_gone": True, "socket_removed": not self.path.exists(),
            "suppressed_bytes": self.suppressed_bytes}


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
        self.relays = []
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
                process = subprocess.Popen(["rtk", "bypass", *map(str, command)],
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
        # RTK retains a wrapper process. Observe its actual executable child
        # without treating the wrapper PID or a claimed filename as the host.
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

    def configuration_guards(self):
        uid, gid = os.geteuid(), os.getegid()
        options = f"response-companion-socket {self.socket_root}/configuration.sock response-companion-uid {uid} response-companion-gid {gid} phase4-mode safe"
        prefix = "global\n    nbthread 1\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client 2s\n    timeout server 2s\nfrontend config_guard\n    bind 127.0.0.1:19099\n    filter modsecurity-htx "
        suffix = "\n    default_backend application\nbackend application\n    server app 127.0.0.1:19100\n"
        cases = {"valid": (options, True),
            "strict": (options.replace("phase4-mode safe", "phase4-mode strict"), False),
            "direct-engine": (options + " rules-file /private/rules.conf", False),
            "duplicate-uid": (options + f" response-companion-uid {uid}", False),
            "signed-uid": (options.replace(f"response-companion-uid {uid}", f"response-companion-uid +{uid}"), False),
            "zero-timeout": (options + " response-companion-timeout-ms 0", False)}
        self.receipt["configuration_checks"] = []
        for name, (value, success) in cases.items():
            path = self.directory / f"guard-{name}.cfg"
            _private_file(path, prefix + value + suffix)
            self.input(path)
            command = [str(self.host), "-c", "-f", str(path)]
            with rust_invoke._open_log(self.directory / f"guard-{name}.stdout") as out:
                with rust_invoke._open_log(self.directory / f"guard-{name}.stderr") as err:
                    result = active._run_child(command, self.context.connector, self.environment, out, timeout=10, stderr=err)
            self.receipt["configuration_checks"].append({"name": name, "exit_code": result, "expected_success": success})
            if (result == 0) is not success:
                raise NativeLaneError("actual native configuration control failed")
            self.bindings()

    def scenario(self, mode, *, native_limit=False, stop_agent=False, peer_timeout=False, disconnect=None):
        label = disconnect + "-safe" if disconnect else "timeout-safe" if peer_timeout else "signal-safe" if stop_agent else "limit-safe" if native_limit else mode
        abort_on_close = "    option abortonclose\n" if disconnect == "client" else ""
        directory = self.directory / label
        directory.mkdir(mode=0o700)
        socket_path = self.socket_root / (label + ".sock")
        events = directory / "events.jsonl"
        rules = RULES.replace("SecResponseBodyLimit 1048576", "SecResponseBodyLimit 8") if native_limit else RULES
        _private_file(directory / "rules.conf", rules)
        _private_file(directory / "runtime.conf", f"enabled=on\nrules_file={directory}/rules.conf\nevent_path={events}\nrequest_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode={mode}\nresponse_companion_ttl=5000\nlate_intervention_timeout=4000\n")
        self.input(directory / "rules.conf")
        self.input(directory / "runtime.conf")
        spop, front = free_port(), free_port()
        environment = dict(self.environment, MSCONNECTOR_HAPROXY_SPOP_RUN_ID=self.directory.name)
        agent_name = label + "-agent"
        agent = self.launch(agent_name, [self.binary, "--config", directory / "runtime.conf",
            "--listen", f"127.0.0.1:{spop}", "--companion-socket", socket_path,
            "--io-timeout-ms", "1000"], environment)
        self.ready(agent, spop, agent_name, service=True)
        agent_pid = self.native_pid(agent, self.binary)
        if socket_path.lstat().st_mode & 0o777 != 0o600:
            raise NativeLaneError("actual agent or private socket differs")
        mapped = _loaded_artifacts(agent_pid, self.receipt["artifacts"])
        relay = None
        filter_socket = socket_path
        if peer_timeout:
            filter_socket = self.socket_root / (label + "-relay.sock")
            relay = TransparentRelay(filter_socket, socket_path)
            self.relays.append(relay)
        spoe = directory / "spoe.cfg"
        _private_file(spoe, f'''[modsecurity]
spoe-agent modsecurity-agent
    groups request-check
    option var-prefix modsec
    register-var-names blocked action status redirect_url rule_id phase error response_handle
    max-frame-size 65532
    option continue-on-error
    timeout hello 1s
    timeout idle 10s
    timeout processing 2s
    use-backend be_spoa
spoe-group request-check
    messages check-request
spoe-message check-request
    args request_id=unique-id client_ip=src client_port=src_port server_ip=dst server_port=dst_port method=method path=path uri=url host=req.hdr(host) headers_bin=req.hdrs_bin headers=req.hdrs body=req.body body_len=req.body_size http_version=req.ver
''')
        self.input(spoe)
        config = directory / "haproxy.cfg"
        _private_file(config, f'''global
    nbthread 1
    tune.bufsize 65536
    log stdout format raw local0
defaults
    mode http
    log global
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend rust_front
    bind 127.0.0.1:{front}
    unique-id-format hpx-%pid-%rt
    log-format "rust-case=%[var(txn.rust_case)] transaction=%ID status=%ST termination=%tsc"
    option http-buffer-request
    filter spoe engine modsecurity config {spoe}
    filter modsecurity-htx response-companion-socket {filter_socket} response-companion-uid {os.geteuid()} response-companion-gid {os.getegid()} response-companion-timeout-ms 1000 phase4-mode {mode}
    http-request set-var(txn.rust_case) req.hdr(X-Rust-Case)
    http-request send-spoe-group modsecurity request-check
    http-request deny status 500 if !{{ var(txn.modsec.blocked) -m found }}
    http-request deny status 403 if {{ var(txn.modsec.blocked) -m bool }}
    default_backend application
backend application
{abort_on_close}    server app 127.0.0.1:{self.origin.server_port}
backend be_spoa
    mode spop
    timeout connect 1s
    timeout server 10s
    server agent 127.0.0.1:{spop}
''')
        self.input(config)
        self.stage(label + "-config", [self.host, "-c", "-f", config])
        host_name = label + "-host"
        host = self.launch(host_name, [self.host, "-db", "-f", config])
        self.ready(host, front, host_name)
        host_pid = self.native_pid(host, self.host)
        late_path = "/client-cancel" if disconnect == "client" else "/upstream-close" if disconnect == "upstream" else "/late"
        cases = [("late", late_path, b"", None, "GET", 200,
            None if stop_agent or peer_timeout or disconnect else "abort_connection" if native_limit else "log_only", None, True)]
        if not native_limit and not stop_agent and not peer_timeout and not disconnect:
            cases = [
                ("allow", "/allow", b"", None, "GET", 200, None, None, False),
                ("p1", "/allow", b"", 1, "GET", 403, None, "884001", False),
                ("p2", "/allow", b"stage=2", None, "POST", 403, None, "884002", False),
                ("p3", "/p3", b"", None, "GET", 403, "deny", "884003", False),
                ("redirect", "/redirect", b"", None, "GET", 302, "redirect", "884006", False),
                *cases,
                ("head", "/allow", b"", None, "HEAD", 200, None, None, False),
                ("bodyless204", "/204", b"", None, "GET", 204, None, None, False),
                ("bodyless304", "/304", b"", None, "GET", 304, None, None, False),
                ("interim", "/interim", b"", None, "GET", 200, None, None, False),
                ("interim-p3", "/interim-p3", b"", None, "GET", 403, "deny", "884003", False),
                ("interim-late", "/interim-late", b"", None, "GET", 200, "log_only", "884004", True),
                ("interim-coalesced", "/interim-coalesced", b"", None, "GET", 200, None, None, False),
            ]
        expectations = {}
        checks = []
        for short, path, body, stage, method, status, action, rule, late in cases:
            name = label + "-" + short
            barrier = Barrier() if late else None
            if barrier:
                self.origin.barriers[name] = barrier
            midstream = []
            def terminate_agent():
                midstream.append(self.stop(agent_name, agent, signal.SIGTERM))
            after_prefix = terminate_agent if stop_agent else relay.stall.set if relay else None
            observed = exchange(front, name, path, body=body, stage=stage, method=method,
                barrier=barrier, after_prefix=after_prefix, client_cancel=disconnect == "client")
            if disconnect == "client":
                deadline = time.monotonic() + 2
                found = False
                while time.monotonic() < deadline:
                    if events.exists():
                        with events.open("rb") as source:
                            raw = source.read(1024 * 1024 + 1)
                        if len(raw) > 1024 * 1024:
                            raise NativeLaneError("native cancel evidence exceeds its bound")
                        found = any(json.loads(line).get("event") == "client_cancel"
                            for line in raw.splitlines(keepends=True) if line.endswith(b"\n"))
                        if found:
                            break
                    time.sleep(.01)
                barrier.finish.set()
                if not found:
                    raise NativeLaneError("actual client reset was not observed on its original native owner")
            if relay:
                relay.stall.clear()
                if relay.suppressed_bytes == 0:
                    raise NativeLaneError("peer-timeout fixture suppressed no actual IPC bytes")
            incomplete = bool(native_limit or stop_agent or peer_timeout or disconnect) and late
            self.receipt["http_observations"].append({"case": name, "body_length": len(observed["body"]),
                **{key: observed[key] for key in ("status", "message_framing_complete", "first_byte_before_eos", "first_prefix_bytes")}})
            expected_body = PREFIX + TAIL if late else (b"" if method == "HEAD" or status in (204, 304)
                else (ORDINARY if action is None and status == 200 else None))
            verify_physical(observed, status=status, body=expected_body, late=late, incomplete=incomplete,
                location="https://example.test/next" if short == "redirect" else None)
            phases = ["request_headers"]
            if short != "p1": phases.append("request_body")
            if short not in ("p1", "p2"): phases.append("response_headers")
            if short not in ("p1", "p2", "p3", "interim-p3", "redirect"): phases.append("response_body")
            expectations[name] = {"name": name, "phases": phases, "action": action,
                "rule": rule if not late else (None if native_limit or stop_agent or peer_timeout or disconnect else "884004"),
                "visible": 0 if incomplete else status, "http_status": status,
                "error": "client_cancel" if disconnect == "client" else "upstream_disconnect" if disconnect == "upstream" else "body_limit" if native_limit and late else "connector_error" if stop_agent or peer_timeout else None,
                "unfinished_response": bool(stop_agent or peer_timeout or disconnect), "midstream_teardown": midstream,
                "response_bytes": len(PREFIX) if stop_agent or peer_timeout or disconnect
                    else len(expected_body) if expected_body is not None and "response_body" in phases else None}
            checks.append({"name": name, "status": observed["status"],
                "body_length": len(observed["body"]),
                **{key: observed[key] for key in ("message_framing_complete", "first_byte_before_eos", "first_prefix_bytes")}})
        if not native_limit and not stop_agent and not peer_timeout and not disconnect:
            def parallel(index):
                name = label + f"-parallel-{index}"
                return name, exchange(front, name, "/allow")
            with ThreadPoolExecutor(max_workers=4) as executor:
                parallel_results = list(executor.map(parallel, range(4)))
            for name, observed in parallel_results:
                verify_physical(observed, body=ORDINARY)
                expectations[name] = {"name": name, "phases": ["request_headers", "request_body", "response_headers", "response_body"], "action": None, "rule": None, "visible": 200, "http_status": 200, "response_bytes": len(ORDINARY)}
                checks.append({"name": name, "status": 200, "body_length": len(ORDINARY), "message_framing_complete": True})
        if not stop_agent:
            # A follow-up after late stop demonstrates admission/context recovery.
            follow = label + "-follow"
            observed = exchange(front, follow, "/health")
            if observed["status"] != 200 or observed["body"] != b"ok" or not observed["message_framing_complete"]:
                raise NativeLaneError("actual native follow-up failed")
            expectations[follow] = {"name": follow, "phases": ["request_headers", "request_body", "response_headers", "response_body"], "action": None, "rule": None, "visible": 200, "http_status": 200, "response_bytes": 2}
            checks.append({"name": follow, "status": 200, "body_length": 2, "message_framing_complete": True})
        teardown = [self.stop(host_name, host, signal.SIGUSR1), self.stop(agent_name, agent, signal.SIGTERM)]
        relay_cleanup = relay.close() if relay else None
        if socket_path.exists():
            raise NativeLaneError("private agent socket survived graceful shutdown")
        associations = {}
        log = (self.directory / f"{host_name}.stdout").read_text()
        for name, identity, status in re.findall(r"rust-case=([a-z0-9-]+) transaction=(hpx-[0-9]+-[0-9]+) status=([0-9]+)", log):
            if name in associations:
                raise NativeLaneError("actual host log repeats request association")
            associations[name] = (identity, int(status))
        if set(associations) != set(expectations):
            raise NativeLaneError("actual host case-to-transaction association is incomplete")
        if any(associations[name][1] != case["http_status"] for name, case in expectations.items()):
            raise NativeLaneError("actual host status differs from associated client observation")
        expected = {associations[name][0]: case for name, case in expectations.items()}
        raw = events.read_bytes()
        if len(raw) > 1024 * 1024 or not raw.endswith(b"\n") or \
                events.lstat().st_mode & 0o077:
            raise NativeLaneError("native event file is not bounded/private/complete")
        rows = [json.loads(line) for line in raw.splitlines()]
        native = verify_events(rows, run_id=self.directory.name, host_pid=host_pid, expected=expected)
        self.receipt["scenarios"].append({"name": label, "checks": checks,
            "native_transactions": native, "original_event_count": len(rows),
            "loaded_sdk": mapped, "teardown": teardown, "socket_removed": True,
            "native_host_pid": host_pid, "native_agent_pid": agent_pid,
            "host_wrapper_pid": host.pid, "agent_wrapper_pid": agent.pid,
            "relay_cleanup": relay_cleanup})
        self.bindings()

    def execute(self):
        review_path = self.input(self.args.haproxy_build_review)
        if _artifact(review_path)["sha256"] != self.args.haproxy_build_review_sha256 or review_path.stat().st_size > 65536:
            raise NativeLaneError("selected native build review differs or exceeds bound")
        review = json.loads(review_path.read_text())
        root = self.context.connector
        contract_path = self.input(root / "connectors/haproxy/htx-overlay/version-contract.json")
        builder = self.input(root / "modsecurity-connectors/haproxy/tools/build-native.py")
        contract = json.loads(contract_path.read_text())
        verify_review(review, self.binding, contract, _artifact(builder)["sha256"])
        if review.get("cargo_lock_sha256") != sha256((root / "Cargo.lock").read_bytes()) or \
                review.get("version_contract_sha256") != _artifact(contract_path)["sha256"]:
            raise NativeLaneError("native host lock or version contract differs")
        for name in ("haproxy", "rust_staticlib"):
            record = review["artifacts"][name]
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("reviewed native artifact differs")
            self.input(Path(record["path"]))
            self.receipt["artifacts"][name] = record
        self.host = Path(review["artifacts"]["haproxy"]["path"])
        self.stage("host-version", [self.host, "-vv"])
        if not (self.directory / "host-version.stdout").read_text().startswith(f"HAProxy version {contract['version']}"):
            raise NativeLaneError("actual HAProxy version differs")
        self.stage("rust-compiler", ["rustc", "--version", "--verbose"])
        compiler = (self.directory / "rust-compiler.stdout").read_text().strip()
        if compiler != review["rust_compiler"]:
            raise NativeLaneError("selected filter compiler differs from current invocation")
        self.receipt.update(rust_compiler=compiler, host_build_review_sha256=_artifact(review_path)["sha256"])
        self.stage("service-build", ["cargo", "build", "--locked", "-p", "modsecurity-connector-haproxy", "--bin", "haproxy_modsecurity_spoa"], timeout=300)
        self.binary = (rust_invoke._cargo_target_dir(self.context) / "debug/haproxy_modsecurity_spoa").resolve(strict=True)
        self.receipt["artifacts"]["module"] = _artifact(self.binary)
        self.input(self.binary)
        library = (Path(self.environment["MODSECURITY_LIB_DIR"]) / "libmodsecurity.so").resolve(strict=True)
        self.receipt["artifacts"]["libmodsecurity"] = _artifact(library)
        self.input(library)
        self.stage("sdk-identity", ["cargo", "test", "--locked", "-p", "modsecurity-rs", "--test", "engine_lifecycle", "engine_is_libmodsecurity_3_0_18_or_newer", "--", "--exact", "--nocapture"], timeout=180)
        diagnostic = (self.directory / "sdk-identity.stderr").read_text()
        match = re.search(r"LIBMODSECURITY_RUNTIME_VERSION=([0-9]+\.[0-9]+\.[0-9]+)", diagnostic)
        if match is None or match[1] != self.args.modsecurity_version:
            raise NativeLaneError("actual modsecurity-rs SDK version differs")
        self.receipt["sdk_identity_probe_version"] = match[1]
        temporary = Path(os.environ["TMP_ROOT"]).resolve(strict=True)
        active.validate_output_root(root, temporary)
        self.socket_root = Path(tempfile.mkdtemp(prefix="hpx-", dir=temporary))
        self.stage("host-context", [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
            "--execution-context-only", "--connector", "haproxy", "--profile", PROFILE,
            "--runtime-root", self.directory, "--output-dir", self.directory / "preflight",
            "--uds-root", self.socket_root, "--uds-path", self.socket_root / "safe.sock"])
        self.configuration_guards()
        self.origin = Origin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever, name="haproxy-native-origin")
        self.origin_thread.start()
        self.scenario("off")
        self.scenario("safe")
        self.scenario("safe", native_limit=True)
        self.scenario("safe", stop_agent=True)
        self.scenario("safe", peer_timeout=True)
        self.scenario("safe", disconnect="client")
        self.scenario("safe", disconnect="upstream")
        if self.origin.errors:
            raise NativeLaneError("actual fixture origin reported an error")
        forwarded = Counter(row["case"] for row in self.origin.observed)
        expected = Counter(check["name"] for scenario in self.receipt["scenarios"]
            for check in scenario["checks"] if not check["name"].endswith(("-p1", "-p2")))
        if forwarded != expected or any(row["original_request_id"] != "original-header" for row in self.origin.observed):
            raise NativeLaneError("actual upstream requests/unchanged original headers differ")
        self.receipt.update(status="PASS", http_count=sum(len(s["checks"]) for s in self.receipt["scenarios"]),
            transaction_count=sum(len(s["native_transactions"]) for s in self.receipt["scenarios"]),
            original_event_count=sum(s["original_event_count"] for s in self.receipt["scenarios"]))
        return 0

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
        for relay in self.relays:
            relay.close()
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


def main(argv=None, *, lane_factory=Lane):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--haproxy-build-review", type=Path, required=True)
    parser.add_argument("--haproxy-build-review-sha256", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    args = parser.parse_args(argv)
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
