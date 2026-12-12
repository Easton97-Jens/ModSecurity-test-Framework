#!/usr/bin/env python3
"""Opt-in real Envoy/ext_proc HTTP/2 acceptance preparation.

The small independent wire client sends literal HPACK request headers and never
decodes or stores response bodies. Native Envoy access logs establish status and
connection identity; Common and service completion logs establish rule/lifecycle
identity. No HTTP/1 client or protocol fallback is used.
"""
from __future__ import annotations
from modsecurity_test_framework.storage import storage_root

import argparse
import hashlib
import http.server
import json
import os
import re
from pathlib import Path
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace


CASES = ("allow", "phase1", "phase2", "phase3", "phase4_safe", "client_cancel", "upstream_reset")
STRICT_CASE = "phase4_strict"
EXTRA_CASES = ("phase2_allow", "phase4_off")
P2_ALLOW_BODY = b"no-crs-request-body-sample"
MAX_LOG = 16 * 1024 * 1024
COMPLETION_LOG = "completion.jsonl"
TLS_CERTIFICATE = "tls.crt"
TLS_PRIVATE_KEY = "tls.key"
STAT_PREFIX_ANCHOR = "          stat_prefix:"
HELD_CASES = ("phase4_safe", "phase4_off", STRICT_CASE, "client_cancel", "upstream_reset")
ROLES = (("peer", 1), ("target", 3), ("followup", 5))

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from tests.runners.native_h2_probe import WireClient, frame, hpack_string, request_headers


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_text(path: Path) -> str:
    require(path.is_absolute(), "absolute evidence path required")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in path.parts[1:-1]:
            require(component not in ("", ".", ".."), "unsafe evidence component")
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            metadata = os.fstat(descriptor)
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and metadata.st_nlink == 1,
                    "evidence must be an owned regular single-link file")
            require(metadata.st_size <= MAX_LOG, "oversize evidence")
            content = bytearray()
            while len(content) <= MAX_LOG:
                chunk = os.read(descriptor, min(65536, MAX_LOG + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
            require(len(content) <= MAX_LOG, "evidence grew beyond bound")
            return content.decode("utf-8")
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load_json(value: str):
    def reject_constant(_value):
        raise ValueError("non-finite JSON number")
    return json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_constant)


def read_records(path: Path) -> list[dict]:
    text = read_text(path)
    require(not text or text.endswith("\n"), "incomplete native JSONL writer record")
    records = [load_json(line) for line in text.splitlines() if line]
    require(all(isinstance(record, dict) for record in records), "non-object JSONL evidence")
    return records


def write_json(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
    path.chmod(0o600)


class Fixture(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, output: Path):
        super().__init__(address, Handler)
        self.output = output
        self.lock = threading.Lock()
        self.handlers = set()
        self.peer_release = threading.Event()
        self.target_release = threading.Event()
        self.peer_started = threading.Event()
        self.target_paused = threading.Event()

    def process_request_thread(self, request, client_address):
        current = threading.current_thread()
        with self.lock:
            self.handlers.add(current)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.handlers.discard(current)

    def record(self, event: str, transaction: str, **values) -> None:
        with self.lock, self.output.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"event": event, "transaction_id": transaction,
                                     "monotonic_ns": time.monotonic_ns(), **values}) + "\n")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        # Suppress BaseHTTPRequestHandler stderr output; bounded native fixture
        # events are written explicitly by Fixture.record without body content.
        pass

    def read_request_body(self) -> bytes:
        if self.headers.get("transfer-encoding", "").lower() != "chunked":
            count = int(self.headers.get("content-length", "0"))
            require(0 <= count <= 1024, "invalid fixture request size")
            body = self.rfile.read(count)
            require(len(body) == count, "incomplete fixture request entity")
            return body
        require(self.headers.get("content-length") is None, "ambiguous fixture framing")
        chunks = bytearray()
        while True:
            line = self.rfile.readline(64)
            require(line.endswith(b"\r\n") and len(line) <= 32, "invalid fixture chunk size")
            size = int(line[:-2], 16)
            require(0 <= size <= 1024 - len(chunks), "invalid fixture request size")
            if size == 0:
                require(self.rfile.readline(3) == b"\r\n", "unexpected fixture trailers")
                return bytes(chunks)
            chunk = self.rfile.read(size)
            require(len(chunk) == size and self.rfile.read(2) == b"\r\n", "incomplete fixture chunk")
            chunks.extend(chunk)

    def do_GET(self) -> None:
        fixture = self.server
        transaction = self.headers.get("x-acceptance-id", "")
        body = self.read_request_body()
        if self.path == "/phase2_allow/target":
            require(body == P2_ALLOW_BODY, "legitimate P2 upstream entity mismatch")
        fixture.record("upstream_request", transaction, request_body_bytes=len(body))
        role = self.path.rsplit("/", 1)[-1]
        case = self.path.split("/")[1]
        marker = b"no-crs-response-body-marker" if case in ("phase4_safe", "phase4_off", STRICT_CASE) and role == "target" else b"end\n"
        held = role == "peer" or (role == "target" and case in HELD_CASES)
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("transfer-encoding", "chunked")
        if case == "phase3" and role == "target":
            self.send_header("x-modsec-upstream", "block")
        self.end_headers()
        try:
            self.wfile.write(b"6\r\nfirst\n\r\n")
            self.wfile.flush()
            if held:
                event = fixture.peer_release if role == "peer" else fixture.target_release
                (fixture.peer_started if role == "peer" else fixture.target_paused).set()
                fixture.record("upstream_paused", transaction, eos_sent=False)
                require(event.wait(10), "fixture release deadline exceeded")
            if role == "target" and case == "upstream_reset":
                fixture.record("upstream_abort", transaction, eos_sent=False)
                self.connection.shutdown(socket.SHUT_RDWR)
                self.close_connection = True
                return
            self.wfile.write(f"{len(marker):X}\r\n".encode() + marker + b"\r\n0\r\n\r\n")
            self.wfile.flush()
            fixture.record("upstream_eos", transaction, eos_sent=True)
        except (BrokenPipeError, ConnectionResetError):
            fixture.record("upstream_disconnected", transaction)

    do_POST = do_GET


def transaction_identifier(case, role, lifecycle_run_id=None):
    prefix = f"{lifecycle_run_id}-" if lifecycle_run_id else ""
    return f"{prefix}envoy-h2-{case}-{role}"


def target_path(case, lifecycle_run_id=None):
    if lifecycle_run_id and case == "phase1":
        return "/no-crs/deny"
    return f"/{case}/target"


def validate_wire_request(case, wire, ids, lifecycle_run_id=None):
    requests = wire.get("requests", [])
    require(len(requests) == 3 and {row.get("stream_id") for row in requests} == {1, 3, 5}, "missing/duplicate actual wire requests")
    for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
        request = next(row for row in requests if row["stream_id"] == stream)
        size = 26 if role == "target" and case in ("phase2", "phase2_allow") else 0
        require(request.get("transaction_id") == ids[role] and request.get("path") == (target_path(case, lifecycle_run_id) if role == "target" else f"/{case}/{role}")
                and request.get("body_bytes") == size and request.get("method") == ("POST" if size else "GET"),
                "wire request entity/identity mismatch")
    bodies = wire.get("body_bytes", {})
    require(bodies.get("1") == bodies.get("5") == 10, "peer/followup response incomplete")
    expected_body = {"phase4_safe": 33, "phase4_off": 33, STRICT_CASE: 33, "client_cancel": 6, "upstream_reset": 6, "allow": 10, "phase2_allow": 10}.get(case, 0)
    require(bodies.get("3", 0) == expected_body, "target response body accounting mismatch")


def validate_body_digests(case, wire):
    """Bind complete successful response entities to independent client DATA."""
    digests = wire.get("body_sha256", {})
    for stream in ("1", "5"):
        require(digests.get(stream) == hashlib.sha256(b"first\nend\n").hexdigest(), "peer/followup entity digest mismatch")
    if case in ("allow", "phase2_allow", "phase4_safe", "phase4_off", STRICT_CASE):
        marker = b"no-crs-response-body-marker" if case.startswith("phase4") else b"end\n"
        require(digests.get("3") == hashlib.sha256(b"first\n" + marker).hexdigest(), "target entity digest mismatch")


def validate_passive_sentinel(root, transaction, case):
    matches = [line for line in read_text(root / "service.log").splitlines()
               if '[id "1100399"]' in line and "`RESPONSE_BODY'" in line]
    require(len(matches) == 1 and f'[unique_id "{transaction}"]' in matches[0]
            and f'[uri "/{case}/target"]' in matches[0], "passive P4 body sentinel identity missing/duplicated")


def select_native_records(case, access, completion, ids):
    selected = {}
    for role, transaction in ids.items():
        native = [record for record in access if record.get("transaction_id") == transaction]
        done = [record for record in completion if record.get("transaction_id") == transaction]
        require(len(native) == 1 and len(done) == 1, f"{case}/{role}: native/completion uniqueness failed")
        require(native[0].get("protocol") == "HTTP/2", f"{case}/{role}: native protocol is not HTTP/2")
        require(done[0].get("rule_evaluation") == "libmodsecurity", "non-native evaluator")
        expected_close = "response_end_of_stream"
        if role == "target":
            expected_close = {
                "phase1": "request_immediate_response", "phase2": "request_immediate_response",
                "phase3": "request_immediate_response", STRICT_CASE: "late_immediate_response",
                "client_cancel": "grpc_context_canceled_unattributed", "upstream_reset": "grpc_context_canceled_unattributed",
            }.get(case, expected_close)
        require(done[0].get("close_reason") == expected_close, "unexpected native completion lifecycle")
        selected[role] = {"native": native[0], "completion": done[0]}
    return selected


def validate_native_identity(case, wire, selected):
    require(len({str(value["native"]["connection_id"]) for value in selected.values()}) == 1, "physical connection changed")
    require(len({str(value["native"]["stream_id"]) for value in selected.values()}) == 3, "native stream identity reused")
    for role in ("peer", "followup"):
        require(str(selected[role]["native"]["status"]) == "200", f"{role} did not survive")
    for role, stream in (("peer", 1), ("target", 3), ("followup", 5)):
        require(wire.get("status", {}).get(str(stream)) == int(selected[role]["native"]["status"]),
                f"{case}/{role}: independent wire/native HTTP status mismatch")
    expected = 403 if case in ("phase1", "phase2", "phase3") else 200
    require(str(selected["target"]["native"]["status"]) == str(expected), "wrong target status")


def validate_native_decision(case, common, ids):
    rules = {"phase1": 1100001, "phase2": 1100101, "phase3": 1100201, "phase4_safe": 1100301, STRICT_CASE: 1100301}
    if case in rules:
        phase = {"phase1": "request_headers", "phase2": "request_body", "phase3": "response_headers"}.get(case, "response_body")
        decisions = [record for record in common if record.get("transaction_id") == ids["target"]
                     and record.get("event") == "engine_decision"]
        require(len(decisions) == 1 and str(decisions[0].get("rule_id")) == str(rules[case])
                and decisions[0].get("phase") == phase and decisions[0].get("http_status") == 403
                and decisions[0].get("requested_action") == "deny", f"{case}: native decision correlation missing/duplicated")


def validate_terminals(case, wire, ids):
    terminal = wire["terminal"]
    barriers = [record for record in wire.get("frames", []) if record.get("type") == "native_completion_observed"]
    require(len(barriers) == 1 and barriers[0].get("transaction_id") == ids["target"]
            and barriers[0].get("peer_held") is True, "target cleanup was not observed with TLS/peer still active")
    for stream in (1, 5):
        require(terminal.get(str(stream), {}).get("type") in (0, 1)
                and terminal[str(stream)].get("flags", 0) & 1, "unrelated stream incomplete/reset")
    if case != "client_cancel":
        require("3" in terminal, "missing wire target terminal")
    if case not in (STRICT_CASE, "upstream_reset", "client_cancel"):
        require(terminal["3"].get("type") in (0, 1) and terminal["3"].get("flags", 0) & 1,
                "normal target did not finish with END_STREAM")
    if case in HELD_CASES:
        first = [row for row in wire.get("frames", []) if row.get("type") == "first_byte_before_eos"]
        require(len(first) == 1 and first[0].get("peer_held") is True and first[0].get("target_eos_held") is True,
                "first-byte/EOS barrier missing")
        data = [row for row in wire.get("frames", []) if row.get("type") == 0 and row.get("stream_id") == 3 and row.get("size", 0) > 0]
        require(data and 0 < data[0].get("monotonic_ns", 0) <= first[0].get("monotonic_ns", 0)
                < barriers[0].get("monotonic_ns", 0), "first DATA/native cleanup chronology missing")

    return barriers


def validate_case_action(case, wire, selected, barriers):
    terminal = wire["terminal"]
    if case == "client_cancel":
        cancellations = [row for row in wire.get("frames", []) if row.get("type") == "client_rst_stream"]
        require(len(cancellations) == 1 and cancellations[0].get("stream_id") == 3 and cancellations[0].get("reset_code") == 8,
                "actual client cancellation missing")
        require(barriers[0].get("target_eos_held") is True, "upstream EOS released before cancellation cleanup")
        require(selected["target"]["completion"].get("close_reason") == "grpc_context_canceled_unattributed",
                "native completion did not follow cancellation")
    if case == "upstream_reset":
        require(terminal["3"]["type"] == 3 and terminal["3"].get("reset_code") == 2, "missing server RST_STREAM")
    if case == "phase4_safe":
        require(selected["target"]["completion"]["late_action"] == "log_only", "Safe did not log late P4")
        require(selected["target"]["completion"]["close_reason"] == "response_end_of_stream", "Safe did not finish at EOS")
    if case in ("phase2", "phase2_allow"):
        require(selected["target"]["completion"]["request_body_bytes"] == len(b"no-crs-request-body-marker"),
                "P2 did not evaluate the actual bounded request entity")
    if case == "phase4_off":
        require(selected["target"]["completion"].get("late_action") == "none", "Off requested a late intervention")
    if case == STRICT_CASE:
        require(terminal["3"]["type"] == 3 and terminal["3"].get("reset_code") == 2, "Strict did not produce server RST_STREAM")
        require(selected["target"]["completion"]["late_action"] == "strict_immediate_response_sent", "Strict native action not sent")
        require(selected["target"]["native"]["details"] == "msconnector-ext-proc-late-decision", "Strict native action correlation missing")


def validate_case(case: str, wire: dict, access: list[dict], completion: list[dict], common: list[dict], lifecycle_run_id=None) -> dict:
    require(case in (*CASES, STRICT_CASE, *EXTRA_CASES), "unknown opt-in case")
    require(wire.get("alpn") == "h2" and wire.get("tls_verified") is True
            and wire.get("tls_version") == "TLSv1.3", "independent TLS/H2 proof missing")
    ids = {role: transaction_identifier(case, role, lifecycle_run_id) for role in ("peer", "target", "followup")}
    validate_wire_request(case, wire, ids, lifecycle_run_id)
    validate_body_digests(case, wire)
    selected = select_native_records(case, access, completion, ids)
    validate_native_identity(case, wire, selected)
    validate_native_decision(case, common, ids)
    barriers = validate_terminals(case, wire, ids)
    validate_case_action(case, wire, selected, barriers)
    return {"case_id": f"envoy_h2_{case}", "status": "PASS", "transactions": selected}


def wait_target_completion(client, root, case, lifecycle_run_id=None):
    deadline = time.monotonic() + 3
    while True:
        require(time.monotonic() < deadline, "target native cleanup did not finish while peer remained active")
        try:
            records = read_records(root / COMPLETION_LOG)
        except (FileNotFoundError, json.JSONDecodeError):
            records = []
        target = [record for record in records if record.get("transaction_id") == transaction_identifier(case, "target", lifecycle_run_id)]
        require(len(target) <= 1, "duplicate target cleanup")
        if target:
            break
        client.poll()


def exercise(port: int, ca: Path, root: Path, fixture: Fixture, case: str, lifecycle_run_id=None) -> None:
    for event in (fixture.peer_release, fixture.target_release, fixture.peer_started, fixture.target_paused):
        event.clear()
    client = WireClient(port, ca, root / f"wire-{case}.json")
    try:
        client.request(1, f"/{case}/peer", transaction_identifier(case, "peer", lifecycle_run_id))
        client.wait(lambda: client.bytes.get(1, 0) > 0 and fixture.peer_started.is_set())
        body = {
            "phase2": b"no-crs-request-body-marker",
            "phase2_allow": P2_ALLOW_BODY,
        }.get(case, b"")
        client.request(3, target_path(case, lifecycle_run_id), transaction_identifier(case, "target", lifecycle_run_id), body, case == "phase1")
        if case in HELD_CASES:
            client.wait(lambda: client.bytes.get(3, 0) > 0 and fixture.target_paused.is_set())
            require(3 not in client.terminal and 1 not in client.terminal, "first byte/EOS barrier failed")
            client.records.append({"type": "first_byte_before_eos", "peer_held": True, "target_eos_held": True,
                                   "monotonic_ns": time.monotonic_ns()})
            if case == "client_cancel":
                client.socket.sendall(frame(3, 0, 3, struct.pack("!I", 8)))
                client.records.append({"type": "client_rst_stream", "stream_id": 3, "reset_code": 8,
                                       "monotonic_ns": time.monotonic_ns()})
            else:
                fixture.target_release.set()
        if case != "client_cancel":
            client.wait(lambda: 3 in client.terminal)
        require(1 not in client.terminal, "held peer ended before target terminal")
        wait_target_completion(client, root, case, lifecycle_run_id)
        require(1 not in client.terminal and not fixture.peer_release.is_set(), "peer released before target cleanup")
        client.records.append({"type": "native_completion_observed", "transaction_id": transaction_identifier(case, "target", lifecycle_run_id),
                               "peer_held": True, "target_eos_held": not fixture.target_release.is_set(), "monotonic_ns": time.monotonic_ns()})
        fixture.target_release.set()
        fixture.peer_release.set()
        client.wait(lambda: 1 in client.terminal)
        client.request(5, f"/{case}/followup", transaction_identifier(case, "followup", lifecycle_run_id))
        client.wait(lambda: 5 in client.terminal)
    finally:
        fixture.target_release.set()
        fixture.peer_release.set()
        client.close()


EXTERNAL_RUNTIME_ROOT = storage_root()


def private_runtime_root(path):
    """Use the native no-follow validator below the configured external root."""
    root = path.absolute()
    require(root.is_relative_to(EXTERNAL_RUNTIME_ROOT) and root != EXTERNAL_RUNTIME_ROOT
            and ".." not in root.parts, "external task runtime required")
    require(not root.exists() and not root.is_symlink(), "runtime root must be fresh")
    from connector_suite.modsecurity_connector_ci.lib.runtime_path_utils import ensure_safe_runtime_directory
    parent = ensure_safe_runtime_directory(root.parent)
    # Reserve this fresh leaf atomically rather than accepting a concurrently
    # created directory; the native validator then checks inode/ancestor safety.
    descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.mkdir(root.name, mode=0o700, dir_fd=descriptor)
    finally:
        os.close(descriptor)
    return ensure_safe_runtime_directory(root)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connector-root", type=Path, required=True)
    parser.add_argument("--framework-root", type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, required=True)
    parser.add_argument("--envoy", type=Path, required=True)
    parser.add_argument("--service", type=Path, required=True)
    parser.add_argument("--connector-revision", required=True)
    parser.add_argument("--framework-revision", required=True)
    parser.add_argument("--late-action-policy", choices=("off", "safe", "strict"), default="safe")
    parser.add_argument("--case", choices=(*CASES, STRICT_CASE, *EXTRA_CASES))
    parser.add_argument("--lifecycle-run-id")
    args = parser.parse_args()
    require(args.lifecycle_run_id is None or re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.lifecycle_run_id),
            "invalid lifecycle run identity")
    cases = CASES
    if args.late_action_policy == "off":
        cases = ("phase4_off",)
    if args.late_action_policy == "strict":
        cases = (STRICT_CASE,)
    if args.case:
        cases = (args.case,)
    require(all((case == "phase4_off") == (args.late_action_policy == "off") for case in cases),
            "off case and explicit late-action policy disagree")
    require(all((case == STRICT_CASE) == (args.late_action_policy == "strict") for case in cases),
            "case and explicit late-action policy disagree")
    return args, cases


def prepare_environment(args, root, report):
    env = os.environ.copy()
    for checkout, revision in ((args.connector_root, args.connector_revision), (args.framework_root, args.framework_revision)):
        require(len(revision) == 40 and all(c in "0123456789abcdef" for c in revision), "exact source revision required")
        require(subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip() == revision,
                "source HEAD differs from selected revision")
        report.setdefault("source_worktree_dirty", {})[str(checkout)] = bool(
            subprocess.check_output(["git", "-C", str(checkout), "status", "--porcelain", "--untracked-files=normal"], text=True).strip())
    env.update(TEST_ROOT=str(args.framework_root), CONNECTOR_ROOT=str(args.connector_root),
               CONNECTOR_REVISION=args.connector_revision, FRAMEWORK_REVISION=args.framework_revision,
               PYTHONPATH=f"{args.framework_root}:{args.framework_root / 'connector_suite'}")
    report["source_revisions"] = {"parent": args.connector_revision, "framework": args.framework_revision}
    preflight = [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                 "--execution-context-only", "--connector", "envoy", "--profile", "envoy-ext-proc-h2",
                 "--runtime-root", str(root), "--output-dir", str(root / "preflight")]
    subprocess.run(preflight, env=env, check=True, stdout=(root / "preflight.log").open("wb"), stderr=subprocess.STDOUT)
    # The native host is selected explicitly by the trusted operator/registry
    # CLI; this version probe passes one literal option, never request data or
    # a shell command string. The pinned release is checked immediately below.
    version = subprocess.check_output([str(args.envoy), "--version"], text=True)
    pin = (args.connector_root / "connectors/envoy/config/envoy-ext-proc-versions.env").read_text()
    release = next(line.split("=", 1)[1] for line in pin.splitlines() if line.startswith("ENVOY_RELEASE="))
    require(f"/{release}/" in version, "Envoy version mismatch")
    return env


def prepare_tls(root):
    cert, key = root / TLS_CERTIFICATE, root / TLS_PRIVATE_KEY
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True,
                   stdout=subprocess.DEVNULL, stderr=(root / "certificate.log").open("wb"))
    key.chmod(0o600)
    return cert, key


def start_fixture(state, cert, key, root):
    state.fixture = Fixture(("127.0.0.1", 0), root / "upstream.jsonl")
    state.ports.append(state.fixture.server_port)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    state.fixture.socket = context.wrap_socket(state.fixture.socket, server_side=True)
    state.thread = threading.Thread(target=state.fixture.serve_forever, daemon=True)
    state.thread.start()


def prepare_configs(args, root, env, listen, service_port, admin, upstream_port):
    cert, key = root / TLS_CERTIFICATE, root / TLS_PRIVATE_KEY
    config = root / "envoy.yaml"
    env.update(OUTPUT_CONFIG=str(config), BUILD_ROOT=str(root / "build"), LISTEN_PORT=str(listen),
               UPSTREAM_PORT=str(upstream_port), EXT_PROC_PORT=str(service_port), ADMIN_PORT=str(admin),
               TLS_CERTIFICATE=str(cert), TLS_PRIVATE_KEY=str(key), EXT_PROC_DOWNSTREAM_PROTOCOL="h2")
    subprocess.run(["sh", str(args.connector_root / "connectors/envoy/config/prepare_envoy_ext_proc_config.sh")],
                   env=env, check=True, stdout=subprocess.DEVNULL)
    content = config.read_text()
    access_log = root / "access.jsonl"
    insert = '''          access_log:
          - name: envoy.access_loggers.file
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
              path: ACCESS_PATH
              log_format:
                json_format:
                  transaction_id: "%REQ(X-ACCEPTANCE-ID)%"
                  protocol: "%PROTOCOL%"
                  connection_id: "%CONNECTION_ID%"
                  stream_id: "%STREAM_ID%"
                  status: "%RESPONSE_CODE%"
                  flags: "%RESPONSE_FLAGS%"
                  details: "%RESPONSE_CODE_DETAILS%"
'''.replace("ACCESS_PATH", json.dumps(str(access_log)))
    require(content.count(STAT_PREFIX_ANCHOR) == 1, "unexpected native HCM template")
    config.write_text(content.replace(STAT_PREFIX_ANCHOR, insert + STAT_PREFIX_ANCHOR))
    runtime = root / "common.conf"
    env.update(OUTPUT_CONFIG=str(runtime), RULES_FILE=str(args.framework_root / ("tests/rules/envoy-h2-off.conf" if args.late_action_policy == "off" else "tests/rules/no-crs-baseline.conf")),
               EVENT_PATH=str(root / "common.jsonl"), ENVOY_EXT_PROC_PHASE4_MODE=args.late_action_policy)
    env.pop("MSCONNECTOR_RULES_FILE", None)
    subprocess.run(["sh", str(args.connector_root / "connectors/envoy/config/prepare_envoy_ext_proc_runtime_config.sh")],
                   env=env, check=True, stdout=subprocess.DEVNULL)
    service_config = json.loads((args.connector_root / "connectors/envoy/config/envoy-ext-proc-service.json").read_text())
    service_config.update(listen_address=f"127.0.0.1:{service_port}", transaction_id_header="x-acceptance-id", late_action_policy=args.late_action_policy)
    write_json(root / "service.json", service_config)
    # Validate our generated private configuration using the same explicitly
    # selected native binary. Every option is a separate argument; shell=False
    # is subprocess's default and no response/request value selects a command.
    subprocess.run([str(args.envoy), "--mode", "validate", "-c", str(config), "--disable-hot-restart"],
                   check=True, stdout=(root / "validate.log").open("wb"), stderr=subprocess.STDOUT)
    return config, runtime, access_log


def start_process(processes, root, name, command, child_env):
    # Commands are argument vectors built from fixed host/script options and
    # explicit operator-selected checkouts/binaries; request data never enters
    # executable selection and no shell command string is evaluated.
    with (root / f"{name}.log").open("wb") as log:
        process = subprocess.Popen(command, env=child_env, stdout=log, stderr=subprocess.STDOUT)
    processes.append((name, process))


def start_hosts(args, root, env, config, runtime, service_port, processes):
    service_env = env | {"EXT_PROC_BIN": str(args.service), "EXT_PROC_CONFIG": str(root / "service.json"),
                         "EXT_PROC_RUNTIME_CONFIG": str(runtime), "EVENT_LOG_PATH": str(root / COMPLETION_LOG),
                         "LISTEN_ADDRESS": "127.0.0.1", "LISTEN_PORT": str(service_port)}
    start_process(processes, root, "service", ["sh", str(args.connector_root / "connectors/envoy/scripts/serve_envoy_ext_proc.sh")], service_env)
    wait_host_listener(service_port, processes)
    start_process(processes, root, "envoy", [str(args.envoy), "-c", str(config), "--disable-hot-restart", "--concurrency", "2", "--log-level", "error"], env)


def wait_host_listener(listen, processes):
    for _ in range(50):
        require(all(process.poll() is None for _, process in processes), "host process exited")
        try:
            with socket.create_connection(("127.0.0.1", listen), 0.1):
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise ValueError("host readiness listener missing")


def flush_native_writers(processes):
    for _, process in reversed(processes):
        require(process.poll() is None, "host process exited during traffic")
        process.terminate()
        process.wait(timeout=7)
        require(process.returncode == 0, "host writer/shutdown failed")


def collect_results(cases, root, access_log, lifecycle_run_id=None):
    results = []
    access, completions, common = read_records(access_log), read_records(root / COMPLETION_LOG), read_records(root / "common.jsonl")
    expected_ids = {transaction_identifier(case, role, lifecycle_run_id) for case in cases for role in ("peer", "target", "followup")}
    require(len(access) == len(completions) == len(expected_ids), "native result count mismatch")
    require({record.get("transaction_id") for record in access} == expected_ids, "foreign or missing native transaction")
    require({record.get("transaction_id") for record in completions} == expected_ids, "foreign or missing completion")
    require(all(record.get("transaction_id") in expected_ids for record in common), "foreign Common transaction")
    for case in cases:
        if case == "phase4_off":
            validate_passive_sentinel(root, transaction_identifier(case, "target", lifecycle_run_id), case)
        results.append(validate_case(case, load_json(read_text(root / f"wire-{case}.json")), access, completions, common, lifecycle_run_id))
    return results


def reap_processes(processes):
    for _, process in reversed(processes):
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=7)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def stop_fixture(fixture):
    if fixture is not None:
        fixture.shutdown()
        fixture.server_close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            with fixture.lock:
                handlers = list(fixture.handlers)
            if not handlers:
                break
            for handler in handlers:
                handler.join(timeout=min(0.1, max(0, deadline - time.monotonic())))


def check_released_ports(ports):
    port_status = {}
    for number in ports:
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind(("127.0.0.1", number))
                port_status[str(number)] = "released"
            except OSError:
                port_status[str(number)] = "in_use"
    return port_status


def cleanup_run(root, state, report):
    fixture, thread, processes = state.fixture, state.thread, state.processes
    if fixture is not None:
        fixture.peer_release.set()
        fixture.target_release.set()
    reap_processes(processes)
    stop_fixture(fixture)
    if thread is not None:
        thread.join(timeout=3)
    for name in (TLS_PRIVATE_KEY, TLS_CERTIFICATE):
        (root / name).unlink(missing_ok=True)
    port_status = check_released_ports(state.ports)
    report["cleanup_evidence"] = {"process_returncodes": {name: process.returncode for name, process in processes},
        "ports": port_status, "active_upstream_handlers": len(fixture.handlers) if fixture else 0,
        "private_tls_removed": not (root / TLS_PRIVATE_KEY).exists() and not (root / TLS_CERTIFICATE).exists()}
    report["cleanup"] = "PASS" if all(p.poll() is not None for _, p in processes) and (thread is None or not thread.is_alive()) and not (fixture and fixture.handlers) and all(value == "released" for value in port_status.values()) else "FAIL"
    if report["cleanup"] != "PASS":
        report["status"] = "FAIL"
    write_json(root / "report.json", report)

def main() -> int:
    args, cases = parse_arguments()
    os.environ.update(TEST_ROOT=str(args.framework_root), CONNECTOR_ROOT=str(args.connector_root),
                      CONNECTOR_REVISION=args.connector_revision, FRAMEWORK_REVISION=args.framework_revision)
    root = private_runtime_root(args.runtime_root)
    state = SimpleNamespace(processes=[], ports=[], fixture=None, thread=None)
    report = {"profile": "envoy-ext-proc-h2", "results": [], "status": "FAIL", "cleanup": "NOT_RUN"}
    if args.lifecycle_run_id:
        report["lifecycle_run_id"] = args.lifecycle_run_id
    try:
        env = prepare_environment(args, root, report)
        cert, key = prepare_tls(root)
        start_fixture(state, cert, key, root)
        listen, service_port, admin = free_port(), free_port(), free_port()
        state.ports.extend((listen, service_port, admin))
        config, runtime, access_log = prepare_configs(args, root, env, listen, service_port, admin, state.fixture.server_port)
        start_hosts(args, root, env, config, runtime, service_port, state.processes)
        wait_host_listener(listen, state.processes)
        for case in cases:
            exercise(listen, cert, root, state.fixture, case, args.lifecycle_run_id)
        # Reaping the actual host writers remains the native log-flush barrier.
        flush_native_writers(state.processes)
        report["results"] = collect_results(cases, root, access_log, args.lifecycle_run_id)
        report["status"] = "PASS"
        report["late_action_policy"] = args.late_action_policy
        report["artifact_hashes"] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                                     for path in (args.envoy, args.service, config, runtime, Path(__file__).resolve(),
                                                  args.framework_root / "tests/runners/native_h2_probe.py",
                                                  Path(env["RULES_FILE"]))}
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        cleanup_run(root, state, report)
    print(json.dumps({"status": report["status"], "report": str(root / "report.json"), "cases": len(report["results"])}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
