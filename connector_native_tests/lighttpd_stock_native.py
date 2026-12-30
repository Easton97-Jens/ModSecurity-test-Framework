"""On-demand actual stock-lighttpd / Rust sidecar / libModSecurity evidence.

This is a current-identity loopback fixture, separate from the protected stock
artifact-attestation lane and from the native patched-lighttpd plugin.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file,
)
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "lighttpd-rust-stock-native"
PREFIX = b"first:"
TAIL = b"rust-phase-4"
LIMIT_TAIL = b"abcdefghijklmnop"
ORDINARY = b"ordinary-response\n"
MAX_BODY = 2 * 1024 * 1024
PHASES = ["request_headers", "request_body", "response_headers", "response_body"]
CATALOG_CASE_NAMES = frozenset({"allow_full", "allow_empty", "p1_deny", "p2_deny",
    "p2_body_limit", "p3_deny", "p4_safe_rate_limit", "p4_strict_abort"})
PROXY_RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 4194304
SecRequestBodyNoFilesLimit 4194304
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 4194304
SecResponseBodyLimitAction Reject
SecRule RESPONSE_BODY "@contains rust-phase-4" "id:993004,phase:4,deny,status:403,log"
'''


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise NativeLaneError("JSON evidence repeats an object key")
            value[key] = item
        return value

    def constant(_value):
        raise NativeLaneError("JSON evidence contains a nonfinite number")

    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(value, dict):
        raise NativeLaneError("JSON evidence is not an object")
    return value


def verify_catalog_selection(cases):
    names = [case.name for case in cases]
    if len(names) != len(CATALOG_CASE_NAMES) or set(names) != CATALOG_CASE_NAMES:
        raise NativeLaneError("canonical stock-host case selection is incomplete or repeated")


def private_json(path: Path, maximum: int = 1024 * 1024):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or \
            info.st_mode & 0o077 or info.st_size > maximum:
        raise NativeLaneError("JSON evidence is not a bounded private regular file")
    with path.open("rb") as source:
        raw = source.read(maximum + 1)
    if len(raw) > maximum:
        raise NativeLaneError("JSON evidence exceeds its bound")
    return decode_json(raw)


def verify_events(rows: list[dict], *, identity: str, run_id: str,
                  phases: list[str], action: str | None, visible: int,
                  rule: str | None, error: bool, committed: bool,
                  previous_hash: int = 0) -> dict:
    previous = previous_hash
    actions = []
    observed_phases = []
    cleanup = []
    for sequence, row in enumerate(rows, 1):
        if row.get("transaction_id") != identity or row.get("run_id") != run_id or \
                row.get("connector") != "lighttpd" or \
                row.get("integration_mode") != "stock-lighttpd-sidecar":
            raise NativeLaneError("original event identity differs from its owned exchange")
        digest = row.get("event_hash")
        if type(digest) is not int or not 0 < digest < 2**64 or \
                type(row.get("sequence")) is not int or row["sequence"] != sequence or \
                row.get("previous_event_hash") != previous:
            raise NativeLaneError("original Common event chain is invalid")
        try:
            expected_digest = event_integrity_hash(row, previous)
        except (RuntimeError, ValueError, TypeError, KeyError) as cause:
            raise NativeLaneError("original Common event projection is invalid") from cause
        if expected_digest != digest:
            raise NativeLaneError("original Common event hash differs")
        previous = digest
        if row.get("client_disconnected") is not False or \
                row.get("upstream_disconnected") is not False:
            raise NativeLaneError("completed fixture invents a peer disconnect")
        phase = row.get("phase")
        if phase in PHASES and (not observed_phases or observed_phases[-1] != phase):
            observed_phases.append(phase)
        if row.get("actual_action"):
            actions.append(row)
        if row.get("event") == "transaction_cleanup":
            cleanup.append(row)
    if len(cleanup) != 1 or not rows or rows[-1] is not cleanup[0] or \
            cleanup[0].get("phase") != "logging" or \
            cleanup[0].get("cleanup_reason") != ("transaction_error" if error else "normal") or \
            cleanup[0].get("status") != ("error" if error else "ok"):
        raise NativeLaneError("original transaction did not clean up exactly once")
    if observed_phases != phases:
        raise NativeLaneError("original native phase observations differ")
    if action is None:
        if actions:
            raise NativeLaneError("allow invented an enforcement outcome")
    else:
        if len(actions) != 1:
            raise NativeLaneError("physical outcome is missing or repeated")
        outcome = actions[0]
        aborted = action == "abort_connection"
        if outcome.get("actual_action") != action or \
                type(outcome.get("visible_http_status")) is not int or \
                outcome.get("visible_http_status") != visible or \
                outcome.get("connection_aborted") is not aborted or \
                outcome.get("response_committed") is not committed or \
                outcome.get("transport_result") != (
                    "connection_aborted" if aborted else
                    "log_only" if action == "log_only" else "http_status"):
            raise NativeLaneError("physical outcome differs from the observed client exchange")
    if rule is not None and not any(row.get("rule_id") == rule and
                                    not row.get("actual_action") for row in rows):
        raise NativeLaneError("original engine rule history is missing")
    if error and not any(row.get("event") == "body_limit" for row in rows):
        raise NativeLaneError("native Reject lost its original limit cause")
    return {"events": len(rows), "cleanup_count": 1,
            "processed_phase_sequence": observed_phases,
            "final_event_hash": previous,
            "actual_host_action": action, "visible_http_status": visible}


def verify_snapshot(record: dict, *, identity: str, binding: str,
                    allow: bool, request_bytes: int, response_bytes: int | None,
                    phases: list[str], decision: str, contract_action: str,
                    error_class: str):
    if record.get("connector") != "lighttpd" or \
            record.get("connector_profile") != "lighttpd-stock-sidecar" or \
            record.get("integration_mode") != "traffic-owning-sidecar" or \
            record.get("transport_version") != "HTTP/1.1" or \
            record.get("phase_observation") != "runtime_snapshot_after_cleanup" or \
            record.get("transaction_id_sha256") != sha256(identity.encode()) or \
            record.get("receipt_binding_sha256") != sha256(binding.encode()) or \
            record.get("cleanup_status") != "complete" or \
            record.get("cleanup_complete") is not True or \
            record.get("payloads_persisted") is not False or \
            record.get("opaque_handles_persisted") is not False or \
            record.get("observed_phase_sequence") != phases or \
            type(record.get("request_body_bytes")) is not int or \
            record["request_body_bytes"] != request_bytes or \
            record.get("engine_decision") != decision:
        raise NativeLaneError("live receipt differs from the original exchange/cleanup")
    if type(record.get("schema_version")) is not int or \
            type(record.get("response_body_bytes")) is not int or \
            record["response_body_bytes"] < 0:
        raise NativeLaneError("live receipt has invalid version/body counters")
    if response_bytes is not None and record.get("response_body_bytes") != response_bytes:
        raise NativeLaneError("live receipt response byte count differs")
    if allow:
        if record.get("schema_version") != 1 or record.get("actual_host_action") != "allow" or \
                record.get("response_committed") is not True or \
                record.get("visible_http_status") != 200 or phases != ["P1", "P2", "P3", "P4"]:
            raise NativeLaneError("allow receipt lacks complete observed output")
    elif record.get("schema_version") != 2 or record.get("receipt_kind") != "non_allow" or \
            record.get("contract_action") != contract_action or \
            record.get("error_class") != error_class or "actual_host_action" in record:
        raise NativeLaneError("non-allow receipt changed or invented the contract outcome")


def verify_physical(observed: dict, expected: bytes, *, incomplete: bool, late: bool):
    if observed["status"] != 200 or observed["message_framing_complete"] is not (not incomplete):
        raise NativeLaneError("actual client status/framing differs")
    if late and (observed["first_byte_before_eos"] is not True or
                 observed["first_prefix_bytes"] != len(PREFIX)):
        raise NativeLaneError("late action lacks a real client-first-byte barrier")
    payload = observed["body"]
    if incomplete:
        if observed["framing_error"] not in {"IncompleteRead", "unexpected_eof"} or \
                not payload.startswith(PREFIX) or not expected.startswith(payload):
            raise NativeLaneError("late stop lacks actual incomplete HTTP framing")
    elif observed["framing_error"] is not None or payload != expected:
        raise NativeLaneError("actual client payload differs from the controlled fixture")


class Barrier:
    def __init__(self):
        self.release = threading.Event()
        self.eos = threading.Event()


class Origin(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.lock = threading.Lock()
        self.observed = []
        self.errors = []
        self.barriers = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        pass

    def payload(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            result = bytearray()
            while True:
                line = self.rfile.readline(1025)
                if len(line) > 1024 or not line.endswith(b"\r\n"):
                    raise ValueError("fixture chunk line")
                size = int(line[:-2], 16)
                if size == 0:
                    if self.rfile.read(2) != b"\r\n":
                        raise ValueError("fixture trailers")
                    return bytes(result)
                if size < 0 or len(result) + size > MAX_BODY:
                    raise ValueError("fixture request bound")
                chunk = self.rfile.read(size)
                if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                    raise ValueError("fixture chunk body")
                result.extend(chunk)
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_BODY:
            raise ValueError("fixture request bound")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("fixture request EOF")
        return body

    def respond(self):
        identity = self.headers.get("x-request-id", "")
        self.connection.settimeout(3)
        try:
            payload = self.payload()
            with self.server.lock:
                self.server.observed.append({"transaction_id": identity,
                    "request_bytes": len(payload), "request_sha256": sha256(payload)})
            barrier = self.server.barriers.get(identity)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            if barrier:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"6\r\nfirst:\r\n")
                self.wfile.flush()
                if not barrier.release.wait(3):
                    raise TimeoutError("client did not release origin EOS")
                tail = LIMIT_TAIL if self.path == "/limit" else TAIL
                self.wfile.write(f"{len(tail):x}\r\n".encode() + tail + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                barrier.eos.set()
            else:
                self.send_header("Content-Length", str(len(ORDINARY)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(ORDINARY)
            self.close_connection = True
        except (ValueError, OSError, TimeoutError) as error:
            with self.server.lock:
                self.server.errors.append({"transaction_id": identity,
                                           "error": type(error).__name__})
            self.close_connection = True

    do_GET = respond
    do_POST = respond
    do_HEAD = respond


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def exchange(port: int, request: bytes, identity: str, *, barrier: Barrier | None = None):
    if re.fullmatch(r"lt-[1-9][0-9]*-[1-9][0-9]*", identity) is None:
        raise NativeLaneError("fixture identity is invalid")
    request = request.replace(b"\r\n\r\n", f"\r\nX-Request-ID: {identity}\r\n\r\n".encode(), 1)
    connection = socket.create_connection(("127.0.0.1", port), timeout=3)
    connection.settimeout(3)
    response = http.client.HTTPResponse(connection, method=request.split(b" ", 1)[0].decode())
    prefix = b""
    framing_error = None
    first = False
    try:
        connection.sendall(request)
        response.begin()
        if barrier:
            prefix = response.read(len(PREFIX))
            first = prefix == PREFIX and not barrier.release.is_set() and not barrier.eos.is_set()
            if not first:
                raise NativeLaneError("client did not observe the prefix before origin EOS")
            barrier.release.set()
        expected = response.length
        try:
            payload = response.read(65537)
            if expected is not None and len(payload) < expected:
                framing_error = "unexpected_eof"
        except http.client.IncompleteRead as error:
            payload, framing_error = error.partial, "IncompleteRead"
        if len(prefix) + len(payload) > 65536:
            raise NativeLaneError("fixture response bound")
        return {"status": response.status, "body": prefix + payload,
                "content_length": response.getheader("Content-Length"),
                "message_framing_complete": framing_error is None,
                "framing_error": framing_error, "first_byte_before_eos": first,
                "first_prefix_bytes": len(prefix)}
    finally:
        if barrier:
            barrier.release.set()
        response.close()
        connection.close()


class Lane(NativeLane):
    def __init__(self, args):
        if os.environ.get("ON_DEMAND_TESTS") != "1" and not os.environ.get("ACTIVE_TEST_EXECUTION"):
            raise NativeLaneError("actual stock-lighttpd lane requires on-demand admission")
        super().__init__(args, profile=PROFILE, prefix="lighttpd-native-", stop_signal=signal.SIGTERM)
        self.children = []
        self.origin = None
        self.origin_thread = None
        self.scenarios = []
        self.counter = 0
        self.receipt["scenarios"] = self.scenarios

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("selected stock-lighttpd input changed")

    def input(self, path):
        path = Path(path)
        self.inputs[path] = rust_invoke._source_digest(path)
        return path

    def launch(self, name, command, environment=None):
        self.bindings()
        with rust_invoke._open_log(self.directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(self.directory / f"{name}.stderr") as err:
                process = subprocess.Popen(command, cwd=self.context.connector,
                    env=environment or self.environment, stdout=out, stderr=err,
                    start_new_session=True)
        self.children.append((name, process))
        return process

    def stop(self, name, process):
        if name in self.receipt["cleanup"]:
            return
        forced = False
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forced = True
                active._terminate_process_group(process)
        elif active._process_group_exists(process.pid):
            forced = True
            active._terminate_process_group(process)
        gone = not active._process_group_exists(process.pid)
        self.receipt["cleanup"][name] = {"exit_code": process.returncode,
            "process_group_gone": gone, "forced_shutdown": forced}
        if process.returncode != 0 or forced or not gone:
            raise NativeLaneError("owned stock host/service did not stop cleanly")

    def ready(self, process, port, name, *, sidecar=False):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise NativeLaneError("selected host/service exited before readiness")
            if sidecar:
                raw = (self.directory / f"{name}.stderr").read_bytes()
                if len(raw) > 1024 * 1024:
                    raise NativeLaneError("readiness output bound")
                if f"lighttpd_stock_sidecar listening on 127.0.0.1:{port}\n".encode() in raw:
                    return
            else:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        return
                except OSError:
                    pass
            time.sleep(0.01)
        raise NativeLaneError("selected host/service readiness deadline")

    def host_maps(self, process, *, proxy):
        artifacts = self.receipt["artifacts"]
        keys = ["lighttpd", "mod_accesslog.so"] + (["mod_proxy.so"] if proxy else [])
        with Path(f"/proc/{process.pid}/maps").open("rb") as source:
            raw = source.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise NativeLaneError("host mappings bound")
        paths = {fields[5] for line in raw.decode().splitlines()
                 if len(fields := line.split(maxsplit=5)) == 6 and fields[5].startswith("/")}
        for key in keys:
            record = artifacts[key]
            if str(Path(record["path"]).resolve(strict=True)) not in paths or \
                    _artifact(Path(record["path"])) != record:
                raise NativeLaneError("actual stock host mappings differ from selected artifacts")
        if Path(f"/proc/{process.pid}/exe").resolve(strict=True) != self.host:
            raise NativeLaneError("actual stock host executable differs")
        return {"pid": process.pid, "mapped_artifacts": {key: artifacts[key] for key in keys}}

    def start_host(self, name, *, proxy=False):
        root = self.directory / name
        root.mkdir(mode=0o700)
        docroot = root / "htdocs"
        docroot.mkdir(mode=0o700)
        for path, payload in (("health.txt", b"stock-backend-health"), ("empty.txt", b""),
                              ("p3.txt", b"stock-p3-marker"), ("p4.txt", b"stock-p4-marker")):
            target = docroot / path
            _private_file(target, payload.decode())
            self.input(target)
        uploads = root / "uploads"
        uploads.mkdir(mode=0o700)
        port = free_port()
        access = root / "access.log"
        configuration = root / "lighttpd.conf"
        lines = [
            'server.modules = ( "mod_accesslog", "mod_staticfile"' +
                (', "mod_proxy" )' if proxy else ' )'),
            f'server.document-root = "{docroot}"', 'server.bind = "127.0.0.1"',
            f'server.port = {port}', f'server.errorlog = "{root / "error.log"}"',
            f'server.pid-file = "{root / "host.pid"}"',
            f'server.upload-dirs = ( "{uploads}" )',
            'mimetype.assign = ( ".txt" => "text/plain" )',
            f'accesslog.filename = "{access}"',
            'accesslog.format = "%{x-request-id}i %s %b"',
            'server.max-keep-alive-requests = 0',
        ]
        if proxy:
            lines += ['server.stream-request-body = 2', 'server.stream-response-body = 2',
                'proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => ' +
                str(self.origin.server_port) + ' ) ) )']
        _private_file(configuration, "\n".join(lines) + "\n")
        self.input(configuration)
        self.stage(name + "-configuration", [str(self.host), "-tt", "-m",
                   str(self.host.parent), "-f", str(configuration)])
        process = self.launch(name, [str(self.host), "-D", "-m", str(self.host.parent),
                                    "-f", str(configuration)])
        self.ready(process, port, name)
        evidence = self.host_maps(process, proxy=proxy)
        self.receipt.setdefault("hosts", []).append({"name": name,
            "configuration": str(configuration), "generated_fixture": True,
            "parent_canonical_template_claimed": False, "proxy_fixture": proxy,
            "initial_mappings": evidence})
        return process, port, access

    def start_service(self, name, config, upstream):
        port = free_port()
        receipt = config.parent / "snapshot.json"
        binding = sha256((self.directory.name + ":" + name).encode())
        environment = {key: value for key, value in self.environment.items()
                       if not key.startswith("LIGHTTPD_STOCK_") and
                       not key.startswith("STOCK_SIDECAR_RECEIPT_")}
        environment.update(MSCONNECTOR_LIGHTTPD_STOCK_RUN_ID=self.directory.name,
            STOCK_SIDECAR_RECEIPT_PATH=str(receipt), STOCK_SIDECAR_RECEIPT_BINDING=binding)
        process = self.launch(name, [str(self.binary), "--config", str(config),
            "--listen", f"127.0.0.1:{port}", "--upstream", f"127.0.0.1:{upstream}",
            "--spool-directory", str(config.parent), "--spool-capacity-bytes", "16777216",
            "--spool-free-reserve-bytes", "1048576", "--timeout-ms", "5000"], environment)
        self.ready(process, port, name, sidecar=True)
        if Path(f"/proc/{process.pid}/exe").resolve(strict=True) != self.binary:
            raise NativeLaneError("actual service executable differs")
        mappings = _loaded_artifacts(process.pid, self.receipt["artifacts"])
        return process, port, receipt, binding, mappings

    def snapshot(self, path):
        deadline = time.monotonic() + 2
        while not path.exists():
            if time.monotonic() >= deadline:
                raise NativeLaneError("final live snapshot receipt is missing")
            time.sleep(0.01)
        return private_json(path, 4095)

    def events(self, path):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or \
                info.st_mode & 0o077 or info.st_size > 1024 * 1024:
            raise NativeLaneError("original event file is not private/bounded")
        raw = path.read_bytes()
        if not raw.endswith(b"\n") or len(raw) > 1024 * 1024:
            raise NativeLaneError("original event file is incomplete/bounded")
        return [decode_json(line) for line in raw.splitlines()]

    def identity(self, process):
        self.counter += 1
        return f"lt-{process.pid}-{self.counter}"

    def record(self, name, identity, observed, expected):
        if observed["status"] != expected["status"] or observed["body"] != expected["body"] or \
                observed["message_framing_complete"] is not True:
            raise NativeLaneError("actual catalog status/body/framing differs")
        self.receipt["checks"].append({"name": name, "transaction_id": identity,
            "status": "PASS", "observed": self.public(observed, expected["body"])})

    @staticmethod
    def public(observed, expected):
        return {**{key: value for key, value in observed.items() if key != "body"},
                "body_bytes": len(observed["body"]), "body_sha256": sha256(observed["body"]),
                "fixture_payload_complete": observed["body"] == expected}

    def finish_scenario(self, name, process, events_path, expectations, snapshot):
        mappings = _loaded_artifacts(process.pid, self.receipt["artifacts"])
        self.stop(name, process)
        rows = self.events(events_path)
        expected_ids = {item["identity"] for item in expectations}
        if {row.get("transaction_id") for row in rows} != expected_ids:
            raise NativeLaneError("missing or unexpected original transaction")
        previous = 0
        results = []
        offset = 0
        for expected in expectations:
            identity = expected["identity"]
            group = [row for row in rows if row.get("transaction_id") == identity]
            if rows[offset:offset + len(group)] != group:
                raise NativeLaneError("sequential fixture transaction events were interleaved")
            offset += len(group)
            result = verify_events(group, identity=identity, run_id=self.directory.name,
                phases=expected["phases"], action=expected["action"],
                visible=expected["visible"], rule=expected["rule"],
                error=expected["error"], committed=expected["committed"],
                previous_hash=previous)
            previous = result["final_event_hash"]
            results.append({"transaction_id": identity, **result})
        self.scenarios.append({"name": name, "service_pid": process.pid,
            "final_loaded_artifacts": mappings, "original_event_evidence": results,
            "snapshot": snapshot})

    def catalog_case(self, case, upstream, catalog):
        root = self.directory / case.name
        root.mkdir(mode=0o700)
        rules, events, configuration = catalog.write_case_runtime_inputs(root, case)
        self.input(rules)
        self.input(configuration)
        name = case.name + "-service"
        process, port, path, binding, mappings = self.start_service(name, configuration, upstream)
        identity = self.identity(process)
        observed = exchange(port, case.request, identity)
        self.record(case.name, identity, observed,
                    {"status": case.expected_status, "body": case.expected_body})
        self.expected_backend[identity] = case.expected_backend_requests
        snapshot = self.snapshot(path)
        verify_snapshot(snapshot, identity=identity, binding=binding,
            allow=case.expected_engine_decision == "allow",
            request_bytes=catalog.expected_snapshot_request_bytes(case),
            response_bytes=len(case.expected_body) if case.expected_response_committed else 0,
            phases=list(case.expected_phase_sequence), decision=case.expected_engine_decision,
            contract_action=case.expected_contract_action, error_class=case.expected_error_class)
        expected = [{"identity": identity,
            "phases": PHASES[:len(case.expected_phase_sequence)],
            "action": None if case.expected_actual_action == "allow" else case.expected_actual_action,
            "visible": 0 if case.expected_actual_action == "abort_connection" else case.expected_status,
            "rule": case.expected_rule_id, "error": case.expected_error_class != "none",
            "committed": case.expected_response_committed}]
        if case.name.startswith("p4_"):
            follow = self.identity(process)
            health = exchange(port, catalog.http_request("GET", "/health.txt"), follow)
            self.record(case.name + "-recovery", follow, health,
                        {"status": 200, "body": b"stock-backend-health"})
            self.expected_backend[follow] = 1
            expected.append({"identity": follow, "phases": PHASES, "action": None,
                "visible": 200, "rule": None, "error": False, "committed": True})
            if self.snapshot(path) != snapshot:
                raise NativeLaneError("one-shot snapshot was replaced by the follow-up")
        if mappings != _loaded_artifacts(process.pid, self.receipt["artifacts"]):
            raise NativeLaneError("service mapping changed during actual host exchange")
        self.finish_scenario(name, process, events, expected, snapshot)

    def proxy_case(self, name, mode, upstream, *, reject=False, partial=False,
                   late=False, chunked=False, payload=b""):
        root = self.directory / name
        root.mkdir(mode=0o700)
        rules = PROXY_RULES
        if reject:
            rules = rules.replace("SecResponseBodyLimit 4194304", "SecResponseBodyLimit 8")
        if partial:
            rules = rules.replace("SecRequestBodyLimit 4194304", "SecRequestBodyLimit 8")
            rules = rules.replace("SecRequestBodyNoFilesLimit 4194304", "SecRequestBodyNoFilesLimit 8")
            rules = rules.replace("SecRequestBodyLimitAction Reject", "SecRequestBodyLimitAction ProcessPartial")
        rules_path, events, configuration = root / "rules.conf", root / "events.jsonl", root / "runtime.conf"
        _private_file(rules_path, rules)
        _private_file(configuration,
            f"enabled=on\nrules_file={rules_path}\ntransaction_id_header=x-request-id\n"
            f"request_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode={mode}\n"
            f"event_path={events}\nmax_event_json_bytes=16384\n")
        self.input(rules_path)
        self.input(configuration)
        label = name + "-service"
        process, port, receipt, binding, _maps = self.start_service(label, configuration, upstream)
        identity = self.identity(process)
        barrier = Barrier() if late else None
        if barrier:
            self.origin.barriers[identity] = barrier
        request = b"GET " + (b"/limit" if reject else b"/late") + b" HTTP/1.1\r\nHost: stock.test\r\nConnection: close\r\n\r\n"
        if payload:
            request = b"POST /replay HTTP/1.1\r\nHost: stock.test\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n"
            if chunked:
                request += b"Transfer-Encoding: chunked\r\n\r\n"
                for offset in range(0, len(payload), 2048):
                    chunk = payload[offset:offset + 2048]
                    request += f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"
                request += b"0\r\n\r\n"
            else:
                request += f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload
        observed = exchange(port, request, identity, barrier=barrier)
        expected_body = PREFIX + (LIMIT_TAIL if reject else TAIL) if late else ORDINARY
        incomplete = late and (reject or mode == "strict")
        verify_physical(observed, expected_body, incomplete=incomplete, late=late)
        self.receipt["checks"].append({"name": name, "transaction_id": identity,
            "status": "PASS", "observed": self.public(observed, expected_body)})
        self.expected_backend[identity] = 1
        snapshot = self.snapshot(receipt)
        expected_phases = ["P1", "P2", "P3", "P4"]
        if reject and snapshot.get("response_body_finished") is False:
            # An append-time native Reject is not a fabricated P4 EOS.
            expected_phases = ["P1", "P2", "P3"]
        verify_snapshot(snapshot, identity=identity, binding=binding,
            allow=not late, request_bytes=len(payload),
            response_bytes=None if reject else len(expected_body), phases=expected_phases,
            decision="block" if late else "allow", contract_action="deny" if late else "allow",
            error_class="body_limit" if reject else "none")
        if late and snapshot.get("response_committed") is not True:
            raise NativeLaneError("late snapshot lost actual response commitment")
        if reject and snapshot.get("response_body_finished") is False and \
                snapshot.get("last_completed_phase") != "P3":
            raise NativeLaneError("append Reject invented response EOS")
        expected = [{"identity": identity, "phases": PHASES,
            "action": "abort_connection" if incomplete else "log_only" if late else None,
            "visible": 0 if incomplete else 200,
            "rule": "993004" if late and not reject else None,
            "error": reject, "committed": True}]
        if late:
            follow = self.identity(process)
            health = exchange(port, b"HEAD /health HTTP/1.1\r\nHost: stock.test\r\nConnection: close\r\n\r\n", follow)
            self.record(name + "-recovery", follow, health, {"status": 200, "body": b""})
            self.expected_backend[follow] = 1
            expected.append({"identity": follow, "phases": PHASES, "action": None,
                "visible": 200, "rule": None, "error": False, "committed": True})
            if self.snapshot(receipt) != snapshot:
                raise NativeLaneError("one-shot late snapshot was replaced")
        with self.origin.lock:
            replay = [row for row in self.origin.observed if row["transaction_id"] == identity]
        if replay != [{"transaction_id": identity, "request_bytes": len(payload),
                       "request_sha256": sha256(payload)}]:
            raise NativeLaneError("actual origin did not receive the complete spooled request")
        self.finish_scenario(label, process, events, expected, snapshot)

    def prepare_native_host(self):
        review_path = self.args.lighttpd_build_review
        if _artifact(review_path)["sha256"] != self.args.lighttpd_build_review_sha256:
            raise NativeLaneError("selected local host-build review differs")
        if review_path.stat().st_size > 65536:
            raise NativeLaneError("host-build review exceeds its bound")
        review = decode_json(review_path.read_text())
        self.input(review_path)
        contract_path = self.input(self.context.connector / "connectors/lighttpd/lighttpd-version.contract")
        contract = dict(line.split("=", 1) for line in contract_path.read_text().splitlines()
                        if line and not line.startswith("#"))
        if review.get("version") != contract.get("LIGHTTPD_VERSION") or \
                review.get("sha256") != contract.get("LIGHTTPD_SHA256") or \
                review.get("archive_url") != contract.get("LIGHTTPD_DOWNLOAD_URL") or \
                review.get("owned_or_third_party_c_source_changed") is not False:
            raise NativeLaneError("reviewed stock host differs from selected source contract")
        for name in ("lighttpd", "mod_accesslog.so", "mod_proxy.so"):
            record = review["artifacts"][name]
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("selected stock artifact differs from its reviewed build")
            self.receipt["artifacts"][name] = record
        self.host = Path(self.receipt["artifacts"]["lighttpd"]["path"])
        if any(Path(review["artifacts"][name]["path"]).parent != self.host.parent
               for name in ("mod_accesslog.so", "mod_proxy.so")):
            raise NativeLaneError("selected stock modules do not share the build root")
        self.stage("lighttpd-version", [str(self.host), "-V"])
        version = (self.directory / "lighttpd-version.stdout").read_text()
        if not version.startswith(f"lighttpd/{contract['LIGHTTPD_VERSION']} "):
            raise NativeLaneError("actual stock host release differs")
        self.receipt["host_version"] = version.strip()
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.args.modsecurity_version) is None:
            raise NativeLaneError("explicit native SDK version is invalid")
        for variable in ("MODSECURITY_INCLUDE_DIR", "MODSECURITY_LIB_DIR"):
            value = self.environment.get(variable, "")
            path = Path(value)
            if not value or not path.is_absolute() or ".." in path.parts or not path.is_dir():
                raise NativeLaneError("native SDK requires explicit absolute include/library roots")
        target = rust_invoke._cargo_target_dir(self.context) / "lighttpd-host"
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.environment["CARGO_TARGET_DIR"] = str(target)
        self.stage("rust-compiler", ["rustc", "--version", "--verbose"])
        self.receipt["rust_compiler"] = (self.directory / "rust-compiler.stdout").read_text().strip()
        self.stage("service-build", ["cargo", "build", "--locked", "-p",
            "modsecurity-connector-lighttpd", "--bin", "lighttpd_stock_sidecar",
            "--manifest-path", str(self.context.connector / "Cargo.toml")], timeout=300)
        self.binary = target / "debug/lighttpd_stock_sidecar"
        self.receipt["artifacts"]["module"] = _artifact(self.binary)
        library = (Path(self.environment["MODSECURITY_LIB_DIR"]) / "libmodsecurity.so").resolve(strict=True)
        self.receipt["artifacts"]["libmodsecurity"] = _artifact(library)
        self.stage("service-loader", ["ldd", str(self.binary)])
        libraries = {Path(path).resolve(strict=True) for path in re.findall(
            r"\blibmodsecurity\S*\s+=>\s+(\S+)",
            (self.directory / "service-loader.stdout").read_text())}
        if libraries != {library}:
            raise NativeLaneError("service loader differs from the selected SDK")
        self.stage("sdk-identity", ["cargo", "test", "--locked", "-p", "modsecurity-rs",
            "--test", "engine_lifecycle", "engine_is_libmodsecurity_3_0_18_or_newer",
            "--", "--exact", "--nocapture"], timeout=180)
        diagnostic = (self.directory / "sdk-identity.stderr").read_text()
        match = re.search(r"LIBMODSECURITY_RUNTIME_VERSION=([0-9]+\.[0-9]+\.[0-9]+)", diagnostic)
        if match is None or match[1] != self.args.modsecurity_version:
            raise NativeLaneError("actual modsecurity-rs SDK identity differs")
        self.receipt["sdk_identity_probe_version"] = match[1]
        self.stage("host-context", [sys.executable, "-P", "-m",
            "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
            "--execution-context-only", "--profile", PROFILE,
            "--runtime-root", str(self.directory), "--output-dir", str(self.directory / "preflight")])

    def execute(self):
        self.prepare_native_host()
        catalog_path = self.input(self.context.tests /
            "connector_suite/adapters/lighttpd/harness/run_stock_sidecar_real_backend.py")
        catalog = importlib.import_module("adapters.lighttpd.harness.run_stock_sidecar_real_backend")
        if Path(catalog.__file__).resolve(strict=True) != catalog_path:
            raise NativeLaneError("canonical case source differs")
        verify_catalog_selection(catalog.REAL_BACKEND_CASES)
        self.expected_backend = Counter()
        host, port, access = self.start_host("static-host")
        for case in catalog.REAL_BACKEND_CASES:
            self.catalog_case(case, port, catalog)
        head = replace(catalog.REAL_BACKEND_CASES[0], name="head",
            request=catalog.http_request("HEAD", "/health.txt"), expected_body=b"")
        self.catalog_case(head, port, catalog)
        self.receipt["hosts"][0]["final_mappings"] = self.host_maps(host, proxy=False)
        self.stop("static-host", host)
        self.access_paths = [access]
        self.origin = Origin()
        self.origin_thread = threading.Thread(target=self.origin.serve_forever,
                                               name="lighttpd-native-origin")
        self.origin_thread.start()
        proxy, port, access = self.start_host("proxy-host", proxy=True)
        self.proxy_case("p4-off", "off", port, late=True)
        self.proxy_case("p4-safe", "safe", port, late=True)
        self.proxy_case("p4-strict", "strict", port, late=True)
        self.proxy_case("native-reject-safe", "safe", port, late=True, reject=True)
        self.proxy_case("large-replay", "off", port, payload=b"x" * (1024 * 1024 + 17))
        self.proxy_case("partial-replay", "off", port, partial=True, payload=b"x" * 65537)
        self.proxy_case("chunked-replay", "off", port, chunked=True, payload=b"x" * 65537)
        self.receipt["hosts"][1]["final_mappings"] = self.host_maps(proxy, proxy=True)
        self.stop("proxy-host", proxy)
        self.access_paths.append(access)
        self.receipt["profile_configuration"] = {
            "architecture": "client -> Rust traffic-owning sidecar -> unmodified lighttpd",
            "downstream": "http1_loopback", "canonical_cli": True,
            "proxy_fixture_origin": "bounded loopback HTTP server",
            "protected_attestation_profile_claimed": False,
            "native_patched_plugin_qualified": False, "cpu_multicore_qualified": False}
        return 0

    def cleanup(self):
        failures = []
        if self.origin is not None:
            for barrier in self.origin.barriers.values():
                barrier.release.set()
        for name, process in reversed(self.children):
            try:
                self.stop(name, process)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                failures.append(type(error).__name__)
        if self.origin is not None:
            self.origin.shutdown()
            self.origin.server_close()
            self.origin_thread.join(timeout=3)
            self.receipt["cleanup"]["origin_thread_gone"] = not self.origin_thread.is_alive()
            if self.origin_thread.is_alive():
                failures.append("origin_thread_survived")
        if failures:
            raise NativeLaneError("owned host/service/origin cleanup failed")

    def verify_final(self):
        self.bindings()
        for record in self.receipt["artifacts"].values():
            if _artifact(Path(record["path"])) != record:
                raise NativeLaneError("selected host/service/SDK artifact changed")
        observed = Counter()
        for path in self.access_paths:
            raw = path.read_bytes()
            if len(raw) > 1024 * 1024:
                raise NativeLaneError("stock access log exceeds fixture bound")
            for line in raw.decode().splitlines():
                fields = line.split()
                if len(fields) != 3 or fields[0] not in self.expected_backend:
                    raise NativeLaneError("unowned stock backend request")
                observed[fields[0]] += 1
        if observed != self.expected_backend:
            raise NativeLaneError("actual backend admission differs from P2 acceptance")
        if self.origin.errors:
            raise NativeLaneError("controlled origin reported an error")
        self.receipt["backend_requests"] = dict(observed)
        self.receipt["origin_observations"] = self.origin.observed
        self.receipt["original_transactions"] = sum(len(s["original_event_evidence"])
                                                   for s in self.scenarios)
        self.receipt["original_events"] = sum(row["events"] for scenario in self.scenarios
                                             for row in scenario["original_event_evidence"])
        self.receipt["runtime_inputs"] = {str(path): digest for path, digest in self.inputs.items()}
        self.receipt["status"] = "PASS"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lighttpd-build-review", type=Path, required=True)
    parser.add_argument("--lighttpd-build-review-sha256", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    args = parser.parse_args(argv)
    previous_term = signal.signal(signal.SIGTERM, active._termination_requested)

    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("actual stock-lighttpd native lane", 600)

    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    lane = None
    code = 2
    try:
        lane = Lane(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit) as interruption:
        code = interruption.code if isinstance(interruption, SystemExit) and \
            isinstance(interruption.code, int) else 130
        if lane:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except subprocess.TimeoutExpired:
        code = 124
        if lane:
            lane.receipt.update(status="FAIL", reason="bounded_stage_timeout")
    except (ValueError, OSError, KeyError, subprocess.SubprocessError,
            http.client.HTTPException) as error:
        code = 1
        if lane:
            lane.receipt.update(status="FAIL", reason=type(error).__name__,
                                diagnostic_detail=str(error)[:512])
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane:
            try:
                lane.cleanup()
            except (ValueError, OSError, subprocess.SubprocessError):
                lane.receipt.update(status="FAIL", cleanup_error=True)
                code = 1
            if code == 0:
                try:
                    lane.verify_final()
                except (ValueError, OSError) as error:
                    lane.receipt.update(status="FAIL", reason=type(error).__name__,
                                        diagnostic_detail=str(error)[:512])
                    code = 1
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native stock-lighttpd lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL,
                max(0.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
