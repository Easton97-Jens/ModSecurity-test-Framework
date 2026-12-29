"""Explicit real Traefik forwardAuth P1/P2 originals, with private MTP1 proof.

One fresh service/host per case preserves the original fallback traefik-1 ID.
Owner evidence is source plus run, not a PID encoded by that ID or a trace.
This lane supplies no Allow, MRC1-response, P3/P4 or full-profile qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from connector_native_tests import catalog_cases, native_common, rust_invoke
from connector_native_tests import traefik_wasm as sdk
from connector_native_tests.traefik_service_lifecycle import service_report
from connector_native_tests.traefik_wasm_mse1 import physical_directory, finish_process
from connector_native_tests.traefik_wasm_mse1_fixture import original_client
from connector_native_tests.native_common import NativeLane, NativeLaneError, _artifact
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "traefik-rust-forwardauth-host-p1p2"
CASE_PATHS = tuple(Path("tests/cases/no-crs-baseline") / (name + ".yaml") for name in (
    "deny_header_marker_403", "deny_request_body_marker_403"))
TOKEN_HEADER = "X-Msconnector-Trusted-Reservation"
MAX_RAW = 1024 * 1024
TTL = 5.0
IO = 1.0


def require(condition, message):
    if not condition:
        raise NativeLaneError(message)


def select_cases(paths, framework):
    expected = tuple((framework / path).resolve(strict=True) for path in CASE_PATHS)
    observed = tuple((path if path.is_absolute() else framework / path).resolve(strict=True)
                     for path in paths)
    require(observed == expected, "forwardAuth host requires exactly the ordered two original P1/P2 denials")
    return tuple(catalog_cases.load_cases(paths, framework))


def materialize_original(selected, directory, preamble):
    selected.verify_unchanged()
    rules, audit, events = (directory / name for name in ("rules.conf", "audit.log", "events.jsonl"))
    audit_dir = directory / "audit"
    audit_dir.mkdir(mode=0o700)
    catalog_cases.core.write_rules_file(selected.document, rules, output_root=directory,
        audit_log_file=audit, audit_log_dir=audit_dir, rules_preamble_file=preamble)
    native_common._private_file(audit, "")
    rules.chmod(0o600)
    config = directory / "runtime.conf"
    native_common._private_file(config, f"enabled=on\nrules_file={rules}\n"
        "request_body_mode=buffered\nresponse_body_mode=streaming\nphase4_mode=safe\n"
        f"default_block_status=403\ndefault_error_status=500\nevent_path={events}\n")
    return {"rules": rules, "audit": audit, "events": events, "config": config,
            "preamble": _artifact(preamble)}


def host_config(directory, front, admin, origin, auth, token):
    ports = (front, admin, origin, auth)
    require(all(type(port) is int and 0 < port < 65536 for port in ports)
            and len(set(ports)) == 4, "host listeners must be distinct bounded ports")
    require(isinstance(token, str) and re.fullmatch(r"[0-9a-f]{64}", token) is not None,
            "private reservation capability differs")
    static = {"global": {"checkNewVersion": False, "sendAnonymousUsage": False},
        "log": {"level": "INFO", "format": "json"},
        "api": {"insecure": True, "dashboard": False},
        "entryPoints": {"web": {"address": f"127.0.0.1:{front}", "transport": {
            "lifeCycle": {"graceTimeOut": "1s"}, "respondingTimeouts": {
                "readTimeout": "3s", "writeTimeout": "3s", "idleTimeout": "1s"}}},
            "traefik": {"address": f"127.0.0.1:{admin}"}},
        "providers": {"file": {"filename": str(directory / "dynamic.json"), "watch": False}}}
    dynamic = {"http": {"routers": {"forwardauth": {"entryPoints": ["web"],
        "rule": "PathPrefix(`/`)", "middlewares": ["private-reservation", "authorization"],
        "service": "origin"}}, "middlewares": {
            "private-reservation": {"headers": {"customRequestHeaders": {TOKEN_HEADER: token}}},
            "authorization": {"forwardAuth": {"address": f"http://127.0.0.1:{auth}/authorize",
                "trustForwardHeader": False, "preserveRequestMethod": True,
                "forwardBody": True, "maxBodySize": 4096,
                "authRequestHeaders": ["X-Modsec-Smoke", "Content-Type", "Content-Length", TOKEN_HEADER]}}},
        "services": {"origin": {"loadBalancer": {
            "servers": [{"url": f"http://127.0.0.1:{origin}"}]}}}}}
    return static, dynamic


def reservation_frame(run, case, connection):
    payload = bytearray()
    for text in (run, case, connection):
        require(isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", text) is not None,
                "invalid private provenance identifier")
        raw = text.encode("ascii")
        payload.extend(struct.pack("!H", len(raw)) + raw)
    payload.append(0)  # Existing MTP1 v1 cannot attest physical connection reuse.
    return b"MTP1\x01\x01\0\0" + struct.pack("!I", len(payload)) + payload


def decode_result(frame, operation):
    size = {1: 65, 2: 67}.get(operation)
    require(type(operation) is int and size is not None and isinstance(frame, bytes)
            and len(frame) == 12 + size
            and frame[:12] == b"MTP1\x01\x80\0\0" + struct.pack("!I", size)
            and frame[12] == 0, "private provenance result framing differs")
    if operation == 1:
        require(re.fullmatch(b"[0-9a-f]{64}", frame[13:]) is not None,
                "private provenance capability differs")
        return frame[13:].decode("ascii")
    require(frame[13:15] == struct.pack("!H", 403) and frame[15:] == bytes(64),
            "original denial confirmation or absent response handle differs")
    return 403


class Reservation:
    """Existing bounded MTP1 RESERVE/QUERY, never a new engine or decoder."""
    def __init__(self, peer, owner, *, clock=time.monotonic):
        self.peer, self.clock = peer, clock
        self.state, self.deadline = "new", None
        try:
            actual = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            require(len(owner) == 3 and all(type(x) is int and x >= 0 for x in owner)
                    and owner[0] > 0 and actual == owner, "private socket owner differs from actual service")
            self.owner = actual
        except (ValueError, OSError, struct.error):
            self.close()
            raise NativeLaneError("private socket owner differs from actual service") from None

    @classmethod
    def connect(cls, path, owner):
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(IO)
            peer.connect(str(path))
            return cls(peer, owner)
        except (ValueError, OSError):
            peer.close()
            raise

    def close(self):
        self.state = "closed"
        self.peer.close()

    def remaining(self):
        remaining = self.deadline - self.clock() if self.deadline is not None else 0
        if remaining <= 0:
            self.close()
            raise NativeLaneError("original private reservation TTL expired")
        return remaining

    def _exchange(self, frame, operation):
        deadline = min(self.deadline, self.clock() + IO)
        def budget():
            remaining = deadline - self.clock()
            require(remaining > 0, "original private provenance I/O deadline expired")
            self.peer.settimeout(remaining)
        def exact(size):
            output = bytearray()
            while len(output) < size:
                budget()
                value = self.peer.recv(size - len(output))
                require(bool(value), "private provenance reply ended early")
                output.extend(value)
            return bytes(output)
        budget()
        self.peer.sendall(frame)
        header = exact(12)
        expected = 65 if operation == 1 else 67
        require(header == b"MTP1\x01\x80\0\0" + struct.pack("!I", expected),
                "private provenance result header differs")
        return decode_result(header + exact(expected), operation)

    def reserve(self, run, case, connection):
        try:
            require(self.state == "new", "private reservation cannot be repeated")
            self.deadline = self.clock() + TTL
            token = self._exchange(reservation_frame(run, case, connection), 1)
            self.state = "reserved"
            return token
        except (ValueError, OSError):
            self.close()
            raise

    def query(self):
        try:
            require(self.state == "reserved", "private confirmation is missing or repeated")
            self.remaining()
            result = self._exchange(b"MTP1\x01\x02\0\0" + bytes(4), 2)
            self.state = "queried"
            return result
        except (ValueError, OSError):
            self.close()
            raise


def verify_events(rows, selected, run_id, correlation):
    selected.verify_unchanged()
    phases = (["request_headers", "logging"] if selected.phase == "phase1"
              else ["request_headers", "request_body", "logging"])
    require(isinstance(rows, list) and len(rows) == len(phases), "original event/transaction count differs")
    previous = 0
    for number, (row, phase) in enumerate(zip(rows, phases, strict=True), 1):
        expected = {"connector": "traefik", "integration_mode": "forwardAuth",
            "transaction_id": "traefik-1", "run_id": run_id,
            "transport_case_id": selected.case_id, "connection_id": correlation,
            "connection_reused": False, "sequence": number, "previous_event_hash": previous,
            "phase": phase, "cancelled": False, "client_disconnected": False,
            "upstream_disconnected": False, "connection_aborted": False}
        require(isinstance(row, dict) and all(type(row.get(k)) is type(v) and row[k] == v
                for k, v in expected.items()), "original native identity/phase/sequence differs")
        value = row.get("event_hash")
        try:
            require(type(value) is int and 0 < value < 2**64
                    and event_integrity_hash(row, previous) == value, "original Common event hash differs")
        except (RuntimeError, TypeError, KeyError) as error:
            raise NativeLaneError("original Common event projection differs") from error
        previous = value
        cleanup, decision = number == len(phases), number == len(phases) - 1
        fields = ({"event": "transaction_cleanup", "status": "ok", "cleanup_reason": "normal"}
                  if cleanup else {"event": "engine_decision", "status": "blocked",
                    "rule_id": str(selected.expect["rule_id"]), "http_status": 403,
                    "action": "deny", "requested_action": "deny",
                    "reason": "ModSecurity rule requested an intervention"} if decision
                  else {"event": "phase_complete", "status": "ok"})
        require(all(row.get(k) == v for k, v in fields.items()), "original native decision or normal cleanup differs")
        require(not row.get("actual_action") and row.get("visible_http_status", 0) == 0,
                "authorization reply invents a physical host outcome")
        if not cleanup:
            require(row.get("method") == selected.document["request"]["method"]
                    and row.get("uri") == selected.document["request"]["path"], "original request method/URI differs")
        if phase == "request_body":
            size = len(catalog_cases.core.request_body_bytes(selected.document))
            require(row.get("body_bytes_seen") == size and row.get("body_bytes_inspected") == size,
                    "original buffered request byte accounting differs")
    return {"transaction_id": "traefik-1", "events": len(rows), "normal_cleanups": 1,
            "owner_proof": "source_plus_run", "original_hashes_verified": True}


def verify_origin(state):
    require(isinstance(state, dict) and isinstance(state.get("requests"), list)
            and isinstance(state.get("errors"), list) and not state["requests"] and not state["errors"],
            "original denial needs actual zero-Origin evidence")
    return 0


def verify_controller(output):
    observed = service_report(output)
    require(observed == dict(accepted=1, completed=1, failed=0, observers=0,
            observer_frames=0, observer_errors=0, forced_shutdown=0), "authorization quota/drain accounting differs")
    return observed


def verify_cleanup(record):
    for name in ("host", "service"):
        require(record.get(name) == {"exit_code": 0, "forced": False, "group_gone": True},
                "original host/service did not stop cleanly")
    require(all(record.get(name) is True for name in ("origin_thread_gone", "origin_workers_gone",
            "socket_paths_removed", "ports_gone")), "owned native resources survived")


def ready_host(process, admin, remaining, *, records=None):
    records = [] if records is None else records
    while True:
        require(process.poll() is None, "actual Traefik exited before readiness")
        budget = min(0.3, remaining())
        client = http.client.HTTPConnection("127.0.0.1", admin, timeout=budget)
        try:
            client.request("GET", "/api/http/routers/forwardauth@file")
            response = client.getresponse()
            raw = response.read(32769)
            require(len(raw) <= 32768, "admin readiness metadata exceeds bound")
            records.append({"scope": "admin_control_http", "port": admin, "status": response.status,
                            "body_sha256": hashlib.sha256(raw).hexdigest()})
            value = json.loads(raw) if response.status == 200 else {}
            require(value.get("status") != "disabled", "actual forwardAuth router is disabled")
            if response.status == 200 and value.get("status") == "enabled":
                return records
        except (OSError, http.client.HTTPException):
            records.append({"scope": "admin_control_http", "port": admin, "status": "unavailable"})
        finally:
            client.close()
        time.sleep(min(0.02, remaining()))


def read_bounded(path, maximum=MAX_RAW):
    with path.open("rb") as source:
        raw = source.read(maximum + 1)
    require(len(raw) <= maximum, "native evidence exceeds its bound")
    return raw


def is_elf(path):
    with path.open("rb") as source:
        return source.read(4) == b"\x7fELF"


def ports_gone(ports):
    raw = read_bounded(Path("/proc/net/tcp"))
    listeners = {int(fields[1].split(b":")[1], 16) for line in raw.splitlines()[1:]
                 if len(fields := line.split()) > 3 and fields[3] == b"0A"}
    return not listeners.intersection(ports)


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        with self.server.state_lock:
            self.server.state["requests"].append({"method": self.command, "path": self.path})
        self.send_response(502)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_GET
    do_HEAD = do_GET


class Lane(NativeLane):
    def __init__(self, args):
        context = ConnectorContext.from_environment()
        self.selected = select_cases(args.case, context.tests)  # Before all artifacts/build/host preparation.
        require(os.environ.get("ON_DEMAND_TESTS") == "1" and args.traefik_version == "3.8.3"
                and re.fullmatch(r"[0-9a-f]{64}", args.traefik_sha256) is not None,
                "explicit current Traefik host selection is required")
        require(args.compiler_version in {"1.100.1", "1.90.0"}, "select an existing physical compiler")
        super().__init__(args, profile=PROFILE, prefix="traefik-forwardauth-host-", stop_signal=signal.SIGTERM)
        self.toolchain = physical_directory(args.toolchain_root)
        self.sdk = physical_directory(args.sdk_prefix)
        self.cargo_home = physical_directory(args.cargo_home)
        self.target = physical_directory(args.target_root, private=True)
        require(not any(self.target.iterdir()), "each compiler requires a fresh own target")
        self.socket_parent = physical_directory(args.socket_parent, private=True)
        self.socket_root = None
        self.children = []
        self.preamble = context.tests / "tests/rules/no-crs-baseline.conf"
        self.receipt.update(cases=[], evidence_kind="real_forwardauth_original_denials",
            full_profile_acceptance=False, owner_proof="source_plus_run", data_http_count=0,
            control_http_count=0, original_cases=[case.binding() for case in self.selected])
        for path in [args.traefik_binary, self.preamble, self.sdk / "include/modsecurity/modsecurity.h",
                     (self.sdk / "lib/libmodsecurity.so").resolve(strict=True),
                     *(self.toolchain / name for name in ("cargo", "rustc", "rustdoc")),
                     *(case.path for case in self.selected)]:
            self.record_input(path)
        self.receipt["artifacts"] = {"traefik": _artifact(args.traefik_binary),
            "libmodsecurity": _artifact((self.sdk / "lib/libmodsecurity.so").resolve(strict=True))}
        require(self.receipt["artifacts"]["traefik"]["sha256"] == args.traefik_sha256
                and is_elf(args.traefik_binary), "actual Traefik ELF differs")
        require("#define MODSECURITY_VERSION_NUM 30190100" in read_bounded(
                self.sdk / "include/modsecurity/modsecurity.h").decode(), "selected SDK is not3.0.19")
        self.environment.update(CARGO_HOME=str(self.cargo_home), CARGO_NET_OFFLINE="true",
            CARGO_TARGET_DIR=str(self.target / "service"), CARGO_INCREMENTAL="0", RUSTFLAGS="-Dwarnings",
            RUSTC=str(self.toolchain / "rustc"), RUSTDOC=str(self.toolchain / "rustdoc"),
            PATH=str(self.toolchain) + ":/usr/bin:/bin", MODSECURITY_INCLUDE_DIR=str(self.sdk / "include"),
            MODSECURITY_LIB_DIR=str(self.sdk / "lib"))
        self.assertion_sources = {str(path): rust_invoke._source_digest(path)
            for name in ("tests/runners", "tests/normalizers") for path in (context.tests / name).rglob("*.py")}

    def record_input(self, path):
        self.inputs[path] = _artifact(path)["sha256"]
        self.receipt.setdefault("inputs", {})[str(path)] = _artifact(path)

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            require(_artifact(path)["sha256"] == digest, "selected source/artifact/input changed")
        for path, digest in getattr(self, "assertion_sources", {}).items():
            require(rust_invoke._source_digest(Path(path)) == digest, "original assertion source changed")

    def build(self):
        self.stage("compiler", [str(self.toolchain / "rustc"), "--version", "--verbose"])
        compiler = read_bounded(self.directory / "compiler.stdout").decode()
        require(compiler.startswith(f"rustc {self.args.compiler_version} ")
                and f"release: {self.args.compiler_version}\n" in compiler, "physical compiler differs")
        self.receipt["physical_compiler"] = compiler
        self.stage("host-version", [str(self.args.traefik_binary), "version"])
        version = read_bounded(self.directory / "host-version.stdout").decode()
        require(re.search(r"(?m)^Version:\s*3\.8\.3\s*$", version) is not None, "actual host version differs")
        self.stage("service-build", [str(self.toolchain / "cargo"), "build", "--locked", "-p",
            "modsecurity-connector-traefik", "--bin", "traefik_forwardauth_service", "--message-format=json"], 300)
        candidates = []
        for line in read_bounded(self.directory / "service-build.stdout", 8 * MAX_RAW).splitlines():
            value = json.loads(line)
            if value.get("reason") == "compiler-artifact" and value.get("target", {}).get("name") == "traefik_forwardauth_service" and value.get("executable"):
                candidates.append(Path(value["executable"]))
        require(len(candidates) == 1 and candidates[0].resolve(strict=True).is_relative_to(self.target),
                "actual service Cargo producer escaped fresh target")
        self.binary = self.directory / "forwardauth-service"
        with self.binary.open("xb") as output:
            output.write(candidates[0].read_bytes())
            os.fchmod(output.fileno(), 0o500)
        require(is_elf(self.binary), "produced service is not ELF")
        self.receipt["artifacts"]["module"] = _artifact(self.binary)
        self.record_input(self.binary)
        self.stage("sdk-identity", [str(self.toolchain / "cargo"), "test", "--locked", "-p", "modsecurity-rs",
            "--test", "engine_lifecycle", "engine_is_libmodsecurity_3_0_18_or_newer", "--", "--exact", "--nocapture"], 180)
        diagnostic = read_bounded(self.directory / "sdk-identity.stderr").decode()
        require("LIBMODSECURITY_RUNTIME_VERSION=3.0.19" in diagnostic, "actual SDK runtime identity differs")
        self.socket_root = Path(tempfile.mkdtemp(prefix="tfa-", dir=self.socket_parent))
        self.stage("host-context", [sys.executable, "-P", "-m",
            "modsecurity_connector_ci.runtime.common.hostruntime_preflight", "--execution-context-only",
            "--connector", "traefik", "--profile", PROFILE, "--runtime-root", str(self.directory),
            "--output-dir", str(self.directory / "preflight"), "--uds-root", str(self.socket_root),
            "--uds-path", str(self.socket_root / "probe.sock")])

    def launch(self, name, command, directory, environment):
        self.bindings()
        with rust_invoke._open_log(directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(directory / f"{name}.stderr") as err:
                process = subprocess.Popen(list(map(str, command)), cwd=directory, env=environment,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True, umask=0o077)
        self.children.append(process)
        return process

    def owner(self, process, binary):
        require(process.poll() is None and os.getpgid(process.pid) == process.pid
                and Path(f"/proc/{process.pid}/exe").resolve(strict=True) == binary.resolve(strict=True),
                "actual native executable/owned process group differs")
        return process.pid

    def run_case(self, index, selected):
        selected.verify_unchanged()
        directory = self.directory / f"case-{index}"
        directory.mkdir(mode=0o700)
        sockets = self.socket_root / str(index)
        sockets.mkdir(mode=0o700)
        material = materialize_original(selected, directory, self.preamble)
        for name in ("rules", "config"):
            self.record_input(material[name])
        state = {"requests": [], "errors": []}
        result = {"original": selected.binding(), "rules": _artifact(material["rules"]),
            "preamble": material["preamble"], "status": "FAIL", "cleanup": {}}
        self.receipt["cases"].append(result)
        origin = thread = service = host = reservation = None
        ports = []
        success = False
        try:
            origin = sdk.OriginServer(("127.0.0.1", 0), Origin)
            origin.state, origin.state_lock = state, threading.Lock()
            thread = threading.Thread(target=lambda: origin.serve_forever(poll_interval=0.1), daemon=False)
            thread.start()
            ports = [sdk.free_port(), sdk.free_port(), origin.server_port, sdk.free_port()]
            front, admin, origin_port, auth = ports
            require(len(set(ports)) == 4, "fresh listener ports collided")
            environment = dict(self.environment,
                MSCONNECTOR_TRAEFIK_FORWARDAUTH_COMPANION_SOCKET=str(sockets / "mrc.sock"),
                MSCONNECTOR_TRAEFIK_PROVENANCE_SOCKET=str(sockets / "mtp.sock"))
            self.stage(f"case-{index}-config", [str(self.binary), "--check-config", "--config", str(material["config"])])
            command = [self.binary, "--serve", "--config", material["config"], "--listen", f"127.0.0.1:{auth}",
                       "--max-requests", "1", "--max-connections", "1", "--connection-timeout-ms", "1000"]
            service = self.launch("service", command, directory, environment)
            deadline = time.monotonic() + 8
            expected = f"connector=traefik integration_mode=forwardAuth listen=127.0.0.1:{auth} status=ready"
            while expected not in read_bounded(directory / "service.stdout").decode().splitlines():
                require(service.poll() is None and time.monotonic() < deadline, "service stdout readiness failed")
                time.sleep(0.01)
            owner = self.owner(service, self.binary)
            result["service_pid"] = owner
            result["loaded_sdk"] = native_common._loaded_artifacts(owner, {
                "module": self.receipt["artifacts"]["module"],
                "libmodsecurity": self.receipt["artifacts"]["libmodsecurity"]})
            reservation = Reservation.connect(sockets / "mtp.sock", (owner, os.geteuid(), os.getegid()))
            correlation = hashlib.sha256(f"{self.directory.name}:{index}:{owner}".encode()).hexdigest()
            token = reservation.reserve(self.directory.name, selected.case_id, correlation)
            static, dynamic = host_config(directory, front, admin, origin_port, auth, token)
            for name, value in (("static.json", static), ("dynamic.json", dynamic)):
                sdk.private_json(directory / name, value)
                self.record_input(directory / name)
            del token
            host = self.launch("host", [self.args.traefik_binary, "--configFile=" + str(directory / "static.json")],
                               directory, self.environment)
            self.owner(host, self.args.traefik_binary)
            result["host_pid"] = host.pid
            result["admin_control_http"] = []
            result["admin_control_http"] = ready_host(host, admin, reservation.remaining,
                records=result["admin_control_http"])
            reservation.remaining()
            observed = original_client(front, selected)
            result["client"] = {k: v for k, v in observed.items() if k != "body"}
            body = observed.get("body")
            require(isinstance(body, bytes) and len(body) <= 65536,
                    "actual original client body is invalid or exceeds its bound")
            with (directory / "body.bin").open("xb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(body)
            result["client"]["body_sha256"] = hashlib.sha256(body).hexdigest()
            require(observed["status"] == 403 and not observed["truncated"],
                    "actual original client denial/framing differs")
            result["private_confirmation_status"] = reservation.query()
            reservation.close()
            service.wait(timeout=8)
            result["controller"] = verify_controller(read_bounded(directory / "service.stdout").decode())
            require(service.returncode == 0, "service finite quota exit differs")
            raw = read_bounded(material["events"])
            require(raw.endswith(b"\n") and not material["events"].stat().st_mode & 0o077,
                    "original event file is incomplete or public")
            rows = [json.loads(line) for line in raw.splitlines()]
            result["native"] = verify_events(rows, selected, self.directory.name, correlation)
            errors = catalog_cases.assert_observation(selected, observed, body_file=directory / "body.bin",
                audit_file=material["audit"], rows=rows)
            require(not errors, "unchanged original body/audit/rule assertions failed")
            result.update(original_assertions_pass=True, event_file=_artifact(material["events"]),
                          audit_file=_artifact(material["audit"]))
            success = True
        finally:
            if reservation is not None:
                reservation.close()
            cleanup = result["cleanup"]
            for name, process, natural in (("host", host, False), ("service", service, success)):
                try:
                    cleanup[name] = finish_process(process, natural=natural)
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    cleanup[name] = {"error": type(error).__name__, "forced": True,
                        "exit_code": getattr(process, "returncode", None), "group_gone": False}
            try:
                if origin is not None:
                    try:
                        if thread is not None and thread.ident is not None:
                            origin.shutdown()
                    finally:
                        origin.server_close()
                if thread is not None and thread.ident is not None:
                    thread.join(timeout=5)
                cleanup.update(origin_thread_gone=thread is not None and not thread.is_alive(),
                    origin_workers_gone=origin is not None and origin.workers_gone(),
                    socket_paths_removed=not any(sockets.iterdir()), ports_gone=ports_gone(ports))
            except (ValueError, OSError, RuntimeError) as error:
                cleanup["resource_error"] = type(error).__name__
            result["origin_observation"] = state if origin is not None else None
            try:
                if success:
                    result["origin_dispatches"] = verify_origin(result["origin_observation"])
                    verify_cleanup(cleanup)
                    result["status"] = "PASS"
            finally:
                rust_invoke._write_json(directory / "case-summary.json", result)
        self.bindings()
        return result

    def execute(self):
        self.build()
        for index, selected in enumerate(self.selected):
            self.run_case(index, selected)
        self.receipt.update(status="PASS", data_http_count=2, transaction_count=2,
            original_event_count=sum(case["native"]["events"] for case in self.receipt["cases"]),
            normal_cleanups=2, origin_dispatches=0,
            control_http_count=sum(len(case["admin_control_http"]) for case in self.receipt["cases"]))
        return 0

    def cleanup(self):
        for process in reversed(self.children):
            if process.poll() is None:
                finish_process(process)
        require(all(not native_common.active._process_group_exists(process.pid) for process in self.children),
                "owned process group survived final cleanup")
        if self.socket_root is not None:
            for path in self.socket_root.iterdir():
                path.rmdir()
            self.socket_root.rmdir()
        self.receipt["cleanup"] = {"process_groups_gone": True, "private_socket_root_removed": True}


def execution_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, action="append", required=True)
    for name in ("traefik-binary", "toolchain-root", "sdk-prefix", "cargo-home", "target-root", "socket-parent"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("traefik-sha256", "traefik-version", "compiler-version"):
        parser.add_argument("--" + name, required=True)
    return parser.parse_args(argv)


def main(argv=None, *, lane_factory=Lane):
    args = execution_args(argv)
    lane, code = None, 1
    # Refuse unsupported originals before installing handlers or preparing any lane.
    try:
        select_cases(args.case, ConnectorContext.from_environment().tests)
    except (ValueError, OSError):
        return 1
    previous_mask = os.umask(0o077)
    previous = signal.signal(signal.SIGTERM, native_common.active._termination_requested)
    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("actual forwardAuth host lane", 600)
    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    try:
        lane = lane_factory(args)
        code = lane.execute()
    except (KeyboardInterrupt, SystemExit):
        code = 1
        if lane is not None:
            lane.receipt.update(status="FAIL", reason="interrupted")
    except (ValueError, OSError, KeyError, subprocess.SubprocessError, http.client.HTTPException) as error:
        if lane is not None:
            lane.receipt.update(status="FAIL", reason=type(error).__name__)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if lane is not None:
            try:
                lane.cleanup()
                lane.bindings()
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                code = 1
                lane.receipt.update(status="FAIL", cleanup_error=type(error).__name__)
            lane.receipt["exit_code"] = code
            rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
            print(f"Native forwardAuth host lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        signal.signal(signal.SIGTERM, previous)
        signal.signal(signal.SIGALRM, previous_alarm)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_REAL, max(.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
        os.umask(previous_mask)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
