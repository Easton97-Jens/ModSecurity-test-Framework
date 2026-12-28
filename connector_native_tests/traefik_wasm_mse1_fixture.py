"""Bounded real origin/Traefik/native process fixture for the MSE1 buffered Allow/action lane."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import time

from connector_native_tests import catalog_cases, native_common
from connector_native_tests import traefik_wasm as sdk
from modsecurity_test_framework.event_integrity import event_integrity_hash
from connector_native_tests.native_common import NativeLaneError
from connector_native_tests.traefik_wasm_mse1 import (
    EVIDENCE_KIND,
    PHASES,
    finish_process,
    marker_rules,
    private_json,
    private_text,
    require,
    settle_case,
    spawn,
    validate_native,
)


@dataclass(frozen=True)
class ActionCase:
    name: str
    phase: int
    action: str
    status: int
    rule_id: str
    location: str | None = None
    original: catalog_cases.CatalogCase | None = None

    def expectation(self):
        return {
            "phase": self.phase,
            "action": self.action,
            "status": self.status,
            "rule_id": self.rule_id,
        }

    def request(self):
        if self.original is not None:
            return self.original.document["request"]
        return {
            "method": "POST" if self.phase == 2 else "GET",
            "path": f"/mse1/p{self.phase}-redirect",
            "headers": {"Content-Type": "text/plain"},
            "body": "mse1 redirect marker" if self.phase == 2 else "",
        }

    def response_body(self):
        return (
            catalog_cases.core.response_body(self.original.document).encode()
            if self.original is not None
            else b"mse1 redirect marker"
        )

    def marker_rules(self):
        require(self.original is None, "original rules cannot be replaced by a marker")
        variable, operator = (
            ("REQUEST_BODY", "@streq mse1 redirect marker")
            if self.phase == 2
            else ("TX:wasm_mse1_owner", "@eq 47")
        )
        return marker_rules() + (
            f'SecRule {variable} "{operator}" "id:{self.rule_id},phase:{self.phase},'
            f"redirect:'{self.location}',status:{self.status},log,msg:'MSE1 redirect marker'"
            + '"\n'
        )


def action_cases(framework):
    paths = (
        "tests/cases/no-crs-baseline/deny_header_marker_403.yaml",
        "tests/cases/phases/phase2/request_body_raw_text_block.yaml",
        "tests/cases/response/headers/response_header_basic.yaml",
        "tests/cases/response/body/response_body_basic_block.yaml",
        "tests/cases/no-crs-baseline/redirect_if_supported.yaml",
    )
    originals = catalog_cases.load_cases([Path(path) for path in paths], framework)
    results = [
        ActionCase(
            f"original-p{index}-deny",
            index,
            "deny",
            403,
            str(selected.expect["rule_id"]),
            original=selected,
        )
        for index, selected in enumerate(originals[:4], 1)
    ]
    selected = originals[4]
    results.append(
        ActionCase(
            "original-p1-redirect",
            1,
            "redirect",
            302,
            str(selected.expect["rule_id"]),
            "https://no-crs.invalid/redirect",
            selected,
        )
    )
    results.extend(
        ActionCase(
            f"marker-p{phase}-redirect",
            phase,
            "redirect",
            307,
            str(992520 + phase),
            f"https://example.test/mse1/p{phase}?q=%2f#fragment",
        )
        for phase in (2, 3, 4)
    )
    return tuple(results)


def validate_action_native(rows, run_id, expected):
    """Check original native decision and distinct API-completion report."""
    phase = expected["phase"]
    require(
        phase in (1, 2, 3, 4) and len(rows) == phase + 2,
        "action requires the exact phase prefix, host report and cleanup",
    )
    identity = rows[0].get("transaction_id")
    require(
        isinstance(identity, str) and re.fullmatch(r"traefik-[1-9][0-9]*", identity),
        "action lost the original native transaction ID",
    )
    previous = 0
    for index, row in enumerate(rows, 1):
        require(
            row.get("run_id") == run_id
            and row.get("connector") == "traefik"
            and row.get("integration_mode") == "native-traefik-middleware"
            and row.get("transaction_id") == identity,
            "action native provenance differs",
        )
        counters = [
            row.get(key) for key in ("sequence", "previous_event_hash", "event_hash")
        ]
        require(
            all(type(value) is int and 0 <= value < 2**64 for value in counters)
            and counters[0] == index
            and counters[1] == previous
            and counters[2] != 0,
            "action native sequence differs",
        )
        try:
            require(
                event_integrity_hash(row, previous) == counters[2],
                "action native Common hash differs",
            )
        except (RuntimeError, ValueError, TypeError, KeyError) as error:
            raise NativeLaneError("invalid action Common projection") from error
        require(
            all(
                row.get(key) is False
                for key in (
                    "response_committed",
                    "headers_sent",
                    "body_started",
                    "connection_aborted",
                    "late_intervention",
                    "cancelled",
                    "client_disconnected",
                    "upstream_disconnected",
                )
            ),
            "buffered action invents original commit, late action or disconnect",
        )
        previous = counters[2]
    for index, row in enumerate(rows[: phase - 1]):
        require(
            row.get("event") == "phase_complete"
            and row.get("phase") == PHASES[index]
            and row.get("status") == "ok",
            "action native phase prefix differs",
        )
    decision, report, cleanup = rows[-3:]
    for row, event_name in (
        (decision, "engine_decision"),
        (report, f"phase{phase}_intervention"),
    ):
        require(
            row.get("event") == event_name
            and row.get("phase") == PHASES[phase - 1]
            and row.get("status") == "blocked"
            and row.get("rule_id") == expected["rule_id"]
            and row.get("action") == expected["action"]
            and row.get("requested_action") == expected["action"]
            and row.get("http_status") == expected["status"],
            "original native decision or separate host report differs",
        )
    require(
        decision.get("actual_action") == ""
        and report.get("actual_action") == expected["action"]
        and report.get("visible_http_status") == expected["status"]
        and report.get("transport_result") == "http_status",
        "native host report lacks completed API mutation",
    )
    require(
        cleanup.get("event") == "transaction_cleanup"
        and cleanup.get("phase") == "logging"
        and cleanup.get("status") == "ok"
        and cleanup.get("cleanup_reason") == "normal"
        and cleanup.get("eos_seen") is (phase in (2, 4)),
        "action native terminal cleanup differs",
    )
    return {
        "transaction_id": identity,
        "transactions": 1,
        "normal_cleanup": 1,
        "events": len(rows),
        "phases": [row["phase"] for row in rows],
        "common_hash_projection": "unchanged",
        "host_outcome_report": expected,
    }


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def do_GET(self):
        self.serve_original()

    def do_POST(self):
        self.serve_original()

    def serve_original(self):
        state = self.server.state
        try:
            self.connection.settimeout(3)
            require(
                self.command == state["request"]["method"]
                and self.path == state["request"]["path"]
                and all(
                    self.headers.get(name) == value for name, value in state["headers"]
                ),
                "origin did not receive the unchanged original request",
            )
            expected_body = state["request_body"]
            require(
                self.headers.get("Transfer-Encoding") is None
                and int(self.headers.get("Content-Length", "0")) == len(expected_body),
                "original request framing differs",
            )
            actual_body = self.rfile.read(len(expected_body))
            require(actual_body == expected_body, "origin request bytes differ")
            require(
                not state["requests"], "fixture received more than one product request"
            )
            started = time.monotonic_ns()
            if state["delay"]:
                threading.Event().wait(state["delay"])
            headers_at = time.monotonic_ns()
            state["requests"].append(
                {
                    "method": self.command,
                    "path": self.path,
                    "origin_gap_ms": (headers_at - started) / 1e6,
                    "request_body_bytes": len(actual_body),
                    "request_body_sha256": hashlib.sha256(actual_body).hexdigest(),
                }
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            if state["last_modified"]:
                self.send_header("Last-Modified", "Sun, 27 Dec 2026 12:00:00 GMT")
            self.send_header("Content-Length", str(len(state["body"])))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(state["body"])
            self.wfile.flush()
        except (OSError, ValueError) as error:
            state["errors"].append(
                {"component": "origin", "error": type(error).__name__}
            )
        finally:
            self.close_connection = True


def preflight(lane, directory, name):
    command = [
        sys.executable,
        "-P",
        "-m",
        "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
        "--connector",
        "traefik",
        "--profile",
        "traefik-native",
        "--execution-context-only",
        "--runtime-root",
        str(directory),
        "--output-dir",
        str(directory / "preflight"),
        "--uds-root",
        str(lane.socket_root),
        "--uds-path",
        str(lane.socket_root / "p"),
    ]
    lane.stage(name + "-preflight", command, timeout=30)
    proof = json.loads((lane.directory / f"{name}-preflight.stdout").read_text())
    require(proof["status"] == "PASS", "same-context runtime preflight did not pass")
    return str(directory / "preflight")


def ready_engine(process, directory, path):
    limit = time.monotonic() + 8
    while True:
        require(process.poll() is None, "native engine exited before readiness")
        output = (directory / "engine.stdout").read_text()
        if "traefik_engine_service=ready" in output and path.exists():
            observed = path.lstat()
            require(
                stat.S_ISSOCK(observed.st_mode)
                and stat.S_IMODE(observed.st_mode) == 0o600
                and observed.st_uid == os.geteuid(),
                "native UDS is not owned private0600",
            )
            scalar = [
                line.partition("=")[2]
                for line in output.splitlines()
                if line.startswith("traefik_engine_runtime_config=")
            ]
            require(len(scalar) == 1, "native process scalar observation is absent")
            value = json.loads(scalar[0])
            require(
                value["pid"] == process.pid
                and value["runtime_values_observed"] is True,
                "runtime scalar observation does not belong to selected engine",
            )
            return (observed.st_dev, observed.st_ino), value
        require(
            time.monotonic() < limit,
            "native readiness timeout; no readiness connection was opened",
        )
        time.sleep(0.02)


def host_config(lane, directory, origin, socket_path):
    plugin = directory
    for component in ("plugins-local", "src", "github.com", "local", "traefik-mse1"):
        plugin = plugin / component
        plugin.mkdir(mode=0o700)
        observed = plugin.lstat()
        require(
            stat.S_ISDIR(observed.st_mode)
            and stat.S_IMODE(observed.st_mode) == 0o700
            and observed.st_uid == os.geteuid(),
            "new owned plugin directory must be0700",
        )
        lane.receipt.setdefault("runtime_directories", []).append(
            {"path": str(plugin), "mode": "0o700", "uid": observed.st_uid}
        )
    shutil.copyfile(lane.guest, plugin / "plugin.wasm")
    (plugin / "plugin.wasm").chmod(0o600)
    private_text(
        plugin / ".traefik.yml",
        "displayName: Rust MSE1 handoff\nruntime: wasm\ntype: middleware\nwasmPath: plugin.wasm\nsummary: Buffered native MSE1 handoff and precommit actions\ntestData:\n  unixPath: /unused\n  listenerAddress: 127.0.0.1\n  listenerPort: 1\n",
    )
    port, admin = sdk.free_port(), sdk.free_port()
    require(port != admin, "host listeners collided")
    static = {
        "global": {"checkNewVersion": False, "sendAnonymousUsage": False},
        "log": {"level": "DEBUG", "format": "json"},
        "api": {"insecure": True, "dashboard": False},
        "entryPoints": {
            "web": {
                "address": f"127.0.0.1:{port}",
                "transport": {
                    "lifeCycle": {"graceTimeOut": "1s"},
                    "respondingTimeouts": {
                        "readTimeout": "3s",
                        "writeTimeout": "3s",
                        "idleTimeout": "1s",
                    },
                },
            },
            "traefik": {"address": f"127.0.0.1:{admin}"},
        },
        "providers": {
            "file": {"filename": str(directory / "dynamic.json"), "watch": False}
        },
        "experimental": {
            "localPlugins": {"mse1": {"moduleName": "github.com/local/traefik-mse1"}}
        },
    }
    config = {
        "unixPath": str(socket_path),
        "listenerAddress": "127.0.0.1",
        "listenerPort": port,
    }
    dynamic = {
        "http": {
            "routers": {
                "handoff": {
                    "entryPoints": ["web"],
                    "rule": "Host(`example.test`)",
                    "middlewares": ["handoff"],
                    "service": "origin",
                }
            },
            "middlewares": {"handoff": {"plugin": {"mse1": config}}},
            "services": {
                "origin": {
                    "loadBalancer": {
                        "servers": [{"url": f"http://127.0.0.1:{origin.server_port}"}]
                    }
                }
            },
        }
    }
    private_json(directory / "static.json", static)
    private_json(directory / "dynamic.json", dynamic)
    for path in (
        plugin / "plugin.wasm",
        plugin / ".traefik.yml",
        directory / "static.json",
        directory / "dynamic.json",
    ):
        lane.record_input(path)
    return port, admin


def ready_host(process, admin):
    limit = time.monotonic() + 8
    while True:
        require(process.poll() is None, "actual Traefik exited during startup")
        client = http.client.HTTPConnection("127.0.0.1", admin, timeout=0.3)
        try:
            client.request("GET", "/api/http/routers/handoff@file")
            response = client.getresponse()
            raw = response.read(32769)
            require(len(raw) <= 32768, "readiness metadata exceeds its bound")
            value = json.loads(raw) if response.status == 200 else {}
            if response.status == 200 and value.get("status") == "enabled":
                return {
                    "path": "/api/http/routers/handoff@file",
                    "status": "enabled",
                    "scope": "startup metadata only; no Guest or native request",
                }
            require(
                value.get("status") != "disabled",
                "actual Traefik router/Guest is disabled",
            )
        except OSError, http.client.HTTPException:
            pass
        finally:
            client.close()
        require(time.monotonic() < limit, "actual Traefik readiness timeout")
        time.sleep(0.02)


def original_client(port, selected):
    case = selected.document
    return native_common._request(
        port,
        case["request"].get("path", "/"),
        method=case["request"].get("method", "GET"),
        headers=dict(catalog_cases.core.request_header_entries(case)),
        body=catalog_cases.core.request_body_bytes(case),
    )


def run_case(lane, name, delay, marker, *, action=None):
    require(
        lane.deadline - time.monotonic() >= 75,
        "insufficient remaining bounded lane time",
    )
    lane.bindings()
    directory = lane.directory / name
    directory.mkdir(mode=0o700)
    socket_path = lane.socket_root / "s"
    require(
        not socket_path.exists() and not socket_path.is_symlink(),
        "native socket path is already occupied",
    )
    selected = action.original if action is not None else lane.selected
    request = action.request() if action is not None else selected.document["request"]
    body = (
        action.response_body()
        if action is not None
        else catalog_cases.core.response_body(selected.document).encode()
    )
    request_body = (
        catalog_cases.core.request_body_bytes(selected.document)
        if selected is not None
        else request.get("body", "").encode()
    )
    request_headers = (
        catalog_cases.core.request_header_entries(selected.document)
        if selected is not None
        else list(request.get("headers", {}).items())
    )
    state = {
        "body": body,
        "request": request,
        "headers": request_headers,
        "request_body": request_body,
        "last_modified": action is not None
        and action.phase == 3
        and selected is not None,
        "delay": delay,
        "requests": [],
        "errors": [],
        "lock": threading.Lock(),
    }
    result = {
        "name": name,
        "evidence_kind": EVIDENCE_KIND,
        "status": "FAIL",
        "errors": [],
        "kind": (
            "separate_redirect_marker"
            if action is not None and selected is None
            else "separate_native_state_marker"
            if marker
            else "unchanged_original_case"
        ),
        "physical_action_proven": False,
    }
    if action is not None:
        result.update(
            action_case=action.expectation(),
            expected_location=action.location,
            original_case=selected.binding() if selected is not None else None,
        )
    lane.receipt["cases"].append(result)
    engine = host = origin = thread = socket_identity = None
    try:
        result["preflight"] = preflight(lane, directory, name)
        rules, config, events = (
            directory / value
            for value in ("rules.conf", "runtime.conf", "events.jsonl")
        )
        if marker or (action is not None and selected is None):
            private_text(rules, marker_rules() if marker else action.marker_rules())
        else:
            audit_dir = directory / "audit"
            audit_dir.mkdir(mode=0o700)
            catalog_cases.core.write_rules_file(
                selected.document,
                rules,
                output_root=directory,
                audit_log_file=directory / "audit.log",
                audit_log_dir=audit_dir,
                rules_preamble_file=lane.preamble
                if selected.document.get("no_crs_baseline")
                else None,
            )
            rules.chmod(0o600)
        private_text(events, "")
        run_id = name + "-" + str(os.getpid())
        private_text(
            config,
            f"enabled=on\nrules_file={rules}\nrequest_body_mode=streaming\nresponse_body_mode=streaming\nphase4_mode=safe\nevent_path={events}\n",
        )
        for path in (rules, config):
            lane.record_input(path)
        result["rules"] = native_common._artifact(rules)
        result["run_id"] = run_id
        command = [
            str(lane.engine),
            "--serve",
            "--config",
            str(config),
            "--socket",
            str(socket_path),
            "--max-connections",
            "1",
            "--run-id",
            run_id,
        ]
        engine = spawn(command, directory, lane.environment, "engine")
        socket_identity, scalars = ready_engine(engine, directory, socket_path)
        require(scalars["run_id"] == run_id, "native engine run identity differs")
        result["engine"] = {
            "pid": engine.pid,
            "birth": sdk.birth(engine.pid),
            "argv": command,
            "scalar_observation": scalars,
            "live_maps": native_common._loaded_artifacts(
                engine.pid, lane.receipt["artifacts"]
            ),
        }
        result["engine_live_maps_verified"] = True
        origin = sdk.OriginServer(("127.0.0.1", 0), Origin)
        origin.state = state
        thread = threading.Thread(
            target=lambda: origin.serve_forever(poll_interval=0.1), daemon=False
        )
        thread.start()
        port, admin = host_config(lane, directory, origin, socket_path)
        host = spawn(
            [
                str(lane.args.traefik_binary),
                "--configFile=" + str(directory / "static.json"),
            ],
            directory,
            {"PATH": os.defpath, "TMPDIR": str(lane.socket_root)},
            "host",
        )
        result["control_readiness"] = ready_host(host, admin)
        result["host"] = sdk.host_identity(host.pid, lane.args.traefik_binary)
        result["host_native_free"] = True
        response = native_common._request(
            port,
            request.get("path", "/"),
            method=request.get("method", "GET"),
            headers=dict(request_headers),
            body=request_body,
        )
        private_bytes = directory / "response.body"
        with private_bytes.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(response["body"])
        result["client"] = {
            key: value for key, value in response.items() if key != "body"
        }
        result["client"].update(
            body_bytes=len(response["body"]),
            body_sha256=hashlib.sha256(response["body"]).hexdigest(),
            framing_complete=not response["truncated"],
        )
        result["cleanup_engine"] = finish_process(engine, natural=True)
        require(
            result["cleanup_engine"]
            == {"exit_code": 0, "forced": False, "group_gone": True},
            "native service did not exit naturally after its one admitted connection",
        )
        raw = events.read_bytes()
        require(
            0 < len(raw) <= 256 * 1024, "native event evidence is empty or oversized"
        )
        rows = [json.loads(line) for line in raw.splitlines()]
        result["native"] = (
            validate_action_native(rows, run_id, action.expectation())
            if action is not None
            else validate_native(rows, run_id)
        )
        result["original_event_file"] = {
            **native_common._artifact(events),
            "producer_pid": engine.pid,
            "role": "original file selected before native engine launch",
        }
        if selected is not None:
            # OUTCOME emits the original phase-specific intervention event
            # carrying the completed API mutation. Catalogue assertions apply to
            # the native decision; validate_action_native separately checks
            # the additional host report without discarding the retained file.
            native_decisions = [row for row in rows if not row.get("actual_action")]
            errors = catalog_cases.assert_observation(
                selected,
                response,
                body_file=private_bytes,
                audit_file=directory / "audit.log",
                rows=native_decisions,
            )
            require(
                not errors, "unchanged original assertions failed: " + "; ".join(errors)
            )
            result["original_expectations_pass"] = True
        if action is None:
            require(
                response["status"] == 200
                and response["body"] == body
                and not response["truncated"],
                "buffered Allow client response differs",
            )
        else:
            require(
                response["status"] == action.status
                and response["location"] == action.location
                and response["body"] == b"request rejected\n"
                and not response["truncated"],
                "actual action status, Location or entity differs",
            )
            result["functional_expectations_pass"] = True
            result["physical_action_proven"] = True
        expected_dispatches = 0 if action is not None and action.phase <= 2 else 1
        require(
            len(state["requests"]) == expected_dispatches and not state["errors"],
            "origin dispatch or original request observations differ",
        )
        result["origin_dispatches"] = len(state["requests"])
        result["origin"] = state["requests"][0] if state["requests"] else None
        if delay:
            require(
                result["origin"]["origin_gap_ms"] > 500,
                "measured origin wait did not exceed500ms",
            )
        result["host_after_request"] = sdk.host_identity(
            host.pid, lane.args.traefik_binary
        )
        result["source_run_inference"] = {
            "kind": "source_plus_run",
            "native_connection_quota": 1,
            "successful_connections": 1,
            "begin_count": 1,
            "basis": "Quota1 EngineService waits for terminal DESTROY; exactly one original native TX has the selected phase prefix and normal cleanup. Guest keeps its original Stream/RequestHandoff until response or early action completion.",
            "limits": "No syscall/attempt count, peer-PID, VM identity or original-response COMMIT observation. Native OUTCOME reports SDK mutation completion; actual status/Location/body and origin dispatch are independently checked by the client/fixture.",
        }
        lane.bindings()
        result["status"] = "OBSERVATIONS_PASS"
    except (
        ValueError,
        OSError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ) as error:
        result["errors"].append(
            {
                "component": "case",
                "error": type(error).__name__,
                "detail": str(error)[:512],
            }
        )
    finally:
        if "cleanup_engine" not in result:
            result["cleanup_engine"] = finish_process(engine, natural=True)
        result["cleanup_host"] = finish_process(host)
        if origin is not None:
            origin.shutdown()
            origin.server_close()
        if thread is not None:
            thread.join(timeout=3)
        result["fixture_threads_gone"] = (thread is None or not thread.is_alive()) and (
            origin is None or origin.workers_gone()
        )
        result["errors"].extend(state["errors"])
        if socket_path.exists() and socket_identity is not None:
            sdk.remove_socket(socket_path, socket_identity)
        result["socket_removed"] = not socket_path.exists()
        settle_case(result)
        private_json(directory / "result.json", result)
    require(result["status"] == "PASS", "functional MSE1 host case failed: " + name)
