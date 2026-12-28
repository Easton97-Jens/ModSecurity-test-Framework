"""Bounded real origin/Traefik/native process fixture for the MSE1 Allow lane."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time

from connector_native_tests import catalog_cases, native_common
from connector_native_tests import traefik_wasm as sdk
from connector_native_tests.traefik_wasm_mse1 import (
    EVIDENCE_KIND,
    finish_process,
    marker_rules,
    private_json,
    private_text,
    require,
    settle_case,
    spawn,
    validate_native,
)


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def do_GET(self):
        state = self.server.state
        try:
            self.connection.settimeout(3)
            require(
                self.path == "/" and self.headers.get("X-Smoke-Header") == "present",
                "origin did not receive the unchanged original request",
            )
            require(
                self.headers.get("Transfer-Encoding") is None
                and int(self.headers.get("Content-Length", "0")) == 0,
                "original empty request framing differs",
            )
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
                }
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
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
        "displayName: Rust MSE1 handoff\nruntime: wasm\ntype: middleware\nwasmPath: plugin.wasm\nsummary: Buffered native MSE1 Allow handoff\ntestData:\n  unixPath: /unused\n  listenerAddress: 127.0.0.1\n  listenerPort: 1\n",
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


def run_case(lane, name, delay, marker):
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
    body = catalog_cases.core.response_body(lane.selected.document).encode()
    state = {
        "body": body,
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
        "kind": "separate_native_state_marker" if marker else "unchanged_original_case",
        "physical_action_proven": False,
    }
    lane.receipt["cases"].append(result)
    engine = host = origin = thread = socket_identity = None
    try:
        result["preflight"] = preflight(lane, directory, name)
        rules, config, events = (
            directory / value
            for value in ("rules.conf", "runtime.conf", "events.jsonl")
        )
        private_text(
            rules, marker_rules() if marker else lane.selected.document["rules"]
        )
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
        response = original_client(port, lane.selected)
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
        result["native"] = validate_native(rows, run_id)
        result["original_event_file"] = {
            **native_common._artifact(events),
            "producer_pid": engine.pid,
            "role": "original file selected before native engine launch",
        }
        errors = catalog_cases.assert_observation(
            lane.selected,
            response,
            body_file=private_bytes,
            audit_file=directory / "audit.log",
            rows=rows,
        )
        require(
            not errors, "unchanged original assertions failed: " + "; ".join(errors)
        )
        result["original_expectations_pass"] = True
        require(
            response["status"] == 200
            and response["body"] == body
            and not response["truncated"],
            "buffered Allow client response differs",
        )
        require(
            len(state["requests"]) == 1 and not state["errors"],
            "origin observations are incomplete",
        )
        result["origin"] = state["requests"][0]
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
            "basis": "Unmodified quota1 EngineService waits for terminal DESTROY; exactly one original native TX has P1-P4/normal cleanup. Published Guest retains one Stream/RequestHandoff in ContextSlot and consumes that original owner in the response callback.",
            "limits": "No syscall/attempt count or peer-PID observation; no COMMIT/HostOutcome/physical action proof.",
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
