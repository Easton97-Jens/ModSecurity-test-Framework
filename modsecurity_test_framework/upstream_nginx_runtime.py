"""Bounded, local HTTP/1 execution for the standalone OWASP NGINX connector.

This source-checkout adapter uses a caller-built binary. It does not provision
software, load Parent connector code, or accept a remote test endpoint.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Iterator, Mapping

from modsecurity_test_framework.runners import runner_core


MAX_BODY_BYTES = 4 * 1024 * 1024
READY_PATH = "/__framework_upstream_nginx_ready"
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
CONFIG_DIRECTIVES = frozenset({
    "modsecurity", "modsecurity_rules", "modsecurity_rules_file",
    "modsecurity_unknown_config_key", "modsecurity_phase4_body_limit",
    "modsecurity_phase4_content_types_file",
})


class RuntimeBlocked(RuntimeError):
    """The selected local build cannot execute this admitted test."""


@dataclass(frozen=True)
class RuntimeConfig:
    binary: Path
    output_root: Path
    framework_root: Path
    module_mode: str = "builtin"
    module_path: Path | None = None
    timeout: float = 10.0


def quote_nginx(value: str) -> str:
    """Quote a literal NGINX token; never interpolate variables or controls."""
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("NGINX tokens must not contain control characters")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def _module_directive(config: RuntimeConfig) -> str:
    if config.module_mode == "builtin":
        if config.module_path is not None:
            raise ValueError("builtin mode does not accept a module path")
        return ""
    if config.module_mode != "dynamic" or config.module_path is None:
        raise ValueError("dynamic mode requires an explicit module path")
    return f"load_module {quote_nginx(str(config.module_path))};\n"


def render_config(case: Mapping[str, Any], config: RuntimeConfig,
                  case_root: Path, listen_port: int, upstream_port: int) -> str:
    """Build a closed local fixture configuration with the tested connector."""
    if not all(isinstance(port, int) and 1024 <= port <= 65535
               for port in (listen_port, upstream_port)):
        raise ValueError("test listeners require unprivileged ports")
    # Host-specific snippets need their own adapter, not unrestricted injection
    # into the standalone adapter's process and network boundary.
    if case.get("config") or case.get("nginx"):
        raise RuntimeBlocked("host_specific_configuration_requires_adapter")
    def q(name: str) -> str:
        return quote_nginx(str(case_root / name))

    return (
        _module_directive(config)
        + "daemon off;\nmaster_process off;\nworker_processes 1;\n"
        + f"pid {q('nginx.pid')};\nerror_log {q('error.log')} info;\n"
        + "events { worker_connections 64; }\nhttp {\n"
        + "  access_log off;\n  default_type text/plain;\n"
        + "  client_max_body_size 4m;\n"
        + f"  client_body_temp_path {q('client-body')};\n"
        + f"  proxy_temp_path {q('proxy-temp')};\n"
        + "  server {\n"
        + f"    listen 127.0.0.1:{listen_port};\n    server_name localhost;\n"
        + f"    location = {READY_PATH} {{ modsecurity off; return 204; }}\n"
        + "    location / {\n      modsecurity on;\n"
        + f"      modsecurity_rules_file {q('rules.conf')};\n"
        + f"      proxy_pass http://127.0.0.1:{upstream_port};\n"
        + "      proxy_http_version 1.1;\n"
        + '      proxy_set_header Connection "";\n'
        + "      proxy_set_header Host $http_host;\n"
        + "    }\n  }\n}\n"
    )


@contextmanager
def no_crs_variant() -> Iterator[None]:
    """Keep inherited campaign settings from changing a standalone run."""
    previous = os.environ.get("MODSECURITY_TEST_VARIANT")
    os.environ["MODSECURITY_TEST_VARIANT"] = "no-crs"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("MODSECURITY_TEST_VARIANT", None)
        else:
            os.environ["MODSECURITY_TEST_VARIANT"] = previous


def _header_entries(value: Any) -> list[tuple[str, str]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        values = [(name, item) for name, raw in value.items()
                  for item in (raw if isinstance(raw, list) else [raw])]
    elif isinstance(value, list):
        values = []
        for item in value:
            if not isinstance(item, Mapping) or set(item) != {"name", "value"}:
                raise RuntimeBlocked("unsupported_response_header_shape")
            values.append((item["name"], item["value"]))
    else:
        raise RuntimeBlocked("unsupported_response_header_shape")
    entries = [(str(name), str(item)) for name, item in values]
    for name, item in entries:
        if not HEADER_NAME.fullmatch(name) or any(ord(char) < 32 or ord(char) == 127 for char in item):
            raise RuntimeBlocked("unsupported_header_encoding")
    return entries


@contextmanager
def fixture_server(case: Mapping[str, Any]) -> Iterator[int]:
    """Serve the declared response on an ephemeral loopback port only."""
    response = case.get("response") or {}
    body = runner_core.response_body(case).encode("utf-8")
    if len(body) > MAX_BODY_BYTES:
        raise RuntimeBlocked("response_fixture_exceeds_adapter_limit")
    headers = _header_entries(response.get("headers"))
    if any(name.lower() in {"content-length", "transfer-encoding", "connection"}
           for name, _ in headers):
        raise RuntimeBlocked("framing_fixture_requires_protocol_adapter")
    status = response.get("status", 200)
    if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status <= 599:
        raise RuntimeBlocked("unsupported_response_status")
    omitted = response.get("omit_headers", [])
    if not isinstance(omitted, list) or not all(isinstance(name, str) and HEADER_NAME.fullmatch(name) for name in omitted):
        raise RuntimeBlocked("unsupported_omitted_response_headers")
    omitted_names = {name.lower() for name in omitted}
    explicit_names = {name.lower() for name, _ in headers}
    if omitted_names & explicit_names or omitted_names & {"content-length", "connection", "transfer-encoding"}:
        raise RuntimeBlocked("conflicting_response_header_fixture")
    # Match the ordinary static-file fixture's default headers independently of
    # rules and expectations. Explicit response metadata overrides these.
    defaults = {
        "Content-Type": response.get("content_type") if response.get("content_type") is not None else "text/plain",
        "Last-Modified": "Sat, 01 Jan 2000 00:00:00 GMT",
        "ETag": '"' + hashlib.sha256(body).hexdigest()[:16] + '"',
        "Accept-Ranges": "bytes",
    }
    headers.extend(_header_entries({name: value for name, value in defaults.items()
                                    if name.lower() not in explicit_names | omitted_names}))

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > MAX_BODY_BYTES:
                self.send_error(413)
                return
            if length:
                self.rfile.read(length)
            self.send_response_only(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            self.close_connection = True

        do_POST = do_GET

        def log_message(self, *_arguments: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield int(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def send_request(case: Mapping[str, Any], port: int, timeout: float) -> tuple[dict[str, Any], bytes]:
    """Send one valid HTTP request to the adapter-owned listener, without redirects."""
    request = case["request"]
    target = str(request["path"])
    if (not target.startswith("/") or target.startswith("//")
            or any(ord(char) < 33 or ord(char) == 127 for char in target)):
        raise RuntimeBlocked("request_requires_specialized_protocol_adapter")
    entries = [(str(key), str(value)) for key, value in runner_core.request_header_entries(case)]
    body = runner_core.request_body_bytes(case)
    if len(body) > MAX_BODY_BYTES:
        raise RuntimeBlocked("request_exceeds_adapter_limit")
    _header_entries([{"name": name, "value": value} for name, value in entries])
    if any(name.lower() == "transfer-encoding" for name, _ in entries):
        raise RuntimeBlocked("framing_fixture_requires_protocol_adapter")
    lengths = [value for name, value in entries if name.lower() == "content-length"]
    if lengths and (len(lengths) != 1 or lengths[0] != str(len(body))):
        raise RuntimeBlocked("framing_fixture_requires_protocol_adapter")
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.putrequest(str(request["method"]).upper(), target,
                              skip_host=any(name.lower() == "host" for name, _ in entries),
                              skip_accept_encoding=True)
        for name, value in entries:
            connection.putheader(name, value)
        if not lengths and (body or str(request["method"]).upper() == "POST"):
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        observed = {"status": response.status, "transport": "http_status",
                    "header_names": sorted({name.lower() for name, _ in response.getheaders()})}
        try:
            content = response.read(MAX_BODY_BYTES + 1)
        except http.client.IncompleteRead as error:
            observed["transport"] = "connection_aborted"
            content = error.partial
        if len(content) > MAX_BODY_BYTES:
            raise RuntimeBlocked("response_exceeds_adapter_limit")
        return observed, content
    except (http.client.RemoteDisconnected, ConnectionResetError):
        return {"status": None, "transport": "connection_aborted", "header_names": []}, b""
    finally:
        connection.close()


class NginxRuntime:
    """One isolated NGINX process and response fixture for each admitted case."""

    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config

    def _validate(self) -> None:
        if os.name != "posix":
            raise RuntimeBlocked("posix_host_required")
        if not self.config.binary.is_absolute() or not self.config.binary.is_file() or not os.access(self.config.binary, os.X_OK):
            raise RuntimeBlocked("nginx_binary_missing_or_not_executable")
        _module_directive(self.config)
        if self.config.module_path is not None and (not self.config.module_path.is_absolute() or not self.config.module_path.is_file()):
            raise RuntimeBlocked("dynamic_module_missing")
        if not 0 < self.config.timeout <= 60:
            raise ValueError("timeout must be greater than zero and at most 60 seconds")

    def _command(self, case_root: Path, *, configtest: bool = False) -> list[str]:
        return [str(self.config.binary), "-p", str(case_root) + os.sep,
                "-c", str(case_root / "nginx.conf"), *(["-t"] if configtest else [])]

    def _check_config(self, case_root: Path) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(self._command(case_root, configtest=True),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=self.config.timeout, check=False)
        (case_root / "config-test.log").write_text(result.stdout, encoding="utf-8")
        return result

    def _start(self, case_root: Path, log: Any) -> subprocess.Popen[bytes]:
        return subprocess.Popen(self._command(case_root), stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

    def _wait_ready(self, process: subprocess.Popen[bytes], port: int) -> None:
        deadline = time.monotonic() + self.config.timeout
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeBlocked("nginx_exited_before_readiness")
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.25)
            try:
                connection.request("GET", READY_PATH)
                if connection.getresponse().status == 204:
                    return
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.05)
        raise RuntimeBlocked("nginx_readiness_timeout")

    def _stop(self, process: subprocess.Popen[bytes]) -> tuple[int, bool]:
        returncode = process.poll()
        forced_shutdown = False
        try:
            if returncode is None:
                process.send_signal(signal.SIGQUIT)
                returncode = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            forced_shutdown = True
            # Only the group created by _start; never killall or unrelated hosts.
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            returncode = process.wait(timeout=2)
        return returncode, forced_shutdown

    def _case_directory(self, case_id: str) -> Path:
        prefix = "case-" + hashlib.sha256(case_id.encode("utf-8")).hexdigest()[:12] + "-"
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=self.config.output_root))
        for child in ("audit", "client-body", "proxy-temp"):
            (path / child).mkdir(mode=0o700)
        return path

    def run_case(self, case: Mapping[str, Any], case_id: str) -> dict[str, Any]:
        result: dict[str, Any] = {"id": case_id, "status": "blocked", "errors": [],
                                  "observations": {}, "evidence_type": "local_http1"}
        process: subprocess.Popen[bytes] | None = None
        process_exit: tuple[int, bool] | None = None
        case_root: Path | None = None
        try:
            self._validate()
            with no_crs_variant():
                runner_core.validate_case(case)
                if runner_core.case_requires_crs(case):
                    raise RuntimeBlocked("crs_requires_separate_provisioned_profile")
                case_root = self._case_directory(case_id)
                result["artifact_directory"] = case_root.name
                preamble = (self.config.framework_root / "tests/rules/no-crs-baseline.conf"
                            if case.get("no_crs_baseline") is True else None)
                runner_core.write_rules_file(
                    case, case_root / "rules.conf", output_root=case_root,
                    audit_log_file=case_root / "audit.log", audit_log_dir=case_root / "audit",
                    rules_preamble_file=preamble,
                )
                with fixture_server(case) as upstream_port:
                    port = _free_port()
                    (case_root / "nginx.conf").write_text(
                        render_config(case, self.config, case_root, port, upstream_port), encoding="utf-8")
                    if self._check_config(case_root).returncode:
                        result.update(status="fail", errors=["nginx_config_rejected"])
                        return result
                    with (case_root / "process.log").open("wb") as log:
                        process = self._start(case_root, log)
                        try:
                            self._wait_ready(process, port)
                            observed, body = send_request(case, port, self.config.timeout)
                            (case_root / "response.body").write_bytes(body)
                        finally:
                            process_exit = self._stop(process)
                            process = None
                errors = runner_core.assert_case_artifacts(
                    case, observed, response_body_file=case_root / "response.body",
                    audit_log_file=case_root / "audit.log",
                )
                log_text = "\n".join(path.read_text(encoding="utf-8", errors="replace")
                                     for path in (case_root / "error.log", case_root / "audit.log")
                                     if path.is_file())
                observed_ids = sorted({int(value) for value in re.findall(r'\[id "([0-9]+)"\]', log_text)})
                expected_id = runner_core.effective_expect(case).get("rule_id")
                if expected_id not in (None, "", "none") and (isinstance(expected_id, bool)
                                                            or not str(expected_id).isdigit()
                                                            or int(expected_id) not in observed_ids):
                    errors.append("expected rule ID was not observed in the case logs")
                result["observations"] = {
                    "http_status": observed["status"], "transport": observed["transport"],
                    "response_header_names": observed["header_names"],
                    "response_body_sha256": hashlib.sha256(body).hexdigest(),
                    "rule_ids": observed_ids,
                }
                # Detailed assertion text belongs to this private fixture's log;
                # portable reports contain no response content or raw log values.
                (case_root / "assertions.log").write_text("\n".join(errors) + "\n", encoding="utf-8")
                result.update(status="fail" if errors else "pass",
                              errors=["case_assertion_failed"] if errors else [])
        except RuntimeBlocked as error:
            result.update(status="blocked", errors=[str(error)])
        except subprocess.TimeoutExpired:
            result.update(status="fail", errors=["process_timeout"])
        except (OSError, ValueError, http.client.HTTPException) as error:
            result.update(status="fail", errors=["runtime_error:" + type(error).__name__])
        finally:
            if process is not None:
                try:
                    process_exit = self._stop(process)
                except (OSError, subprocess.SubprocessError):
                    result.update(status="fail", errors=[*result["errors"], "cleanup_failed"])
            if process_exit is not None:
                returncode, forced_shutdown = process_exit
                result["observations"].update(nginx_exit_code=returncode,
                                              nginx_forced_shutdown=forced_shutdown)
                if returncode != 0:
                    result.update(status="fail", errors=[*result["errors"], "nginx_exited_unsuccessfully"])
                if forced_shutdown:
                    result.update(status="fail", errors=[*result["errors"], "nginx_shutdown_timeout"])
        return result

    def run_configuration(self, descriptor: Mapping[str, Any], case_id: str) -> dict[str, Any]:
        """Run an admitted configuration-parser assertion without starting a host."""
        result: dict[str, Any] = {"id": case_id, "status": "blocked", "errors": [],
                                  "observations": {}, "evidence_type": "configuration"}
        try:
            self._validate()
            directive = descriptor.get("directive")
            if descriptor.get("operation") != "configtest" or directive not in CONFIG_DIRECTIVES:
                raise RuntimeBlocked("configuration_operation_requires_adapter")
            case_root = self._case_directory(case_id)
            result["artifact_directory"] = case_root.name
            configuration = (
                _module_directive(self.config) + "daemon off;\nmaster_process off;\n"
                + f"pid {quote_nginx(str(case_root / 'nginx.pid'))};\n"
                + f"error_log {quote_nginx(str(case_root / 'error.log'))} info;\n"
                + "events {}\nhttp { server { listen 127.0.0.1:"
                + str(_free_port()) + ";\n"
                + str(directive) + " " + quote_nginx(str(descriptor["value"])) + ";\n} }\n"
            )
            (case_root / "nginx.conf").write_text(configuration, encoding="utf-8")
            checked = self._check_config(case_root)
            fragments = descriptor.get("diagnostic_fragments", [])
            if not isinstance(fragments, list) or not all(isinstance(item, str) for item in fragments):
                raise ValueError("invalid configuration diagnostics")
            matches = all(fragment in checked.stdout for fragment in fragments)
            passed = checked.returncode == descriptor.get("expected_exit_code") and matches
            result.update(status="pass" if passed else "fail",
                          errors=[] if passed else ["configuration_expectation_mismatch"],
                          observations={"exit_code": checked.returncode, "diagnostic_fragments_matched": matches})
        except RuntimeBlocked as error:
            result.update(status="blocked", errors=[str(error)])
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            result.update(status="fail", errors=["configuration_error:" + type(error).__name__])
        return result
