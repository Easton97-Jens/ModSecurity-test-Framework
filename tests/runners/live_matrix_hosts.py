"""Host configurations for the P1-P4 lifecycle matrix.

Each renderer returns the files a host needs to serve the matrix through the
connector in front of the loopback backend. Ports are given per protocol, so
one host process serves every protocol of one mode and one log target.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

LOG_TARGETS = ("own", "general", "both", "none")


@dataclass(frozen=True)
class HostSetup:
    """Everything a renderer needs for one host start."""

    work: Path
    mode: str
    log_target: str
    backend_port: int
    ports: dict[str, int]
    rules_file: Path
    phase4_log: Path
    tls_cert: Path | None = None
    tls_key: Path | None = None
    run_user: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def error_log(self) -> Path:
        return self.work / "logs" / "error.log"


def _own_log(setup: HostSetup) -> bool:
    return setup.log_target in ("own", "both")


def _general_log(setup: HostSetup) -> bool:
    return setup.log_target in ("general", "both")


def _quote(value: object) -> str:
    text = str(value)
    if any(ch in text for ch in '"\n\r;'):
        raise ValueError(f"unsafe configuration value: {text!r}")
    return f'"{text}"'


def render_nginx(setup: HostSetup, module: Path) -> dict[str, str]:
    """nginx.conf for one mode and log target, one server per protocol."""
    work = setup.work
    connector = [
        "modsecurity on;",
        f"modsecurity_rules_file {_quote(setup.rules_file)};",
        "modsecurity_transaction_id $http_x_matrix_id;",
        f"modsecurity_phase4_mode {setup.mode};",
        f"modsecurity_use_error_log {'on' if _general_log(setup) else 'off'};",
    ]
    if _own_log(setup):
        connector.append(f"modsecurity_phase4_log {_quote(setup.phase4_log)};")
    location = [
        "location / {",
        f"    proxy_pass http://127.0.0.1:{setup.backend_port};",
        "    proxy_http_version 1.1;",
        "    proxy_set_header Connection \"\";",
        "}",
    ]
    servers: list[str] = []
    for protocol, port in setup.ports.items():
        if protocol == "h1":
            listen = [f"listen 127.0.0.1:{port};"]
        elif protocol == "h2c":
            listen = [f"listen 127.0.0.1:{port};", "http2 on;"]
        elif protocol == "h2":
            listen = [f"listen 127.0.0.1:{port} ssl;", "http2 on;"]
        elif protocol == "h3":
            listen = [f"listen 127.0.0.1:{port} quic;", "http3 on;"]
        else:
            raise ValueError(f"unknown protocol {protocol}")
        tls: list[str] = []
        if protocol in ("h2", "h3"):
            if setup.tls_cert is None or setup.tls_key is None:
                raise ValueError(f"{protocol} needs a certificate and key")
            tls = [
                f"ssl_certificate {_quote(setup.tls_cert)};",
                f"ssl_certificate_key {_quote(setup.tls_key)};",
                "ssl_protocols TLSv1.2 TLSv1.3;",
            ]
        body = listen + ["server_name localhost;"] + tls + connector + location
        servers.append("    server {\n" + "\n".join("        " + line for line in body) + "\n    }")
    user = f"user {setup.run_user};\n" if setup.run_user else ""
    temp = [
        f"    {name}_temp_path {_quote(work / 'tmp' / name)};"
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    ]
    conf = (
        f"load_module {_quote(module)};\n"
        "daemon off;\n"
        "master_process on;\n"
        "worker_processes 1;\n"
        f"{user}"
        f"pid {_quote(work / 'nginx.pid')};\n"
        f"error_log {_quote(setup.error_log)} info;\n"
        "events { worker_connections 256; }\n"
        "http {\n"
        f"    access_log {_quote(work / 'logs' / 'access.log')};\n"
        + "\n".join(temp)
        + "\n"
        + "\n".join(servers)
        + "\n}\n"
    )
    return {"nginx.conf": conf}


RENDERERS = {"nginx": render_nginx}
