"""Host configurations for the P1-P4 lifecycle matrix.

Each renderer returns the files a host needs to serve the matrix through the
connector in front of the loopback backend. Ports are given per protocol, so
one host process serves every protocol of one mode and one log target.
"""
from __future__ import annotations

import signal
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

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


def _nginx_tls_directives(setup: HostSetup, protocol: str) -> list[str]:
    """Render the TLS settings required by an encrypted nginx listener."""
    if protocol not in ("h2", "h3"):
        return []
    if setup.tls_cert is None or setup.tls_key is None:
        raise ValueError(f"{protocol} needs a certificate and key")
    return [
        f"ssl_certificate {_quote(setup.tls_cert)};",
        f"ssl_certificate_key {_quote(setup.tls_key)};",
        "ssl_protocols TLSv1.2 TLSv1.3;",
    ]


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
        tls = _nginx_tls_directives(setup, protocol)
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


def render_apache(setup: HostSetup, module: Path) -> dict[str, str]:
    """httpd.conf for one mode and log target, one virtual host per protocol."""
    if "h3" in setup.ports:
        raise ValueError("Apache has no native HTTP/3")
    work = setup.work
    modules = setup.extra.get("modules_dir", "modules")
    load = [
        f"LoadModule {name}_module {_quote(Path(modules) / ('mod_' + name + '.so'))}"
        for name in ("mpm_event", "unixd", "authz_core", "log_config", "proxy", "proxy_http")
    ]
    if {"h2c", "h2"} & set(setup.ports):
        load.append(f"LoadModule http2_module {_quote(Path(modules) / 'mod_http2.so')}")
    if "h2" in setup.ports:
        load.append(f"LoadModule ssl_module {_quote(Path(modules) / 'mod_ssl.so')}")
    load.append(f"LoadModule security3_module {_quote(module)}")
    connector = [
        "modsecurity on",
        f"modsecurity_rules_file {_quote(setup.rules_file)}",
        'modsecurity_transaction_id_expr "%{HTTP:X-Matrix-Id}"',
        f"modsecurity_phase4_mode {setup.mode}",
        f"modsecurity_use_error_log {'on' if _general_log(setup) else 'off'}",
    ]
    if _own_log(setup):
        connector.append(f"modsecurity_phase4_log {_quote(setup.phase4_log)}")
    proxy = [
        f"ProxyPass / http://127.0.0.1:{setup.backend_port}/",
        f"ProxyPassReverse / http://127.0.0.1:{setup.backend_port}/",
    ]
    lines = [f"ServerRoot {_quote(work)}"] + load + [
        f"PidFile {_quote(work / 'httpd.pid')}",
        f"ErrorLog {_quote(setup.error_log)}",
        "LogLevel info",
        "ServerName localhost",
        f"DefaultRuntimeDir {_quote(work / 'tmp')}",
        "KeepAlive On",
    ]
    if setup.run_user:
        user, group = (setup.run_user.split() + [setup.run_user])[:2]
        lines += [f"User {user}", f"Group {group}"]
    for protocol, port in setup.ports.items():
        lines.append(f"Listen 127.0.0.1:{port}")
        vhost = [f"<VirtualHost 127.0.0.1:{port}>"]
        if protocol == "h1":
            vhost.append("    Protocols http/1.1")
        elif protocol == "h2c":
            vhost += ["    Protocols h2c http/1.1", "    H2Direct on"]
        elif protocol == "h2":
            if setup.tls_cert is None or setup.tls_key is None:
                raise ValueError("h2 needs a certificate and key")
            vhost += [
                "    Protocols h2 http/1.1",
                "    SSLEngine on",
                f"    SSLCertificateFile {_quote(setup.tls_cert)}",
                f"    SSLCertificateKeyFile {_quote(setup.tls_key)}",
            ]
        vhost += ["    " + line for line in proxy]
        vhost.append("</VirtualHost>")
        lines += vhost
    # Server-level settings reach every virtual host and the log callback.
    lines += connector
    return {"httpd.conf": "\n".join(lines) + "\n"}


@dataclass(frozen=True)
class HostKind:
    """How the runner renders, checks, starts, and stops one host."""

    render: Callable[[HostSetup, Path], dict[str, str]]
    config: str
    command: Callable[[Path, HostSetup, Path], list[str]]
    check: tuple[str, ...]
    stop_signal: int
    protocols: tuple[str, ...]
    # True when the worker, not the master, opens the own Phase 4 log; its
    # directory must then belong to the worker user.
    worker_opens_log: bool = False


def _nginx_command(binary: Path, setup: HostSetup, conf: Path) -> list[str]:
    return [str(binary), "-p", str(setup.work), "-e", str(setup.error_log), "-c", str(conf)]


def _apache_command(binary: Path, setup: HostSetup, conf: Path) -> list[str]:
    return [str(binary), "-d", str(setup.work), "-f", str(conf), "-DFOREGROUND"]


HOSTS = {
    "nginx": HostKind(render_nginx, "nginx.conf", _nginx_command, ("-t",), signal.SIGQUIT,
                      ("h1", "h2c", "h2", "h3")),
    # Apache has no released HTTP/3; ADR-006 routes it through a QUIC front.
    "apache": HostKind(render_apache, "httpd.conf", _apache_command, ("-t",), signal.SIGTERM,
                       ("h1", "h2c", "h2"), worker_opens_log=True),
}
