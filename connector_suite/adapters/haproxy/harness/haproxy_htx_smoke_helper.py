#!/usr/bin/env python3
"""Local-only helpers for real HAProxy HTX host-runtime evidence.

The helper deliberately retains only bounded metadata from the local client,
upstream, and HAProxy process.  It never persists request/response payloads.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, test_root, source_path, load_source

import argparse
from dataclasses import dataclass
from email.message import Message
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Callable
import urllib.parse

_HELPER_DIR = Path(__file__).resolve().parent


from connector_suite.adapters.haproxy.harness.runtime_artifacts import append_text, artifact_path, read_text, verified_runtime_root, write_text_atomic


REPO_ROOT = connector_root()
CANONICAL_RULES_PATH = (
    source_path('modules/ModSecurity-test-Framework/tests/rules/no-crs-baseline.conf', root=REPO_ROOT)
)
CANONICAL_RULE_SNIPPETS = (
    "id:1100001,phase:1,deny,status:403",
    "id:1100002,phase:1,deny,status:429",
    "id:1100101,phase:2,deny,status:403",
    "id:1100201,phase:3,deny,status:403",
    "id:1100301,phase:4,deny,status:403",
)
UPSTREAM_OK_BODY = b"haproxy-htx-upstream-ok\n"
UPSTREAM_PHASE4_BODY = b"no-crs-response-body-marker\n"
HTX_TRANSACTION_ID_MAX_LENGTH = 127
MAX_HARNESS_HEADER_BYTES = 8 * 1024
MAX_HARNESS_REQUEST_BODY_BYTES = 64 * 1024
# Room for a response above the 64 KiB response hold of the filter.
MAX_HARNESS_RESPONSE_BODY_BYTES = 128 * 1024
MAX_HARNESS_EVIDENCE_BYTES = 64 * 1024
MAX_HARNESS_LOG_BYTES = 256 * 1024
UPSTREAM_REQUEST_LOG_LABEL = "upstream request log"
FIRST_BYTE_EVIDENCE_LABEL = "first-byte evidence"
PROBE_EVIDENCE_LABEL = "probe evidence"
HAPROXY_HOST_LOG_LABEL = "HAProxy host log"
MIME_TEXT_PLAIN = 'text/plain'
MIME_APPLICATION_JSON = 'application/json'
RULES_FILE = 'rules.conf'
COMMON_EVENTS_FILE = 'common.jsonl'
UPSTREAM_PAUSED_FILE = 'upstream-paused.json'
CLIENT_FIRST_BYTE_FILE = 'client-first-byte.json'
HAPROXY_STDERR_FILE = 'haproxy.stderr.log'
HAPROXY_CONFIG_FILE = 'haproxy.cfg'
UPSTREAM_FILE = 'upstream.json'
CLIENT_FILE = 'client.json'
FOLLOWUP_FILE = 'followup.json'
CLEANUP_FILE = 'cleanup.json'
FIRST_BYTE_EVIDENCE_FILE = 'first-byte-evidence.json'
FOLLOWUP_SUFFIX = '/followup'
HAPROXY_STDOUT_FILE = 'haproxy.stdout.log'
DECISION_PATTERN = re.compile(
    r"transaction_id=(?P<transaction_id>[A-Za-z0-9._-]+) "
    r"phase=(?P<phase>[0-9]+) status=(?P<status>[0-9]+) "
    r"rule_id=(?P<rule_id>[0-9]+) "
    r"(?:action|requested_action)=(?P<action>[A-Za-z_]+)"
)
LATE_DECISION_PATTERN = re.compile(
    r"transaction_id=(?P<transaction_id>[A-Za-z0-9._-]+) "
    r"phase=(?P<phase>[0-9]+) status=(?P<status>[0-9]+) "
    r"rule_id=(?P<rule_id>[0-9]+) "
    r"requested_action=(?P<requested_action>[A-Za-z_]+) "
    r"resolved_policy_action=(?P<resolved_policy_action>[A-Za-z_]+) "
    r"host_action=(?P<host_action>[A-Za-z_]+)"
)


# A host-evidence record is meaningful only for one of the fixed lifecycle
# cases emitted by the runtime runner.  Keep the runner's host translation in
# this closed mapping so direct helper callers cannot create arbitrary phase,
# action, status, or upstream-count combinations.
HostEvidenceCase = tuple[int, int, int, tuple[int, ...], str, bool]
HOST_EVIDENCE_CASES: dict[str, HostEvidenceCase] = {
    "allow": (1, 0, 200, (1,), "forwarded", False),
    "phase1_403": (1, 1100001, 403, (0,), "enforced_reply", True),
    "phase1_429": (1, 1100002, 429, (0,), "enforced_reply", True),
    "case_insensitive_header_name": (1, 1100001, 403, (0,), "enforced_reply", True),
    "phase2_client_deny": (2, 1100101, 403, (0, 1), "enforced_reply", True),
    "phase2_bodyless_eos": (2, 0, 200, (1,), "observed_only", False),
    "phase3_403": (3, 1100201, 403, (1,), "enforced_reply", True),
    "phase3_deny_before_commit": (3, 1100201, 403, (1,), "enforced_reply", True),
    "phase4_bodyless_eos": (4, 0, 200, (1,), "observed_only", False),
    "phase4_safe_barrier": (4, 1100301, 200, (1,), "safe_log_only", True),
}


class UpstreamRequestError(ValueError):
    """Reject malformed or incomplete private upstream request framing."""


class UpstreamRequestTooLarge(UpstreamRequestError):
    """Reject a private upstream request body before buffering it."""


class UpstreamHeaderTooLarge(UpstreamRequestError):
    """Reject private upstream headers before the handler processes a request."""


def checked_path(root: Path, raw_path: str, label: str, *, must_exist: bool) -> Path:
    """Return one CLI path confined to the invocation's private runtime root."""

    return artifact_path(root, raw_path, label, must_exist=must_exist)


def bounded_artifact_text(
    root: Path,
    path: str | Path,
    label: str,
    maximum: int,
    *,
    errors: str | None = None,
) -> str:
    """Read one private regular artifact only after its byte-size limit holds."""

    target = checked_path(root, str(path), label, must_exist=True)
    if target.stat().st_size > maximum:
        raise ValueError(f"{label} exceeds {maximum}-byte limit")
    return read_text(root, target, label, errors=errors)


def shared_artifact_parent(label: str, *paths: Path) -> Path:
    """Require evidence inputs for one claim to remain in one private case root."""

    if not paths:
        raise ValueError(f"{label} requires at least one private artifact")
    parent = paths[0].parent
    if any(path.parent != parent for path in paths[1:]):
        raise ValueError(f"{label} must share one private case root")
    return parent


def prepare_runtime_root(runtime_root: str) -> int:
    """Create and verify the one private root before a shell runner writes."""

    verified_runtime_root(runtime_root)
    return 0


def append_jsonl(root: Path, path: Path, record: dict[str, object]) -> None:
    append_text(
        root,
        path,
        json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n",
        "JSONL evidence output",
    )


def write_json(root: Path, path: Path, record: dict[str, object]) -> None:
    write_text_atomic(
        root,
        path,
        json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n",
        "JSON evidence output",
    )


def load_json_object(root: Path, path: str, label: str) -> dict[str, object]:
    try:
        value = json.loads(bounded_artifact_text(root, path, label, MAX_HARNESS_EVIDENCE_BYTES))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid {label}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} is not an object")
    return value


def safe_token(value: object, label: str, maximum: int = 128) -> str:
    text = str(value or "").strip()
    if not text or len(text) > maximum or not re.fullmatch(r"[A-Za-z0-9:._-]+", text):
        raise ValueError(f"invalid {label}")
    return text


def safe_htx_transaction_id(value: object) -> str:
    """Return the request-ID grammar accepted by the native HTX filter."""

    # The native HTX context owns a `char transaction_id[128]`; reserve one
    # byte for its terminating NUL and do not emit evidence the host cannot
    # have accepted as the request correlation token.
    text = safe_token(value, "HTX transaction id", maximum=HTX_TRANSACTION_ID_MAX_LENGTH)
    if re.fullmatch(r"[A-Za-z0-9._-]+", text) is None:
        raise ValueError("invalid HTX transaction id")
    return text


def checked_loopback_port(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError("port out of range")
    return value


def checked_loopback_https_url(value: str) -> tuple[str, int, str]:
    """Accept only a credential-free local HTTPS smoke endpoint."""

    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "127.0.0.1"
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ValueError("probe URL must be a credential-free https://127.0.0.1 endpoint")
    return parsed.hostname, checked_loopback_port(parsed.port or 80), parsed.path or "/"


def trusted_loopback_tls_context(root: Path, certificate_path: str) -> ssl.SSLContext:
    """Trust the current private-root certificate for one TLS smoke client."""

    certificate = checked_path(root, certificate_path, "loopback TLS certificate", must_exist=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(certificate))
    return context


def probe_headers(header: list[str]) -> dict[str, str]:
    """Return bounded, injection-free headers for the private HTTPS client."""

    headers: dict[str, str] = {}
    seen_header_names: set[str] = set()
    total_bytes = 0
    for item in header:
        name, separator, value = item.partition(":")
        name = name.strip()
        value = value.strip()
        if not separator or re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) is None:
            raise ValueError(f"invalid header: {item!r}")
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError(f"invalid header: {item!r}")
        normalized_name = name.lower()
        if normalized_name in seen_header_names:
            raise ValueError(f"duplicate header: {name}")
        try:
            total_bytes += len(name.encode("ascii")) + len(value.encode("latin-1")) + 4
        except UnicodeEncodeError as exc:
            raise ValueError(f"invalid header: {item!r}") from exc
        if total_bytes > MAX_HARNESS_HEADER_BYTES:
            raise ValueError("request headers exceed private harness limit")
        headers[name] = value
        seen_header_names.add(normalized_name)
    return headers


def bounded_request_body(data: str | None) -> bytes | None:
    """Encode one CLI body only when it fits the private harness limit."""

    if data is None:
        return None
    body = data.encode("utf-8")
    if len(body) > MAX_HARNESS_REQUEST_BODY_BYTES:
        raise ValueError("request body exceeds private harness limit")
    return body


def upstream_content_length(headers: Message) -> int:
    """Validate the single supported private upstream request framing mode."""

    transfer_encodings = headers.get_all("transfer-encoding", []) or []
    content_lengths = headers.get_all("content-length", []) or []
    if len(transfer_encodings) > 1:
        raise UpstreamRequestError("duplicate transfer encoding")
    if len(content_lengths) > 1:
        raise UpstreamRequestError("duplicate content length")
    if transfer_encodings and content_lengths:
        raise UpstreamRequestError("conflicting request body framing")
    if transfer_encodings:
        raise UpstreamRequestError("unsupported transfer encoding")
    if not content_lengths:
        return 0
    value = content_lengths[0].strip()
    if re.fullmatch(r"\d+", value, flags=re.ASCII) is None:
        raise UpstreamRequestError("invalid content length")
    length = int(value, 10)
    if length > MAX_HARNESS_REQUEST_BODY_BYTES:
        raise UpstreamRequestTooLarge("request body exceeds private harness limit")
    return length


def upstream_header_bytes(headers: Message) -> int:
    """Reject an aggregate incoming header section over the private limit."""

    total_bytes = 0
    for name, value in headers.items():
        try:
            total_bytes += len(name.encode("ascii")) + len(value.encode("latin-1")) + 4
        except UnicodeEncodeError as exc:
            raise UpstreamRequestError("invalid request header encoding") from exc
        if total_bytes > MAX_HARNESS_HEADER_BYTES:
            raise UpstreamHeaderTooLarge("request headers exceed private harness limit")
    return total_bytes


def read_upstream_request_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    """Read a fully framed bounded upstream body or fail before logging it."""

    content_length = upstream_content_length(handler.headers)
    if content_length == 0:
        return b""
    try:
        body = handler.rfile.read(content_length)
    except OSError as exc:
        raise UpstreamRequestError("timed out reading request body") from exc
    if len(body) != content_length:
        raise UpstreamRequestError("incomplete request body")
    return body


def upstream_profile(raw_path: str) -> tuple[str, str | None, bytes]:
    path = raw_path.split("?", 1)[0]
    if path == "/no-crs/request-body":
        return "phase2", None, UPSTREAM_OK_BODY
    if path in {"/no-crs/response-header", "/no-crs/full-lifecycle/response-header-deny"}:
        return "phase3", "block", UPSTREAM_OK_BODY
    if path == "/no-crs/response-body":
        return "phase4", None, UPSTREAM_PHASE4_BODY
    return "ordinary", None, UPSTREAM_OK_BODY


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        del fmt, args

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        try:
            upstream_header_bytes(self.headers)
        except UpstreamHeaderTooLarge:
            self.send_error(431)
            self.close_connection = True
            return False
        except UpstreamRequestError:
            self.send_error(400)
            self.close_connection = True
            return False
        return True

    def answer(self) -> None:
        try:
            self.connection.settimeout(2.0)
            read_upstream_request_body(self)
        except UpstreamRequestTooLarge:
            self.send_error(413)
            self.close_connection = True
            return
        except (UpstreamRequestError, OSError):
            self.send_error(400)
            self.close_connection = True
            return
        profile, response_header, response_body = upstream_profile(self.path)
        request_log = getattr(self.server, "request_log", None)
        request_log_lock = getattr(self.server, "request_log_lock", None)
        if isinstance(request_log, Path) and request_log_lock is not None:
            record: dict[str, object] = {
                "method": self.command,
                "response_status": 200,
                "profile": profile,
            }
            # The native HTX overlay accepts this bounded request ID as its
            # transaction ID.  Retain only that already-safe correlation
            # token, never arbitrary request-header data.
            try:
                request_id = safe_htx_transaction_id(self.headers.get("x-request-id"))
            except ValueError:
                request_id = ""
            if request_id:
                record["request_id"] = request_id
            with request_log_lock:
                append_jsonl(getattr(self.server, "runtime_root"), request_log, record)
        self.send_response(200)
        self.send_header("content-type", MIME_TEXT_PLAIN)
        if response_header is not None:
            self.send_header("x-modsec-upstream", response_header)
        self.send_header("content-length", str(len(response_body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response_body)

    do_GET = answer
    do_HEAD = answer
    do_POST = answer


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int) -> int:
    with socket.create_connection(("127.0.0.1", checked_loopback_port(port)), timeout=0.5):
        return 0


def wait_for_release(release: Path, timeout: float) -> None:
    """Wait for the runner-created release file without buffering a response."""

    deadline = time.monotonic() + timeout
    while not release.is_file():
        if time.monotonic() >= deadline:
            raise ValueError("timed out waiting for the synchronized upstream release")
        time.sleep(0.01)


def serve_upstream(runtime_root: str, port: int, request_log: str | None = None) -> int:
    root = verified_runtime_root(runtime_root)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", checked_loopback_port(port)), UpstreamHandler)
    server.runtime_root = root
    server.request_log = checked_path(root, request_log, UPSTREAM_REQUEST_LOG_LABEL, must_exist=False) if request_log else None
    server.request_log_lock = threading.Lock()
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


def request_fingerprint(method: str, target: str, headers: dict[str, str]) -> str:
    """Bind the exact client operation without retaining header values or URI."""
    return hashlib.sha256(json.dumps(
        [method, target, list(headers.items())], separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def probe(
    runtime_root: str, url: str, header: list[str], method: str, data: str | None,
    certificate_path: str, evidence_path: str | None = None,
) -> int:
    root = verified_runtime_root(runtime_root)
    headers = probe_headers(header)
    request_body = bounded_request_body(data)
    host, port, request_path = checked_loopback_https_url(url)
    parsed = urllib.parse.urlsplit(url)
    if parsed.query:
        request_path += f"?{parsed.query}"
    connection = http.client.HTTPSConnection(
        host,
        port,
        context=trusted_loopback_tls_context(root, certificate_path),
        timeout=2,
    )
    response: http.client.HTTPResponse | None = None
    try:
        connection.request(method, request_path, body=request_body, headers=headers)
        response = connection.getresponse()
        response_body = response.read(MAX_HARNESS_RESPONSE_BODY_BYTES + 1)
        if len(response_body) > MAX_HARNESS_RESPONSE_BODY_BYTES:
            raise ValueError("HAProxy response body exceeds private harness limit")
        status = int(response.status)
        content_type = str(response.headers.get("content-type") or "")[:256]
    finally:
        if response is not None:
            response.close()
        connection.close()
    if evidence_path:
        write_json(root, checked_path(root, evidence_path, PROBE_EVIDENCE_LABEL, must_exist=False), {
            "status": status,
            "response_bytes": len(response_body),
            "content_type": content_type,
            "request_fingerprint": request_fingerprint(method, request_path, headers),
        })
    print(status)
    return 0


def streaming_probe(
    runtime_root: str,
    url: str,
    release_path: str,
    first_byte_path: str,
    evidence_path: str,
    certificate_path: str,
    timeout: float,
) -> int:
    """Read one body byte through HAProxy before releasing a paused upstream.

    The client retains only the current read buffer.  Its two JSON files contain
    status/count metadata, never body bytes.  The caller owns the release file,
    which makes the client-first-byte observation independent of the later
    Phase-4 marker and upstream EOS.
    """

    root = verified_runtime_root(runtime_root)
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    host, port, request_path = checked_loopback_https_url(url)
    parsed = urllib.parse.urlsplit(url)
    if parsed.query:
        request_path += f"?{parsed.query}"
    release = checked_path(root, release_path, "upstream release file", must_exist=False)
    first_byte_output = checked_path(root, first_byte_path, FIRST_BYTE_EVIDENCE_LABEL, must_exist=False)
    evidence_output = checked_path(root, evidence_path, "streaming probe evidence", must_exist=False)
    connection = http.client.HTTPSConnection(
        host,
        port,
        context=trusted_loopback_tls_context(root, certificate_path),
        timeout=timeout,
    )
    response: http.client.HTTPResponse | None = None
    try:
        connection.request(
            "GET",
            request_path,
            headers={
                "Host": host,
                "Connection": "close",
                "X-Request-Id": "haproxy-htx-phase4",
            },
        )
        response = connection.getresponse()
        first = response.read(1)
        if not first:
            raise ValueError("HAProxy response ended before its first response-body byte")
        write_json(root, first_byte_output, {
            "status": int(response.status),
            "client_first_byte_received": True,
            "first_chunk_size": len(first),
            "response_committed": True,
            "body_payload_persisted": False,
        })

        wait_for_release(release, timeout)

        response_bytes = len(first)
        while True:
            chunk = response.read(8192)
            if not chunk:
                break
            response_bytes += len(chunk)
            if response_bytes > MAX_HARNESS_RESPONSE_BODY_BYTES:
                raise ValueError("HAProxy response body exceeds private harness limit")
        write_json(root, evidence_output, {
            "status": int(response.status),
            "response_bytes": response_bytes,
            "content_type": str(response.getheader("content-type") or "")[:256],
        })
    finally:
        if response is not None:
            response.close()
        connection.close()
    print(response.status if response is not None else 0)
    return 0


def wait_for_file(runtime_root: str, path: str, timeout: float) -> int:
    root = verified_runtime_root(runtime_root)
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    target = checked_path(root, path, "control file", must_exist=False)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if target.is_file() and target.stat().st_size > 0:
            return 0
        time.sleep(0.01)
    raise ValueError(f"timed out waiting for payload-free control file: {target}")


def synchronized_upstream_port(runtime_root: str, path: str) -> int:
    root = verified_runtime_root(runtime_root)
    value = load_json_object(root, path, "synchronized upstream ready record")
    if value.get("schema_version") != 1 or value.get("evidence_type") != "synchronized_upstream_ready":
        raise ValueError("invalid synchronized upstream ready record")
    if value.get("body_payload_persisted") is not False:
        raise ValueError("synchronized upstream ready record must be payload-free")
    host = value.get("upstream_host")
    port = value.get("upstream_port")
    if host != "127.0.0.1" or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("invalid synchronized upstream address")
    return port


def validate_synchronized_upstream_complete(runtime_root: str, path: str) -> int:
    root = verified_runtime_root(runtime_root)
    value = load_json_object(root, path, "synchronized upstream completion record")
    if value.get("schema_version") != 1 or value.get("evidence_type") != "synchronized_upstream_server":
        raise ValueError("invalid synchronized upstream completion record")
    if value.get("body_payload_persisted") is not False:
        raise ValueError("synchronized upstream completion record must be payload-free")
    if value.get("upstream_paused") is not True or value.get("upstream_eos_sent") is not True:
        raise ValueError("synchronized upstream did not record the required pause and EOS")
    size = value.get("first_chunk_size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise ValueError("synchronized upstream completion record has invalid first_chunk_size")
    return 0


def first_byte_evidence(
    root: Path, paused_path: str, client_first_byte_path: str,
) -> dict[str, object]:
    """Bind a real HTTP client first byte to the still-paused upstream state."""

    paused = load_json_object(root, paused_path, "synchronized upstream pause record")
    client = load_json_object(root, client_first_byte_path, "client first-byte record")
    if paused.get("schema_version") != 1 or paused.get("evidence_type") != "synchronized_upstream_paused":
        raise ValueError("invalid synchronized upstream pause record")
    if paused.get("upstream_paused") is not True or paused.get("upstream_eos_sent") is not False:
        raise ValueError("synchronized upstream was not paused before EOS")
    if paused.get("body_payload_persisted") is not False:
        raise ValueError("synchronized upstream pause record must be payload-free")
    upstream_first_chunk = paused.get("first_chunk_size")
    if isinstance(upstream_first_chunk, bool) or not isinstance(upstream_first_chunk, int) or upstream_first_chunk < 1:
        raise ValueError("synchronized upstream pause record has invalid first_chunk_size")
    if client.get("client_first_byte_received") is not True or client.get("response_committed") is not True:
        raise ValueError("HAProxy client did not observe a committed first response-body byte")
    if client.get("body_payload_persisted") is not False:
        raise ValueError("client first-byte record must be payload-free")
    client_first_chunk = client.get("first_chunk_size")
    if isinstance(client_first_chunk, bool) or not isinstance(client_first_chunk, int) or client_first_chunk < 1:
        raise ValueError("client first-byte record has invalid first_chunk_size")
    status = client.get("status")
    if isinstance(status, bool) or not isinstance(status, int) or status != 200:
        raise ValueError("first-byte client did not observe HTTP 200")
    # The filter consumes the current borrowed HTX DATA slice before returning
    # its length.  At the observed first byte, the only connector-side body
    # accounting that can honestly be published is the current upstream chunk.
    return {
        "schema_version": 1,
        "evidence_type": "synchronized_first_byte",
        "evidence_origin": "real_host",
        "promotion_eligible": True,
        "client_first_byte_received": True,
        "first_byte_before_response_end": True,
        "first_chunk_size": upstream_first_chunk,
        "upstream_paused": True,
        "upstream_eos_sent_at_first_byte": False,
        "upstream_response_finished_at_first_byte": False,
        "response_committed": True,
        "body_bytes_seen": upstream_first_chunk,
        "body_bytes_inspected": upstream_first_chunk,
        "no_full_response_buffering": True,
        "connector_owned_full_response_buffer": False,
        "transport_protocol": "http1",
        "body_payload_persisted": False,
        "outcome": "PASS",
    }


def write_first_byte_evidence(
    runtime_root: str,
    path: str,
    paused_path: str,
    client_first_byte_path: str,
    published_path: str | None = None,
) -> int:
    root = verified_runtime_root(runtime_root)
    output = checked_path(root, path, FIRST_BYTE_EVIDENCE_LABEL, must_exist=False)
    paused = checked_path(root, paused_path, "synchronized upstream pause record", must_exist=True)
    client = checked_path(root, client_first_byte_path, "client first-byte record", must_exist=True)
    shared_artifact_parent("first-byte evidence inputs", output, paused, client)
    record = first_byte_evidence(root, str(paused), str(client))
    write_json(root, output, record)
    if published_path:
        published = checked_path(root, published_path, FIRST_BYTE_EVIDENCE_LABEL, must_exist=False)
        if published != output:
            write_json(root, published, record)
    return 0


def canonical_rules_content(root: Path, canonical_rules: str | None = None) -> str:
    if canonical_rules:
        content = read_text(root, canonical_rules, "canonical No-CRS rules")
    else:
        if not CANONICAL_RULES_PATH.is_file():
            raise ValueError(f"canonical No-CRS rules are missing: {CANONICAL_RULES_PATH}")
        content = CANONICAL_RULES_PATH.read_text(encoding="utf-8")
    missing = [snippet for snippet in CANONICAL_RULE_SNIPPETS if snippet not in content]
    if missing:
        raise ValueError(f"canonical No-CRS rules are incomplete: {', '.join(missing)}")
    if "id:91000" in content:
        raise ValueError("canonical No-CRS rules must not use temporary 91000x IDs")
    return content


def write_rules(runtime_root: str, path: str, canonical_rules: str | None = None, *,
                request_body_limit: int, request_body_no_files_limit: int,
                request_body_limit_action: str, response_body_limit: int,
                response_body_limit_action: str, response_body_mime_type: str | None = None) -> int:
    if (request_body_limit <= 0 or request_body_no_files_limit <= 0 or
        request_body_limit_action not in {"Reject", "ProcessPartial"} or
        response_body_limit <= 0 or response_body_limit_action not in {"Reject", "ProcessPartial"}):
        raise ValueError("fixture requires an explicit positive response limit and Reject/ProcessPartial action")
    if response_body_mime_type not in {None, MIME_TEXT_PLAIN, MIME_APPLICATION_JSON}:
        raise ValueError("unsupported response body MIME fixture")
    root = verified_runtime_root(runtime_root)
    write_text_atomic(root, path, rules_content(
        root, canonical_rules, request_body_limit=request_body_limit,
        request_body_no_files_limit=request_body_no_files_limit,
        request_body_limit_action=request_body_limit_action, response_body_limit=response_body_limit,
        response_body_limit_action=response_body_limit_action,
        response_body_mime_type=response_body_mime_type), "HAProxy rules output")
    return 0


def rules_content(root: Path, canonical_rules: str | None = None, *,
                  request_body_limit: int, request_body_no_files_limit: int,
                  request_body_limit_action: str, response_body_limit: int,
                  response_body_limit_action: str, response_body_mime_type: str | None = None) -> str:
    content = canonical_rules_content(root, canonical_rules)
    if response_body_mime_type is not None:
        # libmodsecurity merges a parsed file's MIME set after its Clear flag;
        # a Clear in that same file empties the selected source set as well.
        # The opt-in fixture instead copies the baseline without its MIME
        # directive and supplies exactly one selected type, without Clear.
        content, replacements = re.subn(r"(?m)^SecResponseBodyMimeType [^\n]+\n", "", content)
        if replacements != 1 or "SecResponseBodyMimeTypesClear" in content:
            raise ValueError("closed opt-in response MIME rules required")
        content += f"\nSecResponseBodyMimeType {response_body_mime_type}\n"
    return (content
            + f"\nSecRequestBodyLimit {request_body_limit}\nSecRequestBodyNoFilesLimit {request_body_no_files_limit}\nSecRequestBodyLimitAction {request_body_limit_action}\n"
            + f"\nSecResponseBodyLimit {response_body_limit}\nSecResponseBodyLimitAction {response_body_limit_action}\n")


def config_value(value: str, name: str) -> str:
    if not value or "\n" in value or "\r" in value:
        raise ValueError(f"invalid {name}")
    return value


def write_config(
    runtime_root: str,
    path: str,
    listen_port: int,
    upstream_port: int,
    rules_file: str,
    certificate_path: str,
    *, phase4_mode: str = "safe", events_path: str | None = None,
    followup_port: int | None = None,
) -> int:
    if phase4_mode not in {"safe", "strict", "off"}:
        raise ValueError("unsupported phase4 mode")
    root = verified_runtime_root(runtime_root)
    rules = config_value(
        str(checked_path(root, rules_file, "rules file", must_exist=True)),
        "rules file",
    )
    certificate = config_value(
        str(checked_path(root, certificate_path, "HAProxy TLS certificate", must_exist=True)),
        "HAProxy TLS certificate",
    )
    listen_port = checked_loopback_port(listen_port)
    upstream_port = checked_loopback_port(upstream_port)
    events = (config_value(str(checked_path(root, events_path, "native mode events", must_exist=False)),
                           "native mode events") if events_path else None)
    if followup_port is not None:
        checked_loopback_port(followup_port)
    content = configuration_content(rules, certificate, listen_port, upstream_port,
                                    phase4_mode, events, followup_port)
    write_text_atomic(root, path, content, "HAProxy configuration output")
    return 0


def configuration_content(rules: str, certificate: str, listen_port: int, upstream_port: int,
                          phase4_mode: str, events: str | None, followup_port: int | None) -> str:
    observer_config = ""
    filter_suffix = ""
    followup_backend = ""
    global_logging = ""
    if events:
        filter_suffix = f" events-file {events}"
        global_logging = "    log global\n"
        observer_config = '    log-format "{\\"uri\\":\\"%HPO\\",\\"status\\":%ST,\\"transaction_id\\":\\"haproxy-htx-%rt\\",\\"termination\\":\\"%tsc\\"}"\n'
    if followup_port is not None:
        observer_config += "    use_backend htx_followup if { path_end /followup }\n"
        followup_backend = f"\nbackend htx_followup\n    server followup 127.0.0.1:{followup_port}\n"
    return f"""global
    log stdout format raw local0
    tune.bufsize 81920

defaults
    mode http
{global_logging}    timeout connect 2s
    timeout client 30s
    timeout server 30s

frontend htx_in
    bind 127.0.0.1:{listen_port} ssl crt {certificate}
{observer_config}    filter modsecurity-htx rules-file {rules} phase4-mode {phase4_mode}{filter_suffix}
    default_backend htx_upstream

backend htx_upstream
    server upstream 127.0.0.1:{upstream_port}
{followup_backend}"""


def read_probe(runtime_root: str, path: str) -> dict[str, object]:
    root = verified_runtime_root(runtime_root)
    try:
        value = json.loads(bounded_artifact_text(
            root, path, PROBE_EVIDENCE_LABEL, MAX_HARNESS_EVIDENCE_BYTES,
        ))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid {PROBE_EVIDENCE_LABEL}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{PROBE_EVIDENCE_LABEL} is not an object")
    status = value.get("status")
    response_bytes = value.get("response_bytes")
    content_type = value.get("content_type")
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise ValueError("invalid probe status")
    if (
        isinstance(response_bytes, bool)
        or not isinstance(response_bytes, int)
        or not 0 <= response_bytes <= MAX_HARNESS_RESPONSE_BODY_BYTES
    ):
        raise ValueError("invalid probe response size")
    if not isinstance(content_type, str) or len(content_type) > 256:
        raise ValueError("invalid probe content type")
    return value


def probe_status(runtime_root: str, path: str) -> int:
    """Return the validated status from a payload-free completed probe."""

    return int(read_probe(runtime_root, path)["status"])


def crs_audit_transaction(runtime_root: str, path: str, decision: dict | None) -> str:
    """Bind one SDK audit record to this isolated host's native intervention."""
    root = verified_runtime_root(runtime_root)

    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate CRS audit JSON field")
            value[key] = item
        return value

    records = [json.loads(line, object_pairs_hook=unique_object) for line in
               bounded_artifact_text(root, path, "CRS audit", MAX_HARNESS_EVIDENCE_BYTES).splitlines()
               if line.strip()]
    if len(records) != 1 or not isinstance(records[0], dict):
        raise ValueError("one isolated probe must produce exactly one SDK audit record")
    transaction = records[0].get("transaction", {})
    if not isinstance(transaction, dict):
        raise ValueError("invalid SDK audit transaction")
    identity = transaction.get("unique_id", "")
    if not isinstance(identity, str) or re.fullmatch(r"haproxy-htx-[0-9]+-[0-9]+", identity) is None:
        raise ValueError("SDK audit lacks a native host-generated identity")
    messages = transaction.get("messages", [])
    if not isinstance(messages, list):
        raise ValueError("invalid SDK audit messages")
    rule_ids = set()
    for message in messages:
        if not isinstance(message, dict) or not isinstance(message.get("details"), dict):
            raise ValueError("invalid SDK audit rule record")
        rule = message["details"].get("ruleId")
        if not isinstance(rule, str) or re.fullmatch(r"[1-9][0-9]{0,9}", rule) is None:
            raise ValueError("invalid SDK audit rule id")
        rule_ids.add(int(rule))
    if decision is not None:
        if (identity != decision.get("transaction_id") or decision.get("phase") != 2
                or decision.get("rule_id") != 949110 or decision.get("status") != 403
                or decision.get("action") != "deny" or not {942270, 949110} <= rule_ids):
            raise ValueError("CRS audit does not match the actual native deny")
    elif 949110 in rule_ids:
        raise ValueError("allow control has a CRS blocking audit record")
    return identity


def run_crs_runtime(runtime_root: str, haproxy_bin: str, rules_file: str, run_id: str) -> int:
    """Run the single pinned SQLi fixture with real allow/encoded controls."""
    root = verified_runtime_root(runtime_root)
    binary = checked_path(root, haproxy_bin, "native HAProxy binary", must_exist=True)
    preamble = checked_path(root, rules_file, "prepared CRS preamble", must_exist=True)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", run_id) is None:
        raise ValueError("invalid native CRS run id")
    requests = []
    request_lock = threading.Lock()
    body = b"native-htx-crs-allow\n"

    class Backend(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            with request_lock:
                requests.append((self.path, self.headers.get("X-Request-Id")))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    backend_thread = threading.Thread(target=backend.serve_forever, daemon=True)
    backend_thread.start()
    observations = []
    binary_digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    try:
        for name, uri, expected in (
            ("allow", "/?id=42", 200),
            ("block", "/?id=1%20UNION%20SELECT%20password%20FROM%20users", 403),
            ("bypass", "/?id=%31%20UNION%20SELECT%20password%20FROM%20users", 403),
        ):
            case_root = checked_path(root, str(root / ("crs-" + name)), "CRS case", must_exist=False)
            case_root.mkdir(mode=0o700)
            port = free_port()
            audit = case_root / "audit.jsonl"
            engine_rules = case_root / "rules.conf"
            write_text_atomic(root, str(engine_rules),
                f'Include "{preamble}"\nSecRuleEngine On\nSecAuditEngine On\n'
                f'SecAuditLogType Serial\nSecAuditLogFormat JSON\nSecAuditLogParts AHZ\n'
                f'SecAuditLog "{audit}"\n', "native CRS engine rules")
            config = case_root / "haproxy.cfg"
            content = configuration_content(str(engine_rules), "unused.pem", port,
                backend.server_address[1], "safe", None, None)
            tls_bind = f"bind 127.0.0.1:{port} ssl crt unused.pem"
            if content.count(tls_bind) != 1:
                raise ValueError("unexpected native HTX configuration")
            content = content.replace(tls_bind, f"bind 127.0.0.1:{port}", 1)
            write_text_atomic(root, str(config), content, "native CRS configuration")
            log = case_root / "stderr.log"
            output = case_root / "stdout.log"
            with log.open("xb") as stderr, output.open("xb") as stdout:
                subprocess.run([str(binary), "-c", "-f", str(config)], stdout=stdout,
                               stderr=stderr, check=True, timeout=30)
                process = subprocess.Popen([str(binary), "-db", "-f", str(config)],
                                           stdout=stdout, stderr=stderr)
                try:
                    ready_deadline = time.monotonic() + 10
                    while True:
                        if process.poll() is not None:
                            raise ValueError("native CRS host exited before readiness")
                        try:
                            wait_port(port)
                            break
                        except OSError:
                            if time.monotonic() >= ready_deadline:
                                raise ValueError("native CRS host listener did not become ready") from None
                            time.sleep(0.01)
                    nonce = "crs-probe-" + name + "-" + run_id
                    with request_lock:
                        before = len(requests)
                    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        connection.request("GET", uri, headers={"Host": "native-qualification.test",
                            "User-Agent": "NativeQualification/1.0", "X-Request-Id": nonce,
                            "X-Framework-Run-ID": run_id, "Connection": "close"})
                        response = connection.getresponse()
                        observed_status = response.status
                        response_body = response.read(65537)
                    finally:
                        connection.close()
                    if observed_status != expected or len(response_body) > 65536:
                        raise ValueError("native CRS wire status/body bound failed")
                    if expected == 200 and response_body != body:
                        raise ValueError("native CRS allow did not reach the controlled backend")
                    with request_lock:
                        forwarded = requests[before:]
                    if forwarded != ([(uri, nonce)] if expected == 200 else []):
                        raise ValueError("native CRS upstream allow/deny isolation failed")
                    deadline = time.monotonic() + 5
                    identity = None
                    while time.monotonic() < deadline:
                        try:
                            decision = decision_from_log(runtime_root, str(log), 2, 949110) if expected == 403 else None
                            identity = crs_audit_transaction(runtime_root, str(audit), decision)
                            break
                        except (ValueError, OSError):
                            if process.poll() is not None:
                                raise ValueError("native CRS host exited during evidence capture")
                            time.sleep(0.01)
                    if identity is None or process.poll() is not None:
                        raise ValueError("native CRS audit/intervention witness unavailable")
                    observations.append({"case": name, "uri": uri, "status": observed_status,
                        "request_id": nonce, "transaction_id": identity,
                        "trigger_rule_id": 942270 if expected == 403 else None,
                        "intervention_rule_id": 949110 if expected == 403 else None,
                        "upstream_requests": len(forwarded)})
                finally:
                    was_running = process.poll() is None
                    if was_running:
                        process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                        raise ValueError("native CRS host did not stop cleanly") from None
                    if not was_running or process.returncode not in (0, -15):
                        raise ValueError("native CRS host exited unexpectedly")
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as released:
                        released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        released.bind(("127.0.0.1", port))
    finally:
        backend.shutdown()
        backend.server_close()
        backend_thread.join(timeout=5)
    if (len(observations) != 3 or len({item["transaction_id"] for item in observations}) != 3
            or hashlib.sha256(binary.read_bytes()).hexdigest() != binary_digest):
        raise ValueError("native CRS run identity/completeness failed")
    result = {"status": "PASS", "profile": "native-htx-crs-single-case", "run_id": run_id,
        "connector": "haproxy", "integration_mode": "native-htx-filter", "mrts": "not-used",
        "binary_sha256": binary_digest, "cases": observations, "cleanup": "PASS",
        "canonical_fixture": "crs_sqli_anomaly_block", "protocol": "http/1.1",
        "capability_promotion": "not-permitted", "framework_compatibility": "UNATTESTED",
        "host_runtime_status": "UNATTESTED"}
    write_text_atomic(root, str(root / "crs-result.json"), json.dumps(result, sort_keys=True) + "\n", "native CRS result")
    print(json.dumps({key: result[key] for key in ("status", "profile", "run_id")}))
    return 0


def upstream_count(runtime_root: str, path: str, profile: str) -> int:
    root = verified_runtime_root(runtime_root)
    target = checked_path(root, path, UPSTREAM_REQUEST_LOG_LABEL, must_exist=False)
    if not target.exists():
        return 0
    count = 0
    for line in bounded_artifact_text(
        root, target, UPSTREAM_REQUEST_LOG_LABEL, MAX_HARNESS_LOG_BYTES,
    ).splitlines():
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid upstream evidence") from exc
        if isinstance(record, dict) and record.get("profile") == profile:
            count += 1
    return count


def upstream_transaction_observed(
    runtime_root: str, path: str, profile: str, transaction_id: str,
) -> bool:
    """Return whether exactly one upstream request preserved the HTX ID."""

    expected_transaction_id = safe_htx_transaction_id(transaction_id)
    root = verified_runtime_root(runtime_root)
    target = checked_path(root, path, UPSTREAM_REQUEST_LOG_LABEL, must_exist=False)
    if not target.is_file():
        return False
    matches = 0
    for line in bounded_artifact_text(
        root, target, UPSTREAM_REQUEST_LOG_LABEL, MAX_HARNESS_LOG_BYTES,
    ).splitlines():
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid upstream evidence") from exc
        if not isinstance(record, dict):
            continue
        if (
            record.get("profile") == profile
            and record.get("request_id") == expected_transaction_id
        ):
            matches += 1
    return matches == 1


def decision_from_log(runtime_root: str, path: str, phase: int, rule_id: int) -> dict[str, object]:
    root = verified_runtime_root(runtime_root)
    matches: list[dict[str, object]] = []
    for line in bounded_artifact_text(
        root, path, HAPROXY_HOST_LOG_LABEL, MAX_HARNESS_LOG_BYTES, errors="replace",
    ).splitlines():
        for match in DECISION_PATTERN.finditer(line):
            result = {
                "transaction_id": safe_htx_transaction_id(match.group("transaction_id")),
                "phase": int(match.group("phase")),
                "status": int(match.group("status")),
                "rule_id": int(match.group("rule_id")),
                "action": match.group("action").lower(),
            }
            if result["phase"] == phase and result["rule_id"] == rule_id:
                matches.append(result)
    if not matches:
        raise ValueError(f"{HAPROXY_HOST_LOG_LABEL} lacks phase {phase} rule {rule_id}")
    if len(matches) != 1:
        raise ValueError(
            f"{HAPROXY_HOST_LOG_LABEL} must contain exactly one phase {phase} rule {rule_id} decision",
        )
    return matches[0]


def late_decision_from_log(runtime_root: str, path: str, phase: int, rule_id: int) -> dict[str, object]:
    root = verified_runtime_root(runtime_root)
    matches: list[dict[str, object]] = []
    for line in bounded_artifact_text(
        root, path, HAPROXY_HOST_LOG_LABEL, MAX_HARNESS_LOG_BYTES, errors="replace",
    ).splitlines():
        for match in LATE_DECISION_PATTERN.finditer(line):
            result: dict[str, object] = {
                "transaction_id": safe_htx_transaction_id(match.group("transaction_id")),
                "phase": int(match.group("phase")),
                "status": int(match.group("status")),
                "rule_id": int(match.group("rule_id")),
                "requested_action": match.group("requested_action").lower(),
                "resolved_policy_action": match.group("resolved_policy_action").lower(),
                "host_action": match.group("host_action").lower(),
            }
            if result["phase"] == phase and result["rule_id"] == rule_id:
                matches.append(result)
    if not matches:
        raise ValueError(f"{HAPROXY_HOST_LOG_LABEL} lacks late phase {phase} rule {rule_id}")
    if len(matches) != 1:
        raise ValueError(
            f"{HAPROXY_HOST_LOG_LABEL} must contain exactly one late phase {phase} rule {rule_id} decision",
        )
    return matches[0]


def checked_host_evidence_case(
    case: str,
    phase: int,
    rule_id: int,
    observed_status: int,
    host_action: str,
) -> HostEvidenceCase:
    """Return the one canonical host translation for a lifecycle case."""

    expected = HOST_EVIDENCE_CASES.get(case)
    if expected is None:
        raise ValueError(f"unsupported HAProxy host-evidence case: {case}")
    expected_phase, expected_rule_id, expected_status, _, expected_action, _ = expected
    if (
        isinstance(phase, bool)
        or isinstance(rule_id, bool)
        or isinstance(observed_status, bool)
        or (phase, rule_id, observed_status, host_action)
        != (expected_phase, expected_rule_id, expected_status, expected_action)
    ):
        raise ValueError(f"HAProxy host evidence does not match the closed contract for {case}")
    return expected


def write_event(
    runtime_root: str, path: str, case: str, decision_log: str, phase: int, rule_id: int,
    observed_status: int, host_action: str, original_http_status: int | None = None,
    print_transaction_id: bool = False, probe_path: str | None = None,
) -> int:
    root = verified_runtime_root(runtime_root)
    expected = checked_host_evidence_case(case, phase, rule_id, observed_status, host_action)
    if case == "case_insensitive_header_name":
        if probe_path is None:
            raise ValueError("selected lowercase-header event requires its exact client probe")
        probe = read_probe(runtime_root, probe_path)
        fingerprint = request_fingerprint("GET", "/no-crs/headers/case", {"x-modsec-smoke": "block"})
        if probe["status"] != 403 or probe.get("request_fingerprint") != fingerprint:
            raise ValueError("selected lowercase-header client probe does not match the catalog operation")
    if host_action != "enforced_reply" or expected[-1] is not True:
        raise ValueError("canonical event output is reserved for an enforced host reply")
    decision = decision_from_log(runtime_root, decision_log, phase, rule_id)
    if decision["action"] != "deny" or decision["status"] != observed_status:
        raise ValueError("host decision does not match the client-visible enforced reply")
    expected_original_http_status = 200 if case in {"phase3_403", "phase3_deny_before_commit"} else None
    if original_http_status != expected_original_http_status:
        raise ValueError("host event original upstream status does not match its closed case contract")
    record: dict[str, object] = {
        # This is a harness projection of the HAProxy host log and client
        # response, not a Common-runtime event or a capability promotion.
        "connector": "haproxy",
        "event": "native_htx_host_intervention",
        "message_id": "HAPROXY_HTX_NATIVE_PRECOMMIT_DENY",
        "integration_mode": "native-htx-filter",
        "evaluation_mode": "native_host_runtime_nonpromoted",
        "rule_evaluation": "libmodsecurity_host_runtime",
        "transaction_id": decision["transaction_id"],
        "case": case,
        "phase": phase,
        "rule_id": rule_id,
        "status": "blocked",
        "requested_action": "deny",
        "actual_action": "deny",
        "host_action": host_action,
        "http_status": observed_status,
        "observed_status": observed_status,
        "client_status": observed_status,
        "visible_http_status": observed_status,
        "headers_sent": False,
        "response_committed": False,
        "connection_aborted": False,
        "transport_result": "http_status",
    }
    if original_http_status is not None:
        record["original_http_status"] = original_http_status
    append_jsonl(root, checked_path(root, path, "event output", must_exist=False), record)
    if print_transaction_id:
        print(decision["transaction_id"])
    return 0


def write_allow_event(
    runtime_root: str, path: str, probe_path: str, upstream_log: str, transaction_id: str,
) -> int:
    """Publish a real, payload-free P1 allow outcome after the full run.

    The event is deliberately appended after the P4 barrier event.  The
    Framework's generic no-rule case selector chooses the final matching 200
    response, so this preserves its causal binding to this actual Phase-1
    request rather than accidentally borrowing the P4 safe response.
    """

    root = verified_runtime_root(runtime_root)
    transaction = safe_htx_transaction_id(transaction_id)
    probe = read_probe(runtime_root, probe_path)
    if probe["status"] != 200 or int(probe["response_bytes"]) < 1:
        raise ValueError("HAProxy allow client outcome must preserve HTTP 200 with a body")
    if not upstream_transaction_observed(runtime_root, upstream_log, "ordinary", transaction):
        raise ValueError("HAProxy allow transaction was not observed exactly once upstream")
    record: dict[str, object] = {
        # This is a projection of the completed client request and the
        # matching upstream request-ID, not a policy decision or capability
        # promotion.  Allow is intentionally absent from the closed action
        # vocabularies, so no requested/actual action is inferred here.
        "connector": "haproxy",
        "event": "native_htx_host_forward",
        "message_id": "HAPROXY_HTX_NATIVE_P1_ALLOW",
        "integration_mode": "native-htx-filter",
        "transaction_id": transaction,
        "phase": 1,
        "status": "allowed",
        "http_status": 200,
        "visible_http_status": 200,
        "headers_sent": True,
        "response_committed": True,
        "connection_aborted": False,
        "transport_result": "http_status",
    }
    append_jsonl(root, checked_path(root, path, "allow-event output", must_exist=False), record)
    return 0


def phase4_safe_event(
    runtime_root: str,
    path: str,
    decision_log: str,
    probe_path: str,
    first_byte_evidence_path: str,
    run_id: str,
    transport_case_id: str,
) -> int:
    """Publish one payload-free host-confirmed P4 safe outcome.

    The decision comes from the native HTX filter's post-EOS log record, the
    visible status comes from the real HTTP/1.1 client, and the barrier fields
    come from the already-written real-host first-byte artifact.  No field is
    inferred from a policy default or fixture payload.
    """

    root = verified_runtime_root(runtime_root)
    decision_path = checked_path(root, decision_log, HAPROXY_HOST_LOG_LABEL, must_exist=True)
    probe_path = checked_path(root, probe_path, PROBE_EVIDENCE_LABEL, must_exist=True)
    evidence_path = checked_path(root, first_byte_evidence_path, FIRST_BYTE_EVIDENCE_LABEL, must_exist=True)
    shared_artifact_parent("phase4 safe evidence", decision_path, probe_path, evidence_path)
    decision = late_decision_from_log(runtime_root, str(decision_path), 4, 1100301)
    if (
        decision["requested_action"] != "deny"
        or decision["resolved_policy_action"] != "log_only"
        or decision["host_action"] != "log_only"
        or decision["status"] != 403
    ):
        raise ValueError("HAProxy late decision is not the required safe log-only outcome")
    probe = read_probe(runtime_root, str(probe_path))
    if probe["status"] != 200 or int(probe["response_bytes"]) < 1:
        raise ValueError("HAProxy safe P4 client outcome must preserve HTTP 200 with a body")
    evidence = load_json_object(root, str(evidence_path), FIRST_BYTE_EVIDENCE_LABEL)
    required_true = (
        "promotion_eligible",
        "client_first_byte_received",
        "first_byte_before_response_end",
        "upstream_paused",
        "response_committed",
        "no_full_response_buffering",
    )
    if (
        evidence.get("schema_version") != 1
        or evidence.get("evidence_type") != "synchronized_first_byte"
        or evidence.get("evidence_origin") != "real_host"
        or evidence.get("outcome") != "PASS"
        or evidence.get("body_payload_persisted") is not False
        or any(evidence.get(name) is not True for name in required_true)
        or evidence.get("upstream_eos_sent_at_first_byte") is not False
        or evidence.get("upstream_response_finished_at_first_byte") is not False
        or evidence.get("connector_owned_full_response_buffer") is not False
    ):
        raise ValueError(f"{FIRST_BYTE_EVIDENCE_LABEL} is not a complete real-host no-buffer proof")
    first_chunk_size = evidence.get("first_chunk_size")
    body_seen = evidence.get("body_bytes_seen")
    body_inspected = evidence.get("body_bytes_inspected")
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0
        for value in (first_chunk_size, body_seen, body_inspected)
    ) or (
        int(first_chunk_size) < 1
        or int(body_inspected) > int(body_seen)
        or int(first_chunk_size) > int(probe["response_bytes"])
    ):
        raise ValueError(f"{FIRST_BYTE_EVIDENCE_LABEL} has invalid body accounting")
    safe_run_id = safe_token(run_id, "run id", maximum=128)
    safe_transport_case = safe_token(transport_case_id, "transport case id")
    transaction_id = safe_htx_transaction_id(decision["transaction_id"])
    record: dict[str, object] = {
        "connector": "haproxy",
        "event": "native_htx_phase4_late_intervention",
        "message_id": "HAPROXY_HTX_NATIVE_LATE_LOG_ONLY",
        "integration_mode": "native-htx-filter",
        "run_id": safe_run_id,
        "transaction_id": transaction_id,
        "phase": 4,
        "rule_id": 1100301,
        "status": "blocked",
        "requested_action": "deny",
        "actual_action": "log_only",
        "http_status": 403,
        "original_http_status": 200,
        "visible_http_status": 200,
        "late_intervention": True,
        "late_intervention_mode": "safe",
        "headers_sent": True,
        "response_started": True,
        "body_started": True,
        "response_committed": True,
        "connection_aborted": False,
        "transport_result": "log_only",
        "negotiated_protocol": "http1",
        "transport": "tcp",
        "transport_case_id": safe_transport_case,
        "barrier_id": f"{transaction_id}.first-byte",
        "client_first_byte_received": True,
        "first_byte_before_response_end": True,
        "first_chunk_size": first_chunk_size,
        "upstream_paused": True,
        "upstream_eos_sent_at_first_byte": False,
        "upstream_response_finished_at_first_byte": False,
        "no_full_response_buffering": True,
        "body_bytes_seen": body_seen,
        "body_bytes_inspected": body_inspected,
        "eos_seen": True,
        "end_of_stream_evaluation": True,
        "cleanup_reason": "normal",
    }
    append_jsonl(root, checked_path(root, path, "phase4 event output", must_exist=False), record)
    return 0


def write_host_evidence(
    runtime_root: str, path: str, case: str, phase: int, rule_id: int, probe_path: str,
    upstream_requests: int, host_action: str, decision_log: str | None = None,
) -> int:
    root = verified_runtime_root(runtime_root)
    probe = read_probe(runtime_root, probe_path)
    expected = checked_host_evidence_case(
        case, phase, rule_id, int(probe["status"]), host_action,
    )
    allowed_upstream_requests = expected[3]
    requires_decision = expected[5]
    if (
        isinstance(upstream_requests, bool)
        or not isinstance(upstream_requests, int)
        or upstream_requests not in allowed_upstream_requests
    ):
        raise ValueError(f"upstream request count does not match the closed contract for {case}")
    if bool(decision_log) != requires_decision:
        raise ValueError(f"decision-log presence does not match the closed contract for {case}")
    if host_action in {"enforced_reply", "safe_log_only"} and int(probe["response_bytes"]) == 0:
        raise ValueError(f"{host_action} host outcome has no client response bytes")
    record: dict[str, object] = {
        "evidence_type": "haproxy_native_htx_host_runtime",
        "evidence_origin": "real_host_socket_traffic",
        "case": case,
        "phase": phase,
        "rule_id": rule_id,
        "client_status": probe["status"],
        "client_response_bytes": probe["response_bytes"],
        "upstream_requests": upstream_requests,
        "host_action": host_action,
    }
    if decision_log:
        decision = decision_from_log(runtime_root, decision_log, phase, rule_id)
        expected_decision_status = 403 if case == "phase4_safe_barrier" else int(probe["status"])
        if decision["action"] != "deny" or decision["status"] != expected_decision_status:
            raise ValueError(f"host decision does not match the closed contract for {case}")
        record.update({
            "transaction_id": decision["transaction_id"],
            "decision_status": decision["status"],
            "requested_action": decision["action"],
        })
    append_jsonl(root, checked_path(root, path, "host-evidence output", must_exist=False), record)
    return 0



# These deliberately additional operations never enter the compact active suite
# or the canonical Safe summary. Their original per-case files remain separate.
# The filter holds a response up to 64 KiB, so each case commits a larger first
# chunk. A Parent without that hold still forwards a late denial in off mode.
P4_MODE_FILL_BYTES = 70000
P4_MODE_OFF_FORWARDS = not (
    connector_root() / "common/include/msconnector/response_hold.h").is_file()
P4_MODE_CASES = {
    "strict": ("strict", 1048576, MIME_TEXT_PLAIN, True, False),
    "off": ("off", 1048576, MIME_TEXT_PLAIN, True, P4_MODE_OFF_FORWARDS),
    "reject": ("safe", P4_MODE_FILL_BYTES + 32, MIME_TEXT_PLAIN, False, False),
    "reject_high_limit": ("safe", P4_MODE_FILL_BYTES + 64, MIME_TEXT_PLAIN, False, True),
    "reject_mime_excluded": ("safe", P4_MODE_FILL_BYTES + 32, MIME_APPLICATION_JSON, False, True),
}
P4_MODE_FIRST = b"first-byte-prefix" + b"x" * P4_MODE_FILL_BYTES
P4_MODE_MARKER = b"no-crs-response-body-marker"
P4_MODE_PLAIN = b"bounded-response-tail-00000"


def p4_mode_body(case: str) -> bytes:
    if case not in P4_MODE_CASES:
        raise ValueError("unsupported native H1 P4 mode case")
    return P4_MODE_FIRST + (P4_MODE_MARKER if P4_MODE_CASES[case][3] else P4_MODE_PLAIN)


def _p4_require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _p4_json_rows(root: Path, path: Path, label: str, *, prefix: str = "") -> list[dict]:
    rows = []
    for line in bounded_artifact_text(root, path, label, MAX_HARNESS_LOG_BYTES).splitlines():
        if prefix:
            index = line.find(prefix)
            if index < 0:
                continue
            line = line[index:]
        if not line.strip():
            continue
        value = json.loads(line)
        _p4_require(isinstance(value, dict), f"invalid {label} row")
        rows.append(value)
    return rows


def _p4_validate_effective_inputs(root: Path, case_root: Path, config: str, rules: str,
                                  mode: str, limit: int, mime: str) -> None:
    expected_rules = rules_content(
        root, request_body_limit=32, request_body_no_files_limit=32,
        request_body_limit_action="Reject", response_body_limit=limit,
        response_body_limit_action="Reject", response_body_mime_type=mime)
    _p4_require(rules == expected_rules, "effective P4 rules differ from the closed fixture")
    endpoints = re.findall(r"(?m)^ {4}bind 127\.0\.0\.1:(\d+) ssl crt (.+)$", config)
    upstreams = re.findall(r"(?m)^ {4}server upstream 127\.0\.0\.1:(\d+)$", config)
    followups = re.findall(r"(?m)^ {4}server followup 127\.0\.0\.1:(\d+)$", config)
    _p4_require(len(endpoints) == len(upstreams) == len(followups) == 1,
                "closed P4 loopback endpoint configuration required")
    ports = [checked_loopback_port(int(value)) for value in
             (endpoints[0][0], upstreams[0], followups[0])]
    _p4_require(len(set(ports)) == 3, "distinct P4 loopback endpoints required")
    certificate = checked_path(root, endpoints[0][1], "P4 TLS certificate", must_exist=True)
    expected_config = configuration_content(
        str(case_root / RULES_FILE), str(certificate), ports[0], ports[1], mode,
        str(case_root / COMMON_EVENTS_FILE), ports[2])
    _p4_require(config == expected_config, "effective P4 configuration differs from the closed fixture")


def _p4_validate_barrier(root: Path, case_root: Path, run_id: str, case: str,
                         request_path: str, barrier: dict) -> None:
    paused_path = case_root / UPSTREAM_PAUSED_FILE
    first_path = case_root / CLIENT_FIRST_BYTE_FILE
    for path, chunk_size in ((paused_path, len(P4_MODE_FIRST)), (first_path, 1)):
        original = load_json_object(root, str(path), "P4 original first-byte observation")
        _p4_require(original.get("run_id") == run_id and original.get("case") == case
                    and original.get("request_path") == request_path,
                    "foreign original first-byte observation")
        _p4_require(type(original.get("first_chunk_size")) is int
                    and original["first_chunk_size"] == chunk_size,
                    "original first-byte chunk differs from the closed fixture")
    expected = {**first_byte_evidence(root, str(paused_path), str(first_path)),
                "run_id": run_id, "case": case, "request_path": request_path}
    _p4_require(barrier == expected, "P4 barrier differs from original first-byte observations")


def _p4_native_transaction(access_id: str, native_ids: set[str]) -> str:
    """Return the connector's ID for one access log row.

    The access log only knows the stream counter. The connector may put the
    start time of the process in front of it.
    """

    prefix, _, counter = access_id.rpartition("-")
    matches = [value for value in native_ids if value == access_id
               or re.fullmatch(re.escape(prefix) + r"-\d+-" + re.escape(counter), value)]
    _p4_require(len(matches) <= 1, "ambiguous native transaction")
    return matches[0] if matches else access_id


def _p4_response_completion_contracts(case: str, transaction: str, control: str,
                                    response_bytes: int) -> dict[str, dict]:
    """Bind successful P4 metadata to the already checked closed wire bodies."""

    _, _, mime, has_rule, _ = P4_MODE_CASES[case]
    common = {"connector": "haproxy", "integration_mode": "native-htx",
              "phase": "response_body", "status": "ok", "action": "allow",
              "requested_action": "allow", "actual_action": "", "rule_id": "",
              "reason": "native_phase4_matches_complete", "eos_seen": True,
              "late_intervention": False, "transport_result": "not_observable"}
    followup_bytes = len(UPSTREAM_OK_BODY)
    contracts = {control: {**common, "response_committed": False,
                          "body_bytes_seen": followup_bytes,
                          "body_bytes_inspected": followup_bytes if mime == MIME_TEXT_PLAIN else 0}}
    if not has_rule and case != "reject":
        contracts[transaction] = {**common, "response_committed": True,
                                  "body_bytes_seen": response_bytes,
                                  "body_bytes_inspected": response_bytes if mime == MIME_TEXT_PLAIN else 0}
    return contracts


def _p4_completion_valid(row: dict, response_contracts: dict[str, dict]) -> bool:
    """Keep P2 compatibility and admit only fully bound successful P4 metadata."""

    if row.get("phase") == "request_body":
        return row.get("status") == "ok" and row.get("action") == "allow"
    expected = response_contracts.get(row.get("transaction_id"))
    return expected is not None and all(
        type(row.get(key)) is type(value) and row.get(key) == value
        for key, value in expected.items())


def _p4_split_decisions(events: list[dict], transaction: str, control: str,
                        case: str, response_bytes: int) -> list[dict]:
    """Return only target decisions; validate each optional P2/P4 completion."""

    decisions = [row for row in events if row.get("event") != "phase_complete"]
    completed = [row for row in events if row.get("event") == "phase_complete"]
    _p4_require(all(row.get("transaction_id") == transaction for row in decisions)
                and all(row.get("transaction_id") in {transaction, control} for row in completed),
                "foreign Common event transaction")
    _p4_require(all(row.get("phase") in ("request_body", "response_body") for row in completed),
                "unexpected native phase completion")
    response_contracts = _p4_response_completion_contracts(case, transaction, control, response_bytes)
    _p4_require(len({(row.get("transaction_id"), row.get("phase")) for row in completed}) == len(completed)
                and all(_p4_completion_valid(row, response_contracts) for row in completed),
                "unexpected native phase completion")
    return decisions


def _p4_reject_native_errors(root: Path, case_root: Path, transaction: str) -> None:
    rows = _p4_json_rows(root, case_root / HAPROXY_STDERR_FILE, "native diagnostics", prefix="{")
    for row in rows:
        if row.get("transaction_id") == transaction:
            _p4_require(row.get("status") != "error"
                        and row.get("level") != "error"
                        and row.get("event") not in {"adapter_error", "invalid_transaction_state"},
                        "selected P4 transaction has a native technical error")


def _p4_validate_observations(root: Path, case_root: Path, run_id: str, case: str,
                              request_path: str, expected_body: bytes,
                              observations: tuple[dict, ...]) -> None:
    server, client, followup, cleanup, barrier = observations
    for observed in (server, client, followup, cleanup, barrier):
        _p4_require(observed.get("run_id") == run_id and observed.get("case") == case,
                    "foreign P4 mode run or case")
    for observed in (server, client, barrier):
        _p4_require(observed.get("request_path") == request_path,
                    "foreign P4 mode request/control")
    _p4_require(type(server.get("request_count")) is int and server.get("request_count") == 1
                and server.get("upstream_eos_sent") is True
                and server.get("upstream_paused") is True
                and server.get("body_bytes") == len(expected_body)
                and server.get("body_sha256") == hashlib.sha256(expected_body).hexdigest(),
                "upstream body/barrier differs from closed fixture")
    _p4_validate_barrier(root, case_root, run_id, case, request_path, barrier)


def _p4_validate_client(client: dict, expected_body: bytes, case: str,
                        complete: bool, limit: int) -> int:
    size = client.get("response_bytes")
    _p4_require(type(size) is int and 1 <= size <= len(expected_body), "invalid client body budget")
    _p4_require(client.get("status") == 200 and client.get("content_type") == MIME_TEXT_PLAIN
                and client.get("completed") is complete
                and client.get("body_sha256") == hashlib.sha256(expected_body[:size]).hexdigest(),
                "client status/entity/terminal contradicts mode contract")
    _p4_require(client.get("terminal") == ("eos" if complete else "incomplete")
                and (not complete or size == len(expected_body)),
                "truncated or incomplete response cannot satisfy full entity")
    if case == "reject":
        _p4_require(size <= limit, "Reject forwarded bytes beyond effective limit")
    return size


def _p4_validate_followup(followup: dict, request_path: str) -> None:
    _p4_require(followup.get("request_path") == request_path + FOLLOWUP_SUFFIX
                and followup.get("status") == 200
                and followup.get("completed") is True
                and followup.get("terminal") == "eos"
                and followup.get("connection") == "new_h1_connection"
                and followup.get("response_bytes") == len(UPSTREAM_OK_BODY)
                and followup.get("body_sha256") == hashlib.sha256(UPSTREAM_OK_BODY).hexdigest(),
                "legitimate followup is missing or belongs to another operation")


def _p4_validate_cleanup(cleanup: dict) -> None:
    _p4_require(cleanup.get("host_stopped") is True and cleanup.get("listener_closed") is True
                and cleanup.get("upstream_closed") is True and cleanup.get("forced_kill") is False
                and type(cleanup.get("host_returncode")) is int
                and cleanup.get("host_returncode") == -15
                and type(cleanup.get("host_pid")) is int and cleanup["host_pid"] > 1
                and isinstance(cleanup.get("host_starttime"), str)
                and re.fullmatch(r"[1-9]\d*", cleanup["host_starttime"], flags=re.ASCII) is not None,
                "P4 mode cleanup is incomplete")


def _p4_validate_decision(events: list[dict], native: str, case: str,
                          transaction: str, mode: str) -> str:
    host_action = "forwarded"
    if events:
        decision = events[0]
        _p4_require(decision.get("connector") == "haproxy"
                    and decision.get("integration_mode") == "native-htx"
                    and decision.get("phase") == "response_body"
                    and decision.get("http_status") == 403
                    and decision.get("original_http_status") == 200
                    and decision.get("status") == "blocked"
                    and decision.get("action") == "deny"
                    and decision.get("requested_action") == "deny"
                    and decision.get("actual_action") == ""
                    and decision.get("transport_result") == "not_observable"
                    and decision.get("response_committed") is True
                    and decision.get("headers_sent") is True
                    and decision.get("body_started") is True
                    and decision.get("late_intervention") is True,
                    "incomplete native postcommit response-body decision")
        if case == "reject":
            _p4_require(decision.get("message_id") == "MSCONN_EVENT_BODY_LIMIT"
                        and decision.get("reason") == "response_body_limit_exceeded"
                        and decision.get("rule_id") in ("", 0, "0"),
                        "Reject needs original native body-limit decision without a rule ID")
            action = ("modsecurity-htx: fail-closed postcommit native response body failure; "
                      "transaction_id=" + re.escape(transaction))
            _p4_require(len(re.findall(action + r"(?=\s|$)", native)) == 1,
                        "Reject lacks one transaction-bound native postcommit failure action")
            host_action = "postcommit_fail_closed"
        else:
            _p4_require(decision.get("rule_id") == "1100301"
                        and decision.get("reason") == "native_rule_intervention"
                        and decision.get("eos_seen") is True,
                        "rule intervention lacks original EOS/rule witness")
            _p4_require(decision.get("late_intervention_mode") == mode,
                        "Parent native event mode label contradicts effective " + mode)
            if case == "strict" or not P4_MODE_OFF_FORWARDS:
                expected = (f"transaction_id={transaction} phase=4 status=403 rule_id=1100301 "
                            "requested_action=deny resolved_policy_action=abort_connection host_action=abort_connection")
                _p4_require(native.count(expected) == 1, mode.capitalize() + " lacks one native host abort action")
                host_action = "abort_connection_requested"
            else:
                _p4_require("response-body late intervention observed" not in native,
                            "Off unexpectedly applied a late host intervention")
                host_action = "off_forwarded"
    else:
        _p4_require("fail-closed postcommit" not in native and "late intervention observed" not in native,
                    "control unexpectedly intervened")
    return host_action


def validate_p4_mode_case(runtime_root: str, case: str, run_id: str) -> dict:
    """Reopen one closed opt-in H1 proof without canonical status promotion."""
    root = verified_runtime_root(runtime_root)
    safe_token(run_id, "P4 mode run ID", maximum=96)
    expected_body = p4_mode_body(case)
    mode, limit, mime, has_rule, complete = P4_MODE_CASES[case]
    case_root = root / "p4-modes" / case
    request_path = f"/no-crs/p4-mode/{run_id}/{case}"
    config = bounded_artifact_text(root, case_root / HAPROXY_CONFIG_FILE, "mode config", MAX_HARNESS_LOG_BYTES)
    rules = bounded_artifact_text(root, case_root / RULES_FILE, "mode rules", MAX_HARNESS_LOG_BYTES)
    _p4_require(re.findall(r"\bphase4-mode\s+(\w+)\b", config) == [mode],
                "effective P4 mode differs from the closed case")
    _p4_validate_effective_inputs(root, case_root, config, rules, mode, limit, mime)
    server = load_json_object(root, str(case_root / UPSTREAM_FILE), "P4 mode upstream")
    client = load_json_object(root, str(case_root / CLIENT_FILE), "P4 mode client")
    followup = load_json_object(root, str(case_root / FOLLOWUP_FILE), "P4 mode followup")
    cleanup = load_json_object(root, str(case_root / CLEANUP_FILE), "P4 mode cleanup")
    barrier = load_json_object(root, str(case_root / FIRST_BYTE_EVIDENCE_FILE), "P4 mode barrier")
    _p4_validate_observations(root, case_root, run_id, case, request_path,
                              expected_body, (server, client, followup, cleanup, barrier))
    size = _p4_validate_client(client, expected_body, case, complete, limit)
    _p4_validate_followup(followup, request_path)
    _p4_validate_cleanup(cleanup)
    access = _p4_json_rows(root, case_root / HAPROXY_STDOUT_FILE, "native access", prefix='{"uri":')
    target = [row for row in access if row.get("uri") == request_path]
    control = [row for row in access if row.get("uri") == request_path + FOLLOWUP_SUFFIX]
    _p4_require(len(access) == 2 and len(target) == 1 and len(control) == 1,
                "missing, duplicate or foreign native access transaction")
    events = _p4_json_rows(root, case_root / COMMON_EVENTS_FILE, "native Common event")
    native_ids = {safe_htx_transaction_id(row.get("transaction_id")) for row in events}
    transaction, control_transaction = (
        _p4_native_transaction(safe_htx_transaction_id(row.get("transaction_id")), native_ids)
        for row in (target[0], control[0]))
    _p4_require(transaction != control_transaction and target[0].get("status") == 200
                and control[0].get("status") == 200, "target/followup transaction conflict")
    native = bounded_artifact_text(root, case_root / HAPROXY_STDERR_FILE, "native host log", MAX_HARNESS_LOG_BYTES)
    decisions = _p4_split_decisions(events, transaction, control_transaction, case, len(expected_body))
    _p4_reject_native_errors(root, case_root, transaction)
    expected_events = 1 if has_rule or case == "reject" else 0
    _p4_require(len(decisions) == expected_events, "missing or duplicate native decision")
    host_action = _p4_validate_decision(decisions, native, case, transaction, mode)
    return {"status": "PASS", "scope": "opt_in_native_h1_p4", "run_id": run_id,
            "case": case, "effective_mode": mode, "effective_response_body_limit": limit,
            "effective_mime_selection": mime, "target_transaction_id": transaction,
            "followup_transaction_id": control_transaction, "client_status": 200,
            "client_response_bytes": size, "client_completed": complete,
            "host_action": host_action, "first_byte_before_eos": True,
            "canonical_promotion": "not_performed",
            "artifact_sha256": {name: hashlib.sha256(checked_path(root, str(case_root / name),
                "P4 mode original artifact", must_exist=True).read_bytes()).hexdigest()
                for name in (HAPROXY_CONFIG_FILE, RULES_FILE, UPSTREAM_FILE, CLIENT_FILE, FOLLOWUP_FILE,
                             CLEANUP_FILE, FIRST_BYTE_EVIDENCE_FILE, UPSTREAM_PAUSED_FILE,
                             CLIENT_FIRST_BYTE_FILE, HAPROXY_STDOUT_FILE,
                             HAPROXY_STDERR_FILE, COMMON_EVENTS_FILE)}}


def _p4_client(root: Path, port: int, path: str, certificate: str, expected: bytes,
               *, first_byte: Callable[[], None] | None = None) -> dict:
    connection = http.client.HTTPSConnection("127.0.0.1", port,
        context=trusted_loopback_tls_context(root, certificate), timeout=10)
    body = bytearray()
    completed = True
    response = None
    try:
        connection.request("GET", path, headers={"Connection": "close", "X-Request-Id": "p4-mode-probe"})
        response = connection.getresponse()
        first = response.read(1)
        _p4_require(bool(first), "P4 mode target has no first body byte")
        body.extend(first)
        if first_byte is not None:
            first_byte()
        try:
            while True:
                chunk = response.read(8192)
                if not chunk:
                    break
                body.extend(chunk)
                _p4_require(len(body) <= len(expected), "client body exceeds closed fixture budget")
        except http.client.IncompleteRead as exc:
            body.extend(exc.partial)
            completed = False
        except (ConnectionResetError, ssl.SSLEOFError):
            completed = False
        _p4_require(len(body) <= len(expected) and bytes(body) == expected[:len(body)],
                    "client received foreign response entity")
        return {"status": int(response.status), "response_bytes": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "content_type": str(response.getheader("content-type") or ""),
                "completed": completed, "terminal": "eos" if completed else "incomplete",
                "request_path": path}
    finally:
        if response is not None:
            response.close()
        connection.close()


def _p4_upstream(synchronized, request_path: str, body: bytes, request_records: list):
    class BoundUpstream(synchronized.SynchronizedStreamingUpstream):
        def _recv_request_headers(self, connection):
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                piece = connection.recv(4096)
                _p4_require(bool(piece), "upstream request ended before headers")
                raw.extend(piece)
                _p4_require(len(raw) <= MAX_HARNESS_HEADER_BYTES, "upstream request exceeds budget")
            _p4_require(bytes(raw).split(b"\r\n", 1)[0] == ("GET " + request_path + " HTTP/1.1").encode("ascii"),
                        "foreign synchronized target request")
            request_records.append(request_path)
    return BoundUpstream(first_chunk=P4_MODE_FIRST, later_chunk=body[len(P4_MODE_FIRST):], timeout=10)


def _p4_wait_host(host, port: int) -> None:
    deadline = time.monotonic() + 5
    while True:
        _p4_require(host.poll() is None, "P4 mode HAProxy exited before readiness")
        try:
            wait_port(port)
            return
        except OSError:
            _p4_require(time.monotonic() < deadline, "P4 mode listener readiness timed out")
            time.sleep(0.01)


def _p4_first_byte_observer(root: Path, case_root: Path, upstream,
                             run_id: str, case: str, path: str) -> Callable[[], None]:
    def first_byte():
        _p4_require(upstream.wait_until_paused(5) and not upstream.eos_sent,
                    "first byte did not precede upstream EOS")
        paused = {"schema_version": 1, "evidence_type": "synchronized_upstream_paused",
                  "first_chunk_size": len(P4_MODE_FIRST), "upstream_paused": True,
                  "upstream_eos_sent": False, "body_payload_persisted": False,
                  "run_id": run_id, "case": case, "request_path": path}
        first = {"status": 200, "client_first_byte_received": True, "first_chunk_size": 1,
                 "response_committed": True, "body_payload_persisted": False,
                 "run_id": run_id, "case": case, "request_path": path}
        write_json(root, case_root / UPSTREAM_PAUSED_FILE, paused)
        write_json(root, case_root / CLIENT_FIRST_BYTE_FILE, first)
        barrier = first_byte_evidence(root, str(case_root / UPSTREAM_PAUSED_FILE),
                                      str(case_root / CLIENT_FIRST_BYTE_FILE))
        write_json(root, case_root / FIRST_BYTE_EVIDENCE_FILE, {**barrier, "run_id": run_id,
                   "case": case, "request_path": path})
        upstream.release()
    return first_byte


@dataclass(frozen=True)
class _P4ModeRun:
    root: Path
    modes_root: Path
    synchronized: object
    binary: Path
    canonical_rules: str
    certificate: str
    ca_certificate: str
    followup_port: int
    run_id: str


def _p4_run_mode_case(run: _P4ModeRun, case: str) -> dict:
    root, modes_root, synchronized, binary = run.root, run.modes_root, run.synchronized, run.binary
    canonical_rules, certificate = run.canonical_rules, run.certificate
    ca_certificate, followup_port, run_id = run.ca_certificate, run.followup_port, run.run_id
    mode, limit, mime, _has_rule, _complete = P4_MODE_CASES[case]
    case_root = modes_root / case
    case_root.mkdir(mode=0o700)
    body = p4_mode_body(case)
    path = f"/no-crs/p4-mode/{run_id}/{case}"
    request_records = []
    upstream = _p4_upstream(synchronized, path, body, request_records)
    host = None
    forced = False
    try:
        address = upstream.start()
        port = free_port()
        write_rules(str(root), str(case_root / RULES_FILE), canonical_rules,
                    request_body_limit=32, request_body_no_files_limit=32,
                    request_body_limit_action="Reject", response_body_limit=limit,
                    response_body_limit_action="Reject", response_body_mime_type=mime)
        write_config(str(root), str(case_root / HAPROXY_CONFIG_FILE), port, address.port,
                     str(case_root / RULES_FILE), certificate, phase4_mode=mode,
                     events_path=str(case_root / COMMON_EVENTS_FILE), followup_port=followup_port)
        with (case_root / "config-check.log").open("w") as check:
            subprocess.run([str(binary), "-c", "-f", str(case_root / HAPROXY_CONFIG_FILE)],
                           check=True, stdout=check, stderr=subprocess.STDOUT, timeout=10)
        with (case_root / HAPROXY_STDOUT_FILE).open("w") as stdout, (case_root / HAPROXY_STDERR_FILE).open("w") as stderr:
            host = subprocess.Popen([str(binary), "-db", "-f", str(case_root / HAPROXY_CONFIG_FILE)], stdout=stdout, stderr=stderr)
            host_starttime = Path(f"/proc/{host.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
            _p4_wait_host(host, port)
            first_byte = _p4_first_byte_observer(root, case_root, upstream, run_id, case, path)
            client = _p4_client(root, port, path, ca_certificate, body, first_byte=first_byte)
            write_json(root, case_root / CLIENT_FILE, {**client, "run_id": run_id, "case": case})
            _p4_require(upstream._closed.wait(10), "synchronized upstream did not stop")
            upstream._raise_if_failed()
            write_json(root, case_root / UPSTREAM_FILE, {
                "run_id": run_id, "case": case, "request_path": path,
                "request_count": len(request_records), "upstream_paused": True,
                "upstream_eos_sent": upstream.eos_sent, "body_bytes": len(body),
                "body_sha256": hashlib.sha256(body).hexdigest(), "body_payload_persisted": False})
            followup = _p4_client(root, port, path + FOLLOWUP_SUFFIX, ca_certificate, UPSTREAM_OK_BODY)
            write_json(root, case_root / FOLLOWUP_FILE, {**followup, "run_id": run_id, "case": case,
                       "connection": "new_h1_connection"})
            host.terminate()
            host.wait(timeout=5)
        upstream.close()
        with socket.socket() as check_socket:
            closed = check_socket.connect_ex(("127.0.0.1", port)) != 0
        write_json(root, case_root / CLEANUP_FILE, {"run_id": run_id, "case": case,
                   "host_stopped": host.poll() is not None,
                   "host_returncode": host.returncode, "host_pid": host.pid,
                   "host_starttime": host_starttime, "forced_kill": False,
                   "listener_closed": closed, "upstream_closed": upstream._closed.is_set()})
        proof = validate_p4_mode_case(str(root), case, run_id)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        proof = {"status": "FAIL", "scope": "opt_in_native_h1_p4", "run_id": run_id,
                 "case": case, "reason": str(exc), "canonical_promotion": "not_performed"}
    finally:
        upstream.close()
        if host is not None and host.poll() is None:
            host.terminate()
            try:
                host.wait(timeout=5)
            except subprocess.TimeoutExpired:
                host.kill()
                host.wait(timeout=5)
                forced = True
        if forced:
            proof = {"status": "FAIL", "case": case, "reason": "forced host cleanup"}
    write_json(root, case_root / "proof.json", proof)
    return proof


def run_p4_mode_probes(runtime_root: str, haproxy_bin: str, canonical_rules: str,
                       certificate: str, ca_certificate: str, followup_port: int,
                       run_id: str) -> int:
    """Execute five extra real-host H1 operations, keeping raw facts per case."""
    root = verified_runtime_root(runtime_root)
    safe_token(run_id, "P4 mode run ID", maximum=96)
    checked_loopback_port(followup_port)
    binary = Path(haproxy_bin)
    _p4_require(binary.is_absolute() and binary.is_file(), "missing admitted HAProxy binary")
    modes_root = root / "p4-modes"
    _p4_require(not modes_root.exists(), "P4 mode output must be fresh")
    modes_root.mkdir(mode=0o700)
    synchronized = load_source(test_root() / "tests/runners/synchronized_upstream.py")
    run = _P4ModeRun(root, modes_root, synchronized, binary, canonical_rules,
                     certificate, ca_certificate, followup_port, run_id)
    results = [_p4_run_mode_case(run, case) for case in P4_MODE_CASES]
    status = "PASS" if all(row["status"] == "PASS" for row in results) else "FAIL"
    write_json(root, modes_root / "result.json", {"status": status, "run_id": run_id,
               "profile": "native_htx_h1_p4_modes", "cases": results,
               "canonical_promotion": "not_performed", "active_inventory_expansion": False})
    return 0 if status == "PASS" else 1


def print_p4_mode_validation(runtime_root: str, case: str, run_id: str) -> int:
    print(json.dumps(validate_p4_mode_case(runtime_root, case, run_id), sort_keys=True))
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("free-port")
    prepare = subparsers.add_parser("prepare-runtime-root")
    crs_runtime = subparsers.add_parser("crs-runtime")
    crs_runtime.add_argument("--haproxy-bin", required=True)
    crs_runtime.add_argument("--rules-file", required=True)
    crs_runtime.add_argument("--run-id", required=True)
    wait = subparsers.add_parser("wait-port")
    wait.add_argument("--port", required=True, type=int)
    serve = subparsers.add_parser("serve-upstream")
    serve.add_argument("--port", required=True, type=int)
    serve.add_argument("--request-log")
    request = subparsers.add_parser("probe")
    request.add_argument("--url", required=True)
    request.add_argument("--header", action="append", default=[])
    request.add_argument("--method", default="GET")
    request.add_argument("--data")
    request.add_argument("--tls-certificate", required=True)
    request.add_argument("--evidence-path")
    streaming = subparsers.add_parser("streaming-probe")
    streaming.add_argument("--url", required=True)
    streaming.add_argument("--release-path", required=True)
    streaming.add_argument("--first-byte-path", required=True)
    streaming.add_argument("--evidence-path", required=True)
    streaming.add_argument("--tls-certificate", required=True)
    streaming.add_argument("--timeout", type=float, default=10.0)
    wait = subparsers.add_parser("wait-file")
    wait.add_argument("--path", required=True)
    wait.add_argument("--timeout", type=float, default=10.0)
    ready = subparsers.add_parser("synchronized-upstream-port")
    ready.add_argument("--path", required=True)
    upstream_complete = subparsers.add_parser("validate-synchronized-upstream")
    upstream_complete.add_argument("--path", required=True)
    first_byte = subparsers.add_parser("write-first-byte-evidence")
    first_byte.add_argument("--path", required=True)
    first_byte.add_argument("--paused-path", required=True)
    first_byte.add_argument("--client-first-byte-path", required=True)
    first_byte.add_argument("--published-path")
    probe_status_parser = subparsers.add_parser("probe-status")
    probe_status_parser.add_argument("--path", required=True)
    rules = subparsers.add_parser("write-rules")
    rules.add_argument("--path", required=True)
    rules.add_argument("--canonical-rules")
    rules.add_argument("--request-body-limit", required=True, type=int)
    rules.add_argument("--request-body-no-files-limit", required=True, type=int)
    rules.add_argument("--request-body-limit-action", required=True, choices=("Reject", "ProcessPartial"))
    rules.add_argument("--response-body-limit", required=True, type=int)
    rules.add_argument("--response-body-limit-action", required=True, choices=("Reject", "ProcessPartial"))
    rules.add_argument("--response-body-mime-type", choices=(MIME_TEXT_PLAIN, MIME_APPLICATION_JSON))
    config = subparsers.add_parser("write-config")
    config.add_argument("--path", required=True)
    config.add_argument("--listen-port", required=True, type=int)
    config.add_argument("--upstream-port", required=True, type=int)
    config.add_argument("--rules-file", required=True)
    config.add_argument("--tls-certificate", required=True)
    config.add_argument("--phase4-mode", choices=("safe", "strict", "off"), default="safe")
    config.add_argument("--events-path")
    config.add_argument("--followup-port", type=int)
    count = subparsers.add_parser("upstream-count")
    count.add_argument("--path", required=True)
    count.add_argument("--profile", required=True, choices=("ordinary", "phase2", "phase3", "phase4"))
    event = subparsers.add_parser("write-event")
    event.add_argument("--path", required=True)
    event.add_argument("--case", required=True)
    event.add_argument("--decision-log", required=True)
    event.add_argument("--phase", required=True, type=int)
    event.add_argument("--rule-id", required=True, type=int)
    event.add_argument("--observed-status", required=True, type=int)
    event.add_argument("--host-action", required=True, choices=("enforced_reply",))
    event.add_argument("--original-http-status", type=int)
    event.add_argument("--print-transaction-id", action="store_true")
    event.add_argument("--probe-path")
    allow_event = subparsers.add_parser("write-allow-event")
    allow_event.add_argument("--path", required=True)
    allow_event.add_argument("--probe-path", required=True)
    allow_event.add_argument("--upstream-log", required=True)
    allow_event.add_argument("--transaction-id", required=True)
    evidence = subparsers.add_parser("write-host-evidence")
    evidence.add_argument("--path", required=True)
    evidence.add_argument("--case", required=True)
    evidence.add_argument("--phase", required=True, type=int)
    evidence.add_argument("--rule-id", required=True, type=int)
    evidence.add_argument("--probe-path", required=True)
    evidence.add_argument("--upstream-requests", required=True, type=int)
    evidence.add_argument("--host-action", required=True,
                          choices=("forwarded", "enforced_reply", "observed_only", "safe_log_only", "not_attempted"))
    evidence.add_argument("--decision-log")
    safe_event = subparsers.add_parser("write-phase4-safe-event")
    safe_event.add_argument("--path", required=True)
    safe_event.add_argument("--decision-log", required=True)
    safe_event.add_argument("--probe-path", required=True)
    safe_event.add_argument("--first-byte-evidence", required=True)
    safe_event.add_argument("--run-id", required=True)
    safe_event.add_argument("--transport-case-id", required=True)
    modes = subparsers.add_parser("run-p4-mode-probes")
    modes.add_argument("--haproxy-bin", required=True)
    modes.add_argument("--canonical-rules", required=True)
    modes.add_argument("--tls-certificate", required=True)
    modes.add_argument("--tls-ca-certificate", required=True)
    modes.add_argument("--followup-port", required=True, type=int)
    modes.add_argument("--run-id", required=True)
    validate_modes = subparsers.add_parser("validate-p4-mode-case")
    validate_modes.add_argument("--case", required=True, choices=tuple(P4_MODE_CASES))
    validate_modes.add_argument("--run-id", required=True)
    for runtime_command in (
        modes,
        validate_modes,
        serve,
        prepare,
        crs_runtime,
        request,
        streaming,
        wait,
        ready,
        upstream_complete,
        first_byte,
        probe_status_parser,
        rules,
        config,
        count,
        event,
        allow_event,
        evidence,
        safe_event,
    ):
        runtime_command.add_argument("--runtime-root", required=True)
    return parser.parse_args()


def print_result(value: int) -> int:
    print(value)
    return 0


def command_handlers(args: argparse.Namespace) -> dict[str, Callable[[], int]]:
    """Map each parser-selected command to its validated implementation."""

    return {
        "crs-runtime": lambda: run_crs_runtime(
            args.runtime_root, args.haproxy_bin, args.rules_file, args.run_id,
        ),
        "run-p4-mode-probes": lambda: run_p4_mode_probes(
            args.runtime_root, args.haproxy_bin, args.canonical_rules,
            args.tls_certificate, args.tls_ca_certificate, args.followup_port, args.run_id,
        ),
        "validate-p4-mode-case": lambda: print_p4_mode_validation(args.runtime_root, args.case, args.run_id),
        "free-port": lambda: print_result(free_port()),
        "prepare-runtime-root": lambda: prepare_runtime_root(args.runtime_root),
        "wait-port": lambda: wait_port(args.port),
        "serve-upstream": lambda: serve_upstream(args.runtime_root, args.port, args.request_log),
        "probe": lambda: probe(
            args.runtime_root, args.url, args.header, args.method, args.data,
            args.tls_certificate, args.evidence_path,
        ),
        "streaming-probe": lambda: streaming_probe(
            args.runtime_root, args.url, args.release_path, args.first_byte_path,
            args.evidence_path, args.tls_certificate, args.timeout,
        ),
        "wait-file": lambda: wait_for_file(args.runtime_root, args.path, args.timeout),
        "synchronized-upstream-port": lambda: print_result(
            synchronized_upstream_port(args.runtime_root, args.path),
        ),
        "validate-synchronized-upstream": lambda: validate_synchronized_upstream_complete(
            args.runtime_root, args.path,
        ),
        "write-first-byte-evidence": lambda: write_first_byte_evidence(
            args.runtime_root, args.path, args.paused_path, args.client_first_byte_path,
            args.published_path,
        ),
        "probe-status": lambda: print_result(probe_status(args.runtime_root, args.path)),
        "write-rules": lambda: write_rules(args.runtime_root, args.path, args.canonical_rules, request_body_limit=args.request_body_limit, request_body_no_files_limit=args.request_body_no_files_limit, request_body_limit_action=args.request_body_limit_action, response_body_limit=args.response_body_limit, response_body_limit_action=args.response_body_limit_action, response_body_mime_type=args.response_body_mime_type),
        "write-config": lambda: write_config(
            args.runtime_root, args.path, args.listen_port, args.upstream_port,
            args.rules_file, args.tls_certificate, phase4_mode=args.phase4_mode,
            events_path=args.events_path, followup_port=args.followup_port,
        ),
        "upstream-count": lambda: print_result(
            upstream_count(args.runtime_root, args.path, args.profile),
        ),
        "write-event": lambda: write_event(
            args.runtime_root, args.path, args.case, args.decision_log, args.phase,
            args.rule_id, args.observed_status, args.host_action, args.original_http_status,
            args.print_transaction_id, args.probe_path,
        ),
        "write-allow-event": lambda: write_allow_event(
            args.runtime_root, args.path, args.probe_path, args.upstream_log,
            args.transaction_id,
        ),
        "write-host-evidence": lambda: write_host_evidence(
            args.runtime_root, args.path, args.case, args.phase, args.rule_id,
            args.probe_path, args.upstream_requests, args.host_action, args.decision_log,
        ),
        "write-phase4-safe-event": lambda: phase4_safe_event(
            args.runtime_root, args.path, args.decision_log, args.probe_path,
            args.first_byte_evidence, args.run_id, args.transport_case_id,
        ),
    }


def main() -> int:
    args = parse_args()
    return command_handlers(args)[args.command]()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"haproxy_htx_smoke_helper: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
