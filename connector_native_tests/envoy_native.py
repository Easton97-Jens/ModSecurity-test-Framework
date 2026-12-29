"""Actual Envoy / Rust ext_proc or composite ext_authz / libModSecurity.

Explicitly on demand. HTTP/1 TLS fixtures and physical client observations are
separate from Core's RPC-local events; no synthetic host-action event is added.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import tempfile
import time

import yaml

from connector_native_tests import rust_invoke
from connector_native_tests.native_common import (
    NativeLane, NativeLaneError, _artifact, _loaded_artifacts, _private_file,
)
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.event_integrity import event_integrity_hash

PROFILE = "envoy-rust-native"
AUTHZ_PROFILE = "envoy-rust-ext-authz-native"
PREFIX = b"first:"
LATE = b"rust-phase-4"
LIMIT_TAIL = b"0123456789abcdef"
ORDINARY = b"ordinary-response\n"
MAX_BODY = 65536
HTTP_CONTEXT = {
    "x-msconnector-envoy-context": "1",
    "x-msconnector-envoy-source-address": "a=%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%",
    "x-msconnector-envoy-source-port": "p=%DOWNSTREAM_REMOTE_PORT%",
    "x-msconnector-envoy-destination-address": "a=%DOWNSTREAM_LOCAL_ADDRESS_WITHOUT_PORT%",
    "x-msconnector-envoy-destination-port": "p=%DOWNSTREAM_LOCAL_PORT%",
    "x-msconnector-envoy-protocol": "protocol=%PROTOCOL%",
    "x-msconnector-envoy-tls": "tls=%DOWNSTREAM_TLS_VERSION%",
    "x-msconnector-envoy-original-length": "cl=%REQ(CONTENT-LENGTH)%",
}
ASSOCIATION_HEADERS = ("x-msconnector-composite-lease", "version", "lease", "terminal")
RULES = '''SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule REQUEST_HEADERS:X-Rust-Phase "@streq 1" "id:992001,phase:1,deny,status:403"
SecRule ARGS:marker "@streq rust-phase-2" "id:992002,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:X-Rust-Phase "@streq 3" "id:992003,phase:3,deny,status:403"
SecRule RESPONSE_HEADERS:X-Rust-Phase "@streq redirect" "id:992005,phase:3,redirect:https://redirect.invalid/keep%2Fbytes,status:307"
SecRule RESPONSE_BODY "@contains rust-phase-4" "id:992004,phase:4,deny,status:403"
'''
HTTP_TERMINAL_MESSAGES = {
    500: b"Internal error\r\n", 501: b"Requested capability is not implemented\r\n",
    502: b"Bad gateway\r\n", 503: b"Service unavailable\r\n", 504: b"Gateway timeout\r\n",
}
HTTP_TERMINAL_RULES = "\n".join(
    f'SecRule REQUEST_HEADERS:X-Rust-Phase "@streq status-{status}" "id:{993000 + status},phase:1,deny,status:{status}"'
    for status in HTTP_TERMINAL_MESSAGES
) + '''
SecRule ARGS:marker "@streq rust-status-503" "id:993603,phase:2,deny,status:503"
SecRule REQUEST_HEADERS:X-Rust-Phase "@streq request-redirect" "id:993307,phase:1,redirect:https://redirect.invalid/keep%2Fbytes,status:307"
'''


class FirstByteBarrier:
    """Upstream cannot send the late bytes/EOS before the client confirms data."""
    def __init__(self):
        self.release = threading.Event()
        self.eos = threading.Event()


def render_configuration(template: str, *, ports: dict, certificate: Path,
                         key: Path, version: str, request_mode: str,
                         access_log: Path | None = None,
                         adapter: str = "ext_proc", authz_transport: str = "grpc",
                         authz_socket: Path | None = None) -> str:
    """Render the checked-in TLS template with explicit fixture-only overrides."""
    if request_mode not in {"streaming", "buffered"} or adapter not in {"ext_proc", "ext_authz"}:
        raise NativeLaneError("unsupported fixture request mode")
    validate_transport(adapter, authz_transport)
    if authz_transport == "http" and (authz_socket is None or not authz_socket.is_absolute() or
                                     ".." in authz_socket.parts or
                                     len(os.fsencode(authz_socket)) >= 108):
        raise NativeLaneError("HTTP authorization requires an explicit short absolute private socket")
    replacements = {
        "@ENVOY_RELEASE@": version, "@DOWNSTREAM_PROTOCOL@": "http1",
        "@DOWNSTREAM_ALPN_PROTOCOL@": "http/1.1", "@DOWNSTREAM_CODEC_TYPE@": "HTTP1",
        "@DOWNSTREAM_HTTP2_PROTOCOL_OPTIONS@": "",
        "@LISTEN_PORT@": "0", "@ADMIN_PORT@": "0",
        "@UPSTREAM_PORT@": str(ports["upstream"]),
        "@EXT_PROC_PORT@": str(ports["service"]),
        "@AUTHZ_PORT@": str(ports["service"]),
        "@EXT_PROC_METADATA_NAMESPACE@": "envoy.filters.http.ext_authz",
        "@TLS_CERTIFICATE@": str(certificate), "@TLS_PRIVATE_KEY@": str(key),
    }
    if authz_socket is not None:
        replacements["@AUTHZ_HTTP_SOCKET@"] = str(authz_socket)
    for old, new in replacements.items():
        template = template.replace(old, new)
    if re.search(r"@[A-Z_]+@", template):
        raise NativeLaneError("unresolved Envoy template input")
    configuration = yaml.safe_load(template)
    try:
        listener, = configuration["static_resources"]["listeners"]
        manager = listener["filter_chains"][0]["filters"][0]["typed_config"]
        filters = manager["http_filters"]
        processor, = [item["typed_config"] for item in filters
                      if item["name"] == "envoy.filters.http.ext_proc"]
        mode = processor["processing_mode"]
        if mode["response_body_mode"] != "STREAMED":
            raise NativeLaneError("source template does not select streaming responses")
        if adapter == "ext_authz":
            authorization, = [item["typed_config"] for item in filters
                              if item["name"] == "envoy.filters.http.ext_authz"]
            body = authorization["with_request_body"]
            namespaces = processor["metadata_options"]["forwarding_namespaces"]
            mutation, = [item["typed_config"] for item in filters
                         if item["name"] == "envoy.filters.http.header_mutation"]
            if authorization["failure_mode_allow"] is not False or \
                    body != {"max_request_bytes": 33, "allow_partial_message": False,
                             "pack_as_bytes": True} or \
                    mode.get("request_header_mode") != "SKIP" or \
                    mode["request_body_mode"] != "NONE" or \
                    mode.get("response_header_mode") != "SEND" or \
                    namespaces != {"untyped": ["envoy.filters.http.ext_authz"]}:
                raise NativeLaneError("source composite authorization/observer contract differs")
            if authz_transport == "grpc":
                if mutation["mutations"]["request_mutations"] != [
                        {"remove": "x-msconnector-composite-lease"}] or \
                        authorization["grpc_service"] != processor["grpc_service"] or \
                        "http_service" in authorization:
                    raise NativeLaneError("source gRPC authorization contract differs")
            else:
                verify_http_contract(configuration, authorization, mutation, authz_socket)
            manager["codec_type"] = "HTTP1"
            listener["filter_chains"][0]["transport_socket"]["typed_config"][
                "common_tls_context"]["alpn_protocols"] = ["http/1.1"]
        elif mode["request_body_mode"] != "STREAMED":
            raise NativeLaneError("source template does not select streaming requests")
        if processor["failure_mode_allow"] is not False or \
                processor["allow_mode_override"] is not False:
            raise NativeLaneError("source template weakens the selected RPC contract")
        # Correlation is operator-selected fixture configuration, not trusted
        # run provenance. No Runtime capability is inferred from this setting.
        manager["preserve_external_request_id"] = True
        processor.setdefault("metadata_options", {})["receiving_namespaces"] = {
            "untyped": ["msconnector"]}
        if adapter == "ext_proc":
            mode["request_body_mode"] = "BUFFERED" if request_mode == "buffered" else "STREAMED"
        if access_log is not None:
            manager["access_log"] = [{
                "name": "envoy.access_loggers.file",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog",
                    "path": str(access_log),
                    "log_format": {"json_format": {
                        "transaction_id": "%REQ(X-REQUEST-ID)%",
                        "http_status": "%RESPONSE_CODE%",
                        "flags": "%RESPONSE_FLAGS%",
                        "details": "%RESPONSE_CODE_DETAILS%",
                        "response_body_bytes": "%BYTES_SENT%"}}}}]

    except (KeyError, TypeError, ValueError) as error:
        raise NativeLaneError("unsupported source Envoy template shape") from error
    return yaml.safe_dump(configuration, sort_keys=False)


def validate_transport(adapter: str, transport: str) -> None:
    if transport not in {"grpc", "http"} or (transport == "http" and adapter != "ext_authz"):
        raise NativeLaneError("HTTP authorization requires the composite ext_authz adapter")


def verify_http_contract(configuration, authorization, mutation, socket_path):
    """Keep the Parent's fixed context and metadata-only response boundary intact."""
    service = authorization["http_service"]
    never = {"patterns": [{"safe_regex": {"regex": "^$"}}]}
    response = service["authorization_response"]
    removals = [{"remove": "x-msconnector-composite-lease"}] + [
        {"remove": name} for name in HTTP_CONTEXT]
    if "grpc_service" in authorization or \
            authorization.get("encode_raw_headers") is not True or \
            authorization.get("status_on_error") != {"code": "ServiceUnavailable"} or \
            authorization.get("allowed_headers") != {"patterns": [{"safe_regex": {"regex": ".*"}}]} or \
            service["server_uri"] != {"uri": "http://msconnector-authorization",
                                      "cluster": "msconnector_http_authorization", "timeout": "0.2s"} or \
            service["authorization_request"]["headers_to_add"] != [
                {"key": key, "value": value} for key, value in HTTP_CONTEXT.items()] or \
            mutation["mutations"]["request_mutations"] != removals or \
            any(response[key] != never for key in (
                "allowed_upstream_headers", "allowed_upstream_headers_to_append",
                "allowed_client_headers_on_success")) or \
            response["allowed_client_headers"] != {"patterns": [
                {"exact": "content-type"}, {"exact": "location"}]} or \
            response["dynamic_metadata_from_headers"] != {"patterns": [
                {"exact": name} for name in ("version", "lease", "terminal")]}:
        raise NativeLaneError("source HTTP authorization context/header contract differs")
    cluster, = [item for item in configuration["static_resources"]["clusters"]
                if item["name"] == "msconnector_http_authorization"]
    endpoint, = cluster["load_assignment"]["endpoints"]
    address, = endpoint["lb_endpoints"]
    if address["endpoint"]["address"] != {"pipe": {"path": str(socket_path)}} or \
            cluster["connect_timeout"] != "0.2s":
        raise NativeLaneError("HTTP authorization must retain the selected private Unix socket")


def private_socket_evidence(path: Path) -> dict:
    metadata, parent = path.lstat(), path.parent.lstat()
    if not stat.S_ISSOCK(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o600 or \
            not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700 or \
            metadata.st_uid != os.geteuid() or metadata.st_gid != os.getegid() or \
            parent.st_uid != os.geteuid() or path.parent.resolve(strict=True) != path.parent:
        raise NativeLaneError("actual HTTP authorization socket is not private and owned")
    return {"path": str(path), "socket_mode": "0600", "directory_mode": "0700",
            "owner_uid": metadata.st_uid, "owner_gid": metadata.st_gid,
            "device": metadata.st_dev, "inode": metadata.st_ino,
            "tcp_fallback": False}


def internal_headers_present(headers, *, response=False):
    names = tuple(HTTP_CONTEXT) + (ASSOCIATION_HEADERS if response else ASSOCIATION_HEADERS[:1])
    return any(headers.get(name) is not None for name in names)


def verify_physical_observation(observed: dict, *, expected_body: bytes,
                                expected_status: int, truncated: bool,
                                late: bool) -> None:
    if observed["status"] != expected_status or observed["truncated"] is not truncated:
        raise NativeLaneError("actual client status/completeness differs")
    if late and (observed.get("first_byte_before_eos") is not True or
                 observed.get("first_prefix_bytes") != len(PREFIX)):
        raise NativeLaneError("late action lacks a real downstream first-byte barrier")
    if truncated:
        if observed.get("framing_error") not in {"IncompleteRead", "unexpected_eof"}:
            raise NativeLaneError("late termination lacks an observed HTTP framing failure")
        # Streaming P4 runs at EOS. Bytes already accepted by the host cannot
        # be retracted; all controlled payload bytes may precede the abort.
        # Require the actual client error and a noninvented fixture prefix.
        if not observed["body"].startswith(PREFIX) or \
                not expected_body.startswith(observed["body"]):
            raise NativeLaneError("interrupted response is not a controlled payload prefix")
    elif observed.get("framing_error") is not None or observed["body"] != expected_body:
        raise NativeLaneError("actual client payload differs from the controlled fixture")


def verify_events(rows: list[dict], run_id: str, owner: int,
                  cases: list[dict], *, adapter: str = "ext_proc") -> dict:
    """Validate original local hashes, owner/case association and native results."""
    expected = {case["transaction_id"]: case for case in cases if not case.get("host_buffer_reject")}
    if len({case["transaction_id"] for case in cases}) != len(cases) or not expected or \
            adapter not in {"ext_proc", "ext_authz"}:
        raise NativeLaneError("host case identities are missing or duplicated")
    groups: dict[str, list[dict]] = {}
    known = {0}
    for row in rows:
        identity = row.get("transaction_id")
        if row.get("connector") != "envoy" or row.get("integration_mode") != adapter or \
                row.get("run_id") != run_id or identity not in expected or \
                re.fullmatch(rf"envoy-{owner}-[1-9][0-9]*", str(identity)) is None:
            raise NativeLaneError("native event source/case/owner differs")
        sequence, previous, digest = (row.get(key) for key in
                                      ("sequence", "previous_event_hash", "event_hash"))
        if any(type(value) is not int or not 0 <= value < 2**64
               for value in (sequence, previous, digest)) or \
                previous not in known or digest in known:
            raise NativeLaneError("native event chain is missing or replayed")
        try:
            if event_integrity_hash(row, previous) != digest:
                raise NativeLaneError("native event does not match its original integrity hash")
        except (RuntimeError, ValueError, TypeError, KeyError) as error:
            raise NativeLaneError("invalid native event integrity projection") from error
        events = groups.setdefault(identity, [])
        if sequence != len(events) + 1 or \
                (events and events[-1].get("event") == "transaction_cleanup"):
            raise NativeLaneError("native transaction sequence is incomplete or already cleaned")
        if row.get("event") == "host_action" or row.get("connection_aborted") is not False:
            raise NativeLaneError("RPC-local events invent a physical host action")
        events.append(row)
        known.add(digest)
    if set(groups) != set(expected):
        raise NativeLaneError("missing native transaction evidence")
    for identity, events in groups.items():
        case = expected[identity]
        cleanup = events[-1]
        reason = "transaction_error" if case.get("native_limit") else "normal"
        status = "error" if case.get("native_limit") else "ok"
        if cleanup.get("event") != "transaction_cleanup" or \
                cleanup.get("phase") != "logging" or cleanup.get("status") != status or \
                cleanup.get("cleanup_reason") != reason:
            raise NativeLaneError("native transaction did not finish its expected cleanup")
        decisions = [row for row in events if row.get("event") == "engine_decision"]
        rule = case.get("rule_id")
        if rule is not None:
            action = case.get("requested_action", "deny")
            if len(decisions) != 1 or decisions[0].get("rule_id") != rule or \
                    decisions[0].get("action") != action or \
                    decisions[0].get("requested_action") != action or \
                    decisions[0].get("http_status") != case.get("native_http_status", 403) or \
                    decisions[0].get("reason") != "ModSecurity rule requested an intervention":
                raise NativeLaneError("native rule/decision explanation differs")
        elif case.get("native_limit"):
            limits = [row for row in events if row.get("event") == "body_limit"]
            if decisions or len(limits) != 1 or limits[0].get("action") != "deny" or \
                    limits[0].get("requested_action") != "deny" or \
                    limits[0].get("http_status") != 403 or limits[0].get("rule_id") != "" or \
                    limits[0].get("reason") != "response_body_limit_exceeded" or \
                    limits[0].get("body_limit_outcome") != "reject":
                raise NativeLaneError("native response Reject evidence is missing")
        elif decisions:
            raise NativeLaneError("legitimate request received a native intervention")
        if case.get("late") and not any(
            row.get("response_committed") is True and row.get("phase") == "response_body"
            for row in events
        ):
            raise NativeLaneError("late native phase lacks its logical commit state")
        if not decisions:
            phases = [row.get("phase") for row in events]
            if phases != ["request_headers", "request_body", "response_headers",
                          "response_body", "logging"] or cleanup.get("eos_seen") is not True:
                raise NativeLaneError("allowed transaction lacks ordered native phases/EOS")
    return {"transactions": len(groups), "events": len(rows),
            "cleanup_reasons": dict(Counter(events[-1]["cleanup_reason"]
                                           for events in groups.values())),
            "original_hashes_verified": True}



def verify_host_log(rows: list[dict], cases: list[dict], checks: list[dict],
                    phase4_mode: str) -> dict:
    """Bind the host's actual gRPC failure cause to the original client case."""
    expected = {case["transaction_id"]: case for case in cases}
    observed = {}
    clients = {check["transaction_id"]: check["observed"] for check in checks}
    if not set(expected) <= set(clients):
        raise NativeLaneError("host records lack their original client observations")
    for row in rows:
        identity = row.get("transaction_id")
        if identity not in expected or identity in observed:
            raise NativeLaneError("host access log has a foreign or duplicate transaction")
        reported = row.get("http_status")
        sent = row.get("response_body_bytes")
        if type(reported) is not int or not 100 <= reported <= 599 or \
                type(sent) is not int or not 0 <= sent <= MAX_BODY:
            raise NativeLaneError("host access counters are invalid")
        details = row.get("details")
        if not isinstance(details, str) or len(details) > 1024:
            raise NativeLaneError("host access cause is invalid")
        match = re.search(r"ext_proc_error_gRPC_error_([0-9]+)\{", details)
        code = int(match[1]) if match else None
        case = expected[identity]
        expected_code = 9 if case.get("native_limit") else \
            10 if case.get("late") and phase4_mode == "strict" else None
        if code != expected_code:
            raise NativeLaneError("host gRPC failure cause differs from the native decision")
        if expected_code is None and reported != clients[identity]["status"]:
            raise NativeLaneError("host and actual client status differ before a late error")
        if case.get("host_buffer_reject") and \
                (reported != 413 or details != "request_payload_too_large"):
            raise NativeLaneError("host body admission lacks its original local-reply cause")
        if case.get("request_terminal") and case.get("native_http_status", 0) >= 500 and \
                (reported != case["native_http_status"] or details != "ext_authz_denied"):
            raise NativeLaneError("native terminal status was replaced by an authorization service error")
        observed[identity] = {**row, "grpc_error_code": code,
                              "client_visible_status": clients[identity]["status"]}
    if set(observed) != set(expected):
        raise NativeLaneError("host access evidence is incomplete")
    return {"transactions": len(observed), "observed": observed}


def verify_composite_upstream(observations: list[dict], cases: list[dict], *, private_http=False) -> dict:
    """Require P1/P2 admission before origin traffic and no internal HTTP lease."""
    expected = {case["transaction_id"]: case for case in cases}
    selected = [row for row in observations if row.get("transaction_id") in expected]
    wanted = {identity for identity, case in expected.items() if case.get("upstream_expected")}
    if len(expected) != len(cases) or len({row.get("transaction_id") for row in selected}) != len(selected) or \
            {row.get("transaction_id") for row in selected} != wanted:
        raise NativeLaneError("composite upstream admission differs from original request decisions")
    for row in selected:
        case = expected[row["transaction_id"]]
        if row.get("internal_lease_header_present") is not False or \
                (private_http and row.get("internal_context_header_present") is not False) or \
                type(row.get("request_bytes")) is not int or \
                row["request_bytes"] != case["expected_request_bytes"]:
            raise NativeLaneError("composite origin body or internal header boundary differs")
    result = {"requests": len(selected), "p1_p2_admission_verified": True,
              "internal_lease_header_removed": True, "request_bytes_verified": True}
    if private_http:
        result["internal_context_headers_removed"] = True
    return result


def _request_body(handler) -> bytes:
    """Bounded HTTP fixture framing, including actual Envoy chunked upstreams."""
    transfer = handler.headers.get("Transfer-Encoding", "")
    if transfer:
        if transfer.lower() != "chunked":
            raise NativeLaneError("unsupported fixture transfer encoding")
        output = bytearray()
        for _ in range(128):
            line = handler.rfile.readline(128)
            if not line.endswith(b"\r\n"):
                raise NativeLaneError("incomplete fixture chunk length")
            size = int(line[:-2].split(b";", 1)[0], 16)
            if size < 0 or len(output) + size > MAX_BODY:
                raise NativeLaneError("fixture request exceeds its bound")
            if size == 0:
                for _ in range(32):
                    trailer = handler.rfile.readline(1024)
                    if trailer == b"\r\n":
                        return bytes(output)
                    if not trailer.endswith(b"\r\n"):
                        break
                raise NativeLaneError("fixture trailers exceed their bound")
            chunk = handler.rfile.read(size)
            if len(chunk) != size or handler.rfile.read(2) != b"\r\n":
                raise NativeLaneError("incomplete fixture chunk data")
            output.extend(chunk)
        raise NativeLaneError("fixture chunk count exceeds its bound")
    size = int(handler.headers.get("Content-Length", "0"))
    if not 0 <= size <= MAX_BODY:
        raise NativeLaneError("fixture request exceeds its bound")
    body = handler.rfile.read(size)
    if len(body) != size:
        raise NativeLaneError("fixture request ended before declared EOS")
    return body


class BoundedTLSServer(ThreadingHTTPServer):
    """Apply the fixture I/O deadline before an accepted TLS handshake."""
    def __init__(self, address, handler, context):
        self.tls_context = context
        super().__init__(address, handler)

    def get_request(self):
        accepted, address = super().get_request()
        accepted.settimeout(3)
        try:
            return self.tls_context.wrap_socket(accepted, server_side=True), address
        except BaseException:
            accepted.close()
            raise


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format, *_args):
        pass

    def do_HEAD(self):
        self.respond(head=True)

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self, head=False):
        self.connection.settimeout(3)
        identity = self.headers.get("x-request-id", "")
        state = self.server.fixture
        try:
            body = _request_body(self)
            with state["lock"]:
                state["completed"].append({"transaction_id": identity,
                                           "request_bytes": len(body),
                                           "internal_context_header_present": internal_headers_present(self.headers),
                                           "internal_lease_header_present":
                                               self.headers.get("x-msconnector-composite-lease") is not None})
            barrier = state["barriers"].get(identity)
            tail = LIMIT_TAIL if self.path == "/native-limit" else LATE
            payload = PREFIX + tail if barrier else ORDINARY
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            if self.path in {"/p3", "/redirect"}:
                self.send_header("X-Rust-Phase", "3" if self.path == "/p3" else "redirect")
            self.end_headers()
            if head:
                return
            if barrier:
                self.wfile.write(PREFIX)
                self.wfile.flush()
                if not barrier.release.wait(timeout=5):
                    raise NativeLaneError("actual downstream first byte was not observed")
                self.wfile.write(tail)
                self.wfile.flush()
                barrier.eos.set()
            else:
                self.wfile.write(payload)
                self.wfile.flush()
        except (OSError, ValueError) as error:
            with state["lock"]:
                state["errors"].append({"transaction_id": identity,
                                         "reason": type(error).__name__})
            self.close_connection = True


def request(port: int, context: ssl.SSLContext, identity: str, *,
            path="/allow", phase=None, body=None, head=False, split=False,
            barrier: FirstByteBarrier | None = None, reserved_probe: bool = False,
            context_probe: bool = False) -> dict:
    client = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=3)
    headers = {"Host": "example.test", "x-request-id": identity,
               "x-msconnector-run-id": "untrusted-client-run"}
    if reserved_probe:
        headers["X-MsConnector-Composite-Lease"] = "fixture-client-metadata"
    if context_probe:
        headers.update({name: "fixture-client-context" for name in HTTP_CONTEXT})
    if phase:
        headers["X-Rust-Phase"] = phase
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    method = "HEAD" if head else "POST" if body is not None else "GET"
    prefix = b""
    before = False
    try:
        if split:
            client.putrequest(method, path, skip_host=True)
            for name, value in headers.items():
                client.putheader(name, value)
            client.putheader("Content-Length", str(len(body)))
            client.endheaders()
            midpoint = len(body) // 2
            client.send(body[:midpoint])
            time.sleep(0.03)
            client.send(body[midpoint:])
        else:
            client.request(method, path, headers=headers, body=body)
        response = client.getresponse()
        expected = response.length
        if barrier:
            prefix = response.read(len(PREFIX))
            before = len(prefix) == len(PREFIX) and not barrier.eos.is_set()
            barrier.release.set()
        truncated = False
        framing_error = None
        try:
            payload = prefix + response.read(MAX_BODY + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = prefix + error.partial, True
            framing_error = type(error).__name__
        if expected is not None and len(payload) < expected:
            truncated = True
            framing_error = framing_error or "unexpected_eof"
        if len(payload) > MAX_BODY:
            raise NativeLaneError("client fixture body exceeds its bound")
        return {"status": response.status, "body": payload, "truncated": truncated,
                "location": response.getheader("Location"),
                "content_length": response.getheader("Content-Length"),
                "first_byte_before_eos": before,
                "first_prefix_bytes": len(prefix),
                "internal_lease_header_present": response.getheader("x-msconnector-composite-lease") is not None,
                "internal_context_header_present": internal_headers_present(response.headers, response=True),
                "framing_error": framing_error,
                "message_framing_complete": not truncated}
    finally:
        if barrier:
            barrier.release.set()
        client.close()


def service_selection(adapter: str, entry: str) -> tuple[str, str]:
    """Resolve a bounded package/binary choice without changing profile semantics."""
    if adapter not in {"ext_proc", "ext_authz"}:
        raise NativeLaneError("unsupported native Envoy adapter")
    if entry == "engvoyext_proc":
        return "modsecurity-connector-envoy-ext-proc", "engvoyext_proc"
    if entry == "envoy-ext-authz" and adapter == "ext_authz":
        return "modsecurity-connector-envoy-ext-authz", "envoy-ext-authz"
    raise NativeLaneError("standalone entry requires the ext_authz adapter")


class Lane(NativeLane):
    upstream_handler = Upstream

    def __init__(self, args):
        if os.environ.get("ON_DEMAND_TESTS") != "1" and not os.environ.get("ACTIVE_TEST_EXECUTION"):
            raise NativeLaneError("actual Envoy lane requires explicit on-demand admission")
        self.adapter = getattr(args, "adapter", "ext_proc")
        if self.adapter not in {"ext_proc", "ext_authz"}:
            raise NativeLaneError("unsupported native Envoy adapter")
        self.service_entry = getattr(args, "service_entry", "engvoyext_proc")
        self.service_package, self.service_binary = service_selection(self.adapter, self.service_entry)
        self.authz_transport = getattr(args, "authz_transport", "grpc")
        validate_transport(self.adapter, self.authz_transport)
        from . import envoy_workers
        self.engine_workers = envoy_workers.selection(
            getattr(args, "engine_workers", None), adapter=self.adapter,
            entry=self.service_entry, transport=self.authz_transport)
        self.profile = AUTHZ_PROFILE if self.adapter == "ext_authz" else PROFILE
        prefix = "envoy-extauthz-native-" if self.adapter == "ext_authz" else "envoy-native-"
        super().__init__(args, profile=self.profile, prefix=prefix, stop_signal=signal.SIGTERM)
        self.service = None
        self.backend = None
        self.backend_thread = None
        self.fixture = {"lock": threading.Lock(), "completed": [], "errors": [], "barriers": {}}
        self.scenarios = []
        self.receipt["scenarios"] = self.scenarios
        self.counter = 0
        self.authz_sockets = []

    def bindings(self):
        super().bindings()
        for path, digest in self.inputs.items():
            if rust_invoke._source_digest(path) != digest:
                raise NativeLaneError("selected Envoy fixture input changed")

    def input(self, path: Path):
        self.inputs[path] = rust_invoke._source_digest(path)
        return path

    def launch(self, name, command, environment=None):
        self.bindings()
        with rust_invoke._open_log(self.directory / f"{name}.stdout") as out:
            with rust_invoke._open_log(self.directory / f"{name}.stderr") as err:
                return subprocess.Popen(command, cwd=self.context.connector,
                                        env=environment or self.environment,
                                        stdout=out, stderr=err, start_new_session=True)

    def await_file(self, process, path: Path, pattern):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise NativeLaneError("selected child exited before readiness")
            if path.exists():
                raw = path.read_bytes()
                if len(raw) > 1024 * 1024:
                    raise NativeLaneError("child readiness evidence exceeds its bound")
                match = re.search(pattern, raw.decode())
                if match:
                    return match
            time.sleep(0.02)
        raise NativeLaneError("selected child readiness deadline")

    def stop(self, process, label):
        if process is None:
            return
        forced = False
        if process.poll() is None:
            if process is self.service and getattr(self, "engine_workers", None) is not None:
                # The product supervisor owns graceful worker shutdown. A group
                # signal would terminate its children before it can drain them.
                os.kill(process.pid, signal.SIGTERM)
            else:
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
        self.receipt["cleanup"][label] = {
            "exit_code": process.returncode, "process_group_gone": gone,
            "forced_shutdown": forced}
        if process.returncode != 0 or not gone or forced:
            raise NativeLaneError("selected host/service did not shut down cleanly")

    def prepare_runtime(self):
        envoy = _artifact(self.args.envoy_binary)
        if re.fullmatch(r"[a-f0-9]{64}", self.args.envoy_sha256) is None or \
                envoy["sha256"] != self.args.envoy_sha256 or \
                re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.args.envoy_version) is None:
            raise NativeLaneError("explicit Envoy artifact/version binding differs")
        self.receipt["artifacts"]["envoy"] = envoy
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", self.args.modsecurity_version) is None:
            raise NativeLaneError("explicit native SDK version is invalid")
        for variable in ("MODSECURITY_INCLUDE_DIR", "MODSECURITY_LIB_DIR"):
            value = self.environment.get(variable, "")
            path = Path(value)
            if not value or not path.is_absolute() or ".." in path.parts or not path.is_dir():
                raise NativeLaneError("native SDK requires explicit absolute include/library roots")
        target = rust_invoke._cargo_target_dir(self.context) / "envoy-host"
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.environment["CARGO_TARGET_DIR"] = str(target)
        self.stage("rust-compiler", ["rustc", "--version", "--verbose"])
        self.receipt["rust_compiler"] = (self.directory / "rust-compiler.stdout").read_text().strip()
        self.stage("service-build", ["cargo", "build", "--locked", "--package",
                   self.service_package, "--bin", self.service_binary,
                   "--manifest-path", str(self.context.connector / "Cargo.toml")], timeout=300)
        self.binary = target / "debug" / self.service_binary
        self.receipt["artifacts"]["module"] = _artifact(self.binary)
        sdk = Path(self.environment["MODSECURITY_LIB_DIR"])
        library = (sdk / "libmodsecurity.so").resolve(strict=True)
        self.receipt["artifacts"]["libmodsecurity"] = _artifact(library)
        self.stage("module-loader", ["ldd", str(self.binary)])
        selected = {
            Path(path).resolve(strict=True) for path in re.findall(
                r"\blibmodsecurity\S*\s+=>\s+(\S+)",
                (self.directory / "module-loader.stdout").read_text())}
        if selected != {library}:
            raise NativeLaneError("service loader differs from the explicit native SDK")
        self.stage("envoy-version", [str(self.args.envoy_binary), "--version"])
        version = (self.directory / "envoy-version.stdout").read_text()
        if f"/{self.args.envoy_version}/" not in version:
            raise NativeLaneError("actual Envoy release differs")
        self.receipt["envoy_version"] = version.strip()
        if self.authz_transport == "http" or self.engine_workers is not None:
            temporary = Path(os.environ["TMP_ROOT"]).resolve(strict=True)
            active.validate_output_root(self.context.connector, temporary)
            self.worker_root = Path(tempfile.mkdtemp(prefix="evh-", dir=temporary))
        preflight = [sys.executable, "-P", "-m",
                   "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
                   "--execution-context-only", "--profile", self.profile,
                   "--runtime-root", str(self.directory),
                   "--output-dir", str(self.directory / "preflight")]
        if self.engine_workers is not None:
            preflight += ["--uds-root", str(self.worker_root),
                          "--uds-path", str(self.worker_root / "worker-probe.sock")]
        self.stage("host-context", preflight)
        template = "envoy-http-ext-authz-composite.yaml.in" if self.authz_transport == "http" else \
            "envoy-ext-authz-composite.yaml.in" if self.adapter == "ext_authz" else \
            "envoy-ext-proc-streaming.yaml.in"
        self.template = self.input(self.context.connector / "connectors/envoy/config" / template)
        tls = self.directory / "tls"
        tls.mkdir(mode=0o700)
        self.certificate, self.key = tls / "certificate.pem", tls / "private.key"
        self.stage("fixture-tls", ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                   "-nodes", "-days", "1", "-subj", "/CN=localhost",
                   "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                   "-addext", "basicConstraints=critical,CA:TRUE",
                   "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                   "-addext", "extendedKeyUsage=serverAuth",
                   "-keyout", str(self.key), "-out", str(self.certificate)])
        if stat.S_IMODE(self.key.stat().st_mode) & 0o077:
            raise NativeLaneError("temporary TLS key is not private")
        self.input(self.certificate)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, self.key)
        self.client_tls = ssl.create_default_context(cafile=self.certificate)
        self.backend = BoundedTLSServer(("127.0.0.1", 0), self.upstream_handler, context)
        self.backend.fixture = self.fixture
        self.backend.daemon_threads = False
        self.backend_thread = threading.Thread(target=self.backend.serve_forever,
                                               name="envoy-native-upstream")
        self.backend_thread.start()
        self.receipt["profile_configuration"] = {
            "source_template": str(self.template), "downstream": "http1_tls",
            "adapter": self.adapter,
            "authz_transport": self.authz_transport,
            "service_entry": self.service_entry,
            "service_package": self.service_package,
            "request_transport": "complete_host_buffer_33_bytes" if self.adapter == "ext_authz" else "ext_proc_body_mode",
            "upstream": "http1_tls", "rpc": "loopback_plaintext",
            "authorization_endpoint": "private_uds" if self.authz_transport == "http" else "grpc_loopback",
            "fixture_overrides": ["ephemeral_loopback_ports", "private_fixture_tls",
                                  "preserve_external_request_id",
                                  "msconnector_receiving_namespace",
                                  "bounded_host_cause_access_log",
                                  "selected_buffered_request_scenario"],
            "template_rpc_deadlines_and_failure_controls_preserved": True,
            "native_cpu_multicore_qualified": False}
        if self.engine_workers is not None:
            self.receipt["profile_configuration"]["engine_workers"] = self.engine_workers
            self.receipt["profile_configuration"]["aggregate_active_stream_limit"] = 8

    def execute(self):
        self.prepare_runtime()
        self.run_scenario("streaming-off", "off", "streaming", [
            ("allow", {}),
            ("p1-block", {"phase": "1", "status": 403, "rule_id": "992001"}),
            ("p2-block", {"body": b"marker=rust-phase-2", "status": 403, "rule_id": "992002"}),
            ("p2-network-split", {"body": b"padding=ok&marker=rust-phase-2" if self.adapter == "ext_authz" else b"padding=ordinary&marker=rust-phase-2",
                                  "split": True, "status": 403, "rule_id": "992002"}),
            ("p3-block", {"path": "/p3", "status": 403, "rule_id": "992003"}),
            ("p3-redirect", {"path": "/redirect", "status": 307,
                             "rule_id": "992005", "redirect": True}),
            ("head", {"head": True}),
            ("p4-off", {"late": True, "rule_id": "992004"}),
        ])
        self.run_scenario("streaming-safe", "safe", "streaming", [
            ("safe-allow", {}), ("p4-safe", {"late": True, "rule_id": "992004"})])
        self.run_scenario("streaming-strict", "strict", "streaming", [
            ("strict-allow", {}),
            ("p4-strict", {"late": True, "rule_id": "992004", "truncated": True})])
        self.run_scenario("buffered-off", "off", "buffered", [
            ("buffered-allow", {}),
            ("buffered-p2", {"body": b"marker=rust-phase-2",
                             "status": 403, "rule_id": "992002"})])
        self.run_scenario("native-reject-safe", "safe", "streaming", [
            ("native-reject-safe", {"late": True, "native_limit": True,
                                    "truncated": True, "path": "/native-limit"})],
            native_limit=True)
        if self.adapter == "ext_authz":
            self.run_scenario("host-body-admission", "off", "streaming", [
                ("host-boundary-allow", {"body": b"a=" + b"b" * 31}),
                ("host-boundary-reject", {"body": b"a=" + b"b" * 32,
                                          "status": 413, "host_buffer_reject": True})])
        if self.authz_transport == "http":
            terminals = [
                (f"native-p1-status-{status}", {
                    "phase": f"status-{status}", "status": status, "native_http_status": status,
                    "rule_id": str(993000 + status), "request_terminal": True, "expected_body": body})
                for status, body in HTTP_TERMINAL_MESSAGES.items()]
            terminals += [
                ("native-p2-status-503", {"body": b"marker=rust-status-503", "status": 503,
                    "native_http_status": 503, "rule_id": "993603", "request_terminal": True,
                    "expected_body": HTTP_TERMINAL_MESSAGES[503]}),
                ("native-p1-redirect", {"phase": "request-redirect", "status": 307,
                    "rule_id": "993307", "request_terminal": True, "redirect": True,
                    "expected_body": b""})]
            self.run_scenario("native-request-terminals", "off", "buffered", terminals)
        return 0

    def run_scenario(self, name, mode, request_mode, definitions, *, native_limit=False):
        root = self.directory / name
        root.mkdir(mode=0o700)
        rules, configuration = root / "rules.conf", root / "runtime.conf"
        events = root / "events.jsonl"
        extra = "\nSecResponseBodyLimit 8\nSecResponseBodyLimitAction Reject\n" if native_limit else ""
        if self.authz_transport == "http":
            extra += "\n" + HTTP_TERMINAL_RULES
        _private_file(rules, RULES + extra)
        _private_file(configuration,
                      f"enabled=on\nrules_file={rules}\ntransaction_id_header=x-request-id\n"
                      f"request_body_mode={request_mode}\nresponse_body_mode=streaming\n"
                      f"phase4_mode={mode}\nevent_path={events}\n")
        self.input(rules)
        self.input(configuration)
        observed, port = self.start_scenario(name, mode, request_mode, root, configuration)
        service_pid = observed["service_pid"]
        for label, selection in definitions:
            self.counter += 1
            identity = f"envoy-{service_pid}-{self.counter}"
            late = bool(selection.get("late"))
            barrier = FirstByteBarrier() if late else None
            if barrier:
                self.fixture["barriers"][identity] = barrier
            result = request(
                port, self.client_tls, identity,
                path=selection.get("path", "/late" if late else "/allow"),
                phase=selection.get("phase"), body=selection.get("body"),
                head=selection.get("head", False), split=selection.get("split", False),
                barrier=barrier, reserved_probe=self.adapter == "ext_authz",
                context_probe=self.authz_transport == "http")
            status = selection.get("status", 200)
            expected_body = PREFIX + (LIMIT_TAIL if native_limit else LATE) if late else \
                b"" if selection.get("head") else ORDINARY
            # The fixture does not prescribe libModSecurity's block-page bytes.
            # Status, native rule and cleanup remain strict independent checks.
            if status != 200:
                expected_body = selection.get("expected_body", result["body"])
            case = {"name": label, "transaction_id": identity,
                    "rule_id": selection.get("rule_id"), "late": late,
                    "requested_action": "redirect" if selection.get("redirect") else "deny",
                    "native_http_status": selection.get("native_http_status", 307 if selection.get("redirect") else 403),
                    "request_terminal": bool(selection.get("request_terminal")),
                    "host_buffer_reject": bool(selection.get("host_buffer_reject")),
                    "upstream_expected": not selection.get("host_buffer_reject") and
                                         selection.get("rule_id") not in {"992001", "992002"} and
                                         not selection.get("request_terminal"),
                    "expected_request_bytes": len(selection.get("body") or b""),
                    "native_limit": bool(selection.get("native_limit"))}
            observed["cases"].append(case)
            public = {key: value for key, value in result.items() if key != "body"}
            public.update(body_length=len(result["body"]),
                          body_sha256=hashlib.sha256(result["body"]).hexdigest(),
                          expected_prefix_present=result["body"].startswith(PREFIX),
                          late_payload_present=LATE in result["body"],
                          fixture_payload_complete=result["body"] == expected_body
                          if status == 200 else None)
            check = {"name": name + "/" + label, "status": "FAIL",
                     "transaction_id": identity, "observed": public,
                     "expected": {"http_status": status,
                                  "truncated": bool(selection.get("truncated")),
                                  "first_byte_barrier": late}}
            if "expected_body" in selection:
                check["expected"].update(body_length=len(expected_body),
                                         body_sha256=hashlib.sha256(expected_body).hexdigest())
            # Retain actual observations before assertions, including failures.
            # Receipts contain lengths/digests/flags, never response body bytes.
            self.receipt["checks"].append(check)
            verify_physical_observation(
                result, expected_body=expected_body, expected_status=status,
                truncated=bool(selection.get("truncated")), late=late)
            if self.adapter == "ext_authz" and result["internal_lease_header_present"]:
                raise NativeLaneError("internal response association leaked into client HTTP headers")
            if self.authz_transport == "http" and result["internal_context_header_present"]:
                raise NativeLaneError("private authorization context leaked into client HTTP headers")
            if selection.get("redirect") and \
                    result["location"] != "https://redirect.invalid/keep%2Fbytes":
                raise NativeLaneError("native redirect lost its checked URL")
            check["status"] = "PASS"
            if self.process.poll() is not None or self.service.poll() is not None:
                raise NativeLaneError("host or service exited during controlled traffic")
        self.finish_scenario(name, mode, observed)

    def start_scenario(self, name, mode, request_mode, root, configuration):
        events = root / "events.jsonl"
        environment = {key: value for key, value in self.environment.items()
                       if not key.startswith("ENGVOYEXT_PROC_")}
        environment.update(ENGVOYEXT_PROC_RUNTIME_CONFIG=str(configuration),
                           ENGVOYEXT_PROC_LISTEN="127.0.0.1:0",
                           ENGVOYEXT_PROC_COMPOSITE="1" if self.adapter == "ext_authz" else "0",
                           ENGVOYEXT_PROC_MAX_ACTIVE_STREAMS="8",
                           ENGVOYEXT_PROC_MAX_MESSAGE_BYTES="4194304",
                           ENGVOYEXT_PROC_STREAM_IDLE_TIMEOUT_MS="30000",
                           ENGVOYEXT_PROC_STREAM_MAX_LIFETIME_MS="300000",
                           MSCONNECTOR_ENVOY_NATIVE_RUN_ID=self.directory.name)
        authz_socket = None
        if self.authz_transport == "http":
            authz_socket = self.worker_root / f"a{len(self.authz_sockets)}.sock"
            self.authz_sockets.append(authz_socket)
            environment.update(ENGVOYEXT_PROC_AUTHZ_TRANSPORT="http",
                               ENGVOYEXT_PROC_AUTHZ_HTTP_SOCKET=str(authz_socket))
        pool_directory = None
        if self.engine_workers is not None:
            pool_directory = self.worker_root / f"p{len(self.scenarios)}"
            environment.update(ENGVOYEXT_PROC_ENGINE_WORKERS=self.engine_workers,
                               ENGVOYEXT_PROC_ENGINE_SOCKET_DIR=str(pool_directory))
        self.service = self.launch(name + "-service", [str(self.binary)], environment)
        service_pid = self.service.pid
        pattern = r"serving ext_proc on 127\.0\.0\.1:([1-9][0-9]*)" if pool_directory is None else \
            r"process pool ready workers=([1-8]) listener=127\.0\.0\.1:([1-9][0-9]*)"
        match = self.await_file(self.service, self.directory / f"{name}-service.stderr", pattern)
        service_port = int(match[1] if pool_directory is None else match[2])
        diagnostic = (self.directory / f"{name}-service.stderr").read_text()
        native_version = re.search(
            r"loaded ModSecurity v([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)", diagnostic)
        if native_version is None or native_version[1] != self.args.modsecurity_version:
            raise NativeLaneError("actual native version differs from the selected SDK")
        socket_evidence = private_socket_evidence(authz_socket) if authz_socket is not None else None
        host_config = root / "envoy.yaml"
        _private_file(host_config, render_configuration(
            self.template.read_text(),
            ports={"service": service_port, "upstream": self.backend.server_port},
            certificate=self.certificate, key=self.key, version=self.args.envoy_version,
            request_mode=request_mode, access_log=root / "host-access.jsonl", adapter=self.adapter,
            authz_transport=self.authz_transport, authz_socket=authz_socket))
        self.input(host_config)
        self.stage(name + "-configuration", [str(self.args.envoy_binary), "--mode",
                                            "validate", "-c", str(host_config)])
        admin_path = root / "admin-address"
        self.process = self.launch(name + "-host", [
            str(self.args.envoy_binary), "-c", str(host_config), "--concurrency", "1",
            "--disable-hot-restart", "--log-level", "warning",
            "--admin-address-path", str(admin_path)])
        admin = self.await_file(self.process, admin_path, r"127\.0\.0\.1:([1-9][0-9]*)")
        admin_port = int(admin[1])
        deadline = time.monotonic() + 8
        while True:
            try:
                connection = http.client.HTTPConnection("127.0.0.1", admin_port, timeout=1)
                connection.request("GET", "/listeners?format=json")
                response = connection.getresponse()
                raw = response.read(256 * 1024 + 1)
                connection.close()
                if response.status != 200 or len(raw) > 256 * 1024:
                    raise NativeLaneError("bounded Envoy listener evidence is unavailable")
                statuses = json.loads(raw)["listener_statuses"]
                listener, = [item for item in statuses
                             if item["name"] == ("msconnector_composite_listener" if self.adapter == "ext_authz" else "msconnector_ext_proc_listener")]
                address = listener["local_address"]["socket_address"]
                if address["address"] != "127.0.0.1":
                    raise NativeLaneError("Envoy fixture listener is not loopback")
                port = address["port_value"]
                if type(port) is not int or not 1 <= port <= 65535:
                    raise NativeLaneError("Envoy fixture listener port is invalid")
                break
            except (OSError, KeyError, ValueError, http.client.HTTPException):
                if time.monotonic() >= deadline or self.process.poll() is not None:
                    raise NativeLaneError("actual Envoy listener readiness deadline") from None
                time.sleep(0.02)
        if Path(f"/proc/{self.process.pid}/exe").resolve(strict=True) != self.args.envoy_binary:
            raise NativeLaneError("actual Envoy executable differs from its selected artifact")
        observed = {
            "name": name, "phase4_mode": mode, "request_mode": request_mode,
            "envoy_pid": self.process.pid, "service_pid": service_pid,
            "native_version": native_version[1],
            "loaded_native_artifacts": _loaded_artifacts(service_pid, self.receipt["artifacts"]),
            "listener_port": port, "event_path": str(events),
            "host_access_path": str(root / "host-access.jsonl"), "cases": []}
        if socket_evidence is not None:
            observed["authorization_socket"] = socket_evidence
        if pool_directory is not None:
            from . import envoy_workers
            observed["native_worker_pool"] = envoy_workers.capture_pool(
                pool_directory, requested=self.engine_workers, reported_count=int(match[1]),
                service_pid=service_pid, events=events, artifacts=self.receipt["artifacts"])
        self.scenarios.append(observed)
        return observed, port

    def finish_scenario(self, name, mode, observed):
        from . import envoy_workers
        deadline = time.monotonic() + 3
        while True:
            rows = envoy_workers.read_rows(observed)
            expected_transactions = sum(not case.get("host_buffer_reject") for case in observed["cases"])
            if sum(row.get("event") == "transaction_cleanup" for row in rows) >= expected_transactions:
                break
            if time.monotonic() >= deadline:
                raise NativeLaneError("native cleanup evidence deadline")
            time.sleep(0.02)
        observed["event_evidence"] = envoy_workers.verify_events(
            observed, self.directory.name, adapter=self.adapter, verifier=verify_events)
        if "native_worker_pool" in observed:
            envoy_workers.verify_workers_live(observed["native_worker_pool"], self.receipt["artifacts"])
        if self.adapter == "ext_authz":
            observed["upstream_evidence"] = verify_composite_upstream(
                self.fixture["completed"], observed["cases"], private_http=self.authz_transport == "http")
        self.bindings()
        self.stop(self.process, name + "-host")
        self.process = None
        self.stop(self.service, name + "-service")
        self.service = None
        if "native_worker_pool" in observed:
            envoy_workers.verify_workers_gone(observed["native_worker_pool"])
        if "authorization_socket" in observed:
            path = Path(observed["authorization_socket"]["path"])
            if path.exists() or path.is_symlink():
                raise NativeLaneError("private HTTP authorization socket survived graceful shutdown")
            observed["authorization_socket"]["removed_after_graceful_shutdown"] = True
        access = Path(observed["host_access_path"]).read_bytes()
        if len(access) > 256 * 1024:
            raise NativeLaneError("host access evidence exceeds its bound")
        observed["host_evidence"] = verify_host_log(
            [json.loads(line) for line in access.splitlines()], observed["cases"],
            self.receipt["checks"], mode)

    def cleanup(self):
        failures = []
        for barrier in self.fixture["barriers"].values():
            barrier.release.set()
        for attribute in ("process", "service"):
            process = getattr(self, attribute)
            try:
                self.stop(process, "final-" + attribute)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                failures.append(type(error).__name__)
            setattr(self, attribute, None)
        if self.backend is not None:
            self.backend.shutdown()
            self.backend.server_close()
            self.backend_thread.join(timeout=5)
            if self.backend_thread.is_alive():
                failures.append("upstream_thread_survived")
            self.receipt["cleanup"]["upstream_thread_gone"] = not self.backend_thread.is_alive()
        if hasattr(self, "key"):
            self.key.unlink(missing_ok=True)
            self.receipt["cleanup"]["private_tls_key_removed"] = not self.key.exists()
        if any(path.exists() or path.is_symlink() for path in self.authz_sockets):
            failures.append("authorization_socket_survived")
        elif self.worker_root is not None:
            shutil.rmtree(self.worker_root)
            self.receipt["cleanup"]["worker_projection_removed"] = not self.worker_root.exists()
        if failures:
            raise NativeLaneError("fixture cleanup failed")

    def verify_final(self):
        from . import envoy_workers
        self.bindings()
        for artifact in self.receipt["artifacts"].values():
            if artifact != _artifact(Path(artifact["path"])):
                raise NativeLaneError("selected host/native artifact changed")
        for scenario in self.scenarios:
            evidence = envoy_workers.verify_events(
                scenario, self.directory.name, adapter=self.adapter, verifier=verify_events)
            if evidence != scenario["event_evidence"]:
                raise NativeLaneError("native event evidence changed after child exit")
            if "native_worker_pool" in scenario:
                envoy_workers.verify_workers_gone(scenario["native_worker_pool"])
            access = [json.loads(line) for line in
                      Path(scenario["host_access_path"]).read_text().splitlines()]
            host = verify_host_log(access, scenario["cases"], self.receipt["checks"],
                                   scenario["phase4_mode"])
            if host != scenario["host_evidence"]:
                raise NativeLaneError("host cause evidence changed after child exit")
            if self.adapter == "ext_authz":
                if verify_composite_upstream(self.fixture["completed"], scenario["cases"],
                                              private_http=self.authz_transport == "http") != \
                        scenario["upstream_evidence"]:
                    raise NativeLaneError("composite origin evidence changed after child exit")
            if self.authz_transport == "http" and \
                    scenario["authorization_socket"].get("removed_after_graceful_shutdown") is not True:
                raise NativeLaneError("missing graceful HTTP socket removal evidence")
        self.receipt["scenarios"] = self.scenarios
        self.receipt["upstream_observations"] = self.fixture["completed"]
        self.receipt["upstream_errors"] = self.fixture["errors"]
        self.receipt["runtime_inputs"] = {str(path): digest for path, digest in self.inputs.items()}
        self.receipt["status"] = "PASS"


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--envoy-binary", type=Path, required=True)
    parser.add_argument("--envoy-sha256", required=True)
    parser.add_argument("--envoy-version", required=True)
    parser.add_argument("--modsecurity-version", required=True)
    parser.add_argument("--adapter", choices=("ext_proc", "ext_authz"), default="ext_proc")
    parser.add_argument("--service-entry", choices=("engvoyext_proc", "envoy-ext-authz"),
                        default="engvoyext_proc")
    parser.add_argument("--authz-transport", choices=("grpc", "http"), default="grpc",
                        help="explicit composite authorization transport; gRPC observer remains required")
    parser.add_argument("--engine-workers", default=None,
                        help="explicit ext_proc/ext_authz gRPC pool for engvoyext_proc: "
                             "auto or 1..8; legacy owner when omitted")
    return parser


def run_lane(args, *, lane_factory=None):
    previous_term = signal.signal(signal.SIGTERM, active._termination_requested)
    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("actual Envoy native lane", 600)
    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started = time.monotonic()
    lane = None
    code = 2
    try:
        lane = (lane_factory or Lane)(args)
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
    except (ValueError, OSError, subprocess.SubprocessError, http.client.HTTPException) as error:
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
            print(f"Native Envoy lane: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
    signal.signal(signal.SIGTERM, previous_term)
    signal.signal(signal.SIGALRM, previous_alarm)
    if previous_timer[0]:
        signal.setitimer(signal.ITIMER_REAL,
                         max(0.001, previous_timer[0] - (time.monotonic() - started)),
                         previous_timer[1])
    return code


def main(argv=None):
    parser = argument_parser()
    args = parser.parse_args(argv)
    try:
        service_selection(args.adapter, args.service_entry)
        validate_transport(args.adapter, args.authz_transport)
        from . import envoy_workers
        envoy_workers.selection(args.engine_workers, adapter=args.adapter,
                                entry=args.service_entry, transport=args.authz_transport)
    except NativeLaneError as error:
        parser.error(str(error))
    return run_lane(args)

if __name__ == "__main__":
    raise SystemExit(main())
