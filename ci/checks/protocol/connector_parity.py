#!/usr/bin/env python3
"""Compare the client-visible behavior of a running connector with one contract.

The host under test must already run, load tests/rules/no-crs-baseline.conf, and
forward to the backend that this tool starts on a loopback port. The result is a
developer check of one running host. It is not canonical runtime evidence and
does not promote a capability.
"""

from __future__ import annotations

import argparse
import collections
from dataclasses import dataclass
import http.server
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.parse
import uuid


CONTRACT_PATH = Path(__file__).with_name("connector-parity-contract.json")
REQUEST_MARKER = b"no-crs-request-body-marker"
RESPONSE_MARKER = b"no-crs-response-body-marker"
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_BLOCKED = 77
MAX_BACKEND_BYTES = 8 * 1024 * 1024
CHUNK = 16384
CURL_TIMEOUT_SECONDS = 20
CURL_EXIT_TIMEOUT = 28
WRITE_OUT = "%{http_code}\\t%{size_download}\\t%{redirect_url}\\n"
PROTOCOL_OPTIONS = {
    "h1": ("--http1.1",),
    "h2": ("--http2",),
    "h2-cleartext": ("--http2-prior-knowledge",),
    "h3": ("--http3-only",),
}


class ParityError(ValueError):
    """Invalid input; the check cannot give a result."""


@dataclass(frozen=True)
class Transfer:
    """What one client saw."""

    status: int
    size: int
    location: str


@dataclass(frozen=True)
class Observation:
    """What the clients of one case saw and how many requests reached the backend."""

    transfers: tuple[Transfer, ...]
    curl_exit: int
    backend: int


def load_contract(path: Path = CONTRACT_PATH) -> dict[str, Any]:
    contract = json.loads(path.read_text(encoding="utf-8"))
    if contract.get("schema_version") != 1:
        raise ParityError("unsupported parity contract version")
    return contract


def expected_for(case: dict[str, Any], mode: str) -> dict[str, Any]:
    expect = case["expect"]
    return expect[mode] if mode in expect else expect


def limitation(contract: dict[str, Any], profile: str, mode: str, case_id: str) -> str | None:
    limited = contract["profiles"][profile].get("limited", {})
    reason = limited.get("modes", {}).get(mode) or limited.get("cases", {}).get(case_id)
    return reason.get(mode) if isinstance(reason, dict) else reason


def is_phase4(case: dict[str, Any]) -> bool:
    return case["id"].startswith("p4-")


def response_size(request: dict[str, Any]) -> int:
    return int(request.get("response_size", 1024))


# --- backend ---------------------------------------------------------------


class Backend(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Loopback application that answers as the request path asks."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), BackendHandler)
        self._lock = threading.Lock()
        self._hits: collections.Counter[str] = collections.Counter()

    def record(self, token: str) -> None:
        with self._lock:
            self._hits[token] += 1

    def hits(self, token: str) -> int:
        with self._lock:
            return self._hits[token]

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A host that closes its upstream connection is an expected outcome."""


class BackendHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Backend

    def log_message(self, format: str, *args: Any) -> None:
        """Keep request data out of the output."""

    def do_GET(self) -> None:
        self._answer()

    def do_HEAD(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._discard_request_body()
        self._answer()

    def _discard_request_body(self) -> None:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline(64).split(b";")[0], 16)
                self.rfile.read(size + 2)
                if size == 0:
                    return
        self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _answer(self) -> None:
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        self.server.record(url.path.rsplit("/", 1)[-1])
        time.sleep(min(int(query.get("delay", "0")), 5000) / 1000)
        size = min(int(query.get("size", "0")), MAX_BACKEND_BYTES)
        body = response_body(size, "marker" in query)
        chunked = "chunked" in query
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        if "header" in query:
            self.send_header("X-Modsec-Upstream", query["header"])
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "HEAD":
            return
        if "abort" in query:
            self.wfile.write(body[: len(body) // 2])
            self.close_connection = True
            return
        for start in range(0, len(body), CHUNK):
            part = body[start : start + CHUNK]
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part) if chunked else part)
        if chunked:
            self.wfile.write(b"0\r\n\r\n")


def response_body(size: int, marker: bool) -> bytes:
    """Return size bytes; a marker sits at the end, where a late match hurts most."""
    if not marker:
        return b"a" * size
    return b"a" * (size - len(RESPONSE_MARKER)) + RESPONSE_MARKER


# --- event log -------------------------------------------------------------


class EventLog:
    """Counts the matches that the connector writes to its own Phase 4 log (JSON lines)."""

    WAIT_SECONDS = 2.0

    def __init__(self, path: Path) -> None:
        self._path = path

    def matches(self, rule_id: int) -> int:
        try:
            text = self._path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return 0
        except OSError as error:
            raise ParityError(f"log of the connector is not readable: {error.strerror}") from error
        count = 0
        for line in text.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            count += isinstance(event, dict) and str(event.get("rule_id")) == str(rule_id)
        return count

    def missing(self, rule_id: int, before: int) -> list[str]:
        """Wait briefly, because a host may write the event after the response."""
        deadline = time.monotonic() + self.WAIT_SECONDS
        while self.matches(rule_id) <= before:
            if time.monotonic() >= deadline:
                return ["match missing in the log of the connector"]
            time.sleep(0.05)
        return []


# --- client ----------------------------------------------------------------


def case_url(base: str, token: str, request: dict[str, Any]) -> str:
    query: dict[str, str] = {"size": str(response_size(request))}
    if request.get("response_marker"):
        query["marker"] = "1"
    if request.get("response_chunked"):
        query["chunked"] = "1"
    if request.get("upstream_abort"):
        query["abort"] = "1"
    if "upstream_header" in request:
        query["header"] = request["upstream_header"]
    if "delay_ms" in request:
        query["delay"] = str(request["delay_ms"])
    return f"{base.rstrip('/')}/parity/{token}?{urllib.parse.urlencode(query)}"


def curl_command(
    curl: str, protocol: str, url: str, request: dict[str, Any], body_file: Path, cacert: str | None
) -> list[str]:
    command = [curl, "--silent", "--globoff", "--noproxy", "*", "--max-time", str(CURL_TIMEOUT_SECONDS)]
    command += PROTOCOL_OPTIONS[protocol]
    if cacert:
        command += ["--cacert", cacert]
    for name, value in request.get("headers", {}).items():
        command += ["--header", f"{name}: {value}"]
    for index in range(request.get("extra_headers", 0)):
        command += ["--header", f"X-Parity-{index}: {index}"]
    method = request.get("method", "GET")
    if method == "HEAD":
        command.append("--head")
    elif method == "POST":
        body = b"a" * request.get("request_size", 1024)
        body_file.write_bytes(body + REQUEST_MARKER if request.get("request_marker") else body)
        command += ["--header", "Content-Type: text/plain", "--header", "Expect:", "--data-binary", f"@{body_file}"]
        if request.get("request_streamed") and protocol == "h1":
            command += ["--header", "Transfer-Encoding: chunked"]
        elif request.get("request_streamed"):
            command += ["--header", "Content-Length:"]
    parallel = request.get("parallel", 1)
    if parallel > 1:
        command += ["--parallel", "--parallel-immediate", "--parallel-max", str(parallel)]
    for _ in range(parallel):
        command += ["--output", "/dev/null", "--write-out", WRITE_OUT, url]
    return command


def parse_transfers(output: str) -> tuple[Transfer, ...]:
    transfers = []
    for line in output.splitlines():
        status, size, location = line.split("\t")
        transfers.append(Transfer(int(status), int(size), location))
    return tuple(transfers)


def observe(
    backend: Backend, curl: str, protocol: str, base: str, request: dict[str, Any], work: Path, cacert: str | None
) -> Observation:
    token = uuid.uuid4().hex
    command = curl_command(curl, protocol, case_url(base, token, request), request, work / "request-body", cacert)
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=CURL_TIMEOUT_SECONDS + 10, check=False
        )
    except subprocess.TimeoutExpired:
        return Observation((), CURL_EXIT_TIMEOUT, backend.hits(token))
    return Observation(parse_transfers(completed.stdout), completed.returncode, backend.hits(token))


# --- comparison ------------------------------------------------------------


def differences(expect: dict[str, Any], request: dict[str, Any], seen: Observation) -> list[str]:
    """Return every difference between the contract and the observation."""
    found = []
    if len(seen.transfers) != request.get("parallel", 1):
        found.append(f"{len(seen.transfers)} transfers reported")
    statuses = collections.Counter(item.status for item in seen.transfers)
    if "status" in expect and set(statuses) != {expect["status"]}:
        found.append(f"status {dict(statuses)} instead of {expect['status']}")
    if "status_class" in expect and {status // 100 for status in statuses} != {expect["status_class"]}:
        found.append(f"status {dict(statuses)} instead of {expect['status_class']}xx")
    if "location" in expect and {item.location for item in seen.transfers} != {expect["location"]}:
        found.append("different redirect target")
    if seen.backend != expect["backend"]:
        found.append(f"{seen.backend} requests at the backend instead of {expect['backend']}")
    if "complete" in expect:
        # A host that has not sent anything yet may still answer with the status of the rule.
        if not seen.transfers or {expect.get("or_status")} != set(statuses):
            found += completeness(expect["complete"], request, seen)
    return found


def completeness(expected: bool, request: dict[str, Any], seen: Observation) -> list[str]:
    size = 0 if request.get("method") == "HEAD" else response_size(request)
    complete = seen.curl_exit == 0 and all(item.size == size for item in seen.transfers)
    if expected and not complete:
        return [f"response incomplete (curl exit {seen.curl_exit})"]
    # Without a transport error the client takes a short response for a complete one.
    if not expected and seen.curl_exit == 0:
        return ["client saw no abort"]
    return []


def run_cases(
    contract: dict[str, Any],
    profile: str,
    mode: str,
    observer: Any,
    selected: set[str] | None = None,
    event_log: EventLog | None = None,
) -> list[dict[str, Any]]:
    results = []
    for case in contract["cases"]:
        if selected and case["id"] not in selected:
            continue
        reason = limitation(contract, profile, mode, case["id"])
        if reason:
            results.append({"case": case["id"], "result": "LIMITED", "detail": [reason]})
            continue
        logged = event_log if is_phase4(case) else None
        before = logged.matches(case["rule_id"]) if logged else 0
        found = differences(expected_for(case, mode), case["request"], observer(case["request"]))
        if logged:
            found += logged.missing(case["rule_id"], before)
        results.append({"case": case["id"], "result": "FAIL" if found else "PASS", "detail": found})
    return results


# --- command line ----------------------------------------------------------


def loopback_url(value: str) -> str:
    url = urllib.parse.urlsplit(value)
    try:
        loopback = ipaddress.ip_address(url.hostname or "").is_loopback
    except ValueError:
        loopback = url.hostname == "localhost"
    if url.scheme not in {"http", "https"} or not loopback or url.username or url.query:
        raise argparse.ArgumentTypeError("a loopback http or https URL is required")
    return value


def curl_blocker(curl: str | None, protocol: str) -> str | None:
    if curl is None:
        return "curl is not installed"
    features = subprocess.run([curl, "--version"], capture_output=True, text=True, timeout=10, check=False).stdout
    required = {"h2": "HTTP2", "h2-cleartext": "HTTP2", "h3": "HTTP3"}.get(protocol)
    if required and not re.search(rf"\b{required}\b", features):
        return f"curl has no {required} support"
    return None


def parse_arguments(arguments: list[str] | None, contract: dict[str, Any]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", required=True, choices=sorted(contract["profiles"]))
    parser.add_argument("--mode", required=True, choices=contract["modes"])
    parser.add_argument("--protocol", default="h1", choices=sorted(PROTOCOL_OPTIONS))
    parser.add_argument("--url", required=True, type=loopback_url, help="address of the running host")
    parser.add_argument("--backend-port", required=True, type=int, help="loopback port the host forwards to")
    parser.add_argument("--case", action="append", choices=[case["id"] for case in contract["cases"]])
    parser.add_argument("--cacert", help="CA certificate for an https URL")
    parser.add_argument("--curl", default=shutil.which("curl"))
    parser.add_argument("--event-log", type=Path, help="log that the connector writes; checks Phase 4 matches in it")
    parser.add_argument("--output", type=Path, help="write the result as JSON")
    return parser.parse_args(arguments)


def report(options: argparse.Namespace, results: list[dict[str, Any]]) -> int:
    counts = collections.Counter(item["result"] for item in results)
    for item in results:
        print(f"{item['result']:8}{item['case']:26}{'; '.join(item['detail'])}")
    if not options.event_log:
        print("The log of the connector was not checked (--event-log).")
    print(f"{options.profile} {options.mode} {options.protocol}: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())))
    if options.output:
        document = {
            "schema_version": 1,
            "claim": "developer check of one running host, no canonical evidence",
            "profile": options.profile,
            "mode": options.mode,
            "protocol": options.protocol,
            "event_log_checked": options.event_log is not None,
            "results": results,
        }
        options.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    if counts["FAIL"]:
        return EXIT_FAIL
    return 0 if counts["PASS"] else EXIT_BLOCKED


def main(arguments: list[str] | None = None) -> int:
    contract = load_contract()
    options = parse_arguments(arguments, contract)
    if options.protocol == "h3" and contract["profiles"][options.profile].get("h3") == "host_unsupported":
        print("BLOCKED: this host has no HTTP/3", file=sys.stderr)
        return EXIT_BLOCKED
    blocker = curl_blocker(options.curl, options.protocol)
    if blocker:
        print(f"BLOCKED: {blocker}", file=sys.stderr)
        return EXIT_BLOCKED
    try:
        backend = Backend(options.backend_port)
    except OSError as error:
        print(f"BLOCKED: backend port is not available: {error.strerror}", file=sys.stderr)
        return EXIT_BLOCKED
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix="connector-parity-") as directory:

            def observer(request: dict[str, Any]) -> Observation:
                return observe(
                    backend, options.curl, options.protocol, options.url, request, Path(directory), options.cacert
                )

            event_log = EventLog(options.event_log) if options.event_log else None
            selected = set(options.case or ()) or None
            results = run_cases(contract, options.profile, options.mode, observer, selected, event_log)
    except ParityError as error:
        print(f"BLOCKED: {error}", file=sys.stderr)
        return EXIT_BLOCKED
    finally:
        backend.shutdown()
        backend.server_close()
    return report(options, results)


if __name__ == "__main__":
    raise SystemExit(main())
