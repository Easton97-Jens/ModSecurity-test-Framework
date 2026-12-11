"""Own bounded upstream: release the marker only after client sees headers."""
from __future__ import annotations

import socketserver
import re
import threading
import time

PREFIX = b"owned-prefix\n" * 400
SUFFIX = b"no-crs-response-body-marker\n" + b"owned-suffix\n" * 400
TRANSPORT_BODY = b"transport fixture body"


class _Handler(socketserver.StreamRequestHandler):
    def read_request_head(self):
        first = self.rfile.readline(4096)
        if not first or len(first) == 4096:
            return None
        while True:
            line = self.rfile.readline(4096)
            if not line or len(line) == 4096:
                return None
            if line == b"\r\n":
                return first

    def handle(self):
        first = self.read_request_head()
        if first is None:
            return
        path = first.split(b" ", 2)[1]
        late = path.endswith(b"/0")
        prefix = PREFIX * 40 if self.server.backpressure else PREFIX
        body = prefix + SUFFIX if late else b"owned-followup\n"
        framing = b"Transfer-Encoding: chunked" if late else b"Content-Length: " + str(len(body)).encode()
        header = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + framing + b"\r\nConnection: close\r\n\r\n"
        prefix_wire = format(len(prefix), "x").encode() + b"\r\n" + prefix + b"\r\n"
        if late:
            self.server.prefix_sent.set()
        try:
            self.wfile.write(header + (prefix_wire if late else body))
            self.wfile.flush()
        except OSError:
            if late:
                self.server.prefix_sent.clear()
            self.server.upstream_write_failed = True
            return
        if late:
            try:
                self.send_marker()
            except OSError:
                self.server.upstream_write_failed = True

    def send_marker(self):
        if not self.server.client_headers_seen.wait(timeout=5):
            self.server.barrier_timeout = True
            return
        self.wfile.write(format(len(SUFFIX), "x").encode() + b"\r\n" + SUFFIX + b"\r\n0\r\n\r\n")
        self.wfile.flush()
        self.server.marker_sent.set()


class SynchronizedUpstream:
    def __init__(self, *, backpressure=False):
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.server.prefix_sent = threading.Event()
        self.server.client_headers_seen = threading.Event()
        self.server.marker_sent = threading.Event()
        self.server.barrier_timeout = False
        self.server.upstream_write_failed = False
        self.server.backpressure = backpressure
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def start(self):
        self.thread.start()

    def headers_seen(self, index):
        if index == 0:
            if not self.server.prefix_sent.is_set():
                raise ValueError("client headers preceded the upstream prefix")
            self.server.client_headers_seen.set()

    def observation(self):
        return {"prefix_sent": self.server.prefix_sent.is_set(),
                "client_headers_seen": self.server.client_headers_seen.is_set(),
                "marker_sent": self.server.marker_sent.is_set(),
                "barrier_timeout": self.server.barrier_timeout,
                "upstream_write_failed": self.server.upstream_write_failed}

    def stop(self):
        self.server.client_headers_seen.set()
        if self.thread.is_alive():
            self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class _FramingHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        lines = []
        for _ in range(64):
            line = self.rfile.readline(4096)
            if not line or len(line) == 4096:
                return
            lines.append(line)
            if sum(map(len, lines)) > 8192:
                return
            if line == b"\r\n":
                break
        else:
            return
        first = lines[0].split(b" ")
        if len(first) != 3 or first[1] != self.server.expected_path.encode("ascii"):
            return
        self.server.framing_request = b"".join(lines)
        self.server.framing_requests += 1
        wire = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
                b"Connection: close\r\n\r\n9\r\ntransport\r\nd\r\n fixture body\r\n0\r\n\r\n")
        try:
            self.wfile.write(wire)
            self.wfile.flush()
            self.server.framing_response = wire
        except OSError:
            self.server.upstream_write_failed = True


class FramingUpstream(SynchronizedUpstream):
    """Actual chunked origin; its wire evidence is separate from downstream."""
    def __init__(self, path):
        super().__init__()
        self.server.RequestHandlerClass = _FramingHandler
        self.server.expected_path = path
        self.server.framing_request = b""
        self.server.framing_response = b""
        self.server.framing_requests = 0

    def observation(self):
        return {"request_hex": self.server.framing_request.hex(),
                "response_hex": self.server.framing_response.hex(),
                "request_count": self.server.framing_requests,
                "write_complete": bool(self.server.framing_response),
                "upstream_write_failed": self.server.upstream_write_failed}


class _ParallelHandler(_Handler):
    def handle(self):
        self.connection.settimeout(5)
        first = self.read_request_head()
        if first is None:
            return
        pieces = first.split(b" ", 2)
        if len(pieces) != 3 or pieces[0] != b"GET":
            return
        path = pieces[1].decode("ascii")
        server = self.server
        with server.parallel_lock:
            if path not in server.expected_paths or path in server.arrivals:
                server.invalid_request = True
                return
            record = {"path": path, "arrival_ns": time.monotonic_ns()}
            server.arrivals[path] = record
            if len(server.arrivals) == len(server.expected_paths):
                server.all_arrived.set()
        if not server.all_arrived.wait(timeout=5):
            server.barrier_timeout = True
            return
        record["release_ns"] = time.monotonic_ns()
        body = ("parallel-response " + path + "\n").encode("ascii")
        late = path in server.late_modes
        if late:
            body *= 96
        framing = b"Transfer-Encoding: chunked" if late else b"Content-Length: " + str(len(body)).encode("ascii")
        header = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + framing + b"\r\nConnection: close\r\n\r\n"
        wire = format(len(body), "x").encode("ascii") + b"\r\n" + body + b"\r\n" if late else body
        try:
            self.wfile.write(header + wire)
            self.wfile.flush()
            if late:
                record["prefix_sent_ns"] = time.monotonic_ns()
                server.prefix_flushed[path].set()
                if not server.client_headers[path].wait(timeout=5):
                    server.barrier_timeout = True
                    return
                marker = b"no-crs-response-body-marker\n"
                self.wfile.write(format(len(marker), "x").encode("ascii") + b"\r\n" + marker + b"\r\n0\r\n\r\n")
                self.wfile.flush()
                record["marker_sent_ns"] = time.monotonic_ns()
            record["completed_ns"] = time.monotonic_ns()
        except OSError:
            server.upstream_write_failed = True



class _ParallelServer(socketserver.ThreadingTCPServer):
    request_queue_size = 16


class ParallelUpstream:
    """Release no response until every expected allow request reached origin."""
    def __init__(self, paths, *, late_modes=None):
        if not paths or len(paths) > 16 or any(not isinstance(path, str) or not re.fullmatch(
                r"/no-crs/sequence/[A-Za-z0-9_/-]{1,128}", path) for path in paths) or len(set(paths)) != len(paths):
            raise ValueError("parallel origin requires distinct bounded paths")
        late_modes = dict(late_modes or {})
        if any(path not in paths or mode not in {"safe", "strict"} for path, mode in late_modes.items()):
            raise ValueError("parallel late mode must bind an expected origin request")
        self.server = _ParallelServer(("127.0.0.1", 0), _ParallelHandler)
        self.server.daemon_threads = False
        self.server.parallel_lock = threading.Lock()
        self.server.all_arrived = threading.Event()
        self.server.expected_paths = tuple(paths)
        self.server.arrivals = {}
        self.server.late_modes = late_modes
        self.server.prefix_flushed = {path: threading.Event() for path in late_modes}
        self.server.client_headers = {path: threading.Event() for path in late_modes}
        self.server.invalid_request = False
        self.server.barrier_timeout = False
        self.server.upstream_write_failed = False
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def start(self):
        self.thread.start()

    def headers_seen(self, path):
        if path not in self.server.late_modes:
            return
        if not self.server.prefix_flushed[path].wait(timeout=2):
            raise ValueError("parallel client headers lack the real flushed upstream prefix")
        self.server.arrivals[path]["client_headers_ns"] = time.monotonic_ns()
        self.server.client_headers[path].set()

    def observation(self):
        with self.server.parallel_lock:
            return {"arrivals": [dict(self.server.arrivals[path])
                                 for path in self.server.expected_paths if path in self.server.arrivals],
                    "all_arrived": self.server.all_arrived.is_set(),
                    "barrier_timeout": self.server.barrier_timeout,
                    "invalid_request": self.server.invalid_request,
                    "upstream_write_failed": self.server.upstream_write_failed}

    def stop(self):
        self.server.all_arrived.set()
        for event in self.server.client_headers.values():
            event.set()
        if self.thread.is_alive():
            self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
