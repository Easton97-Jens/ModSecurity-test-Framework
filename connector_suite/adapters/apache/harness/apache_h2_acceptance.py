#!/usr/bin/env python3
"""Opt-in native Apache HTTP/2 multiplexing and transaction cleanup evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import secrets
import threading
import time

from modsecurity_test_framework.connector_context import connector_root, load_source, test_root
from tests.runners.protocol_acceptance_client import build_client
from modsecurity_connector_ci.lib import runtime_path_utils as runtime_paths

FRAMEWORK = test_root()
LIFECYCLE = FRAMEWORK / "connector_suite/modsecurity_connector_ci/runtime/lifecycle"
DRIVER = load_source(LIFECYCLE / "run-protocol-acceptance.py")
HOST = DRIVER.HOST
PROVISIONER = load_source(FRAMEWORK / "connector_suite/modsecurity_connector_ci/provisioning/components/prepare-runtime-components.py")
CASES = {"apache_h2_" + ("phase4_" + name if name in {"off", "safe", "strict"} else name): name for name in (
    "allow", "phase1", "phase1_header", "phase2", "phase2_allow", "phase3", "off", "safe", "strict", "client_cancel", "upstream_reset",
    "limit_reject", "limit_partial", "limit_at", "limit_under")}
LIMIT_SCENARIOS = {"limit_reject", "limit_partial", "limit_at", "limit_under"}
RESET_SCENARIOS = {"strict", "upstream_reset", "limit_reject"}
WIRE_SCENARIOS = RESET_SCENARIOS | {"off", "safe", "phase1_header"} | LIMIT_SCENARIOS
ALLOW_REQUEST_BODY = b"acceptance=allow"
MAX_CAPTURE = 8 * 1024 * 1024
CLEANUP_LOG = 'native-cleanup.jsonl'
WORKER_CLEANUP_LOG = 'worker/native-cleanup.jsonl'
EVENTS_LOG = 'native-events.jsonl'
ACCESS_LOG = 'access.jsonl'
ERROR_LOG = 'error.log'
ENGINE_DEBUG_LOG = 'engine-debug.log'
UPSTREAM_PROOF = 'upstream.json'
CLEANUP_PROOF = 'cleanup.json'
TLS_CERTIFICATE = 'tls.crt'
HTTPD_CONFIG = 'httpd.conf'
EFFECTIVE_RULES = 'rules.conf'
MIME_CLEAR_DIRECTIVE = 'modsecurity_rules "SecResponseBodyMimeTypesClear"'
HTTPD_BINARY = 'bin/httpd'
WIRE_READER = 'apache_h2_wire.py'



def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def open_parent(path):
    return _open_parent_below(path, HOST.BASE.AUTHORIZED_STORAGE_ROOT, "artifact")


def _open_parent_below(path, root, kind):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, f"{kind} path must be absolute without traversal")
    require(path.is_relative_to(root), f"{kind} outside authorized root")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except BaseException:
        os.close(directory)
        raise


def digest(path):
    return _digest_below(path, HOST.BASE.AUTHORIZED_STORAGE_ROOT, "artifact")


def source_digest(path):
    """Hash selected Framework sources without granting artifact-write access."""
    return _digest_below(path, FRAMEWORK, "Framework source")


def _digest_below(path, root, kind):
    path = Path(path)
    parent = _open_parent_below(path, root, kind)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unsafe hash input")
        result = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        require((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "hash input changed")
        return result


def write_json(path, value):
    path = Path(path)
    parent = open_parent(path)
    try:
        descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def read_jsonl(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "missing/unsafe JSONL evidence")
    require(path.stat().st_size <= MAX_CAPTURE, "oversized evidence")
    raw = HOST.bounded_capture(path)
    require(not raw or raw.endswith(b"\n"), "incomplete JSONL evidence")
    rows = [json.loads(line) for line in raw.splitlines()]
    require(all(type(row) is dict for row in rows), "non-object evidence")
    return rows


class PostHandler(DRIVER.Handler):
    def do_POST(self):
        count = int(self.headers.get("Content-Length", "0"))
        require(0 <= count <= 1024 * 1024, "upstream request body bound")
        body = self.rfile.read(count)
        require(len(body) == count, "incomplete upstream request body")
        self.request_entity = {"method": "POST", "request_bytes": len(body),
                               "request_sha256": hashlib.sha256(body).hexdigest(), "request_eos": True}
        DRIVER.Handler.do_GET(self)

    def do_GET(self):
        self.request_entity = {"method": "GET", "request_bytes": 0, "request_eos": True}
        super().do_GET()

    def write_response(self, name, row):
        # The base handler has already copied and consumed the measured request entity.
        # Replacing it here would turn a legitimate POST proof into GET/0.
        if self.server.apache_scenario not in LIMIT_SCENARIOS:
            super().write_response(name, row)
            return
        first, tail = limit_parts(self.server.apache_scenario, name)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(first) + len(tail)))
        self.send_header("X-Modsec-Upstream", "allow")
        self.end_headers()
        if name == "peer" and not self.server.peer_release.wait(10):
            raise TimeoutError("limit peer barrier was not released")
        self.wfile.write(first)
        self.wfile.flush()
        row["first_chunk_written_monotonic"] = time.monotonic()
        if not self.release_target(name, row):
            return
        self.wfile.write(tail)
        self.wfile.flush()
        row["eos_sent"] = True
        row["eos_monotonic"] = time.monotonic()


class CleanupGate(threading.Event):
    """Client observation requests release; native pool cleanup authorizes it."""
    def __init__(self):
        super().__init__()
        self.requested = threading.Event()

    def set(self):
        self.requested.set()

    def allow(self):
        super().set()


class Upstream(DRIVER.Upstream):
    def __init__(self, scenario, paths):
        generic = upstream_limit_scenario(scenario, scenario.replace("_", "-"))
        super().__init__(generic, paths)
        self.apache_scenario = scenario
        self.RequestHandlerClass = PostHandler
        self.peer_release = CleanupGate()
        self.target_stream = None
        self.proof["native_cleanup_gate"] = {"released": False, "forced": False, "error": None}

    def observe(self, row):
        if row.get("name") == "target" and type(row.get("stream_id")) is int:
            with self.lock:
                self.target_stream = row["stream_id"]
        if row.get("event") == "server_reset":
            with self.lock:
                peer = self.proof["paths"].get(self.paths["peer"])
                self.proof["peer_held_until_reset_observed"] = bool(
                    peer and not peer["response_finished"] and not self.peer_release.is_set())
                self.proof["reset_observation"] = {
                    "peer_response_finished": peer["response_finished"] if peer else None,
                    "client_event_monotonic_ns": row["monotonic_ns"],
                }
            self.peer_release.set()
            return
        super().observe(row)


def upstream_limit_scenario(scenario, fallback):
    if scenario == "limit_reject":
        return "strict"
    if scenario in LIMIT_SCENARIOS:
        return "streaming"
    return fallback


def observe_cleanup_gate(backend, runtime, paths, stop):
    try:
        while not stop.wait(0.01):
            records = read_jsonl(runtime / WORKER_CLEANUP_LOG)
            target = [row for row in records if row.get("uri") == paths["target"]]
            require(len(target) <= 1, "duplicate live target cleanup")
            if target and backend.peer_release.requested.is_set():
                allow_peer_after_cleanup(backend, target[0], paths)
                return
    except (OSError, ValueError) as exc:
        with backend.lock:
            backend.proof["native_cleanup_gate"]["error"] = str(exc)


def allow_peer_after_cleanup(backend, target, paths):
    with backend.lock:
        require(target.get("transaction_id") == paths["target"] and target.get("stream_id") == backend.target_stream,
                "live native cleanup stream/transaction mismatch")
        require(target.get("context_seen") is True and target.get("native_context_cleared") is True,
                "live target native cleanup missing")
        backend.proof["native_cleanup_gate"].update(
            released=True, target_stream=target["stream_id"], target_cleanup_ns=target["monotonic_ns"],
            peer_released_ns=time.monotonic_ns())
        backend.peer_release.allow()


def limit_parts(scenario, name):
    if name != "target" or scenario == "limit_under":
        return b"0123456", b""
    if scenario == "limit_at":
        return b"01234567", b""
    entity = b"first-byte-prefixno-crs-response-body-marker"
    count = 7 if scenario == "limit_reject" else 17
    return entity[:count], entity[count:]


def rules(scenario):
    text = ("SecRuleEngine On\n"
            "SecRequestBodyAccess On\n"
            "SecResponseBodyAccess On\n"
            "SecResponseBodyMimeType text/plain\n")
    for phase in range(1, 5):
        text += f'SecAction "id:{1199100 + phase},phase:{phase},pass,log,msg:\'Apache H2 phase marker\'"\n'
    if scenario == "phase1":
        text += 'SecRule REQUEST_URI "@endsWith /target" "id:1199201,phase:1,deny,status:403,log,msg:\'Apache H2 P1 deny\'"\n'
    if scenario == "phase1_header":
        text += 'SecRule REQUEST_HEADERS:X-Modsec-P1 "@streq deny" "id:1100001,phase:1,deny,status:403,log"\n'
    if scenario in {"phase2", "phase2_allow"}:
        text += 'SecRule ARGS:acceptance "@streq deny" "id:1199202,phase:2,deny,status:403,log,msg:\'Apache H2 P2 deny\'"\n'
    text += 'SecRule RESPONSE_HEADERS:X-Modsec-Upstream "@streq block" "id:1199203,phase:3,deny,status:403,log,msg:\'Apache H2 P3 deny\'"\n'
    text += 'SecRule RESPONSE_BODY "@contains no-crs-response-body-marker" "id:1199204,phase:4,deny,status:403,log,msg:\'Apache H2 P4 deny\'"\n'
    if scenario == "off":
        text += (
            'SecRule RESPONSE_BODY "@streq acceptance-prefix-complete" '
            '"id:1100399,phase:4,pass,log,t:none,msg:\'Apache H2 P4 response-body sentinel\'"\n'
        )
    if scenario in LIMIT_SCENARIOS:
        text += ("SecResponseBodyLimit 8\nSecResponseBodyLimitAction "
                 + ("ProcessPartial" if scenario == "limit_partial" else "Reject")
                 + "\nSecDebugLogLevel 9\n")
        text += 'SecRule RESPONSE_BODY "@contains no-crs-response-body-marker" "id:2190405,phase:4,pass,log"\n'
    return text


def configuration(runtime, prefix, module, observer, port, upstream, scenario):
    modules = (("mpm_event", "mod_mpm_event.so"), ("unixd", "mod_unixd.so"),
               ("authz_core", "mod_authz_core.so"), ("log_config", "mod_log_config.so"),
               ("socache_shmcb", "mod_socache_shmcb.so"), ("ssl", "mod_ssl.so"),
               ("http2", "mod_http2.so"), ("proxy", "mod_proxy.so"), ("proxy_http", "mod_proxy_http.so"))
    lines = [f'ServerRoot "{runtime}"', f'PidFile "{runtime}/httpd.pid"',
             f'Listen 127.0.0.1:{port}', 'ServerName 127.0.0.1',
             f'DefaultRuntimeDir "{runtime}/run"', f'ErrorLog "{runtime}/error.log"',
             'LogLevel warn', 'User nobody', 'Group nogroup', 'Mutex pthread default',
             'ServerLimit 1', 'StartServers 1', 'ThreadsPerChild 4', 'ThreadLimit 4',
             'MaxRequestWorkers 4', 'MinSpareThreads 4', 'MaxSpareThreads 4',
             'KeepAlive On', 'MaxKeepAliveRequests 100', 'Timeout 12']
    lines.extend(f'LoadModule {name}_module "{prefix}/modules/{file}"' for name, file in modules)
    lines += [f'LoadModule acceptance_observer_module "{observer}"',
              f'LoadModule security3_module "{module}"',
              'Protocols h2', 'H2Direct Off', 'SSLEngine on', 'SSLProtocol -all +TLSv1.3',
              'SSLSessionCache none', f'SSLCertificateFile "{runtime}/tls.crt"',
              f'SSLCertificateKeyFile "{runtime}/tls.key"',
              'ProxyRequests Off', f'ProxyPass "/" "http://127.0.0.1:{upstream}/" connectiontimeout=2 timeout=12 flushpackets=on',
              'modsecurity on', MIME_CLEAR_DIRECTIVE, f'modsecurity_rules_file "{runtime}/{EFFECTIVE_RULES}"',
              f'modsecurity_phase4_mode {scenario if scenario in {"off", "strict"} else "safe"}',
              f'modsecurity_phase4_log "{runtime}/worker/native-events.jsonl"',
              'modsecurity_transaction_id_expr "%{REQUEST_URI}"',
              'LogFormat "{\\\"uri\\\":\\\"%U\\\",\\\"status\\\":%>s,\\\"protocol\\\":\\\"%H\\\",\\\"stream_id\\\":\\\"%{H2_STREAM_ID}e\\\",\\\"stream_tag\\\":\\\"%{H2_STREAM_TAG}e\\\"}" acceptance',
              f'CustomLog "{runtime}/access.jsonl" acceptance']
    if scenario in LIMIT_SCENARIOS:
        index = lines.index(MIME_CLEAR_DIRECTIVE)
        lines.insert(index + 1, f'modsecurity_rules "SecDebugLog {runtime}/worker/{ENGINE_DEBUG_LOG}"')
    return "\n".join(lines) + "\n"


def compile_observer(prefix, output):
    source = Path(__file__).with_name("apache_h2_observer.c")
    shutil.copyfile(source, output / source.name)
    command = [str(prefix / "bin/apxs"), "-c", "-Wc,-std=c17", "-Wc,-Wall", "-Wc,-Wextra", "-Wc,-Werror", source.name]
    with (output / "observer-build.log").open("xb") as log:
        result = subprocess.run(command, cwd=output, stdout=log, stderr=subprocess.STDOUT, timeout=60)
    require(result.returncode == 0, "test-only Apache observer compilation failed")
    return output / ".libs/apache_h2_observer.so"


def selected_sources(args):
    source_state = {}
    for root, expected in ((connector_root(), args.parent_sha), (FRAMEWORK, args.framework_sha)):
        actual = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        require(actual == expected, "selected revision differs from actual source HEAD")
        source_state[str(root)] = {"head": actual, "porcelain": subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=normal"], text=True).splitlines()}
    mrts = subprocess.check_output(["git", "-C", str(FRAMEWORK), "rev-parse", "HEAD:tools/MRTS"], text=True).strip()
    require(mrts == args.mrts_sha, "MRTS pin mismatch")
    record = json.loads(args.component_record.read_text())
    if "connector_builds" in record:
        matches = [item for item in record["connector_builds"] if item.get("connector") == "apache"]
        require(len(matches) == 1, "ambiguous Apache build record")
        record = matches[0]
    require(record.get("status") in {"built", "reused", "present"}, "Apache component was not built")
    native_manifest = Path(record["build_path"]).parent / PROVISIONER.CACHE_MANIFEST_FILENAME
    plan = json.loads(native_manifest.read_text())
    require(plan.get("connector_build_id") == record.get("connector_build_id") and
            plan.get("output_paths") == record.get("output_paths"), "Apache runtime/cache record mismatch")
    plan["root"] = str(native_manifest.parent)
    record.update(plan)
    record["selected_source_state"] = source_state
    expected_hash = PROVISIONER.hash_input_paths(PROVISIONER.connector_input_paths(connector_root(), FRAMEWORK, "apache"))
    require(record.get("source_hash") == expected_hash, "Apache build source admission mismatch")
    require(PROVISIONER.connector_manifest_ready(record), "Apache native build/cache manifest is incomplete")
    require(Path(record["output_paths"]["binary"]).resolve() == (args.httpd_prefix / HTTPD_BINARY).resolve(), "foreign Apache binary")
    require(Path(record["output_paths"]["module"]).resolve() == args.module.resolve(), "foreign Apache module")
    return record


def preflight(output):
    command = [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
               "--execution-context-only", "--connector", "apache", "--profile", "apache-h2-acceptance",
               "--runtime-root", str(output), "--output-dir", str(output / "preflight"),
               "--worker-user", "nobody", "--worker-group", "nogroup", "--require-root-master", "--require-chown"]
    require(subprocess.run(command, timeout=20).returncode == 0, "Apache host execution-context preflight failed")


def admitted_library_dirs(args, record):
    modsecurity = Path(record["modsecurity_lib_dir"]).resolve(strict=True)
    allowed = {modsecurity, (args.httpd_prefix / "lib").resolve(), (Path(record["pcre2_prefix"]) / "lib").resolve()}
    if record.get("expat_lib_dir"):
        allowed.add(Path(record["expat_lib_dir"]).resolve())
    selected = {path.resolve(strict=True) for path in args.library_dir}
    require(modsecurity in selected and selected <= allowed, "unadmitted Apache shared-library directory")
    library = (modsecurity / "libmodsecurity.so").resolve(strict=True)
    require(modsecurity in library.parents, "foreign libmodsecurity link target")
    return sorted(selected | {(args.httpd_prefix / "lib").resolve()}), library


def client_completions(rows, paths, scenario):
    completed, streams, _connections, reset = DRIVER.CONTRACT._client(rows, paths, "h2", scenario)
    require(len(set(streams.values())) == 3 and all(
        type(completed[name].get("stream_id")) is int and completed[name]["stream_id"] == stream and stream > 0
        for name, stream in streams.items()
    ), "missing/duplicate actual client stream identity")
    for name in ("peer", "followup"):
        require(completed[name].get("status") == 200, "allowed peer or same-connection follow-up failed")
    return completed, reset


def native_stream_binding(path, completion, access, cleanup):
    observed = [row for row in cleanup if row.get("uri") == path and row.get("transaction_id") == path]
    require(len(observed) == 1, "missing/duplicate/foreign native transaction cleanup")
    row = observed[0]
    require(row.get("context_seen") is True and row.get("native_context_cleared") is True,
            "actual native transaction cleanup was not observed")
    require(row.get("stream_id") == completion["stream_id"], "native/client stream mismatch")
    logs = [item for item in access if item.get("uri") == path]
    require(len(logs) == 1 and logs[0].get("protocol") == "HTTP/2.0", "native H2 access record missing")
    require(str(logs[0].get("stream_id")) == str(row["stream_id"]), "access/cleanup stream mismatch")
    tag = row.get("stream_tag", "")
    require(type(tag) is str and re.fullmatch(r"\d+-\d+-\d+", tag, flags=re.ASCII) and
            tag.rsplit("-", 1)[1] == str(row["stream_id"]) and logs[0].get("stream_tag") == tag,
            "native H2 session/stream tag mismatch")
    require(logs[0].get("status") == completion.get("status"), "native/client HTTP status mismatch")
    # mod_http2's h2_conn_ctx.id is the native session identity. Secondary
    # worker conn_rec ids can differ on a same-session follow-up request.
    return tag.rsplit("-", 1)[0]


def native_intervention(native, target, scenario):
    blocked_phase = {"phase1_header": 1, "phase1": 1, "phase2": 2, "phase3": 3, "safe": 4, "strict": 4}.get(scenario)
    if blocked_phase:
        matched = [item for item in native if item.get("transaction_id") == target and
                   str(item.get("rule_id")) == str(1100001 if scenario == "phase1_header" else 1199200 + blocked_phase)]
        require(matched, "native phase/rule/transaction binding missing")
        expected_action = {"safe": "log_only", "strict": "abort_connection"}.get(scenario, "deny")
        require(any(item.get("actual_action") == expected_action and item.get("requested_action") == "deny"
                    for item in matched), "native intervention action mismatch")


def native_response_rule(error_log, path, rule_id):
    markers = [line for line in error_log.splitlines() if f'[id "{rule_id}"]' in line and
               f'[uri "{path}"]' in line and f'[unique_id "{path}"]' in line]
    require(len(markers) == 1, "native response phase marker missing/duplicate")


def native_allowed_phases(native, paths, error_log):
    for name in ("peer", "followup"):
        observed_rules = {str(item.get("rule_id")) for item in native if item.get("transaction_id") == paths[name]}
        require(not ({"1100001", "1199201", "1199202", "1199203", "1199204"} & observed_rules),
                "allowed stream matched a disruptive target rule")
        require({"1199101", "1199102"} <= observed_rules,
                "allowed stream phase lifecycle markers incomplete")
        require(not any(f'[id "{rule}"]' in line and f'[uri "{paths[name]}"]' in line
                        and f'[unique_id "{paths[name]}"]' in line
                        for line in error_log.splitlines()
                        for rule in (1100001, 1199201, 1199202, 1199203, 1199204)),
                "allowed response matched a disruptive target rule")
        # Apache's callback intentionally emits rule_match JSON only for P1/P2.
        # P3/P4 phase markers are bound to the actual native engine log instead.
        for phase in (3, 4):
            native_response_rule(error_log, paths[name], 1199100 + phase)


def validate_native(output, paths, completed, scenario):
    native = read_jsonl(output / EVENTS_LOG)
    access = read_jsonl(output / ACCESS_LOG)
    cleanup = read_jsonl(output / CLEANUP_LOG)
    require(native and len(access) == 3 and len(cleanup) == 3, "native evidence count incomplete")
    server_connections = {native_stream_binding(path, completed[name], access, cleanup) for name, path in paths.items()}
    require(len(server_connections) == 1 and None not in server_connections, "server physical connection changed")
    require(all(item.get("transaction_id") in paths.values() for item in native), "foreign native transaction")
    require(all(item.get("connector") == "apache" and item.get("integration_mode") == "native-httpd-module"
                and item.get("uri") == item.get("transaction_id") for item in native), "foreign native profile/request")
    native_intervention(native, paths["target"], scenario)
    error_log = HOST.bounded_capture(output / ERROR_LOG).decode("utf-8")
    native_allowed_phases(native, paths, error_log)
    if scenario in {"allow", "phase2_allow", "off"} | (LIMIT_SCENARIOS - {"limit_reject"}):
        native_allowed_phases(native, {"peer": paths["target"], "followup": paths["followup"]}, error_log)
    if scenario == "off":
        for path in paths.values():
            native_response_rule(error_log, path, 1100399)
    return {"server_connection_id": next(iter(server_connections)), "native_cleanup_count": len(cleanup)}


def validate_cleanup_barrier(output, paths, scenario, rows, reset):
    barrier = reset
    if scenario == "client_cancel":
        cancelled = [row for row in rows if row.get("event") == "cancelled" and row.get("name") == "target"]
        require(len(cancelled) == 1, "missing/ambiguous cancel barrier")
        barrier = cancelled[0]
    if barrier is not None:
        peer = next(row for row in read_jsonl(output / CLEANUP_LOG) if row["uri"] == paths["peer"])
        require(type(peer.get("monotonic_ns")) is int and type(barrier.get("monotonic_ns")) is int and
                peer["monotonic_ns"] > barrier["monotonic_ns"], "peer native cleanup preceded reset/cancel barrier")


def validate_live_cleanup_gate(output, paths, rows):
    gate = json.loads((output / UPSTREAM_PROOF).read_text()).get("native_cleanup_gate", {})
    require(gate.get("released") is True and gate.get("forced") is False and gate.get("error") is None,
            "live native target cleanup did not authorize peer release")
    target = next(row for row in read_jsonl(output / CLEANUP_LOG) if row["uri"] == paths["target"])
    peer_data = next(row for row in rows if row.get("name") == "peer" and row.get("event") == "first_data")
    peer_done = next(row for row in rows if row.get("name") == "peer" and row.get("event") == "completed")
    followup = next(row for row in rows if row.get("name") == "followup" and row.get("event") == "request_started")
    require(gate.get("target_stream") == target["stream_id"] and
            gate.get("target_cleanup_ns") == target["monotonic_ns"], "live cleanup witness mismatch")
    ordered = [target["monotonic_ns"], gate.get("peer_released_ns"), peer_data.get("monotonic_ns"),
               peer_done.get("monotonic_ns"), followup.get("monotonic_ns")]
    # One received DATA+END_STREAM frame can supply both first entity bytes and
    # completion. The wire reader projects that single frame into two events.
    same_final_frame = (peer_data.get("direction") == "received" and peer_data.get("type") == 0 and
                        type(peer_data.get("flags")) is int and peer_data["flags"] & 1 and
                        type(peer_data.get("stream_id")) is int and peer_data["stream_id"] > 0 and
                        type(peer_data.get("entity_bytes")) is int and peer_data["entity_bytes"] > 0 and
                        all(peer_data.get(key) == peer_done.get(key) for key in
                            ("direction", "type", "flags", "size", "stream_id", "entity_bytes")))
    require(all(type(value) is int and value > 0 for value in ordered) and
            ordered[0] < ordered[1] < ordered[2] and
            (ordered[2] < ordered[3] or (ordered[2] == ordered[3] and same_final_frame)) and
            ordered[3] < ordered[4],
            "native target cleanup was not observed before peer completion and follow-up")


def validate_target_outcome(completed, reset, rows, scenario):
    target = completed["target"]
    if scenario == "phase1_header":
        require(target.get("transport_end") == "end_stream" and target.get("status") == 403,
                "header deny did not produce a complete wire 403")
    elif scenario in {"phase1", "phase2", "phase3"}:
        require(target.get("curl_code") == 0 and target.get("status") == 403, "phase deny did not produce 403")
    elif scenario in RESET_SCENARIOS:
        require(reset is not None and target.get("status") == 200,
                "server stream reset following target response not observed")
    elif scenario in WIRE_SCENARIOS:
        require(reset is None and target.get("status") == 200, "P4 target response did not end normally")
    elif scenario == "client_cancel":
        require(any(row.get("event") == "cancelled" and row.get("name") == "target" for row in rows), "client cancellation missing")
    else:
        require(target.get("curl_code") == 0 and target.get("status") == 200, "allowed/safe stream did not complete")


def validate_request_entity(output, paths, rows, scenario):
    if scenario != "phase2_allow":
        return
    starts = [row for row in rows if row.get("name") == "target" and row.get("event") == "request_started"]
    require(len(starts) == 1 and starts[0].get("method") == "POST"
            and starts[0].get("upload_bytes") == len(ALLOW_REQUEST_BODY), "legitimate target POST missing")
    upstream = json.loads((output / UPSTREAM_PROOF).read_text())
    target = upstream.get("paths", {}).get(paths["target"], {})
    require(target.get("arrivals") == 1 and target.get("method") == "POST"
            and target.get("request_bytes") == len(ALLOW_REQUEST_BODY)
            and target.get("request_sha256") == hashlib.sha256(ALLOW_REQUEST_BODY).hexdigest()
            and target.get("request_eos") is True, "legitimate upstream POST entity/EOS differs")


def validate_limit_native_events(events, limits):
    marker_phases = {"1199101": "request_headers", "1199102": "request_body"}
    for event in events:
        if event in limits:
            require(event.get("phase") == "response_body" and event.get("rule_id") == "",
                    "native limit must be P4 without a rule match")
            continue
        require(event.get("event") == "rule_match"
                and event.get("phase") == marker_phases.get(str(event.get("rule_id")))
                and str(event.get("rule_id")) in marker_phases
                and event.get("requested_action") == event.get("actual_action") == "allow",
                "contradictory native target event in limit fixture")


def validate_engine_limit(output, paths, scenario):
    verifier = load_source(Path(__file__).with_name("apache_engine_limit_proof.py"))
    lines, appends = verifier.engine_messages(HOST.bounded_capture(output / ENGINE_DEBUG_LOG), paths["target"])
    events = [row for row in read_jsonl(output / EVENTS_LOG) if row.get("transaction_id") == paths["target"]]
    limits = [row for row in events if row.get("event") == "body_limit"]
    validate_limit_native_events(events, limits)
    interventions = [row for row in events if row.get("requested_action") == "deny"]
    if scenario == "limit_reject":
        require(any("limit is marked to reject" in line for line in lines), "native Reject cause missing")
        require(len(limits) == 1 and interventions == limits, "unique native Reject event missing")
        event = limits[0]
        require(event.get("body_limit_outcome") == "reject" and event.get("response_committed") is True
                and event.get("actual_action") == "abort_connection" and event.get("http_status") == 403,
                "native committed Reject action differs")
        inspected = None
    else:
        require(not limits and not interventions, "unexpected limit/control intervention")
        if scenario == "limit_partial":
            require(any("limit is marked to process partial" in line for line in lines), "native ProcessPartial missing")
            start = '(Rule: 2190405) Executing operator "Contains" with param "no-crs-response-body-marker" against RESPONSE_BODY.'
            require(lines.count(start) == 1, "partial tail rule was not evaluated exactly once")
            index = lines.index(start)
            require(lines[index + 1:index + 3] == ['Target value: "first-by" (Variable: RESPONSE_BODY)', 'Rule returned 0.'],
                    "native ProcessPartial inspection prefix differs")
            inspected = 8
        else:
            inspected = 8 if scenario == "limit_at" else 7
            require(appends == [inspected] and not any("bigger than the maximum expected" in line for line in lines),
                    "within-limit native append differs")
    return {"limit_bytes": 8, "action": "ProcessPartial" if scenario == "limit_partial" else "Reject",
            "engine_inspected_prefix_bytes": inspected, "native_transaction_count": 1}


def validate_bundle_configuration(output, receipt, scenario):
    require(HOST.bounded_capture(output / EFFECTIVE_RULES) == rules(scenario).encode(),
            "effective Apache rule set differs from selected scenario")
    configuration_lines = HOST.bounded_capture(output / HTTPD_CONFIG).decode().splitlines()
    rule_loads = [line for line in configuration_lines if line.startswith(("modsecurity_rules ", "modsecurity_rules_file "))]
    expected_loads = 3 if scenario in LIMIT_SCENARIOS else 2
    require(len(rule_loads) == expected_loads and rule_loads[0] == MIME_CLEAR_DIRECTIVE and
            rule_loads[-1].startswith("modsecurity_rules_file "), "ordered Apache engine MIME loads missing")
    if scenario in LIMIT_SCENARIOS:
        root = next(line for line in configuration_lines if line.startswith("ServerRoot "))[12:-1]
        require(rule_loads[1] == f'modsecurity_rules "SecDebugLog {root}/worker/{ENGINE_DEBUG_LOG}"'
                and ENGINE_DEBUG_LOG in receipt.get("sha256", {}), "native limit debug binding missing")


def validate_bundle(output, case_id, paths):
    scenario = CASES[case_id]
    receipt = json.loads((output / "receipt.json").read_text())
    require(receipt.get("case_id") == case_id, "foreign bundle case identity")
    for name, expected in receipt.get("sha256", {}).items():
        require(Path(name).name == name and digest(output / name) == expected, "bundle digest mismatch")
    client_artifact = "wire.json" if scenario in WIRE_SCENARIOS else "client.jsonl"
    require({client_artifact, EVENTS_LOG, CLEANUP_LOG, CLEANUP_PROOF, ACCESS_LOG, UPSTREAM_PROOF,
             ERROR_LOG, HTTPD_CONFIG, EFFECTIVE_RULES} <= set(receipt.get("sha256", {})), "required bundle digest missing")
    validate_bundle_configuration(output, receipt, scenario)
    generic_scenario = {"allow": "streaming", "off": "streaming", "phase1": "multiplex", "phase1_header": "multiplex", "phase2": "multiplex", "phase2_allow": "streaming"}.get(
        scenario, scenario.replace("_", "-"))
    if scenario in WIRE_SCENARIOS:
        wire = load_source(Path(__file__).with_name(WIRE_READER))
        completed, reset, rows = wire.validate_wire(output, paths, scenario)
    else:
        rows = read_jsonl(output / client_artifact)
        completed, reset = client_completions(rows, paths, generic_scenario)
    generic_scenario = upstream_limit_scenario(scenario, generic_scenario)
    DRIVER.CONTRACT._upstream({UPSTREAM_PROOF: (output / UPSTREAM_PROOF).read_bytes()}, paths, generic_scenario, rows, reset)
    validate_request_entity(output, paths, rows, scenario)
    validate_target_outcome(completed, reset, rows, scenario)
    proof = validate_native(output, paths, completed, scenario)
    if scenario in LIMIT_SCENARIOS:
        proof["engine_limit"] = validate_engine_limit(output, paths, scenario)
    if scenario in WIRE_SCENARIOS:
        proof["tls_alpn"] = "h2"
        proof["client_streams"] = completed
        if reset is not None:
            proof["server_reset_code"] = reset["reset_code"]
    validate_cleanup_barrier(output, paths, scenario, rows, reset)
    validate_live_cleanup_gate(output, paths, rows)
    cleanup = json.loads((output / CLEANUP_PROOF).read_text())
    require(cleanup.get("verified") is True, "owned Apache/upstream cleanup incomplete")
    return proof


def stop_host(process, handles, roles, port):
    master_killed = False
    if process is not None and process.poll() is None:
        HOST.bind_owned_children(process, handles)
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            master_killed = True
            process.kill()
            process.wait(timeout=3)
    forced, running = HOST.retire_bound_children(handles)
    for handle in handles.values():
        os.close(handle)
    return {"verified": HOST.valid_roles(roles) and not master_killed and not forced and not running and not HOST.listener_open(port),
            "roles": roles, "forced_child_cleanup": forced, "listener_open": HOST.listener_open(port)}


def protocol_command(args, runtime, client, port, scenario, paths):
    client_scenario = {"phase1": "multiplex", "phase2": "multiplex",
                       "allow": "streaming", "phase2_allow": "streaming", "client_cancel": "client-cancel"}.get(scenario, scenario)
    command = [str(client), "--protocol", "h2", "--base-url", f"https://127.0.0.1:{port}",
               "--ca", str(runtime / TLS_CERTIFICATE), "--scenario", client_scenario]
    for name, path in paths.items():
        command.extend(("--" + name + "-path", path))
    if scenario in {"phase2", "phase2_allow"}:
        (args.output / "request-body.fixture").write_bytes(
            ALLOW_REQUEST_BODY if scenario == "phase2_allow" else b"acceptance=deny")
        command += ["--method", "POST", "--body-file", str(args.output / "request-body.fixture")]
    return command


def await_native_cleanup(runtime):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if len(read_jsonl(runtime / WORKER_CLEANUP_LOG)) == 3:
            break
        time.sleep(0.02)


def run_host_requests(args, runtime, backend, client, state):
    scenario = CASES[args.case_id]
    observer, port, paths, environment = (state[name] for name in ("observer", "port", "paths", "environment"))
    with DRIVER.MODERN.tls_material(runtime):
        effective_rules = rules(scenario)
        (runtime / EFFECTIVE_RULES).write_text(effective_rules)
        (args.output / EFFECTIVE_RULES).write_text(effective_rules)
        config = configuration(runtime, args.httpd_prefix, args.module, observer, port, backend.server_port, scenario)
        (runtime / HTTPD_CONFIG).write_text(config)
        (args.output / HTTPD_CONFIG).write_text(config)
        shutil.copyfile(runtime / TLS_CERTIFICATE, args.output / TLS_CERTIFICATE)
        argv = [str(args.httpd_prefix / HTTPD_BINARY), "-f", str(runtime / HTTPD_CONFIG)]
        with (args.output / "configtest.log").open("xb") as log:
            result = subprocess.run([*argv, "-t"], env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=15)
            require(result.returncode == 0, "Apache H2 configuration rejected")
        with (args.output / "startup.stdout").open("xb") as stdout, (args.output / "startup.stderr").open("xb") as stderr:
            state["process"] = subprocess.Popen([*argv, "-DFOREGROUND"], env=environment, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL, pass_fds=(state["observer_fd"],))
            state["roles"] = HOST.observe_roles(state["process"], args.run_id, port, args.output, state["handles"])
            if scenario in WIRE_SCENARIOS:
                wire = load_source(Path(__file__).with_name(WIRE_READER))
                wire.run_wire(port, runtime / TLS_CERTIFICATE, args.output, backend, paths, scenario)
            else:
                command = protocol_command(args, runtime, client, port, scenario, paths)
                DRIVER.execute_client(command, args.output, backend)
            await_native_cleanup(runtime)


def retire_resources(args, runtime, backend, thread, port, state):
    state["monitor_stop"].set()
    state["monitor"].join(timeout=2)
    cleanup = stop_host(state["process"], state["handles"], state["roles"], port)
    os.close(state["observer_fd"])
    backend.release.set()
    if not backend.peer_release.is_set():
        backend.proof["native_cleanup_gate"]["forced"] = True
        backend.peer_release.allow()
    backend.shutdown()
    backend.server_close()
    thread.join(timeout=3)
    cleanup["verified"] = cleanup["verified"] and not thread.is_alive() and not state["monitor"].is_alive() and not HOST.listener_open(backend.server_port)
    for source, target in (("worker/native-events.jsonl", EVENTS_LOG),
                           (WORKER_CLEANUP_LOG, CLEANUP_LOG),
                           (ACCESS_LOG, ACCESS_LOG), (ERROR_LOG, ERROR_LOG), (f"worker/{ENGINE_DEBUG_LOG}", ENGINE_DEBUG_LOG)):
        if (runtime / source).is_file():
            (args.output / target).write_bytes(HOST.bounded_capture(runtime / source))
    shutil.rmtree(runtime)
    return cleanup


def execute(args):
    os.umask(0o077)
    require(args.case_id in CASES and re.fullmatch(r"[A-Za-z0-9_.-]{1,48}", args.run_id), "invalid case/run identity")
    args.output_ready = False
    require(".." not in args.output.parts and args.output.is_absolute() and not args.output.exists() and
            HOST.BASE.AUTHORIZED_STORAGE_ROOT in args.output.parents and
            args.output.resolve() == args.output, "output must be a fresh absolute external path")
    args.output = runtime_paths.verified_runtime_artifact_root(args.output)
    args.output_ready = True
    record = selected_sources(args)
    library_dirs, modsecurity_library = admitted_library_dirs(args, record)
    source_paths = (Path(__file__), Path(__file__).with_name("apache_h2_observer.c"),
                    FRAMEWORK / "tests/runners/protocol_acceptance_client.c",
                    FRAMEWORK / "tests/runners/protocol_acceptance_client.py",
                    FRAMEWORK / "tests/runners/protocol_acceptance_contract.py",
                    LIFECYCLE / "run-protocol-acceptance.py")
    use_wire = CASES[args.case_id] in WIRE_SCENARIOS
    if CASES[args.case_id] in LIMIT_SCENARIOS:
        source_paths += (Path(__file__).with_name("apache_engine_limit_proof.py"),)
    if use_wire:
        source_paths += (Path(__file__).with_name(WIRE_READER), FRAMEWORK / "tests/runners/native_h2_probe.py")
    source_hashes = {str(path.relative_to(FRAMEWORK)): source_digest(path) for path in source_paths}
    preflight(args.output)
    client = None if use_wire else build_client(args.curl_prefix, args.client_build_root)
    observer = compile_observer(args.httpd_prefix, args.output)
    runtime = HOST.BASE.AUTHORIZED_STORAGE_ROOT / ("apache-h2-owned-" + secrets.token_hex(16))
    require(not runtime.exists(), "runtime directory must be fresh")
    runtime = runtime_paths.verified_runtime_artifact_root(runtime)
    os.chown(runtime, 0, 65534)
    # Common's no-follow descriptor walk opens each directory for reading.
    # Grant only this owned root's worker group access; shared roots stay intact.
    runtime.chmod(0o750)
    (runtime / "run").mkdir(mode=0o700)
    (runtime / "worker").mkdir(mode=0o700)
    os.chown(runtime / "worker", 65534, 65534)
    for name in (EVENTS_LOG, CLEANUP_LOG):
        path = runtime / "worker" / name
        path.touch(mode=0o600)
        os.chown(path, 65534, 65534)
    scenario = CASES[args.case_id]
    paths = {name: f"/apache-h2/{args.run_id}/{name}" for name in ("target", "peer", "followup")}
    backend = Upstream(scenario, paths)
    thread = threading.Thread(target=backend.serve_forever, daemon=False)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    observer_parent = open_parent(runtime / WORKER_CLEANUP_LOG)
    try:
        observer_fd = os.open(CLEANUP_LOG, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, dir_fd=observer_parent)
    finally:
        os.close(observer_parent)
    observer_info = os.fstat(observer_fd)
    require(stat.S_ISREG(observer_info.st_mode) and observer_info.st_uid == 65534 and
            observer_info.st_nlink == 1 and stat.S_IMODE(observer_info.st_mode) == 0o600,
            "unsafe inherited native cleanup descriptor")
    environment = dict(os.environ, APACHE_ACCEPTANCE_OBSERVER_FD=str(observer_fd))
    environment["LD_LIBRARY_PATH"] = ":".join(map(str, library_dirs))
    state, error = {"process": None, "handles": {}, "roles": {}, "observer": observer, "port": port,
                    "paths": paths, "environment": environment, "monitor_stop": threading.Event(), "observer_fd": observer_fd}, None
    state["monitor"] = threading.Thread(target=observe_cleanup_gate,
        args=(backend, runtime, paths, state["monitor_stop"]), daemon=False)
    thread.start()
    state["monitor"].start()
    try:
        run_host_requests(args, runtime, backend, client, state)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        error = str(exc)
    finally:
        cleanup = retire_resources(args, runtime, backend, thread, port, state)
    write_json(args.output / CLEANUP_PROOF, cleanup)
    write_json(args.output / UPSTREAM_PROOF, backend.proof)
    write_json(args.output / "roles.json", state["roles"])
    receipt = {"case_id": args.case_id, "run_id": args.run_id, "parent_sha": args.parent_sha,
               "framework_sha": args.framework_sha, "mrts_sha": args.mrts_sha,
               "source_hash": record["source_hash"], "artifacts": {
                   "httpd": digest(args.httpd_prefix / HTTPD_BINARY), "module": digest(args.module),
                   "observer": digest(observer), "libmodsecurity": digest(modsecurity_library)},
               "client_probe": "tls_wire" if use_wire else "libcurl",
               "source_sha256": source_hashes, "selected_source_state": record["selected_source_state"]}
    if client is not None:
        receipt["artifacts"]["client"] = digest(client)
    receipt["sha256"] = {path.name: digest(path) for path in args.output.iterdir() if path.is_file()}
    write_json(args.output / "receipt.json", receipt)
    require(all(source_digest(FRAMEWORK / path) == expected for path, expected in source_hashes.items()), "executing runner/client sources changed during host run")
    if error:
        raise ValueError(error)
    return validate_bundle(args.output, args.case_id, paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("httpd-prefix", "module", "component-record", "curl-prefix", "client-build-root", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--library-dir", type=Path, action="append", default=[])
    parser.add_argument("--case-id", choices=sorted(CASES), required=True)
    for name in ("run-id", "parent-sha", "framework-sha", "mrts-sha"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        proof = execute(args)
        result = {"status": "PASS", "case_id": args.case_id, "proof": proof}
        code = 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result = {"status": "FAIL", "case_id": args.case_id, "reason": str(exc)}
        code = 1
    if getattr(args, "output_ready", False) and not (args.output / "source-result.json").exists():
        write_json(args.output / "source-result.json", result)
    print(json.dumps(result), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
