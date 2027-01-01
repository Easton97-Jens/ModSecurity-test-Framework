"""Run unchanged original P1 pair or explicit P2/P3/P4 singletons on Rust NGINX H1.

H3 build provenance selects immutable artifacts, never qualifies this H1 run.
The current Framework caller has its own continuously checked source binding.
No build, H2/H3 execution or full-profile promotion is performed.
"""
from __future__ import annotations

import argparse
import grp
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

from connector_native_tests import catalog_cases, native_common, nginx_native, rust_invoke
from connector_native_tests.native_common import NativeLane, NativeLaneError
from connector_native_tests.nginx_h2 import private_review, require
from modsecurity_connector_ci.lib import active_test_inventory as active
from modsecurity_test_framework.connector_context import ConnectorContext
from modsecurity_test_framework.runners import runner_core as core

PROFILE = "nginx-rust-native-h1"
BUILD_PROFILE = "nginx-rust-native-h3"
CASE_NAMES = ("deny_header_marker_403", "deny_with_alternative_status")
SINGLETON_PHASES = {"deny_request_body_marker_403": "phase2",
                    "deny_response_header_marker_403": "phase3",
                    "deny_response_body_marker_403": "phase4"}
MAX_OUTPUT = 1024 * 1024
def sha(path):
    return native_common._artifact(path)["sha256"]



def selection(paths, framework):
    singletons = {(framework / "tests/cases/no-crs-baseline" / (name + ".yaml")).resolve(): phase
                  for name, phase in SINGLETON_PHASES.items()}
    resolved = [(path if path.is_absolute() else framework / path).resolve(strict=True) for path in paths]
    phase = singletons.get(resolved[0]) if len(resolved) == 1 else None
    selected = catalog_cases.load_cases(paths, framework,
        origin_response_headers=phase == "phase3", origin_response_content_type=phase == "phase4")
    if phase is not None:
        require(selected[0].phase == phase, "original singleton phase differs")
        return selected
    expected = {(framework / "tests/cases/no-crs-baseline" / (name + ".yaml")).resolve() for name in CASE_NAMES}
    require(len(selected) == 2 and {case.path for case in selected} == expected
            and all(case.phase == "phase1" for case in selected),
            "NGINX catalogue requires exactly the two original baseline P1 cases")
    return selected


def private_output(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_OUTPUT,
            "catalogue output must be bounded, owned and private")
    with path.open("rb") as source:
        raw = source.read(MAX_OUTPUT + 1)
    require(len(raw) <= MAX_OUTPUT, "catalogue output exceeds its bound")
    return raw


def _physical(path, context):
    require(path.is_absolute() and path.resolve(strict=True) == path
            and not path.is_relative_to(context.connector) and not path.is_relative_to(context.tests),
            "build artifact/input must remain physical and external")
    return native_common._artifact(path)


def _build_logs(doc, original, context):
    """Recheck original production, without rerunning or relabeling its producer."""
    names = ("host-version", "compiler", "cargo", "loader", "producer")
    require(original["state"] == "BUILD_PASS_WAIT_ROOT_REVIEW"
            and original["source_read_only"] is True
            and original["parent"] == doc["parent_head"] and original["framework"] == doc["framework_head"]
            and original["nginx_version"] == doc["nginx_version"] and original["rust_version"] == doc["rust_version"]
            and original["artifacts"] == doc["artifacts"] and original["target"] == doc["cargo_target"],
            "original H3 production receipt differs")
    require([step["name"] for step in original["steps"]] == list(names)
            and doc["observed_steps"] == dict.fromkeys(names, 0), "original build steps differ")
    logs, inputs = {}, {}
    for step in original["steps"]:
        require(type(step["exit"]) is int and step["exit"] == 0, "original build step failed")
        for stream in ("stdout", "stderr"):
            record = step[stream]
            path = Path(record["path"])
            require(_physical(path, context) == record
                    and record["sha256"] == doc["build_logs"][stream + ":" + step["name"]],
                    "original build log hash differs")
            logs[stream + ":" + step["name"]] = private_output(path).decode()
            inputs[path] = record["sha256"]
    require(logs["stdout:compiler"] == doc["actual_compiler"]
            and re.search(r"^release: " + re.escape(doc["rust_version"]) + r"$", doc["actual_compiler"], re.M)
            and logs["stdout:producer"] == doc["actual_elf_producer"]
            and "rustc version " + doc["rust_version"] + " " in doc["actual_elf_producer"]
            and "nginx/" + doc["nginx_version"] in logs["stderr:host-version"] + logs["stdout:host-version"],
            "physical compiler/ELF producer/host release differs")
    library = Path(doc["artifacts"]["libmodsecurity"]["path"])
    resolved = [Path(match).resolve(strict=True) for match in re.findall(
        r"libmodsecurity\.so[^\s]*\s+=>\s+(/[^\s]+)", logs["stdout:loader"])]
    require(resolved == [library], "original module loader selected a different SDK")
    produced = [row for row in original["actual_cargo_productions"]
                if doc["artifacts"]["module"]["path"] in row["filenames"]]
    actual = [json.loads(line) for line in logs["stdout:cargo"].splitlines() if line.strip()]
    modules = [row for row in actual if row.get("reason") == "compiler-artifact"
               and doc["artifacts"]["module"]["path"] in row.get("filenames", [])]
    require(len(produced) == len(modules) == 1 and produced[0]["fresh"] is False
            and modules[0]["fresh"] is False and modules[0]["package_id"] == produced[0]["package_id"],
            "original module lacks its actual fresh production event")
    return inputs


def select_artifacts(args, context):
    """Explicit H1 consumer of unchanged H3 build provenance; no host acceptance."""
    require(context.profile == PROFILE, "CONNECTOR_TEST_PROFILE must select the H1 catalogue")
    selected = _select_build_artifacts(args, context)
    return {**selected, "provenance": {**selected["provenance"],
            "h1_host_qualification_from_build_review": False}}


def _select_build_artifacts(args, context):
    """Validate unchanged build provenance after the caller's own profile gate."""
    doc = private_review(args.build_review, args.build_review_sha256)
    try:
        require(doc["status"] == "PASS_NGINX_H3_BUILD_REVIEW"
                and doc["nginx_version"] == args.nginx_version and doc["rust_version"] == args.rust_version
                and doc.get("runtime_status") == "NOT_RUN"
                and doc["connector_rust_source_sha256"] == rust_invoke._rust_sources(context.connector),
                "H3 build/source/compiler provenance differs")
        require(set(doc["artifacts"]) == {"nginx", "module", "libmodsecurity"}, "closed native ELF tuple required")
        for record in doc["artifacts"].values():
            path = Path(record["path"])
            require(_physical(path, context) == record, "immutable artifact hash differs")
            with path.open("rb") as binary:
                require(binary.read(4) == b"\x7fELF", "native artifact must be ELF")
        source, build = Path(doc["nginx_source"]), Path(doc["nginx_build"])
        required = (source / "src/core/nginx.h", build / "Makefile", build / "ngx_auto_config.h")
        require(isinstance(doc["runtime_inputs"], dict) and 3 <= len(doc["runtime_inputs"]) <= 4096
                and all(str(path) in doc["runtime_inputs"] for path in required), "selected ABI inputs missing")
        require(doc["artifacts"]["nginx"]["path"] == str(build / "nginx"), "host/build selection differs")
        inputs = {Path(name): digest for name, digest in doc["runtime_inputs"].items()}
        for path, digest in inputs.items():
            require(_physical(path, context)["sha256"] == digest, "selected H3 build input changed")
        require(re.search(r"^#define NGX_HTTP_V3\s+1\s*$", required[2].read_text(), re.M),
                "original selected ABI does not enable HTTP/3")
        compiler = Path(doc["compiler_path"])
        require(_physical(compiler, context)["sha256"] == doc["compiler_sha256"], "physical compiler hash differs")
        inputs[compiler] = doc["compiler_sha256"]
        provenance = doc["stock_host_build_provenance"]
        require(doc["stock_host_readonly_reuse"] is True
                and doc["stock_original_source_members_verified"] > 0
                and inputs.get(Path(provenance["path"])) == provenance["sha256"], "stock source provenance differs")
        reviewed = doc["root_review"]
        historical = reviewed["source_binding"]
        require(historical["connector_revision"] == doc["parent_head"]
                and historical["framework_revision"] == doc["framework_head"]
                and historical["connector_rust_source_sha256"] == doc["connector_rust_source_sha256"]
                and historical["framework_source_sha256"] == doc["framework_runtime_source_sha256"]
                and reviewed["actual_module_compiler_artifact_fresh"] is False
                and reviewed["host_qualification_claimed"] is False,
                "historical build source binding differs")
        embedded = reviewed.get("build_receipt")
        explicit = getattr(args, "original_build_receipt", None)
        require(explicit is not None or isinstance(embedded, str), "explicit original build receipt required")
        receipt_path = explicit if explicit is not None else Path(embedded)
        require(embedded is None or str(receipt_path) == embedded, "explicit/original build receipt path differs")
        original = private_review(receipt_path, reviewed["build_receipt_sha256"])
        inputs.update(_build_logs(doc, original, context))
        inputs.update({args.build_review: args.build_review_sha256, receipt_path: reviewed["build_receipt_sha256"]})
    except (KeyError, TypeError, IndexError, AttributeError) as error:
        raise NativeLaneError("H3 build provenance schema differs") from error
    return {"document": doc, "inputs": inputs, "provenance": {
        "source_profile": BUILD_PROFILE, "status": doc["status"],
        "review": {"path": str(args.build_review), "sha256": args.build_review_sha256},
        "original_build_receipt": {"path": str(receipt_path), "sha256": reviewed["build_receipt_sha256"]},
        "source_binding": historical, "fresh_module_production_observed_in_original_build": True,
        "rebuild_performed": False}}


def materialize_rules(selected, framework, directory):
    selected.verify_unchanged()
    rules, audit = directory / "rules.conf", directory / "audit.log"
    audit_directory = directory / "audit"
    audit_directory.mkdir(mode=0o700)
    core.write_rules_file(selected.document, rules, output_root=directory,
        audit_log_file=audit, audit_log_dir=audit_directory,
        rules_preamble_file=framework / "tests/rules/no-crs-baseline.conf")
    native_common._private_file(audit, "")
    return rules, audit


def request(port, selected):
    selected.verify_unchanged()
    body, entries = core.request_body_bytes(selected.document), core.request_header_entries(selected.document)
    if "host" not in {name.lower() for name, _ in entries}:
        entries = [*entries, ("Host", "example.test")]
    if body and "content-length" not in {name.lower() for name, _ in entries}:
        entries = [*entries, ("Content-Length", str(len(body)))]
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        original = selected.document["request"]
        if client.sock is None:
            client.connect()
        local = client.sock.getsockname()
        require(len(local) >= 2 and type(local[1]) is int and 1 <= local[1] <= 65535,
                "actual original client endpoint is unavailable")
        client.putrequest(original.get("method", "GET"), original["path"], skip_host=True, skip_accept_encoding=True)
        for name, value in entries:
            client.putheader(name, str(value))
        client.endheaders(body or None)
        response = client.getresponse()
        length, truncated = response.length, False
        try:
            payload = response.read(catalog_cases.MAX_ENTITY + 1)
        except http.client.IncompleteRead as error:
            payload, truncated = error.partial, True
        truncated |= length is not None and len(payload) < length
        require(len(payload) <= catalog_cases.MAX_ENTITY, "original response exceeds its bound")
        return {"status": response.status, "body": payload, "truncated": truncated, "transport": "http_status",
                "request": {"client_port": local[1], "method": original.get("method", "GET"),
                    "path": original["path"], "body_length": len(body),
                    "body_sha256": hashlib.sha256(body).hexdigest()}}
    finally:
        client.close()


def original_events(selected, rows, access, *, run_id, workers):
    """Validate complete original Common chains and trusted host/PID joins."""
    groups = native_common._validate_events(rows, run_id, workers)
    require(len(groups) == len(selected), "missing or extra original native transactions")
    readiness = [row for row in access if row.get("method") in ("", "-") and row.get("uri") in ("", "-")]
    require(len(readiness) <= 1 and all(row.get("status") in (400, 499) and row.get("pid") in workers
                                    for row in readiness), "unexpected TCP-readiness access record")
    originals = [row for row in access if row not in readiness]
    require(len(originals) == len(selected), "missing or extra original HTTP access records")
    matched, output = set(), []
    for case in selected:
        method, uri = (case.document["request"][key] for key in ("method", "path"))
        matches = [(identity, events) for identity, events in groups.items()
                   if (events[0].get("method"), events[0].get("uri")) == (method, uri)]
        require(len(matches) == 1, "original native request association differs")
        identity, events = matches[0]
        require(identity not in matched, "original native transaction reused")
        matched.add(identity)
        pid = int(identity.split("-")[1])
        hosts = [row for row in originals if (row.get("method"), row.get("uri")) == (method, uri)]
        require(len(hosts) == 1 and hosts[0].get("pid") == pid and hosts[0].get("status") == case.expect["status"]
                and hosts[0].get("protocol") == "HTTP/1.1" and hosts[0].get("requests") == 1,
                "trusted original host access/PID/status join differs")
        phase = {"phase1": "request_headers", "phase2": "request_body",
                 "phase3": "response_headers", "phase4": "response_body"}[case.phase]
        intervention = {"phase1": "phase1_intervention", "phase2": "phase2_intervention",
                        "phase3": "phase3_intervention", "phase4": "phase4_intervention"}[case.phase]
        ordered_phases = ("request_headers", "request_body", "response_headers", "response_body")
        prefix = ordered_phases[:ordered_phases.index(phase)]
        require([row.get("event") for row in events] == ["phase_complete"] * len(prefix) +
                ["engine_decision", intervention, "transaction_cleanup"]
                and all((row.get("method"), row.get("uri")) == (method, uri) for row in events[:-1]),
                "original phase event sequence/request differs")
        completed = events[:len(prefix)]
        require([row.get("phase") for row in completed] == list(prefix)
                and all(row.get("status") == "ok" and row.get("requested_action") == "allow"
                        for row in completed), "original completed phase prefix differs")
        decision, host_action, cleanup = events[len(prefix):]
        require(all(decision.get(key) == value for key, value in {
            "phase": phase, "rule_id": str(case.expect["rule_id"]),
            "http_status": case.expect["status"], "requested_action": "deny"}.items()),
            "original engine rule/phase/status differs")
        require(all(host_action.get(key) == value for key, value in {
            "phase": phase, "requested_action": "deny", "actual_action": "deny",
            "transport_result": "http_status", "visible_http_status": case.expect["status"],
            "connection_aborted": False, "client_disconnected": False, "upstream_disconnected": False}.items()),
            "original NGINX deny host action differs")
        require(cleanup.get("phase") == "logging" and cleanup.get("status") == "ok"
                and cleanup.get("cleanup_reason") == "normal", "original normal P5 differs")
        if case.phase == "phase4":
            length = len(core.response_body(case.document).encode())
            required = {"body_bytes_seen": length, "body_bytes_inspected": length,
                        "eos_seen": True, "headers_sent": False, "body_started": False,
                        "response_committed": False, "original_http_status": 200}
            require(all(all(row.get(key) == value for key, value in required.items())
                        for row in (decision, host_action)),
                    "original buffered P4 lacks exact body/EOS or precommit evidence")
        output.append({"case_id": case.case_id, "transaction_id": identity, "native_owner_pid": pid,
                       "events": events, "access": hosts[0]})
    return output, len(readiness)


class Origin(HTTPServer):
    def __init__(self, selected=()):
        self.observed, self.errors = [], []
        self.cases = {(case.document["request"]["method"], case.document["request"]["path"]): case
                      for case in selected}
        super().__init__(("127.0.0.1", 0), OriginHandler)

    def handle_error(self, _request, _address):
        self.errors.append("unexpected_origin_handler_error")


class OriginHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(1)

    def do_GET(self):
        case = self.server.cases.get((self.command, self.path))
        if case is None or case.phase not in {"phase3", "phase4"}:
            self.server.observed.append({"method": self.command, "path": self.path})
            self.server.errors.append("unexpected_origin_dispatch")
            self.send_error(502)
            self.close_connection = True
            return
        case.verify_unchanged()
        lengths = self.headers.get_all("Content-Length", [])
        require(not self.headers.get_all("Transfer-Encoding", []) and len(lengths) <= 1,
                "original origin request framing differs")
        length = int(lengths[0]) if lengths and re.fullmatch(r"[0-9]+", lengths[0]) else 0
        require(0 <= length <= catalog_cases.MAX_ENTITY, "original origin request exceeds its bound")
        request_body = self.rfile.read(length)
        require(len(request_body) == length, "original origin request ended early")
        body = core.response_body(case.document).encode()
        require(len(body) <= catalog_cases.MAX_ENTITY, "original origin response exceeds its bound")
        headers = catalog_cases.origin_response_header_entries(case.document)
        content_type = catalog_cases.origin_response_content_type_value(case.document)
        self.server.observed.append({"method": self.command, "path": self.path,
            "request_body_length": length, "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
            "response_body_length": len(body), "response_body_sha256": hashlib.sha256(body).hexdigest(),
            "response_headers": [list(entry) for entry in headers], "response_content_type": content_type})
        self.send_response(200)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    do_POST = do_GET


def _initial_worker_mismatch(master, rows):
    require(isinstance(rows, list) and len(rows) <= 2, "unexpected initial NGINX worker count")
    pids = [row.get("pid") for row in rows if isinstance(row, dict)]
    require(len(pids) == len(rows) and all(type(pid) is int and pid > 0 and pid != master for pid in pids)
            and len(set(pids)) == len(pids), "invalid or duplicate initial NGINX worker identity")
    for row in rows:
        for field in ("Uid", "Gid"):
            values = row.get(field)
            require(isinstance(values, list) and len(values) == 4
                    and all(type(value) is int and value in {0, 65534} for value in values),
                    "unknown initial NGINX worker credentials")
    if len(rows) == 2 and all(row.get("Uid") == row.get("Gid") == [65534] * 4 for row in rows):
        return None
    error = NativeLaneError("NGINX initial worker count/credentials did not become ready before deadline")
    error._nginx_worker_failure = {"master_pid": master, "worker_count": len(rows),
        "code": "worker_process_count_mismatch" if len(rows) != 2 else "worker_process_credentials_mismatch",
        "workers": [{"pid": row["pid"], "Uid": list(row["Uid"]), "Gid": list(row["Gid"])} for row in rows]}
    return error


class Lane(NativeLane):
    def __init__(self, args, *, selected):
        context = ConnectorContext.from_environment()
        proof = select_artifacts(args, context)
        for case in selected:
            case.verify_unchanged()
        require(args.worker_parent.is_absolute() and args.worker_parent.resolve(strict=True) == args.worker_parent,
                "explicit physical worker-parent directory required")
        active.validate_output_root(context.connector, args.worker_parent)
        super().__init__(args, profile=PROFILE, prefix="nginx-catalogue-", stop_signal=signal.SIGQUIT)
        require(self.context.connector == context.connector and self.context.tests == context.tests
                and self.binding["connector_rust_source_sha256"] == proof["document"]["connector_rust_source_sha256"],
                "selected artifact source differs from the current caller source capture")
        self.selected, self.proof = tuple(selected), proof
        self.origin = self.origin_thread = None
        self.port = None
        self.receipt.update(selection_mode="existing_framework_yaml", catalogue=[case.binding() for case in selected],
            build_provenance=proof["provenance"], artifacts=proof["document"]["artifacts"],
            added_correlation_header=None, original_rules_requests_expectations=True,
            qualification_scope="two-original-p1-http1" if len(selected) == 2 else
                "one-original-" + selected[0].phase + "-http1", client_observations=[])
        self.inputs = dict(proof["inputs"])
        paths = [case.path for case in selected]
        paths += [context.tests / relative for relative in (
            "tests/rules/no-crs-baseline.conf", "tests/cases/no-crs-baseline/catalog.json")]
        paths += [path for folder in ("tests/runners", "tests/normalizers")
                  for path in sorted((context.tests / folder).glob("*.py"))]
        self.inputs.update({path: sha(path) for path in paths})

    def bindings(self):
        super().bindings()
        for case in self.selected:
            case.verify_unchanged()
        for path, digest in self.inputs.items():
            require(sha(path) == digest, "selected catalogue/build input changed during invocation")
        for record in self.receipt["artifacts"].values():
            require(native_common._artifact(Path(record["path"])) == record, "selected native ELF changed during invocation")

    def workers(self):
        until = min(self.deadline, time.monotonic() + 8)
        last_mismatch = None
        while True:
            require(self.process.poll() is None, "NGINX exited while waiting for workers")
            if time.monotonic() >= until:
                if last_mismatch is not None:
                    raise last_mismatch
                raise NativeLaneError("NGINX worker deadline exceeded")
            rows = native_common._workers(self.process.pid)
            mismatch = _initial_worker_mismatch(self.process.pid, rows)
            receipt = getattr(self, "receipt", None)
            if mismatch is None:
                require(all(row.get("Uid") == row.get("Gid") == [65534] * 4 for row in rows),
                        "actual nonroot worker identities differ")
                if isinstance(receipt, dict):
                    receipt.pop("worker_observation_failure", None)
                return rows
            last_mismatch = mismatch
            if isinstance(receipt, dict):
                receipt["worker_observation_failure"] = mismatch._nginx_worker_failure
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise mismatch
            time.sleep(min(.05, remaining))

    def ready(self):
        until = min(self.deadline, time.monotonic() + 8)
        while True:
            require(self.process.poll() is None, "NGINX exited before TCP readiness")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=.25):
                    pass
                self.receipt["readiness"] = {"tcp_connections": 1, "http_requests_sent": 0}
                return
            except OSError:
                require(time.monotonic() < until, "NGINX TCP readiness deadline exceeded")
                time.sleep(.05)

    def configuration(self, rules, events, state):
        quote = nginx_native._quote
        config = self.directory / "nginx.conf"
        modes = ""
        if any(case.phase == "phase2" for case in self.selected):
            modes += " modsecurity_request_body_mode buffered;\n"
        if any(case.phase == "phase4" for case in self.selected):
            modes += (" modsecurity_response_body_mode buffered;\n"
                      f" modsecurity_response_spool_dir {quote(state / 'spool')};\n"
                      f" modsecurity_response_capture_limit {catalog_cases.MAX_ENTITY};\n")
        native_common._private_file(config, f'''load_module {quote(Path(self.receipt['artifacts']['module']['path']))};
daemon off; master_process on; user nobody nogroup; worker_processes 2;
pid {quote(self.directory / 'nginx.pid')}; error_log {quote(self.directory / 'error.log')} notice;
events {{ worker_connections 128; }}
http {{
 log_format original_p1 escape=json '{{"method":"$request_method","uri":"$request_uri","status":$status,"pid":$pid,"protocol":"$server_protocol","connection":$connection,"requests":$connection_requests,"client_port":$remote_port,"body_bytes_sent":$body_bytes_sent}}';
 access_log {quote(self.directory / 'access.jsonl')} original_p1;
 client_body_temp_path {quote(state / 'body')}; proxy_temp_path {quote(state / 'proxy')};
 fastcgi_temp_path {quote(state / 'fastcgi')}; uwsgi_temp_path {quote(state / 'uwsgi')}; scgi_temp_path {quote(state / 'scgi')};
 client_max_body_size 64k; client_body_buffer_size 1k; default_type text/plain;
 modsecurity on; modsecurity_rules_file {quote(rules)};
 modsecurity_phase4_log {quote(events)}; modsecurity_event_run_id {self.directory.name};
{modes}
 server {{ listen 127.0.0.1:{self.port}; server_name example.test;
  location / {{ proxy_pass http://127.0.0.1:{self.origin.server_port}; }}
 }}
}}
''')
        return config

    def execute(self):
        host, module = (Path(self.receipt["artifacts"][name]["path"]) for name in ("nginx", "module"))
        self.stage("host-version", [str(host), "-V"], 10)
        version = (self.directory / "host-version.stdout").read_text() + (self.directory / "host-version.stderr").read_text()
        require("nginx/" + self.args.nginx_version in version, "actual host version differs")
        self.stage("module-producer", ["/usr/bin/readelf", "--string-dump=.comment", str(module)], 10)
        require("rustc version " + self.args.rust_version + " " in (self.directory / "module-producer.stdout").read_text(),
                "actual module compiler producer differs")
        self.stage("module-loader", ["/usr/bin/ldd", str(module)], 10)
        expected_sdk = Path(self.receipt["artifacts"]["libmodsecurity"]["path"])
        loaded = re.findall(r"libmodsecurity\.so[^\s]*\s+=>\s+(/[^\s]+)", (self.directory / "module-loader.stdout").read_text())
        require(len(loaded) == 1 and Path(loaded[0]).resolve(strict=True) == expected_sdk, "actual module SDK loader differs")
        worker, group = pwd.getpwnam("nobody"), grp.getgrnam("nogroup")
        require(worker.pw_uid == group.gr_gid == 65534, "selected nonroot worker identity differs")
        self.worker_root = Path(tempfile.mkdtemp(prefix="nginx-catalogue-workers-", dir=self.args.worker_parent))
        self.worker_root.chmod(0o755)
        docroot, state = self.worker_root / "www", self.worker_root / "state"
        docroot.mkdir(mode=0o755)
        docroot.chmod(0o755)
        state.mkdir(mode=0o700)
        os.chown(state, worker.pw_uid, group.gr_gid)
        spool = state / "spool"
        spool.mkdir(mode=0o700)
        os.chown(spool, worker.pw_uid, group.gr_gid)
        (docroot / "allow").write_bytes(b"ordinary-response\n")
        (docroot / "allow").chmod(0o444)
        require(all(case.document["rules"] == self.selected[0].document["rules"] for case in self.selected),
                "original shared rule inputs differ")
        rules, self.audit = materialize_rules(self.selected[0], self.context.tests, self.directory)
        self.events = self.directory / "events.jsonl"
        native_common._private_file(self.events, "")
        self.origin = Origin(self.selected)
        self.origin_thread = threading.Thread(target=lambda: self.origin.serve_forever(poll_interval=.05), name="nginx-catalogue-origin")
        self.origin_thread.start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            self.port = reservation.getsockname()[1]
        config = self.configuration(rules, self.events, state)
        self.inputs.update({path: sha(path) for path in (rules, config)})
        preflight = [sys.executable, "-P", "-m", "modsecurity_connector_ci.runtime.common.hostruntime_preflight",
            "--execution-context-only", "--connector", "nginx", "--profile", PROFILE,
            "--runtime-root", str(self.directory), "--output-dir", str(self.directory / "preflight"),
            "--worker-user", "nobody", "--worker-group", "nogroup", "--require-root-master", "--require-chown",
            "--worker-read", str(docroot / "allow"), "--worker-write", str(state),
            "--worker-deny", str(rules), "--worker-deny", str(config), "--worker-deny", str(self.audit),
            "--worker-deny", str(self.events), "--port", str(self.port)]
        self.stage("preflight", preflight, 30)
        self.stage("configuration", [str(host), "-p", str(self.directory) + "/", "-c", str(config), "-t"], 15)
        self.bindings()
        with rust_invoke._open_log(self.directory / "host.stdout") as out, rust_invoke._open_log(self.directory / "host.stderr") as err:
            self.process = subprocess.Popen([str(host), "-p", str(self.directory) + "/", "-c", str(config)],
                cwd=self.directory, env=self.environment, stdout=out, stderr=err, start_new_session=True)
        self.receipt["workers"] = self.workers()
        self.ready()
        self.receipt["loaded_artifacts"] = [native_common._loaded_artifacts(self.process.pid, self.receipt["artifacts"])]
        for case in self.selected:
            observed = request(self.port, case)
            body_path = self.directory / (case.case_id + ".body")
            descriptor = os.open(body_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(observed["body"])
            projection = {key: value for key, value in observed.items() if key != "body"}
            projection.update(body_length=len(observed["body"]), body_sha256=hashlib.sha256(observed["body"]).hexdigest())
            self.receipt["client_observations"].append({"case_id": case.case_id, "observed": projection,
                "body_artifact": native_common._artifact(body_path)})
            self.check(case.case_id, observed, status=case.expect["status"])
        self.receipt["loaded_artifacts"].append(native_common._loaded_artifacts(self.process.pid, self.receipt["artifacts"]))
        self.bindings()
        return 0

    def cleanup(self):
        forced, errors = False, []
        def attempt(name, operation):
            try:
                operation()
            except (Exception, KeyboardInterrupt, SystemExit) as error:
                errors.append(name + ":" + type(error).__name__)
        def host():
            nonlocal forced
            if self.process is None:
                return
            if self.process.poll() is None:
                try:
                    os.killpg(self.process.pid, signal.SIGQUIT)
                except ProcessLookupError:
                    pass
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    forced = True
                    active._terminate_process_group(self.process)
            if active._process_group_exists(self.process.pid):
                forced = True
                active._terminate_process_group(self.process)
            gone = not active._process_group_exists(self.process.pid)
            self.receipt["cleanup"].update(master_exit_code=self.process.returncode,
                forced_shutdown=forced, process_group_gone=gone)
            require(not forced and self.process.returncode == 0 and gone, "native host shutdown failed")
            pids = [self.process.pid, *(row["pid"] for row in self.receipt.get("workers", []))]
            absent = all(not Path(f"/proc/{pid}").exists() for pid in pids)
            self.receipt["cleanup"]["owned_pids_gone"] = absent
            require(absent, "native host PIDs survived cleanup")
        attempt("host", host)
        if self.origin is not None:
            if self.origin_thread is not None and self.origin_thread.is_alive():
                attempt("origin_shutdown", self.origin.shutdown)
            attempt("origin_close", self.origin.server_close)
            if self.origin_thread is not None:
                if self.origin_thread.ident is not None:
                    attempt("origin_join", lambda: self.origin_thread.join(timeout=3))
                self.receipt["cleanup"]["origin_thread_gone"] = not self.origin_thread.is_alive()
                if self.origin_thread.is_alive():
                    errors.append("origin_thread_survived")
        if self.worker_root is not None:
            attempt("worker_projection", lambda: shutil.rmtree(self.worker_root))
            self.receipt["cleanup"]["worker_projection_removed"] = not self.worker_root.exists()
        require(not errors, "catalogue cleanup failed: " + ",".join(errors))

    def verify_final(self):
        self.bindings()
        upstream = [case for case in self.selected if case.phase in {"phase3", "phase4"}]
        require(len(self.origin.observed) == len(upstream) and not self.origin.errors,
                "original origin dispatch count/errors differ")
        for case in upstream:
            request_body = core.request_body_bytes(case.document)
            body = core.response_body(case.document).encode()
            expected = {"method": case.document["request"]["method"], "path": case.document["request"]["path"],
                "request_body_length": len(request_body), "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
                "response_body_length": len(body), "response_body_sha256": hashlib.sha256(body).hexdigest(),
                "response_headers": [list(entry) for entry in catalog_cases.origin_response_header_entries(case.document)],
                "response_content_type": catalog_cases.origin_response_content_type_value(case.document)}
            observed = [row for row in self.origin.observed if (row.get("method"), row.get("path")) ==
                        (expected["method"], expected["path"])]
            require(len(observed) == 1 and all(json.dumps(observed[0].get(key), sort_keys=True) ==
                    json.dumps(value, sort_keys=True) for key, value in expected.items()),
                    "original origin method/path/body/response differs")
        raw = private_output(self.events)
        require(raw.endswith(b"\n"), "original event output is incomplete")
        rows = [json.loads(line) for line in raw.splitlines()]
        access_raw = private_output(self.directory / "access.jsonl")
        require(not access_raw or access_raw.endswith(b"\n"), "host access output is incomplete")
        access = [json.loads(line) for line in access_raw.splitlines()]
        private_output(self.audit)
        originals, readiness_access = original_events(self.selected, rows, access, run_id=self.directory.name,
            workers={row["pid"] for row in self.receipt["workers"]})
        require(len(self.receipt["client_observations"]) == len(self.selected), "original client observation count differs")
        for selected, transaction, client in zip(self.selected, originals, self.receipt["client_observations"], strict=True):
            require(client["case_id"] == selected.case_id, "original client association differs")
            request = client["observed"].get("request", {})
            original_request = selected.document["request"]
            request_body = core.request_body_bytes(selected.document)
            require(request.get("method") == original_request["method"] and request.get("path") == original_request["path"]
                    and request.get("body_length") == len(request_body)
                    and request.get("body_sha256") == hashlib.sha256(request_body).hexdigest()
                    and type(request.get("client_port")) is int
                    and transaction["access"].get("client_port") == request["client_port"],
                    "original client/access endpoint or request body differs")
            require(transaction["access"].get("body_bytes_sent") == client["observed"]["body_length"],
                    "original client/access response body bytes differ")
            body_path = Path(client["body_artifact"]["path"])
            require(native_common._artifact(body_path) == client["body_artifact"], "original client body changed")
            errors = catalog_cases.assert_observation(selected, client["observed"], body_file=body_path,
                audit_file=self.audit, rows=transaction["events"])
            require(not errors, "; ".join(errors))
            client.update(transaction_id=transaction["transaction_id"], native_owner_pid=transaction["native_owner_pid"],
                          original_assertions="PASS")
        self.receipt.update(status="PASS", http_requests=len(self.selected), original_transactions=len(self.selected),
            events=len(rows), normal_cleanups=len(self.selected),
            backend_requests=len(upstream), origin_observations=self.origin.observed, origin_errors=self.origin.errors,
            original_native_evidence={"artifact": native_common._artifact(self.events), "integrity": "verified_common_projection_and_links"},
            original_access_artifact=native_common._artifact(self.directory / "access.jsonl"),
            original_audit_artifact=native_common._artifact(self.audit),
            runtime_inputs={str(path): digest for path, digest in self.inputs.items()},
            full_profile_qualification=False,
            buffered_p2_qualified=any(case.phase == "phase2" for case in self.selected),
            precommit_p4_qualified=any(case.phase == "phase4" for case in self.selected))
        self.receipt["readiness"].update(native_transactions=0, non_http_access_records=readiness_access)


def run_lane(args, *, selected, lane_factory=None):
    previous_term = signal.signal(signal.SIGTERM, active._termination_requested)
    def alarm(_signum, _frame):
        raise subprocess.TimeoutExpired("NGINX original catalogue", 600)
    previous_alarm = signal.signal(signal.SIGALRM, alarm)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 600)
    started, lane, code, previous_umask = time.monotonic(), None, 1, os.umask(0o077)
    try:
        lane = (lane_factory or Lane)(args, selected=selected)
        code = 0 if lane.execute() == 0 else 1
    except (Exception, KeyboardInterrupt, SystemExit) as error:
        if lane is not None:
            lane.receipt.update(status="FAIL", reason=type(error).__name__)
        else:
            print("Native NGINX catalogue admission failed: " + type(error).__name__, file=sys.stderr)
        code = 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            if lane is not None:
                try:
                    lane.cleanup()
                    if code == 0:
                        lane.verify_final()
                except (Exception, KeyboardInterrupt, SystemExit) as error:
                    lane.receipt.update(status="FAIL", cleanup_error=type(error).__name__)
                    code = 1
                if code:
                    lane.receipt["status"] = "FAIL"
                lane.receipt["exit_code"] = code
                rust_invoke._write_json(lane.directory / "summary.json", lane.receipt)
                print(f"Native NGINX catalogue: {lane.receipt['status']}; {lane.directory / 'summary.json'}")
        finally:
            os.umask(previous_umask)
            signal.signal(signal.SIGTERM, previous_term)
            signal.signal(signal.SIGALRM, previous_alarm)
            if previous_timer[0]:
                signal.setitimer(signal.ITIMER_REAL, max(.001, previous_timer[0] - (time.monotonic() - started)), previous_timer[1])
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--case", type=Path, action="append", required=True)
    parser.add_argument("--build-review", type=Path, required=True)
    parser.add_argument("--build-review-sha256", required=True)
    parser.add_argument("--original-build-receipt", type=Path,
                        help="explicit original receipt when its path is absent from the unchanged review")
    parser.add_argument("--nginx-version", required=True)
    parser.add_argument("--rust-version", required=True)
    parser.add_argument("--worker-parent", type=Path, required=True)
    args = parser.parse_args(argv)
    if os.environ.get("ON_DEMAND_TESTS") != "1":
        parser.error("explicit ON_DEMAND_TESTS=1 required")
    try:
        context = ConnectorContext.from_environment()
        selected = selection(args.case, context.tests)
        require(context.profile == PROFILE, "CONNECTOR_TEST_PROFILE must select the H1 catalogue")
        require(re.fullmatch(r"[a-f0-9]{64}", args.build_review_sha256), "exact lowercase build-review SHA256 required")
        require(all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) for version in (args.nginx_version, args.rust_version)),
                "explicit host/compiler releases required")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return run_lane(args, selected=selected)


if __name__ == "__main__":
    raise SystemExit(main())
