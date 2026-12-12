"""Exercise the inclusive JSONL writer limit with real native Envoy streams."""

import json
import subprocess

from connector_suite.adapters.envoy.harness import envoy_h1_event_boundary as event
from connector_suite.adapters.envoy.harness import envoy_h1_phase1_lifecycle as phase1
from connector_suite.adapters.envoy.harness import envoy_h2_acceptance as native


CASE = "event_json_limit"
SAMPLE = "budget"
ROLES = ("control", "below", "at", "over")
CLOCK_FILE = "clock.c"
EVENT_FILE = "common.jsonl"
CLOCK_SOURCE = b"""#include <time.h>
time_t time(time_t *value) {
    const time_t fixed = 1760000000;
    if (value != 0) *value = fixed;
    return fixed;
}
"""
CLOCK_TIMESTAMP = "2025-10-09T08:53:20Z"
SERVICE_ERROR = b"envoy_ext_proc: unrecoverable ext_proc transaction cleanup: Common runtime finish: Event JSON is too large"
GRPC_ERROR = b"Received gRPC error on stream: "
RESPONSE_ERROR = (
    GRPC_ERROR + b"3, message ext_proc request rejected: process response headers: "
    b"Common response headers: Event JSON is too large"
)
SERVICE_TERMINATION = GRPC_ERROR + b"13, message upstream_reset_after_response_started{connection_termination}"
SAMPLE_FILES = (*event.FILES, "envoy.log", "service.log")
FILES = (CLOCK_FILE, *(f"{role}-{leaf}" for role in ROLES for leaf in SAMPLE_FILES))


def wire(root, run_id, status):
    expected = {"run_id": run_id, "requests": [{
        "variant": SAMPLE, "path": event.request_path(SAMPLE), "alpn": phase1.H1_ALPN,
        "http_status": status, "complete": True,
    }]}
    native.require(native.load_json(root[phase1.WIRE_FILE].decode()) == expected,
                   "JSON limit probe lacks the expected terminal HTTP/1.1 response")


def limits_for(raw):
    lines = raw.splitlines(keepends=True)
    native.require(bool(lines) and all(line.endswith(b"\n") for line in lines),
                   "control must contain complete native JSONL events")
    maximum = max(map(len, lines))
    native.require(1 < maximum < event.EVENT_JSON_BYTES - 1, "control does not establish a usable byte limit")
    return {"control": event.EVENT_JSON_BYTES, "below": maximum + 1, "at": maximum, "over": maximum - 1}


def sample_limit(config):
    prefix = b"max_event_json_bytes="
    settings = [line[len(prefix):] for line in config.splitlines() if line.startswith(prefix)]
    native.require(len(settings) == 1 and settings[0].isdigit(), "missing effective writer budget")
    return int(settings[0])


def validate_size_boundary(samples):
    control = samples["control"][EVENT_FILE]
    limits = limits_for(control)
    native.require(all(sample_limit(samples[role]["common.conf"]) == limits[role] for role in ROLES),
                   "samples do not exercise the adjacent byte limits of the same original native event")
    native.require(samples["below"][EVENT_FILE] == samples["at"][EVENT_FILE] == control,
                   "below and at-limit events differ from the calibrated native bytes")
    records = control.splitlines(keepends=True)
    offending = next(index for index, line in enumerate(records) if len(line) > limits["over"])
    rejected = native.load_json(records[offending].decode())
    native.require(rejected.get("event") == "phase_complete" and rejected.get("phase") == "response_headers"
                   and rejected.get("response_committed") is False,
                   "the first excess byte must belong to a real response-header event before commit")
    native.require(samples["over"][EVENT_FILE] == b"".join(records[:offending]),
                   "oversized event was written, or the real writer did not reach the calibrated event")
    failure = samples["over"]
    native.require(failure["service.log"].count(SERVICE_ERROR) == 1,
                   "missing native service event-size diagnostic on the failing stream")
    envoy_log = failure["envoy.log"]
    native.require(envoy_log.count(GRPC_ERROR) == 1
                   and (RESPONSE_ERROR in envoy_log or SERVICE_TERMINATION in envoy_log),
                   "Envoy did not observe the response-header error or fatal service exit")
    return limits


def validate_case(root, *, run_id, parent_revision, framework_revision, expected_sha256=None):
    raws, hashes = phase1.sealed_files(root, expected_sha256, files=FILES)
    native.require(raws[CLOCK_FILE] == CLOCK_SOURCE, "unexpected clock fixture source")
    samples = {role: {leaf: raws[f"{role}-{leaf}"] for leaf in SAMPLE_FILES} for role in ROLES}
    limits = validate_size_boundary(samples)
    tx = f"{run_id}-{SAMPLE}"
    path = event.request_path(SAMPLE)
    native.require(len(path.encode()) < event.URI_BYTES - 1, "URI would hit the metadata limit before the writer")
    uri = path.split("?", 1)[0] + "?<redacted>"
    for role, sample in samples.items():
        reject = role == "over"
        event.assert_report(sample["report.json"], run_id=run_id, scenario=CASE,
                            parent_revision=parent_revision, framework_revision=framework_revision,
                            service_exit=int(reject))
        event.assert_writer_config(sample, limits[role])
        wire(sample, run_id, 500 if reject else 200)
        events = event.event_rows(sample[EVENT_FILE], run_id, {tx}, limits[role])[tx]
        native.require(events and all(row.get("timestamp") == CLOCK_TIMESTAMP for row in events),
                       "native events do not show the deterministic fixture clock")
        completions = event.index_transactions(event.read_lines(sample["completion.jsonl"]),
                                                "transaction_id", {tx})
        completion = completions[tx]
        if reject:
            native.require(completion.get("event") == "ext_proc_stream_complete"
                           and completion.get("integration_mode") == "ext_proc"
                           and completion.get("rule_evaluation") == "libmodsecurity"
                           and completion.get("close_reason") == "processor_error"
                           and completion.get("request_header_count", 0) > 0
                           and completion.get("response_header_count") == 0
                           and completion.get("response_body_chunks") == 0
                           and completion.get("response_body_bytes") == 0,
                           "response-header failure did not stop the original upstream response")
            continue
        audit = event.index_transactions([row["transaction"] for row in event.read_lines(sample["audit.jsonl"])],
                                         "unique_id", {tx})[tx]
        observed = event.validate_transaction(
            events, audit, completion, path, tx, uri=uri, truncated=False, redacted=True,
        )
    proof = event.proof(raws, hashes, observed, tx, event.CASES[CASE][1])
    proof["facts"]["event_json_bytes_at_limit"] = limits["at"]
    proof["facts"]["event_json_over_limit_http_status"] = 500
    return proof


def run(args, root):
    source, library = root / CLOCK_FILE, root / "clock.so"
    source.write_bytes(CLOCK_SOURCE)
    subprocess.run(["cc", "-std=c17", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                    str(source), "-o", str(library)], check=True)
    limits = {"control": event.EVENT_JSON_BYTES}
    for role in ROLES:
        role_root = native.private_runtime_root(root / role)
        report = event.run_host(args, role_root, limits[role], clock=library, reject=role == "over")
        native.require(report["status"] == report["cleanup"] == "PASS",
                       f"native JSON budget host run failed for {role}: {report.get('error')}")
        for leaf in SAMPLE_FILES:
            (root / f"{role}-{leaf}").write_bytes((role_root / leaf).read_bytes())
        if role == "control":
            limits = limits_for((role_root / EVENT_FILE).read_bytes())
    proof = validate_case(root, run_id=args.run_id, parent_revision=args.connector_revision,
                          framework_revision=args.framework_revision)
    print(json.dumps({"scenario": CASE, "status": "PASS", "limits": limits, "facts": proof["facts"]}))
