"""Read original native operation receipts under explicit artifact/source authority.

Empty errors prove only the selected observation layer, never canonical PASS or
a trusted build. No artifacts are written and no native events are manufactured.
"""
from __future__ import annotations

from modsecurity_test_framework.connector_context import source_path, test_root

import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import types

_WORKER_SELF_MAPS_HELPER_NAME = 'worker-self-maps.so'
NGINX_MODULE_LEAF = "nginx-module.so"
WORKER_MAPS_LEAF = "worker-maps.log"
INPUT_FAULT_OBSERVATION_LEAF = "input-fault-observation.json"
NGINX_CONFIG_LEAF = "nginx.conf"
BASELINE_CONFIG_LEAF = "no-crs-baseline.conf"
NGINX_ERROR_LEAF = "nginx-error.log"
ROLES_LEAF = "roles.json"
CLIENT_STDOUT_LEAF = "client.stdout"
CLIENT_STDERR_LEAF = "client.stderr"
CLEANUP_LEAF = "cleanup.json"
SOURCE_RESULT_LEAF = "source-result.json"
NGINX_TRANSACTION_FAULT_SOURCE = "nginx_transaction_fault.c"
NGINX_FINISH_FAULT_SOURCE = "nginx_finish_fault.c"
NGINX_WRITE_FAULT_SOURCE = "nginx_write_fault.c"
NGINX_ENGINE_BUDGET_FAULT_SOURCE = "nginx_engine_budget_fault.c"
NGINX_BINARY_LEAF = "nginx-binary"
SEQUENCE_OBSERVATION_LEAF = "sequence-observation.json"
NATIVE_ACCESS_LEAF = "native-access.jsonl"
PHASE1_EVENTS_LEAF = "phase1-events.jsonl"
NATIVE_BUDGET_OBSERVATIONS_LEAF = "native-budget-observations.jsonl"
REQUEST_WIRE_LEAF = "request-wire.bin"
NATIVE_BEGIN_OBSERVATIONS_LEAF = "native-begin-observations.jsonl"
CONFIGTEST_STDOUT_LEAF = "configtest.stdout"
CONFIGTEST_STDERR_LEAF = "configtest.stderr"
STDOUT_LOG_LEAF = "stdout.log"
STDERR_LOG_LEAF = "stderr.log"
STARTUP_STDOUT_LEAF = "startup.stdout"
STARTUP_STDERR_LEAF = "startup.stderr"
PHASE4_EVENTS_LEAF = "phase4-events.jsonl"
NATIVE_EVENTS_LEAF = "native-events.jsonl"
ACCESS_LEAF = "access.jsonl"
FAULT_REQUEST_LEAF = "fault-request.bin"
FAULT_RESPONSE_LEAF = "fault-response.bin"
CONTROL_REQUEST_LEAF = "control-request.bin"
CONTROL_RESPONSE_LEAF = "control-response.bin"
NATIVE_INPUT_FAULT_LEAF = "native-input-fault.jsonl"


RAW_LIMIT = 1024 * 1024
ARTIFACT_LIMIT = 64 * 1024 * 1024
MODE = "native-nginx-http-module"
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
RUN_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
RAW_CASES = frozenset({"invalid_content_length", "conflicting_content_length", "duplicate_transfer_encoding", "content_length_overflow"})
INPUT_CASES = frozenset({"body_size_nonzero_with_null_data", "header_count_nonzero_with_null_headers"})
MIME_CASES = frozenset({"phase4_in_scope_content_type", "phase4_content_type_with_charset", "phase4_out_of_scope_content_type", "phase4_missing_content_type"})
LOCAL_PRECOMMIT_CASES = frozenset({"deny_response_body_marker_403", "phase4_deny_before_commit", "phase4_deny_before_commit_if_supported"})
PHASE4_CASES = LOCAL_PRECOMMIT_CASES | frozenset({"phase4_marker_split_across_chunks", "phase4_end_of_stream_evaluation", "phase4_deny_after_commit_log_only_minimal", "phase4_body_at_limit", "phase4_body_over_limit", "phase4_body_process_partial", "phase4_body_reject", "full_lifecycle_event_metadata_bounded"})
EVENT_CASES = frozenset({"event_metadata_truncation", "event_json_limit"})
SEQUENCE_CASES = frozenset({"single_request_cleanup", "multiple_sequential_requests", "keep_alive_requests_if_supported", "clean_shutdown", "keepalive_allow_allow", "keepalive_allow_deny_allow", "early_mapping_failure_cleanup", "transaction_begin_failure_cleanup", "phase4_strict_http1_client_abort", "phase4_strict_host_survives", "phase4_strict_followup_request_succeeds", "keepalive_after_strict_new_connection", "keepalive_safe_followup", "response_short_write_resume", "response_write_would_block_resume", "transport_keep_alive", "transport_sequential_requests", "finish_failure_propagation", "engine_timeout_before_commit", "engine_timeout_after_commit", "transport_http11_content_length", "transport_http11_chunked"})
PARALLEL_CASES = frozenset({
    "parallel_requests", "transport_parallel_requests", "parallel_transaction_ids_unique",
    "parallel_events_not_cross_bound", "parallel_mixed_actions", "parallel_cleanup_balanced",
})
SEQUENCE_CASES = SEQUENCE_CASES | PARALLEL_CASES
HEADER_LIMIT_CASES = frozenset({
    "header_count_at_limit", "header_count_over_limit",
    "total_header_bytes_at_limit", "total_header_bytes_over_limit",
})
P2_LIMIT_CASES = frozenset({"phase2_at_limit", "phase2_over_limit", "phase2_truncated"})
P2_SPLIT_CASES = frozenset({"phase2_marker_split_across_chunks"})
LIMIT_CASES = HEADER_LIMIT_CASES | P2_LIMIT_CASES
LIMIT_DRIVER_CASES = LIMIT_CASES | P2_SPLIT_CASES
LIMIT_DRIVERS = {
    "native_h1_header_limits": "run-nginx-h1-header-limit-cases.py",
    "native_p2_body_limit": "run-nginx-p2-limit-cases.py",
    "native_p2_split_marker": "run-nginx-p2-limit-cases.py",
}
HEADER_LIMIT_LEAVES = frozenset({
    BASELINE_CONFIG_LEAF, NGINX_CONFIG_LEAF, STDOUT_LOG_LEAF, STDERR_LOG_LEAF,
    STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF, ACCESS_LEAF, NGINX_ERROR_LEAF,
    PHASE1_EVENTS_LEAF, "probe-request.bin", "probe-response.bin",
    CONTROL_REQUEST_LEAF, CONTROL_RESPONSE_LEAF, ROLES_LEAF, CLEANUP_LEAF,
})
P2_LIMIT_LEAVES = frozenset({
    BASELINE_CONFIG_LEAF, NGINX_CONFIG_LEAF, CONFIGTEST_STDOUT_LEAF, CONFIGTEST_STDERR_LEAF,
    STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF, PHASE1_EVENTS_LEAF, NGINX_ERROR_LEAF,
    "request-result.json", "preflight.log", ROLES_LEAF, CLEANUP_LEAF,
})
TRANSPORT_CASES = frozenset({
    "transport_client_abort", "transport_upstream_abort",
    "client_disconnect_before_request_body_eos", "client_disconnect_during_request_body",
    "client_disconnect_after_response_headers", "client_disconnect_after_first_response_chunk",
    "client_disconnect_before_response_eos", "client_cancelled_during_request_body",
    "upstream_reset_before_headers", "upstream_reset_after_headers", "upstream_reset_during_body",
    "upstream_close_without_eos", "upstream_content_length_short", "upstream_timeout", "client_idle_timeout",
})
TRANSPORT_DRIVER = "connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-nginx-h1-transport-cases.py"
TRANSPORT_RAW = frozenset({
    NGINX_CONFIG_LEAF, BASELINE_CONFIG_LEAF, CONFIGTEST_STDOUT_LEAF, CONFIGTEST_STDERR_LEAF,
    STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF, NGINX_ERROR_LEAF, NATIVE_ACCESS_LEAF, PHASE1_EVENTS_LEAF,
    ROLES_LEAF, CLEANUP_LEAF, "client-observations.json", "origin-observations.json",
    "target-response.bin", CONTROL_RESPONSE_LEAF, "target-request.bin", CONTROL_REQUEST_LEAF,
    "barrier-events.jsonl", "preflight.log",
})
CASE_IDS = RAW_CASES | INPUT_CASES | MIME_CASES | PHASE4_CASES | EVENT_CASES | SEQUENCE_CASES | LIMIT_DRIVER_CASES | TRANSPORT_CASES
FAULT_SOURCES = {
    "transaction_begin_failure_cleanup": NGINX_TRANSACTION_FAULT_SOURCE,
    "finish_failure_propagation": NGINX_FINISH_FAULT_SOURCE,
    "response_short_write_resume": NGINX_WRITE_FAULT_SOURCE,
    "response_write_would_block_resume": NGINX_WRITE_FAULT_SOURCE,
    "engine_timeout_before_commit": NGINX_ENGINE_BUDGET_FAULT_SOURCE,
    "engine_timeout_after_commit": NGINX_ENGINE_BUDGET_FAULT_SOURCE,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def relative_parts(value):
    require(isinstance(value, str) and value and not value.startswith("/")
            and all(part not in ("", ".", "..") for part in value.split("/")), "unsafe relative artifact path")
    require("\x00" not in value and "\\" not in value, "unsafe artifact path character")
    return value.split("/")


def open_directory(path):
    """Walk every absolute component with NOFOLLOW, including authority ancestors."""
    require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts, "absolute artifact authority required")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
        return descriptor
    except OSError as exc:
        os.close(descriptor)
        raise ValueError("unsafe artifact directory") from exc


def read_bounded_file(authority, relative, limit=RAW_LIMIT):
    """Return original bytes from a pinned, owned, single-link regular file."""
    parts = relative_parts(relative)
    require(type(limit) is int and limit > 0, "positive artifact bound required")
    directory = open_directory(authority)
    descriptor = None
    try:
        metadata = os.fstat(directory)
        require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022, "owned non-writable artifact authority required")
        for part in parts[:-1]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = following
            metadata = os.fstat(directory)
            require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022, "owned non-writable retained directory required")
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid() and not before.st_mode & 0o022
                and before.st_size <= limit, "artifact must be owned bounded single-link non-writable regular file")
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(data) == before.st_size and len(data) <= limit
                and all(getattr(before, field) == getattr(after, field) for field in fields), "artifact changed during bounded read")
        return data
    except OSError as exc:
        raise ValueError("unsafe or missing retained artifact: " + relative) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory)


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON object key")
        value[key] = item
    return value


def reject_nonfinite_number(_):
    raise ValueError("nonfinite JSON number")


def json_object(raw):
    try:
        value = json.loads(raw, object_pairs_hook=unique_object,
                           parse_constant=reject_nonfinite_number,
                           parse_float=finite_float)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid retained JSON") from exc
    require(isinstance(value, dict), "retained JSON object required")
    return value


def finite_float(value):
    number = float(value)
    require(math.isfinite(number), "nonfinite JSON number")
    return number


def json_lines(raw):
    return [json_object(line) for line in raw.splitlines() if line.strip()]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def route(case_id):
    require(isinstance(case_id, str), "bounded native case identity required")
    for cases, operation, helper in (
        (RAW_CASES, "native_h1_parser_rejection", "nginx_raw_h1"),
        (INPUT_CASES, "common_mapper_input_fault", "nginx_common_input_faults"),
        (MIME_CASES, "native_phase4_request", "nginx_mime_operations"),
        (PHASE4_CASES, "native_phase4_request", "nginx_phase4_operations"),
        (EVENT_CASES, "native_event_boundary_request", "nginx_event_boundary_operations"),
        (SEQUENCE_CASES, "request_sequence", "nginx_lifecycle_sequence"),
        (HEADER_LIMIT_CASES, "native_h1_header_limits", "nginx_native_limit_evidence"),
        (P2_LIMIT_CASES, "native_p2_body_limit", "nginx_native_limit_evidence"),
        (P2_SPLIT_CASES, "native_p2_split_marker", "nginx_native_limit_evidence"),
        (TRANSPORT_CASES, "native_h1_transport", "nginx_native_transport_evidence"),
    ):
        if case_id in cases:
            return operation, helper
    raise ValueError("unknown closed native operation case")


def required_source_paths(case_id):
    """Exact source whitelist; wrapper computes these bytes, never supplies paths."""
    operation, helper = route(case_id)
    parent = {"ci/runtime/lifecycle/run-nginx-valid-rules.py", "ci/runtime/lifecycle/run-nginx-configtest.py",
              "ci/runtime/lifecycle/run-selected-nginx-native-operations.py", "ci/runtime/lifecycle/nginx-native-operation-source.py",
              "ci/runtime/common/prepare-nginx-docroot-projection.py", "ci/lib/runtime_path_utils.py",
              "ci/runtime/lifecycle/collect-no-crs-source.py", "ci/runtime/lifecycle/nginx_native_collection.py",
              "ci/runtime/lifecycle/nginx_native_authority.py", "ci/runtime/lifecycle/run-no-crs-baseline.sh",
              "ci/runtime/lifecycle/run-nginx-selected-host.sh", "ci/runtime/lifecycle/run-connector-stage.sh"}
    framework = {"tests/runners/" + helper + ".py", "tests/runners/nginx_native_operation_bundle.py",
                 "tests/runners/nginx_native_operation_projection.py", "tests/runners/nginx_native_operation_contract.py",
                 "tests/runners/nginx_native_operation_authority.py", "tests/runners/nginx_http11_framing.py",
                 "tests/runners/nginx_lifecycle_sequence.py", "tests/runners/nginx_phase4_contracts.py",
                 "tests/runners/msconnector_models.py", "ci/checks/catalog/no_crs_baseline.py",
                 "tests/cases/no-crs-baseline/catalog.json"}
    framework.update("tests/schemas/no-crs-baseline/" + name + ".schema.json"
                     for name in ("case-catalog", "case-result", "result", "manifest", "inventory", "event"))
    drivers = {"nginx_raw_h1": "run-nginx-raw-h1.py", "nginx_common_input_faults": "run-nginx-common-input-fault.py",
               "nginx_mime_operations": "run-nginx-mime-cases.py", "nginx_phase4_operations": "run-nginx-phase4-cases.py",
               "nginx_event_boundary_operations": "run-nginx-event-boundary-cases.py", "nginx_lifecycle_sequence": "run-nginx-lifecycle-sequences.py"}
    if case_id in LIMIT_DRIVER_CASES:
        framework.add("connector_suite/modsecurity_connector_ci/runtime/lifecycle/" + LIMIT_DRIVERS[operation])
    elif case_id in TRANSPORT_CASES:
        framework.update({
            TRANSPORT_DRIVER,
            "connector_suite/modsecurity_connector_ci/runtime/common/hostruntime_preflight.py",
            "modsecurity_test_framework/storage.py",
        })
    else:
        parent.add("ci/runtime/lifecycle/" + drivers[helper])
    if case_id not in PHASE4_CASES | EVENT_CASES:
        framework.add("tests/rules/no-crs-baseline.conf")
    if case_id in MIME_CASES | PHASE4_CASES | EVENT_CASES:
        parent.update({"ci/runtime/lifecycle/run-nginx-phase4-cases.py", "ci/runtime/common/nginx_phase4_upstream.py"})
    if case_id in PHASE4_CASES:
        framework.add("tests/runners/nginx_phase4_contracts.py")
    if case_id in MIME_CASES:
        parent.update({"ci/runtime/common/response-header-test-backend.py", "ci/runtime/common/response_fixture_omission.py"})
    if case_id in EVENT_CASES:
        framework.update({"tests/runners/nginx_mime_operations.py", "tests/runners/nginx_common_input_faults.py"})
    if case_id in SEQUENCE_CASES:
        parent.update({"ci/runtime/lifecycle/nginx_sequence_client.py", "ci/runtime/lifecycle/nginx_sequence_upstream.py"})
        framework.add("tests/runners/nginx_http11_framing.py")
    if case_id in INPUT_CASES:
        parent.update({"tests/fixtures/nginx_common_input_fault.c",
                       "tests/fixtures/nginx_worker_self_maps.c",
                       "ci/runtime/lifecycle/nginx-worker-self-maps.py"})
    if case_id in FAULT_SOURCES:
        parent.add("tests/fixtures/" + FAULT_SOURCES[case_id])
    return frozenset({"parent:" + item for item in parent} | {"framework:" + item for item in framework})


def _read_source_authority(name, sources):
    """Read one source using its explicit reviewed Parent or Framework owner."""
    owner, relative = name.split(":", 1)
    root = sources.get(owner + "_root")
    if owner == "parent":
        # Admit the original authority with the same no-follow/owner guards.
        descriptor = open_directory(root)
        try:
            metadata = os.fstat(descriptor)
            require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022,
                    "owned non-writable artifact authority required")
        finally:
            os.close(descriptor)
        selected_parent = os.environ.get("CONNECTOR_ROOT")
        if selected_parent and root.resolve() == Path(selected_parent).resolve():
            require(sources.get("framework_root") == test_root(),
                    "reviewed source requires the explicit selected Framework root")
        path = source_path(relative, root=root)
        roots = (root, sources.get("framework_root"))
        require(all(isinstance(selected, Path) and selected.is_absolute()
                    and ".." not in selected.parts for selected in roots),
                "absolute artifact authority required")
        require(any(path.is_relative_to(selected) for selected in roots),
                "reviewed source must stay inside explicit Parent/Framework roots")
        # Framework is a separate authority even when nested under Parent.
        authority = roots[1] if path.is_relative_to(roots[1]) else roots[0]
        raw = read_bounded_file(authority, path.relative_to(authority).as_posix())
    else:
        raw = read_bounded_file(root, relative)
    return raw


def verify_source_authority(record, envelope, sources):
    require(isinstance(sources, dict), "explicit source authority required")
    for field in ("parent_sha", "framework_sha", "mrts_sha"):
        expected = sources.get(field)
        require(isinstance(expected, str) and SHA40.fullmatch(expected), "exact source revision required: " + field)
        require(record.get(field) == expected, "outer source revision mismatch: " + field)
    for field in ("binary_sha256", "module_sha256"):
        require(isinstance(sources.get(field), str) and SHA256.fullmatch(sources[field]), "explicit actual build digest required: " + field)
    mapping = envelope.get("source_sha256")
    required = required_source_paths(record["case_id"])
    require(isinstance(mapping, dict) and set(mapping) == required, "closed producer/source path set mismatch")
    captured = {}
    for name in sorted(required):
        raw = _read_source_authority(name, sources)
        require(mapping[name] == digest(raw), "actual producer/source bytes mismatch: " + name)
        captured[name] = raw
    for container in (record.get("provenance"), record.get("result")):
        if container is not None:
            require(isinstance(container, dict), "source provenance/result object required")
            for field in ("parent_sha", "framework_sha", "mrts_sha"):
                require(container.get(field) == sources[field], "nested source revision mismatch: " + field)
    return captured


def load_helpers(case_id, source_bytes, framework_root):
    """Execute reopened sources with a private authenticated dependency table."""
    import builtins

    _, main = route(case_id)
    dependencies = []
    if case_id in PHASE4_CASES:
        dependencies.append("nginx_phase4_contracts")
    if case_id in EVENT_CASES:
        dependencies.extend(("nginx_mime_operations", "nginx_common_input_faults"))
    if case_id in SEQUENCE_CASES:
        require("framework:tests/runners/nginx_http11_framing.py" in source_bytes,
                "captured HTTP/1.1 framing source is required")
        dependencies.append("nginx_http11_framing")
    modules = {}
    names = frozenset(dependencies + [main])

    def authenticated_import(name, globals=None, locals=None, fromlist=(), level=0):
        short = name.removeprefix("modsecurity_test_framework.runners.")
        if level == 0 and short in names:
            require(short in modules, "authenticated helper dependency order mismatch")
            return modules[short]
        if level == 0 and name == "modsecurity_test_framework.runners":
            require(fromlist and all(item in modules for item in fromlist),
                    "uncaptured helper import is forbidden")
            return types.SimpleNamespace(**{item: modules[item] for item in fromlist})
        return builtins.__import__(name, globals, locals, fromlist, level)

    for name in dependencies + [main]:
        relative = "tests/runners/" + name + ".py"
        module = types.ModuleType("modsecurity_test_framework.authenticated_helpers." + name)
        module.__file__ = str(framework_root / relative)
        module.__dict__["__builtins__"] = {**vars(builtins), "__import__": authenticated_import}
        if case_id in SEQUENCE_CASES and name == main:
            module._AUTHENTICATED_WIRE = modules["nginx_http11_framing"]
        exec(compile(source_bytes["framework:" + relative], module.__file__, "exec"), module.__dict__)
        modules[name] = module
    return modules[main]


class BundleReader:
    def __init__(self, authority, root):
        require(isinstance(authority, Path) and authority.is_absolute() and authority != Path("/"), "bounded artifact authority required")
        require(isinstance(root, str) and root, "bundle root required")
        candidate = Path(root)
        if not candidate.is_absolute():
            relative_parts(root)
            candidate = authority / candidate
        require(".." not in candidate.parts, "unsafe bundle root")
        try:
            relative = candidate.relative_to(authority)
        except ValueError as exc:
            raise ValueError("bundle root is outside artifact authority") from exc
        descriptor = open_directory(authority)
        try:
            metadata = os.fstat(descriptor)
            require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022, "private owned artifact authority required")
            for part in relative.parts:
                following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = following
                metadata = os.fstat(descriptor)
                require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022, "private owned bundle path required")
        finally:
            os.close(descriptor)
        self.root = candidate
        self.files = {}

    def read(self, relative, expected=None, limit=RAW_LIMIT):
        raw = read_bounded_file(self.root, relative, limit)
        actual = digest(raw)
        if expected is not None:
            require(isinstance(expected, str) and SHA256.fullmatch(expected) and actual == expected, "retained raw digest mismatch: " + relative)
        self.files[relative] = {"sha256": actual, "size": len(raw), "limit": limit}
        return raw


COMMON_RAW = frozenset({NGINX_CONFIG_LEAF, NGINX_BINARY_LEAF, NGINX_MODULE_LEAF, BASELINE_CONFIG_LEAF, "rules.conf",
                        CONFIGTEST_STDOUT_LEAF, CONFIGTEST_STDERR_LEAF, STDOUT_LOG_LEAF, STDERR_LOG_LEAF, STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF,
                        NGINX_ERROR_LEAF, WORKER_MAPS_LEAF, ROLES_LEAF, CLEANUP_LEAF, CLIENT_STDOUT_LEAF, CLIENT_STDERR_LEAF,
                        "response.bin", "response.headers", PHASE4_EVENTS_LEAF, PHASE1_EVENTS_LEAF, NATIVE_EVENTS_LEAF,
                        NATIVE_ACCESS_LEAF, ACCESS_LEAF, FAULT_REQUEST_LEAF, FAULT_RESPONSE_LEAF, CONTROL_REQUEST_LEAF, CONTROL_RESPONSE_LEAF,
                        NATIVE_INPUT_FAULT_LEAF, "native-input-fault.so", "response-header-fixture.json"})
SEQUENCE_HASHES = {
    "binary_sha256": NGINX_BINARY_LEAF, "module_sha256": NGINX_MODULE_LEAF, "rules_sha256": BASELINE_CONFIG_LEAF,
    "observed_sha256": SEQUENCE_OBSERVATION_LEAF, "config_sha256": NGINX_CONFIG_LEAF, "native_access_sha256": NATIVE_ACCESS_LEAF,
    "events_sha256": PHASE1_EVENTS_LEAF, "worker_maps_sha256": WORKER_MAPS_LEAF,
    "native_writes_sha256": "native-write-observations.jsonl", "native_finish_sha256": "native-finish-observations.jsonl",
    "native_budget_sha256": NATIVE_BUDGET_OBSERVATIONS_LEAF, "request_wire_sha256": REQUEST_WIRE_LEAF, "response_wire_sha256": "response-wire.bin",
    "native_begin_sha256": NATIVE_BEGIN_OBSERVATIONS_LEAF,
    "upstream_request_wire_sha256": "upstream-request-wire.bin", "upstream_response_wire_sha256": "upstream-response-wire.bin",
}


def read_hash_map(reader, prefix, mapping, allowed):
    require(isinstance(mapping, dict) and set(mapping) <= allowed, "closed raw artifact hash mapping required")
    require(all(isinstance(value, str) and SHA256.fullmatch(value) for value in mapping.values()), "exact raw artifact seals required")
    return {leaf: reader.read(prefix + leaf, expected, ARTIFACT_LIMIT if leaf in {NGINX_BINARY_LEAF, NGINX_MODULE_LEAF} else RAW_LIMIT)
            for leaf, expected in mapping.items()}


def receipt_seal(receipt, field):
    value = receipt.get(field)
    require(isinstance(value, str) and SHA256.fullmatch(value), "required actual receipt seal absent: " + field)
    return value


def _invocation_receipt_leaf(case_id):
    if case_id in SEQUENCE_CASES:
        return "sequence-source.json"
    if case_id in INPUT_CASES:
        return "input-fault-source.json"
    return SOURCE_RESULT_LEAF


def _read_original_invocation(reader, descriptor, case_id, operation, sources):
    path = descriptor.get("receipt_path")
    parts = relative_parts(path)
    expected_leaf = _invocation_receipt_leaf(case_id)
    require(parts[-1] == expected_leaf, "original producer receipt leaf required")
    require(case_id in EVENT_CASES or parts == [expected_leaf], "main invocation must use the fixed original receipt leaf")
    original = reader.read(path, descriptor.get("receipt_sha256"))
    document = json_object(original)
    row = None
    if case_id in SEQUENCE_CASES | INPUT_CASES:
        require(isinstance(document.get("cases"), list) and len(document["cases"]) == 1, "one original producer source row required")
        row = document["cases"][0]
        require(isinstance(row, dict) and row.get("case_id") == case_id and row.get("operation") == operation
                and row.get("live_executed") is True and row.get("errors") == [], "failed/foreign original producer row")
        receipt = row.get("sequence_receipt" if case_id in SEQUENCE_CASES else "input_fault_receipt")
    else:
        receipt = document
    require(isinstance(receipt, dict) and receipt.get("case_id") == case_id and receipt.get("operation") == operation, "original receipt identity mismatch")
    for field in ("parent_sha", "framework_sha", "mrts_sha"):
        require(receipt.get(field) == sources[field], "original source revision mismatch: " + field)
    run_id = receipt.get("run_id")
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id), "original bounded run identity required")
    if row is not None:
        require(row.get("run_id") == run_id, "source/receipt run identity mismatch")
    prefix = "/".join(parts[:-1])
    prefix = prefix + "/" if prefix else ""

    return receipt, prefix, original


def _read_sequence_invocation(reader, prefix, receipt, case_id, raw):
    for field, leaf in SEQUENCE_HASHES.items():
        if field in receipt and receipt[field] is not None:
            raw[leaf] = reader.read(prefix + leaf, receipt[field], ARTIFACT_LIMIT if field in {"binary_sha256", "module_sha256"} else RAW_LIMIT)
    require({NGINX_BINARY_LEAF, NGINX_MODULE_LEAF, BASELINE_CONFIG_LEAF, SEQUENCE_OBSERVATION_LEAF, NGINX_CONFIG_LEAF, NATIVE_ACCESS_LEAF} <= set(raw), "sequence receipt omits required raw seals")
    if case_id in FAULT_SOURCES:
        leaf = {NGINX_TRANSACTION_FAULT_SOURCE: "native-transaction-fault.so", NGINX_FINISH_FAULT_SOURCE: "native-finish-fault.so", NGINX_WRITE_FAULT_SOURCE: "native-write-fault.so", NGINX_ENGINE_BUDGET_FAULT_SOURCE: "native-budget-fault.so"}[FAULT_SOURCES[case_id]]
        raw[leaf] = reader.read(prefix + leaf, receipt_seal(receipt, "fault_library_sha256"), ARTIFACT_LIMIT)
    # Original sequence producer retains these actual captures but has no
    # individual receipt seal for them. They are reopened and manifest-sealed
    # here rather than inventing fields in its original receipt.
    for leaf in (CONFIGTEST_STDOUT_LEAF, CONFIGTEST_STDERR_LEAF, STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF, NGINX_ERROR_LEAF, PHASE1_EVENTS_LEAF):
        if leaf not in raw:
            raw[leaf] = reader.read(prefix + leaf)


def _validate_worker_self_maps(reader, prefix, raw, ledger):
    header, separator, maps = raw[ledger].partition(b"\n")
    require(separator and len(header) <= 1024, "bounded worker self-map framing required")
    identity = json_object(header)
    fields = {"version", "pid", "ppid", "uid", "gid", "starttime", "bytes"}
    require(set(identity) == fields and all(type(value) is int for value in identity.values()),
            "exact numeric worker self-map identity required")
    roles = json_object(raw[INPUT_FAULT_OBSERVATION_LEAF]).get("roles", {})
    exact(identity, {"version": 1, "pid": roles.get("worker_pid"), "ppid": roles.get("master_pid"),
                     "uid": 65534, "gid": 65534, "bytes": len(maps)}, "actual worker self-map identity")
    require(identity["starttime"] > 0 and maps.endswith(b"\n") and maps == raw.get(WORKER_MAPS_LEAF),
            "complete original worker maps must match sealed self-map ledger")
    paths = {line.split(None, 5)[5] for line in maps.decode("utf-8").splitlines()
             if len(line.split(None, 5)) == 6}
    require({str(reader.root / prefix / leaf) for leaf in (_WORKER_SELF_MAPS_HELPER_NAME, NGINX_MODULE_LEAF)} <= paths,
            "actual worker maps omit fixed helper or module snapshot")


def _read_input_invocation(reader, prefix, receipt, sources, raw):
    artifacts, captures = receipt.get("artifacts_sha256"), receipt.get("raw_artifacts_sha256")
    require(isinstance(artifacts, dict) and isinstance(captures, dict), "closed input artifact maps required")
    helper_key, ledger = "worker_self_map_library_sha256", "worker-self-maps.raw"
    helper_present = helper_key in artifacts
    require(helper_present == (ledger in captures), "worker helper and sealed ledger must be paired")
    expected_helper = sources.get(helper_key)
    require(expected_helper is None or helper_present, "explicit worker helper must be declared")
    if helper_present:
        require(isinstance(expected_helper, str) and SHA256.fullmatch(expected_helper)
                and artifacts[helper_key] == expected_helper, "explicit actual worker helper digest required")
        raw[_WORKER_SELF_MAPS_HELPER_NAME] = reader.read(prefix + _WORKER_SELF_MAPS_HELPER_NAME, expected_helper, ARTIFACT_LIMIT)
        raw[ledger] = reader.read(prefix + ledger, captures[ledger], 64 * 1024)
    raw.update(read_hash_map(reader, prefix, {key: value for key, value in artifacts.items()
                                            if key != helper_key}, COMMON_RAW))
    raw.update(read_hash_map(reader, prefix, {key: value for key, value in captures.items()
                                            if key != ledger}, COMMON_RAW))
    raw[INPUT_FAULT_OBSERVATION_LEAF] = reader.read(prefix + INPUT_FAULT_OBSERVATION_LEAF, receipt_seal(receipt, "observed_sha256"))
    raw[NGINX_CONFIG_LEAF] = reader.read(prefix + NGINX_CONFIG_LEAF, receipt_seal(receipt, "config_sha256"))

    if helper_present:
        _validate_worker_self_maps(reader, prefix, raw, ledger)


def read_invocation(reader, descriptor, case_id, operation, sources):
    receipt, prefix, original = _read_original_invocation(reader, descriptor, case_id, operation, sources)
    raw = {}
    if case_id in SEQUENCE_CASES:
        _read_sequence_invocation(reader, prefix, receipt, case_id, raw)
    elif case_id in INPUT_CASES:
        _read_input_invocation(reader, prefix, receipt, sources, raw)
    elif case_id in LIMIT_DRIVER_CASES:
        sealed = receipt.get("raw_sha256")
        require(isinstance(sealed, dict), "actual limit artifact digests required")
        leaves = HEADER_LIMIT_LEAVES if case_id in HEADER_LIMIT_CASES else P2_LIMIT_LEAVES
        if case_id in P2_SPLIT_CASES:
            leaves |= {"access.jsonl", "target-request.bin", "target-response.bin", CONTROL_REQUEST_LEAF, CONTROL_RESPONSE_LEAF}
        snapshots = {NGINX_BINARY_LEAF: "binary_sha256", NGINX_MODULE_LEAF: "module_sha256"}
        captures = {leaf: checksum for leaf, checksum in sealed.items() if leaf not in snapshots}
        raw.update(read_hash_map(reader, prefix, captures, leaves))
        for leaf, field in snapshots.items():
            checksum = receipt_seal(receipt, field)
            require(sealed.get(leaf, checksum) == checksum, "contradictory limit artifact digest: " + leaf)
            raw[leaf] = reader.read(prefix + leaf, checksum, ARTIFACT_LIMIT)
    else:
        leaves = TRANSPORT_RAW if case_id in TRANSPORT_CASES else COMMON_RAW
        if case_id in LOCAL_PRECOMMIT_CASES:
            leaves |= {"local-response.bin"}
        raw.update(read_hash_map(reader, prefix, receipt.get("raw_sha256"), leaves))
        for field, leaf in (("binary_sha256", NGINX_BINARY_LEAF), ("module_sha256", NGINX_MODULE_LEAF)):
            if field in receipt:
                raw[leaf] = reader.read(prefix + leaf, receipt[field], ARTIFACT_LIMIT)
    for field, leaf in (("binary_sha256", NGINX_BINARY_LEAF), ("module_sha256", NGINX_MODULE_LEAF)):
        require(leaf in raw and digest(raw[leaf]) == sources[field], "actual build snapshot mismatch: " + leaf)
    return receipt, raw, original


def require_leaves(raw, leaves):
    require(set(leaves) <= set(raw), "missing actual raw artifacts: " + ",".join(sorted(set(leaves) - set(raw))))


def exact(value, expected, label):
    require(isinstance(value, dict) and all(type(value.get(key)) is type(wanted) and value.get(key) == wanted
                                          for key, wanted in expected.items()), label + " mismatch")


def observed_roles(roles, cleanup, run_id):
    exact(roles, {"run_id": run_id, "master_uid": 0, "worker_uid": 65534}, "actual root/nobody roles")
    pids = [roles.get(name) for name in ("master_pid", "worker_pid")]
    require(all(type(pid) is int and pid > 0 for pid in pids) and pids[0] != pids[1], "distinct actual master/worker PIDs required")
    exact(cleanup, {"run_id": run_id, "master_pid": pids[0], "worker_pid": pids[1], "verified": True,
                    "master_running": False, "worker_running": False, "listener_open": False}, "actual bounded cleanup")


LOAD_MODULE_DIRECTIVE = rb'\bload_module\s+"([^"\r\n]+)"\s*;'


def _config_directive_values(config, name):
    """Read one directive per terminated statement in linear bounded pieces.

    Splitting at semicolons prevents repeated candidate names from rescanning
    the same unterminated suffix. Keep the original whitespace capture behavior.
    """
    prefix = re.compile(rb"\b" + name + rb"(\s+)")
    values = []
    for statement in config.split(b";")[:-1]:
        match = prefix.search(statement)
        if match is None:
            continue
        value = statement[match.end():]
        if value:
            values.append(value)
        elif len(match.group(1)) > 1:
            values.append(match.group(1)[-1:])
    return values


def _projection_directory_name(case_id, token):
    if case_id in TRANSPORT_CASES:
        return "transport-" + token[:32]
    if case_id in SEQUENCE_CASES:
        return "sequence-" + token[:24]
    if case_id in INPUT_CASES:
        return "common-input-" + token[:32]
    return "phase4-" + token[:24]


def projection_and_config(receipt, raw, case_id, run_id, sources):
    config = raw[NGINX_CONFIG_LEAF]
    require(re.findall(LOAD_MODULE_DIRECTIVE, config)
            and re.findall(LOAD_MODULE_DIRECTIVE, config)[0].endswith(b"/nginx-module.so"), "actual snapshotted module configuration required")
    require(_config_directive_values(config, b"user") == [b"nobody nogroup"]
            and _config_directive_values(config, b"worker_processes") == [b"1"]
            and _config_directive_values(config, b"daemon") == [b"off"]
            and _config_directive_values(config, b"modsecurity") == [b"on"], "closed owned native host configuration required")
    if case_id in RAW_CASES | LIMIT_DRIVER_CASES:
        return
    parent_field = "docroot_projection_parent" if case_id in PHASE4_CASES | MIME_CASES | EVENT_CASES else "projection_parent"
    root_field = "docroot_projection_root" if case_id in PHASE4_CASES | MIME_CASES | EVENT_CASES else "projection_root"
    parent_value, root_value = receipt.get(parent_field), receipt.get(root_field)
    require(isinstance(parent_value, str) and isinstance(root_value, str), "actual projection binding required")
    parent, root = Path(parent_value), Path(root_value)
    require(parent.is_absolute() and root.is_absolute() and ".." not in parent.parts and ".." not in root.parts
            and root.parent == parent and root != Path("/"), "projection must be an exact direct child")
    token = hashlib.sha256((run_id + ":" + case_id).encode()).hexdigest()
    expected = _projection_directory_name(case_id, token)
    require(root.name == expected, "projection does not bind the actual driver run/case")
    for source in (sources["parent_root"], sources["framework_root"]):
        require(root != source and source not in root.parents and root not in source.parents, "projection overlaps source authority")
    require(re.findall(rb'\broot\s+"([^"\r\n]+)"\s*;', config) == [str(root).encode()], "configured docroot differs from actual projection")
    # No stat of arbitrary external paths is performed from receipt claims.
    # Fresh creation is the authenticated producer's prepare_projection contract;
    # the closed direct-child/run binding rejects cross-case and E child reuse.


def producer_fields(receipt, case_id, source_bytes):
    if case_id in LIMIT_DRIVER_CASES:
        driver = LIMIT_DRIVERS[route(case_id)[0]]
        runtime = "framework:connector_suite/modsecurity_connector_ci/runtime/lifecycle/" + driver
        exact(receipt, {"driver_sha256": digest(source_bytes[runtime])}, "actual limit driver source")
        return
    if case_id in TRANSPORT_CASES:
        exact(receipt, {"driver_sha256": digest(source_bytes["framework:" + TRANSPORT_DRIVER])}, "actual transport driver")
        return
    if case_id not in PHASE4_CASES | MIME_CASES | EVENT_CASES:
        return
    runtime = "parent:ci/runtime/lifecycle/run-nginx-phase4-cases.py"
    helper = "framework:tests/runners/" + ("nginx_phase4_contracts" if case_id in PHASE4_CASES else route(case_id)[1]) + ".py"
    exact(receipt, {"driver_sha256": digest(source_bytes[runtime]),
                    "closed_inputs_sha256": digest(source_bytes[helper])}, "actual runtime/input source bytes")
    upstream = "parent:ci/runtime/common/nginx_phase4_upstream.py"
    if case_id in MIME_CASES:
        upstream = "parent:ci/runtime/lifecycle/run-nginx-mime-cases.py"
        exact(receipt, {"backend_contract_sha256": digest(source_bytes["parent:ci/runtime/common/response-header-test-backend.py"]),
                        "backend_omission_contract_sha256": digest(source_bytes["parent:ci/runtime/common/response_fixture_omission.py"])}, "actual backend source bytes")
    elif case_id in EVENT_CASES:
        upstream = "parent:ci/runtime/lifecycle/run-nginx-event-boundary-cases.py"
    exact(receipt, {"upstream_driver_sha256": digest(source_bytes[upstream])}, "actual upstream source bytes")


def build_artifacts(raw, case_id, sources, source_bytes):
    if case_id in INPUT_CASES | SEQUENCE_CASES | RAW_CASES:
        require_leaves(raw, {BASELINE_CONFIG_LEAF})
        rules = source_bytes["framework:tests/rules/no-crs-baseline.conf"]
        if case_id in {"engine_timeout_before_commit", "engine_timeout_after_commit"}:
            rules += b"\n# Technical soft-budget probe has no rule-deny premise.\nSecRuleRemoveById 1100301\n"
        require(raw[BASELINE_CONFIG_LEAF] == rules, "effective snapshotted rules differ from authenticated source")
    if case_id in INPUT_CASES | set(FAULT_SOURCES):
        leaf = "native-input-fault.so" if case_id in INPUT_CASES else {
            NGINX_TRANSACTION_FAULT_SOURCE: "native-transaction-fault.so", NGINX_FINISH_FAULT_SOURCE: "native-finish-fault.so",
            NGINX_WRITE_FAULT_SOURCE: "native-write-fault.so", NGINX_ENGINE_BUDGET_FAULT_SOURCE: "native-budget-fault.so"}[FAULT_SOURCES[case_id]]
        expected = sources.get("fault_library_sha256", {}).get(case_id)
        require(isinstance(expected, str) and SHA256.fullmatch(expected) and leaf in raw and digest(raw[leaf]) == expected,
                "explicit actual compiled fault artifact authority required")


def cleanup_events(events, transactions, native_completed=1, error_class="none", uris=None):
    for transaction in transactions:
        rows = [event for event in events if event.get("event") == "transaction_cleanup" and event.get("transaction_id") == transaction]
        require(len(rows) == 1, "one actual transaction cleanup source event required")
        event = rows[0]
        cleanup_index = events.index(event)
        require(not any(later.get("transaction_id") == transaction for later in events[cleanup_index + 1:]),
                "actual native transaction work must precede cleanup")
        if uris is not None:
            require(event.get("uri") == uris[transaction], "actual cleanup request URI mismatch")
        exact(event, {"connector": "nginx", "integration_mode": MODE, "phase": "logging", "message_id": "MSCONN_TRANSACTION_CLEANUP",
                      "rule_id": "", "status": "ok", "action": "allow", "actual_action": "allow"}, "actual cleanup source classification")
        require(event.get("reason") == "common_return=0;common_complete=1;native_cleanup_completed=" + str(native_completed) + ";error_class=" + error_class,
                "actual successful Common/native cleanup facts required")
        require(event.get("cleanup_reason") == ("normal" if error_class == "none" else error_class), "cleanup taxonomy mismatch")


# The actual Common serializer emits flat strings in its 256-byte safe field
# buffers, JSON booleans for flags, unsigned counters and integer HTTP status.
# These are source scalars, not permissive canonical coercion inputs.
EVENT_STRING_FIELDS = frozenset("timestamp level message_id message event connector integration_mode run_id transport_case_id transaction_id phase status action requested_action actual_action transport_result http_reason_phrase http_default_message rule_id reason method uri client_ip content_type body_limit_outcome late_intervention_mode requested_protocol downstream_protocol upstream_protocol negotiated_protocol transport alpn stream_id connection_id quic_version stream_reset_code reset_by reset_code timeout_stage write_result cleanup_reason".split())
EVENT_BOOLEAN_FIELDS = frozenset("late_intervention response_started response_committed headers_sent body_started body_truncated connection_aborted client_disconnected upstream_disconnected cancelled eos_seen redacted truncated connection_reused quic_connection_id_present fallback_used stream_reset".split())
EVENT_COUNTER_FIELDS = frozenset("body_bytes_seen body_bytes_inspected sequence previous_event_hash event_hash".split())
EVENT_HTTP_FIELDS = frozenset({"http_status", "original_http_status", "visible_http_status"})
EVENT_PHASES = frozenset({"connection", "uri", "request_headers", "request_body", "response_headers", "response_body", "logging"})


def native_event_shape(event):
    fields = EVENT_STRING_FIELDS | EVENT_BOOLEAN_FIELDS | EVENT_COUNTER_FIELDS | EVENT_HTTP_FIELDS
    require(set(event) <= fields, "unknown native source event field")
    require({"event", "message_id", "connector", "integration_mode", "transaction_id", "phase", "status", "rule_id"} <= set(event),
            "actual native event identity/phase/status fields required")
    for field, value in event.items():
        if field in EVENT_STRING_FIELDS:
            require(type(value) is str and "\x00" not in value and len(value.encode("utf-8")) <= 255,
                    "bounded actual source string required: " + field)
        elif field in EVENT_BOOLEAN_FIELDS:
            require(type(value) is bool, "actual source boolean required: " + field)
        else:
            limit = 999 if field in EVENT_HTTP_FIELDS else (1 << 64) - 1
            require(type(value) is int and 0 <= value <= limit, "bounded actual source integer required: " + field)
    require(event["phase"] in EVENT_PHASES, "actual source phase name required")
    require(event["status"] in {"ok", "blocked", "error", "unsupported"}, "actual source status name required")


def actual_events(raw, leaf):
    require_leaves(raw, {leaf})
    require(all(len(line) + 1 <= 8192 for line in raw[leaf].splitlines() if line.strip()), "bounded native JSONL records required")
    events = json_lines(raw[leaf])
    forbidden = re.compile(r"payload|password|secret|authorization|cookie|request_body|response_body|raw_query", re.IGNORECASE)
    for event in events:
        exact(event, {"connector": "nginx", "integration_mode": MODE}, "actual native event producer")
        require(isinstance(event.get("rule_id"), str) and isinstance(event.get("transaction_id"), str)
                and isinstance(event.get("event"), str) and isinstance(event.get("message_id"), str), "actual native event identity/rule fields required")
        require(not any(forbidden.search(key) or key in {"data", "metadata", "query", "query_string"} for key in event), "native event contains forbidden payload/secret metadata")
        require(not any(isinstance(value, (dict, list)) for value in event.values()), "native event must retain flat bounded metadata")
        native_event_shape(event)
    return events


def validate_raw_h1(helper, receipt, raw, case_id, run_id):
    require_leaves(raw, {FAULT_REQUEST_LEAF, FAULT_RESPONSE_LEAF, CONTROL_REQUEST_LEAF, CONTROL_RESPONSE_LEAF, ACCESS_LEAF,
                         NGINX_ERROR_LEAF, NATIVE_EVENTS_LEAF, ROLES_LEAF, CLEANUP_LEAF, STDOUT_LOG_LEAF, STDERR_LOG_LEAF, STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF})
    exact(receipt, {"schema_version": 1, "connector": "nginx", "integration_mode": MODE, "configtest_exit_code": 0,
                    "host_observation_valid": True, "failure": None}, "actual raw H1 receipt")
    roles, cleanup = json_object(raw[ROLES_LEAF]), json_object(raw[CLEANUP_LEAF])
    observed_roles(roles, cleanup, run_id)
    control_run = run_id[:119] + "-control"
    require(raw[FAULT_REQUEST_LEAF] == helper.request_bytes(case_id, run_id)
            and raw[CONTROL_REQUEST_LEAF] == helper.request_bytes(case_id, control_run, control=True), "actual closed wire request mismatch")
    accesses = json_lines(raw[ACCESS_LEAF])
    fault = [row for row in accesses if row.get("uri") == helper.request_path(case_id, run_id)]
    control = [row for row in accesses if row.get("uri") == helper.request_path(case_id, control_run)]
    require(len(fault) == len(control) == 1, "one actual fault and positive control access required")
    errors = helper.validate_host_rejection(case_id, run_id, raw[FAULT_RESPONSE_LEAF], fault[0], raw[NGINX_ERROR_LEAF])
    require(not errors, "; ".join(errors))
    require(helper.response_status(raw[CONTROL_RESPONSE_LEAF]) == 200 and control[0].get("status") == 200, "positive H1 control must remain successful")
    for name, status in (("fault", 400), ("control", 200)):
        exact(receipt.get("requests", {}).get(name), {"client_exit_code": 0, "http_status": status}, "actual raw client " + name)
    events = actual_events(raw, NATIVE_EVENTS_LEAF)
    require(not any(event.get("uri") == helper.request_path(case_id, run_id) for event in events), "preconnector rejected request must not admit native events")
    control_transactions = sorted({event["transaction_id"] for event in events
                                   if event.get("uri") == helper.request_path(case_id, control_run)})
    # The real default module mapper uses connection/request numbers, not a
    # request_id SHA. Read its actual event identity rather than inventing one.
    require(len(control_transactions) == 1 and RUN_ID.fullmatch(control_transactions[0]),
            "actual native positive control transaction required")
    cleanup_events(events, control_transactions, uris={control_transactions[0]: helper.request_path(case_id, control_run)})
    return {"events": [], "all_native_events": events, "transaction_ids": [], "actual_status": 400}


def validate_input(helper, receipt, raw, case_id, run_id):
    require_leaves(raw, {NATIVE_ACCESS_LEAF, NATIVE_INPUT_FAULT_LEAF, PHASE1_EVENTS_LEAF, WORKER_MAPS_LEAF, NGINX_ERROR_LEAF,
                         CONFIGTEST_STDOUT_LEAF, CONFIGTEST_STDERR_LEAF, CLIENT_STDOUT_LEAF, CLIENT_STDERR_LEAF, STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF})
    exact(receipt, {"configtest_exit_code": 0}, "actual input configtest")
    observed = json_object(raw[INPUT_FAULT_OBSERVATION_LEAF])
    errors = helper.observation_errors(observed, case_id, run_id)
    require(not errors, "; ".join(errors))
    require(json_lines(raw[NATIVE_ACCESS_LEAF]) == [observed["native_access"]]
            and json_lines(raw[NATIVE_INPUT_FAULT_LEAF]) == [observed["native_fault"]], "actual fault/access ledger projection mismatch")
    events = actual_events(raw, PHASE1_EVENTS_LEAF)
    identity = {"phase": "request_headers", "event": "connector_error",
                "message_id": "MSCONN_EVENT_CONNECTOR_ERROR", "http_status": 500}
    errors = [event for event in events if all(
        type(event.get(key)) is type(value) and event.get(key) == value
        for key, value in identity.items())]
    require(errors == observed["native_events"], "actual native connector error projection mismatch")
    require(len(events) == 2 and events[0] == errors[0] and events[1].get("event") == "transaction_cleanup",
            "terminal P1 mapper failure permits only its connector error then cleanup source event")
    exact(events[0], {"transaction_id": observed["transaction_id"], "method": "", "uri": ""},
          "actual pre-mapping terminal source identity")
    require(re.findall(rb'\bmodsecurity_transaction_id\s+"([^"\r\n]+)"\s*;', raw[NGINX_CONFIG_LEAF]) == [observed["transaction_id"].encode()], "actual configured mapper transaction differs from native ledger")
    require(observed["native_diagnostic"].encode() in raw[NGINX_ERROR_LEAF] and raw[CLIENT_STDOUT_LEAF] == b"500"
            and raw[CLIENT_STDERR_LEAF] == b"", "actual diagnostic/client bytes mismatch")
    cleanup_events(events, [observed["transaction_id"]], error_class="connector_error",
                   uris={observed["transaction_id"]: observed["native_access"]["uri"]})
    observed_roles(observed["roles"], observed["cleanup"], run_id)
    return {"events": events, "transaction_ids": [observed["transaction_id"]], "actual_status": 500, "observation": observed}


def validate_configtest(receipt, raw, case_id):
    exit_field = "observed_exit_code" if case_id in SEQUENCE_CASES else "configtest_exit_code"
    parser = receipt
    if case_id in P2_LIMIT_CASES | P2_SPLIT_CASES:
        parser = receipt.get("native_parser_invocation")
        require(isinstance(parser, dict) and parser.get("invoked") is True
                and parser.get("signal") is None and parser.get("capture_failure") is None,
                "actual P2 native parser receipt required")
        exact(parser, {"stdout_sha256": digest(raw[CONFIGTEST_STDOUT_LEAF]),
                       "stderr_sha256": digest(raw[CONFIGTEST_STDERR_LEAF])}, "actual parser captures")
        exit_field = "exit_code"
    exact(parser, {exit_field: 0}, "actual configtest outcome")
    uses_log_leaf = case_id in RAW_CASES | HEADER_LIMIT_CASES
    leaf = STDERR_LOG_LEAF if uses_log_leaf else CONFIGTEST_STDERR_LEAF
    require_leaves(raw, {leaf, STDOUT_LOG_LEAF if uses_log_leaf else CONFIGTEST_STDOUT_LEAF, STARTUP_STDOUT_LEAF, STARTUP_STDERR_LEAF})
    modules = re.findall(LOAD_MODULE_DIRECTIVE, raw[NGINX_CONFIG_LEAF])
    require(len(modules) == 1, "one actual module load required")
    configuration_path = modules[0].rsplit(b"/", 1)[0] + b"/nginx.conf"
    require(configuration_path in raw[leaf] and b"syntax is ok" in raw[leaf] and b"test is successful" in raw[leaf], "actual successful configtest diagnostics must bind configuration")
    if WORKER_MAPS_LEAF in raw:
        require(modules[0] in raw[WORKER_MAPS_LEAF]
                and modules[0].rsplit(b"/", 1)[0] + b"/nginx-binary" in raw[WORKER_MAPS_LEAF], "actual worker mappings do not bind snapshots")


def native_error(events, name, message_id, phase, transaction, path):
    rows = [event for event in events if event.get("event") == name and event.get("transaction_id") == transaction]
    require(len(rows) == 1, "one actual source technical error required: " + name)
    exact(rows[0], {"connector": "nginx", "integration_mode": MODE, "message_id": message_id, "phase": phase,
                    "rule_id": "", "status": "error", "uri": path}, "actual technical error source")


def sequence_fault_ledgers(observed, raw):
    for leaf, field in (("native-write-observations.jsonl", "native_writes"), ("native-finish-observations.jsonl", "native_finish")):
        if field in observed:
            require_leaves(raw, {leaf})
            require(json_lines(raw[leaf]) == observed[field], "actual sequence fault ledger projection mismatch")
    if "native_budget" in observed:
        require_leaves(raw, {NATIVE_BUDGET_OBSERVATIONS_LEAF})
        ledger = json_lines(raw[NATIVE_BUDGET_OBSERVATIONS_LEAF])
        require([item for item in ledger if item.get("native_operation") != "msconnector_transaction_contract_cleanup"] == observed["native_budget"]
                and [item for item in ledger if item.get("native_operation") == "msconnector_transaction_contract_cleanup"] == observed["native_cleanup"], "actual timing/cleanup ledger projection mismatch")


def sequence_wire(observed, raw):
    for field, leaf in (("wire", "response-wire.bin"),):
        if field in observed:
            require_leaves(raw, {leaf, REQUEST_WIRE_LEAF})
            require(raw[leaf] == bytes.fromhex(observed[field]["response_hex"])
                    and raw[REQUEST_WIRE_LEAF] == bytes.fromhex(observed[field]["request_hex"]), "actual downstream wire projection mismatch")
    if "upstream_wire" in observed:
        require(raw["upstream-request-wire.bin"] == bytes.fromhex(observed["upstream_wire"]["request_hex"])
                and raw["upstream-response-wire.bin"] == bytes.fromhex(observed["upstream_wire"]["response_hex"]), "actual upstream wire projection mismatch")


def sequence_denials(observed, accesses, events):
    access_by_path = {access["uri"]: access for access in accesses}
    require(len(access_by_path) == len(accesses), "native sequence access paths must be unique")
    for request in observed["requests"]:
        access = access_by_path.get(request["path"])
        require(access is not None, "native sequence access missing for a client request")
        if request["observed_status"] == 403:
            deny = [event for event in events if event.get("transaction_id") == access["transaction_id"]
                    and event.get("uri") == request["path"] and event.get("status") == "blocked"]
            require(len(deny) == 1, "actual native request deny must bind rule1100001 and request transaction")
            # Common's actual protocol view serializes an intervention with
            # no host observation as engine_decision, not the source struct's
            # phase1_intervention. A non-disruptive rule_match cannot prove it.
            exact(deny[0], {"event": "engine_decision", "message_id": "MSCONN_EVENT_ENGINE_DECISION",
                            "phase": "request_headers", "status": "blocked", "action": "deny",
                            "requested_action": "deny", "actual_action": "", "rule_id": "1100001",
                            "http_status": 403, "visible_http_status": 0, "transport_result": "not_observable",
                            "connector": "nginx", "integration_mode": MODE},
                  "actual native request denial source fields")


def _sequence_cleanup_error_class(case_id):
    if case_id in {"engine_timeout_before_commit", "engine_timeout_after_commit"}:
        return "engine_timeout"
    if case_id == "finish_failure_propagation":
        return "invalid_engine_response"
    return "none"


def sequence_cleanup(case_id, observed, accesses, events, raw):
    transactions = [item["transaction_id"] for item in accesses]
    uris = {item["transaction_id"]: item["uri"] for item in accesses}
    if case_id == "early_mapping_failure_cleanup":
        native_error(events, "protocol_error", "MSCONN_EVENT_PROTOCOL_ERROR", "request_headers", "", observed["requests"][0]["path"])
        exact(next(event for event in events if event.get("event") == "protocol_error"), {"http_status": 500}, "actual pre-admission error status")
        require(not any(event.get("event") == "transaction_cleanup" for event in events), "pre-admission mapping failure must not invent transaction cleanup")
        transactions = []
    elif case_id == "transaction_begin_failure_cleanup":
        native_error(events, "connector_error", "MSCONN_EVENT_CONNECTOR_ERROR", "request_headers", transactions[0], observed["requests"][0]["path"])
        exact(next(event for event in events if event.get("event") == "connector_error"), {"http_status": 500}, "actual allocation error status")
        cleanup_events(events, transactions, native_completed=0, error_class="connector_error", uris=uris)
        require_leaves(raw, {NATIVE_BEGIN_OBSERVATIONS_LEAF})
        ledger = json_lines(raw[NATIVE_BEGIN_OBSERVATIONS_LEAF])
        require(ledger == observed.get("native_begin") and len(ledger) == 1, "actual scoped native allocation ledger required")
        require(set(ledger[0]) == {"native_operation", "observed_return", "worker_pid", "worker_uid", "master_pid", "transaction_id", "injected"},
                "closed native allocation ledger fields required")
        exact(ledger[0], {"native_operation": "msc_new_transaction_with_id", "observed_return": None,
                          "worker_pid": observed["roles"]["worker_pid"], "worker_uid": 65534,
                          "master_pid": observed["roles"]["master_pid"], "transaction_id": transactions[0], "injected": True}, "actual native NULL return scope")
    else:
        error_class = _sequence_cleanup_error_class(case_id)
        cleanup_events(events, transactions, error_class=error_class, uris=uris)
        if case_id == "finish_failure_propagation":
            native_error(events, "invalid_engine_response", "MSCONN_EVENT_INVALID_ENGINE_RESPONSE", "logging", transactions[0], observed["requests"][0]["path"])
            exact(next(event for event in events if event.get("event") == "invalid_engine_response"),
                  {"http_status": 0, "original_http_status": 200, "visible_http_status": 200}, "actual post-response finish status")
    return transactions


def validate_sequence(helper, receipt, raw, case_id, run_id):
    require_leaves(raw, {WORKER_MAPS_LEAF})
    observed = json_object(raw[SEQUENCE_OBSERVATION_LEAF])
    errors = helper.observation_errors(observed, case_id, run_id)
    require(not errors, "; ".join(errors))
    observed_roles(observed["roles"], observed["cleanup"], run_id)
    accesses = json_lines(raw[NATIVE_ACCESS_LEAF])
    require(accesses == observed["native_access"], "actual sequence access projection mismatch")
    events = actual_events(raw, PHASE1_EVENTS_LEAF)
    if "native_events" in observed:
        require(events == observed["native_events"], "actual sequence native event projection mismatch")
    sequence_fault_ledgers(observed, raw)
    sequence_wire(observed, raw)
    sequence_denials(observed, accesses, events)
    transactions = sequence_cleanup(case_id, observed, accesses, events, raw)
    return {"events": events, "transaction_ids": transactions, "actual_status": observed["requests"][0]["observed_status"],
            "actual_statuses": [request["observed_status"] for request in observed["requests"]], "observation": observed}


def bundle_envelope(record):
    require(isinstance(record, dict), "native source record required")
    case_id, run_id = record.get("case_id"), record.get("run_id")
    operation, _ = route(case_id)
    require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id), "bounded outer run identity required")
    exact(record, {"connector": "nginx", "integration_mode": MODE, "operation": operation, "driver_exit_code": 0}, "native source invocation")
    for field in ("protocol", "downstream_protocol", "requested_protocol"):
        if field in record:
            require(record[field] in ("http1", "http1.1", "HTTP/1.1"), "H2/H3/fallback source cannot satisfy native H1 operations")
    envelope = record.get("native_operation_receipt")
    exact(envelope, {"schema_version": 1, "case_id": case_id, "run_id": run_id, "operation": operation, "integration_mode": MODE}, "native bundle envelope")
    allowed = {"schema_version", "case_id", "run_id", "operation", "integration_mode", "bundle_root", "invocations", "source_sha256"}
    if case_id in PHASE4_CASES:
        allowed.add("source_record_id")
    if case_id in EVENT_CASES:
        allowed.update({"parent_receipt_path", "parent_receipt_sha256"})
    require(set(envelope) <= allowed, "unknown native bundle envelope fields")
    return case_id, run_id, operation, envelope


def _invocation_variant(name, case_id):
    if name in {"at", "over"}:
        return {"at": "at255", "over": "over256"}[name]
    if case_id in EVENT_CASES:
        return "long-query"
    return None


def _validate_invocation_descriptor(descriptor, name):
    require(isinstance(descriptor, dict) and set(descriptor) == {"name", "receipt_path", "receipt_sha256"}
            and descriptor.get("name") == name and isinstance(descriptor.get("receipt_sha256"), str)
            and SHA256.fullmatch(descriptor["receipt_sha256"]), "closed invocation descriptor/seal mismatch")


def invocation_artifacts(reader, envelope, case_id, run_id, operation, sources, source_bytes):
    descriptors = envelope.get("invocations")
    names = ["at", "over"] if case_id == "event_json_limit" else ["main"]
    require(isinstance(descriptors, list) and len(descriptors) == len(names), "closed invocation count mismatch")
    receipts, raws, originals = {}, {}, {}
    for descriptor, name in zip(descriptors, names):
        _validate_invocation_descriptor(descriptor, name)
        receipt, raw, original = read_invocation(reader, descriptor, case_id, operation, sources)
        variant = _invocation_variant(name, case_id)
        expected_run = run_id + "-" + variant if variant else run_id
        require(receipt["run_id"] == expected_run, "original invocation run differs from enclosing run")
        if variant:
            require(descriptor["receipt_path"] == variant + "/source-result.json", "actual fixed child receipt path required")
        if "source_record_id" in envelope:
            require(receipt.get("source_record_id") == envelope["source_record_id"], "actual source record alias mismatch")
        projection_and_config(receipt, raw, case_id, expected_run, sources)
        validate_configtest(receipt, raw, case_id)
        build_artifacts(raw, case_id, sources, source_bytes)
        producer_fields(receipt, case_id, source_bytes)
        receipts[name], raws[name], originals[name] = receipt, raw, original
    return names, receipts, raws, originals


def validate_phase4_layer(helper, receipt, raw, case_id, run_id):
    validator = helper.validate_phase4_operation if case_id in PHASE4_CASES else helper.validate_mime_operation
    errors = validator(case_id, receipt, raw)
    require(not errors, "; ".join(errors))
    observed_roles(receipt.get("roles"), receipt.get("cleanup"), run_id)
    require(raw["response.headers"].startswith(b"HTTP/1.1 "), "actual downstream HTTP1.1 required")
    events = actual_events(raw, PHASE4_EVENTS_LEAF)
    transactions = sorted({event["transaction_id"] for event in receipt["native_events"]})
    cleanup_events(events, transactions, error_class="body_limit" if case_id == "phase4_body_reject" else "none",
                   uris={event["transaction_id"]: event["uri"] for event in receipt["native_events"]})
    return {"events": events, "transaction_ids": transactions, "actual_status": receipt["observed_http_status"]}


def validate_event_layer(reader, envelope, helper, case_id, run_id, sources, source_bytes, names, receipts, raws, originals):
    require(envelope.get("parent_receipt_path") == SOURCE_RESULT_LEAF
                and isinstance(envelope.get("parent_receipt_sha256"), str) and SHA256.fullmatch(envelope["parent_receipt_sha256"]), "sealed original E parent receipt required")
    receipt = json_object(reader.read(SOURCE_RESULT_LEAF, envelope["parent_receipt_sha256"]))
    exact(receipt, {"case_id": case_id, "run_id": run_id, "parent_sha": sources["parent_sha"], "framework_sha": sources["framework_sha"], "mrts_sha": sources["mrts_sha"]}, "actual E enclosing source")
    exact(receipt, {"driver_sha256": digest(source_bytes["parent:ci/runtime/lifecycle/run-nginx-event-boundary-cases.py"]),
                        "closed_inputs_sha256": digest(source_bytes["framework:tests/runners/nginx_event_boundary_operations.py"])}, "actual E enclosing producer")
    expected_dependencies = {name + ".py": digest(source_bytes["framework:tests/runners/" + name + ".py"])
                                 for name in ("nginx_common_input_faults", "nginx_mime_operations")}
    require(receipt.get("closed_input_dependencies_sha256") == expected_dependencies, "actual E dependency source mismatch")
    variants = ("at255", "over256") if case_id == "event_json_limit" else ("long-query",)
    children = {variant: {"receipt_bytes": originals[name], "raw_artifacts": raws[name]} for variant, name in zip(variants, names)}
    errors = helper.validate_event_boundary_operation(case_id, receipt, children)
    require(not errors, "; ".join(errors))
    events, transactions = [], []
    for name in names:
        child_events = actual_events(raws[name], PHASE4_EVENTS_LEAF)
        child_transactions = sorted({event["transaction_id"] for event in receipts[name]["native_events"]})
        cleanup_events(child_events, child_transactions,
                       uris={event["transaction_id"]: event["uri"] for event in receipts[name]["native_events"]})
        require(not set(child_transactions) & set(transactions), "E children reused actual transaction")
        events.extend(child_events)
        transactions.extend(child_transactions)
    return receipt, {"events": events, "transaction_ids": transactions, "actual_status": 200}


def _validate_native_operation_bundle(record, authority: Path, sources: dict, canonical=False):
    """Validate one sealed operation layer; never canonical PASS or trusted build.

    Sources are explicit coordinator authority, not receipt paths or discovered
    Git history. Files seal retained bytes for a caller that reopens/compares
    them when copying. Canonical never relaxes checks or promotes status.
    """
    case_id, run_id, operation, envelope = bundle_envelope(record)
    source_bytes = verify_source_authority(record, envelope, sources)
    reader = BundleReader(authority, envelope.get("bundle_root"))
    helper = load_helpers(case_id, source_bytes, sources["framework_root"])
    names, receipts, raws, originals = invocation_artifacts(reader, envelope, case_id, run_id, operation, sources, source_bytes)
    receipt, raw = receipts[names[0]], raws[names[0]]
    if case_id in EVENT_CASES:
        receipt, facts = validate_event_layer(reader, envelope, helper, case_id, run_id, sources, source_bytes, names, receipts, raws, originals)
    elif case_id in LIMIT_DRIVER_CASES:
        if case_id in HEADER_LIMIT_CASES:
            validate = helper.validate_header_limits
        elif case_id in P2_SPLIT_CASES:
            validate = helper.validate_p2_split_marker
        else:
            validate = helper.validate_p2_limits
        facts = validate(case_id=case_id, run_id=run_id, raw=raw, receipt=receipt)
        transactions = facts["transaction_ids"]
        primary = "probe" if case_id in HEADER_LIMIT_CASES else "target"
        facts["primary_transaction_id"] = transactions[primary]
        facts["transaction_ids"] = list(transactions.values())
        observed_roles(json_object(raw[ROLES_LEAF]), json_object(raw[CLEANUP_LEAF]), run_id)
    elif case_id in TRANSPORT_CASES:
        require_leaves(raw, TRANSPORT_RAW)
        observed_roles(json_object(raw[ROLES_LEAF]), json_object(raw[CLEANUP_LEAF]), run_id)
        facts = helper.validate_transport(case_id=case_id, run_id=run_id, raw=raw, receipt=receipt)
    else:
        validators = {"native_h1_parser_rejection": validate_raw_h1, "common_mapper_input_fault": validate_input,
                      "request_sequence": validate_sequence, "native_phase4_request": validate_phase4_layer}
        facts = validators[operation](helper, receipt, raw, case_id, run_id)
    # Recheck source bytes after helper execution; concurrent source changes must
    # not produce a successful proof under a stale producer seal.
    verify_source_authority(record, envelope, sources)
    return {"case_id": case_id, "run_id": run_id, "operation": operation, "errors": [], "layer_verified": True,
            "receipt": receipt, "invocation_receipts": receipts, "raw_artifacts": raws,
            "bundle_root": reader.root, "files": reader.files, **facts}


def validate_native_operation_bundle(record, authority: Path, sources: dict, canonical=False):
    """Public fail-closed reader. See implementation docstring for proof limits."""
    try:
        return _validate_native_operation_bundle(record, authority, sources, canonical)
    except (OSError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError, ImportError, SyntaxError) as exc:
        raise ValueError("invalid native operation bundle: " + str(exc)) from exc
