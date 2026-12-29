"""Closed native compile inventory and genuine shared HAProxy fixture materializer."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import runpy


_C_SOURCE_CONTRACT_PATH = 'connector_suite/modsecurity_connector_tests/c_source_contract.py'
_COMMON_RUNTIME_SOURCE_PATH = 'connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py'
_COMMON_RUNTIME = 'common/runtime/msconnector_runtime.c'


NATIVE_UNITS = (
    "connector_suite/adapters/apache/harness/apache_h2_observer.c",
    "connector_suite/adapters/apache/harness/mod_phase4_terminal_rogue.c",
    "connector_suite/adapters/haproxy/src/haproxy_modsecurity_binding_self_test.c",
    "connector_suite/common/scripts/modsecurity_targeted_eval.cc",
    "connector_suite/common/src/test_result.c",
    "connector_suite/common/src/test_result_json.c",
    "connector_suite/fuzz/common_http_headers_fuzz.c",
    "connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_request_transaction_cleanup.c",
    "connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_rules_set_cleanup.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/native-lifecycle-observer.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/native-lifecycle-sdk.cpp",
    "connector_suite/modsecurity_connector_ci/tools/native_modsecurity_oracle.c",
    "connector_suite/modsecurity_connector_tests/active_header_case.c",
    "connector_suite/modsecurity_connector_tests/apache_header_semantics_probe.c",
    "connector_suite/modsecurity_connector_tests/apache_i12_mapper_probe.c",
    "connector_suite/modsecurity_connector_tests/apache_phase4_config_probe.c",
    "connector_suite/modsecurity_connector_tests/engine_response_limit_test.c",
    "connector_suite/modsecurity_connector_tests/event_json_query_redaction_test.c",
    "connector_suite/modsecurity_connector_tests/event_json_utf8_smoke.c",
    "connector_suite/modsecurity_connector_tests/fixtures/lighttpd_i10_native.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_common_input_fault.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_common_input_fault_scope.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_common_input_validation.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_engine_budget_fault.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_finish_fault.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_phase4_observation.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_response_body_limit.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_transaction_fault.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_worker_self_maps.c",
    "connector_suite/modsecurity_connector_tests/fixtures/nginx_write_fault.c",
    "connector_suite/modsecurity_connector_tests/haproxy_common_event_stream_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_i10_binding_caller_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_i10_host_caller_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_request_authorization_contract_test.c",
    "connector_suite/modsecurity_connector_tests/intervention_normalization_test.c",
    "connector_suite/modsecurity_connector_tests/nginx_body_buffer_fixture/ngx_http_body_buffer_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/nginx_p3_header_injector_fixture/ngx_http_p3_header_injector_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/nginx_p3_header_observer_fixture/ngx_http_p3_header_observer_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/private_event_file_smoke.c",
    "connector_suite/modsecurity_connector_tests/request_body_telemetry_test.c",
    "connector_suite/modsecurity_connector_tests/runtime_parallel_transactions_probe.c",
    "connector_suite/modsecurity_connector_tests/test_nginx_cleanup_observation.c",
    "connector_suite/modsecurity_connector_tests/test_nginx_engine_call_budget.c",
    "connector_suite/modsecurity_connector_tests/test_resource_limits_hard_caps.c",
    "connector_suite/modsecurity_connector_tests/transaction_phase_contract_test.c",
    "connector_suite/modsecurity_connector_tests/transaction_runtime_events_test.c",
    "src/v3-api-smoke/v3_api_smoke.c",
    "tests/runners/protocol_acceptance_client.c",
)

HOST_FUNCTIONS = (
    "observed_error_phase",
    "event_reason",
    "event_eos",
    "phase4_mode_name",
    "held_rule",
    "prepare_event",
    "event_sink_failed",
    "write_optional_late_event",
    "is_optional_late_event",
    "record_event_failure",
    "prepare_request_body_event",
    "write_response_body_snapshot",
    "write_event",
    "report_decision",
    "enforces_late_decision",
    "report_late_decision",
    "abort_context",
    "finish_context",
    "error_phase",
    "report_error",
    "apply_precommit_deny",
    "apply_precommit_redirect",
    "apply_precommit_decision",
    "fail_closed_precommit",
    "abort_response_stream",
    "abort_held_connection",
    "fail_closed_postcommit",
    "fail_closed_request_phase",
    "apply_precommit_decision_or_fail_closed",
    "request_version",
    "apply_held_decision",
    "mark_quic_response_end",
    "finish_response",
    "response_streams",
    "response_exceeds_hold",
    "response_hold_state",
    "decide_held_response",
    "hold_response",
    "handle_response_headers",
    "finish_request",
    "filter_http_headers",
    "filter_request_payload",
    "filter_response_payload",
    "filter_http_payload",
    "filter_http_end",
)


def materialize_host_includes(source: str, output: Path) -> dict[str, str]:
    """Extract the same complete Product structs and functions used by native tests."""
    if (
        any(parent.is_symlink() for parent in (output, *output.parents))
        or not output.is_dir()
    ):
        raise ValueError("private fixture include directory is required")
    root = Path(__file__).resolve().parents[3]
    definition = runpy.run_path(
        str(root / _C_SOURCE_CONTRACT_PATH)
    )["function_definition"]
    structs = source[
        source.index("struct haproxy_modsecurity_htx_filter_config {") : source.index(
            "typedef int (*haproxy_modsecurity_htx_append_body_chunk)"
        )
    ]
    structs = ("#define FIXTURE_HELD_RULE_POLICY "
               + str(int("haproxy_modsecurity_htx_held_rule(" in source)) + "\n" + structs)
    hold_state = source.index("enum haproxy_modsecurity_htx_hold_state {")
    structs += source[hold_state : source.index("};", hold_state) + 2]
    bodies = []
    for suffix in HOST_FUNCTIONS:
        if suffix in {"write_response_body_snapshot", "held_rule", "abort_held_connection"} and "haproxy_modsecurity_htx_" + suffix + "(" not in source:
            continue
        body = definition(source, "haproxy_modsecurity_htx_" + suffix)
        start = source.index(body)
        previous = source[source.rfind("\n", 0, start - 1) + 1 : start].strip()
        bodies.append(
            previous + "\n" + body if not body.startswith("static ") else body
        )
    result = {}
    for name, text in (
        ("native-haproxy-product-structs.inc", structs),
        ("native-haproxy-product-functions.inc", "\n\n".join(bodies)),
    ):
        path = output / name
        if path.exists() or path.is_symlink():
            raise ValueError("generated native include must be fresh")
        with path.open("x", encoding="utf-8") as stream:
            stream.write(text + "\n")
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


LIGHTTPD_NATIVE_FUNCTIONS = (
    "mod_msconnector_record_api_failure",
    "mod_msconnector_error_response",
    "mod_msconnector_fail_request",
    "mod_msconnector_apply_decision",
    "mod_msconnector_response_headers_committed",
    "mod_msconnector_response_body_committed",
    "mod_msconnector_finish_request_body",
    "mod_msconnector_abort_committed_response",
    "mod_msconnector_finish_response_body",
    "mod_msconnector_handle_response_body",
    "mod_msconnector_handle_response_abort",
    "mod_msconnector_append_request_body_range",
    "mod_msconnector_reject_request_body_gate_conflict",
    "mod_msconnector_handle_request_body",
)
# Helpers of the 64 KiB response hold. A Parent without the hold has none of
# them; a call without its definition still fails closed.
LIGHTTPD_NATIVE_HOLD_FUNCTIONS = (
    "mod_msconnector_response_started",
    "mod_msconnector_redirect_location",
    "mod_msconnector_set_location",
    "mod_msconnector_host_rejected_request_body",
    "mod_msconnector_abort_held_connection",
    "mod_msconnector_complete_held_response",
)


def lighttpd_parts(native: str) -> dict[str, str]:
    """Preserve the existing exact productive lighttpd test extraction."""
    root = Path(__file__).resolve().parents[3]
    helper = runpy.run_path(
        str(root / _C_SOURCE_CONTRACT_PATH)
    )
    definition, matching = helper["function_definition"], helper["matching_delimiter"]
    names = LIGHTTPD_NATIVE_FUNCTIONS + tuple(
        name
        for name in LIGHTTPD_NATIVE_HOLD_FUNCTIONS
        if re.search(r"\b" + name + r"\s*\(", native)
    )
    # Source order keeps every static helper ahead of its first caller.
    definitions = sorted((definition(native, name) for name in names), key=native.index)
    for name in (
        "mod_msconnector_handle_uri_clean",
        "mod_msconnector_handle_response_start",
        "mod_msconnector_handle_request_reset",
    ):
        start = native.index("REQUEST_FUNC(" + name + ") {")
        opening = native.index("{", start)
        end = matching(native, opening, "{", "}")
        definitions.append(native[start : end + 1])
    held_policy = int("mod_msconnector_complete_held_response" in names)
    return {"native-lighttpd-definitions.inc":
            f"#define FIXTURE_HELD_RULE_POLICY {held_policy}\n" + "\n".join(definitions)}


def write_lighttpd_includes(parts: dict[str, str], output: Path) -> dict[str, str]:
    if (
        set(parts) != {"native-lighttpd-definitions.inc"}
        or any(parent.is_symlink() for parent in (output, *output.parents))
        or not output.is_dir()
    ):
        raise ValueError(
            "private lighttpd include directory and closed names are required"
        )
    result = {}
    for name, text in parts.items():
        destination = output / name
        with destination.open("x", encoding="utf-8") as stream:
            stream.write(text + "\n")
        result[name] = hashlib.sha256(destination.read_bytes()).hexdigest()
    return result


def common_runtime_unity_includes(product: Path) -> str:
    """Return include lines for the Parent Common runtime: main file, then modules."""
    root = Path(__file__).resolve().parents[3]
    helper = runpy.run_path(str(root / _COMMON_RUNTIME_SOURCE_PATH))
    return helper["runtime_unity_includes"](product / _COMMON_RUNTIME)
