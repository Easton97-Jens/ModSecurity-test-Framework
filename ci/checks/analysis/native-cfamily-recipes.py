"""Closed native compile inventory and genuine shared HAProxy fixture materializer."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import runpy


_C_SOURCE_CONTRACT_PATH = 'connector_suite/modsecurity_connector_tests/c_source_contract.py'
_SPOP_RUNTIME_SOURCE_PATH = 'connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py'
_SPOP_RUNTIME = 'connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c'
_COMMON_RUNTIME_SOURCE_PATH = 'connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py'
_COMMON_RUNTIME = 'common/runtime/msconnector_runtime.c'


NATIVE_UNITS = (
    "connector_suite/adapters/apache/harness/apache_h2_observer.c",
    "connector_suite/adapters/apache/harness/mod_phase4_terminal_rogue.c",
    "connector_suite/adapters/envoy/src/envoy_ext_authz_response_companion_test.c",
    "connector_suite/adapters/haproxy/harness/i12_request_scope_observer.c",
    "connector_suite/adapters/haproxy/src/haproxy_modsecurity_binding_self_test.c",
    "connector_suite/adapters/lighttpd/stock_sidecar/runtime_begin_smoke.c",
    "connector_suite/adapters/traefik/harness/i12/native/acceptance_faults.c",
    "connector_suite/adapters/traefik/harness/i12/native/acceptance_syscalls.c",
    "connector_suite/adapters/traefik/harness/i12_file/sdk_capability.c",
    "connector_suite/adapters/traefik/harness/native_h2_observer.c",
    "connector_suite/adapters/traefik/src/traefik_forwardauth_response_companion_test.c",
    "connector_suite/common/scripts/modsecurity_targeted_eval.cc",
    "connector_suite/common/src/test_result.c",
    "connector_suite/common/src/test_result_json.c",
    "connector_suite/fuzz/common_http_headers_fuzz.c",
    "connector_suite/fuzz/haproxy_spop_payload_fuzz.c",
    "connector_suite/fuzz/http_authorization_request_fuzz.c",
    "connector_suite/fuzz/traefik_engine_protocol_fuzz.c",
    "connector_suite/modsecurity_connector_ci/checks/common/http_authorization_service_timeout_smoke.c",
    "connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_request_transaction_cleanup.c",
    "connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_rules_set_cleanup.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/common_sink_boundary.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/fault_boundary.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/host_bucket.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/host_io.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/multipart_observer.cpp",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/apr_sink_fault.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/patched_sdk_observation.cpp",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/patched_transport_observation.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/stock_sink_faults.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/stock_spool_floor.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/stock_transport_observation.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/nginx/invalid_return.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/native-lifecycle-observer.c",
    "connector_suite/modsecurity_connector_ci/runtime/lifecycle/native-lifecycle-sdk.cpp",
    "connector_suite/modsecurity_connector_ci/tools/native_modsecurity_oracle.c",
    "connector_suite/modsecurity_connector_tests/active_header_case.c",
    "connector_suite/modsecurity_connector_tests/apache_header_semantics_probe.c",
    "connector_suite/modsecurity_connector_tests/apache_i12_mapper_probe.c",
    "connector_suite/modsecurity_connector_tests/apache_phase4_config_probe.c",
    "connector_suite/modsecurity_connector_tests/engine_http_request_stream_test.c",
    "connector_suite/modsecurity_connector_tests/engine_response_limit_test.c",
    "connector_suite/modsecurity_connector_tests/event_json_query_redaction_test.c",
    "connector_suite/modsecurity_connector_tests/event_json_utf8_smoke.c",
    "connector_suite/modsecurity_connector_tests/fixtures/lighttpd_i10_native.c",
    "connector_suite/modsecurity_connector_tests/fixtures/lighttpd_i10_sidecar.c",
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
    "connector_suite/modsecurity_connector_tests/haproxy_i10_spop_caller_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_request_authorization_contract_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_spop_request_target_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_spop_response_companion_backend_test.c",
    "connector_suite/modsecurity_connector_tests/haproxy_spop_response_companion_lifetime_test.c",
    "connector_suite/modsecurity_connector_tests/http_authorization_service_detached_worker_smoke.c",
    "connector_suite/modsecurity_connector_tests/http_authorization_service_peer_close_smoke.c",
    "connector_suite/modsecurity_connector_tests/http_authorization_service_response_companion_lifecycle_smoke.c",
    "connector_suite/modsecurity_connector_tests/http_authorization_service_trusted_binding_smoke.c",
    "connector_suite/modsecurity_connector_tests/intervention_normalization_test.c",
    "connector_suite/modsecurity_connector_tests/nginx_body_buffer_fixture/ngx_http_body_buffer_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/nginx_p3_header_injector_fixture/ngx_http_p3_header_injector_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/nginx_p3_header_observer_fixture/ngx_http_p3_header_observer_fixture_module.c",
    "connector_suite/modsecurity_connector_tests/private_event_file_smoke.c",
    "connector_suite/modsecurity_connector_tests/request_body_telemetry_test.c",
    "connector_suite/modsecurity_connector_tests/response_companion_client_test.c",
    "connector_suite/modsecurity_connector_tests/response_companion_transport_test.c",
    "connector_suite/modsecurity_connector_tests/runtime_parallel_transactions_probe.c",
    "connector_suite/modsecurity_connector_tests/test_nginx_cleanup_observation.c",
    "connector_suite/modsecurity_connector_tests/test_nginx_engine_call_budget.c",
    "connector_suite/modsecurity_connector_tests/test_resource_limits_hard_caps.c",
    "connector_suite/modsecurity_connector_tests/traefik_engine_worker_lifecycle_test.c",
    "connector_suite/modsecurity_connector_tests/traefik_i10_dispatcher_test.c",
    "connector_suite/modsecurity_connector_tests/traefik_i12_companion_invalid_outcome_probe.c",
    "connector_suite/modsecurity_connector_tests/traefik_i12_companion_metadata_probe.c",
    "connector_suite/modsecurity_connector_tests/traefik_i12_mse1_metadata_probe.c",
    "connector_suite/modsecurity_connector_tests/transaction_phase_contract_test.c",
    "connector_suite/modsecurity_connector_tests/transaction_phase_runtime_companion_test.c",
    "src/v3-api-smoke/v3_api_smoke.c",
    "tests/runners/protocol_acceptance_client.c",
)

HOST_FUNCTIONS = (
    "request_version",
    "observed_error_phase",
    "event_reason",
    "event_eos",
    "prepare_event",
    "event_sink_failed",
    "write_optional_late_event",
    "is_optional_late_event",
    "record_event_failure",
    "write_event",
    "companion_cancel_cause_from_error",
    "companion_cancel_and_close",
    "abort_context",
    "finish_context",
    "error_phase",
    "report_error",
    "apply_precommit_deny",
    "apply_precommit_redirect",
    "apply_precommit_decision",
    "fail_closed_precommit",
    "abort_response_stream",
    "fail_closed_postcommit",
    "fail_closed_request_phase",
    "apply_precommit_decision_or_fail_closed",
    "companion_result_is_forwardable",
    "companion_record_precommit_outcome",
    "companion_record_terminal_outcome",
    "companion_open_and_claim",
    "companion_commit",
    "process_companion_response_headers",
    "send_companion_response_chunk",
    "finish_companion_response",
    "handle_response_headers",
    "filter_request_payload",
    "filter_response_payload",
    "filter_http_payload",
    "finish_request",
    "finish_response",
    "filter_http_end",
    "filter_http_headers",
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
    bodies = []
    for suffix in HOST_FUNCTIONS:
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
# Helpers of Products that hold a response for Phase 4, keyed by the function
# they precede in the extraction. Older Products define none of them.
LIGHTTPD_NATIVE_HOLD_HELPERS = {
    "mod_msconnector_apply_decision": ("mod_msconnector_select_decision_status",),
    "mod_msconnector_handle_response_body": (
        "mod_msconnector_hold_response",
        "mod_msconnector_release_response",
    ),
    "mod_msconnector_handle_uri_clean": ("mod_msconnector_headers_exceed_limit",),
    "mod_msconnector_handle_response_start": (
        "mod_msconnector_process_response_headers",
        "mod_msconnector_append_response_body_range",
        "mod_msconnector_inspect_host_response",
    ),
}
# The Product compiles these only for a host with the stream hooks.
LIGHTTPD_NATIVE_STREAM_HOOK_HELPERS = frozenset({
    "mod_msconnector_append_response_body_range",
    "mod_msconnector_inspect_host_response",
})
LIGHTTPD_SIDECAR_FUNCTIONS = (
    "sidecar_shutdown_owned_socket",
    "sidecar_now_ms",
    "sidecar_remaining",
    "sidecar_wait",
    "sidecar_send_all_observed",
    "sidecar_send_all",
    "sidecar_recv_some_with_flags",
    "sidecar_recv_some",
    "sidecar_recv_some_or_eof",
    "sidecar_headers_release",
    "sidecar_write_error",
    "sidecar_record_failure_action",
    "sidecar_failure_error_class",
    "sidecar_exchange_state_init",
    "sidecar_release_request_spool",
    "sidecar_read_response_body",
    "sidecar_phase4_action",
    "sidecar_finish_strict_response",
    "sidecar_exchange_response",
    "sidecar_exchange_error",
    "sidecar_exchange",
)
LIGHTTPD_SIDECAR_CHUNKED_PREFIX = "sidecar_chunked_"
# Helpers of sidecar_read_response_body in source order, for the same Products.
LIGHTTPD_SIDECAR_HOLD_HELPERS = (
    "sidecar_send_response_chunk",
    "sidecar_hold_response_bytes",
    "sidecar_release_held_response",
    "sidecar_deliver_response_chunk",
    "sidecar_begin_response_hold",
)
# Helpers of sidecar_wait in source order. Older Products lack some of them.
LIGHTTPD_SIDECAR_WAIT_HELPERS = (
    "sidecar_client_socket_error",
    "sidecar_prepare_client_poll",
    "sidecar_client_poll_cancelled",
    "sidecar_wait_once",
    "sidecar_progress_for",
    "sidecar_progress_wait_begin",
    "sidecar_progress_wait_end",
    "sidecar_progress_add",
)


def defines_helper(definition, source: str, name: str) -> bool:
    """Tell whether a helper exists; a use without its definition fails closed."""
    try:
        definition(source, name)
    except AssertionError:
        if re.search(r"\b" + name + r"\s*\(", source):
            raise
        return False
    return True


def lighttpd_hold_helpers(definition, native: str, following: str) -> list[str]:
    """Extract the hold helpers that the Product defines before one function."""
    definitions = []
    for name in LIGHTTPD_NATIVE_HOLD_HELPERS.get(following, ()):
        if not defines_helper(definition, native, name):
            continue
        exact = definition(native, name)
        if name in LIGHTTPD_NATIVE_STREAM_HOOK_HELPERS:
            exact = (
                "#ifdef LIGHTTPD_MSCONNECTOR_STREAM_HOOK_ABI_VERSION\n"
                + exact + "\n#endif"
            )
        definitions.append(exact)
    return definitions


def lighttpd_native_definitions(definition, matching, native: str) -> str:
    definitions = []
    if defines_helper(definition, native, "mod_msconnector_process_response_headers"):
        definitions.append(
            "static handler_t mod_msconnector_process_response_headers("
            "request_st *r, void *p_d);"
        )
    for name in LIGHTTPD_NATIVE_FUNCTIONS:
        definitions += lighttpd_hold_helpers(definition, native, name)
        definitions.append(definition(native, name))
    for name in (
        "mod_msconnector_handle_uri_clean",
        "mod_msconnector_handle_response_start",
        "mod_msconnector_handle_request_reset",
    ):
        definitions += lighttpd_hold_helpers(definition, native, name)
        start = native.index("REQUEST_FUNC(" + name + ") {")
        opening = native.index("{", start)
        end = matching(native, opening, "{", "}")
        definitions.append(native[start : end + 1])
    return "\n".join(definitions)


def lighttpd_sidecar_types(definition, sidecar: str) -> str:
    types = sidecar[
        sidecar.index("typedef struct sidecar_options") : sidecar.index(
            "typedef struct sidecar_runtime_context"
        )
    ]
    types += sidecar[
        sidecar.index("typedef enum sidecar_failure_origin") : sidecar.index(
            "static uint64_t sidecar_now_ms"
        )
    ]
    types += sidecar[
        sidecar.index("typedef struct sidecar_exchange_payload") : sidecar.index(
            "static int sidecar_capture_request_endpoints"
        )
    ]
    # Newer Products pass the client progress to sidecar_exchange.
    if "sidecar_client_progress *progress" in definition(sidecar, "sidecar_exchange"):
        types += "#define SIDECAR_EXCHANGE_TAKES_PROGRESS 1\n"
        types += re.search(
            r"^#define SIDECAR_SLOW_CLIENT_BYTES_PER_MS .+\n", sidecar, re.MULTILINE
        )[0]
    return types


def lighttpd_sidecar_definitions(definition, sidecar: str) -> str:
    names = list(LIGHTTPD_SIDECAR_FUNCTIONS)

    def insert_defined(following: str, helpers: tuple[str, ...]) -> None:
        position = names.index(following)
        names[position:position] = [
            name for name in helpers if defines_helper(definition, sidecar, name)
        ]

    insert_defined("sidecar_wait", LIGHTTPD_SIDECAR_WAIT_HELPERS)
    # The immutable analysis fixture predates this additive refactor.
    # Include the exact productive helper only where its definition exists;
    # a call/prototype without its definition must still fail closed.
    optional = "sidecar_receive_response_chunk"
    insert_defined("sidecar_read_response_body", (optional,))
    # Chunked transfer coding helpers (B7) exist only in newer Products.
    # They precede their callers in source order and are extracted the
    # same way: every referenced helper must have its definition.
    chunked = sorted(
        set(re.findall(r"\b(" + LIGHTTPD_SIDECAR_CHUNKED_PREFIX + r"\w+)\s*\(", sidecar)),
        key=lambda name: sidecar.index(definition(sidecar, name)),
    )
    anchor = optional if optional in names else "sidecar_read_response_body"
    position = names.index(anchor)
    names[position:position] = chunked
    insert_defined("sidecar_read_response_body", LIGHTTPD_SIDECAR_HOLD_HELPERS)
    return "\n".join(definition(sidecar, name) for name in names)


def lighttpd_parts(
    native: str | None = None, sidecar: str | None = None
) -> dict[str, str]:
    """Preserve the existing exact productive lighttpd test extraction."""
    root = Path(__file__).resolve().parents[3]
    helper = runpy.run_path(
        str(root / _C_SOURCE_CONTRACT_PATH)
    )
    definition, matching = helper["function_definition"], helper["matching_delimiter"]
    result = {}
    if native is not None:
        result["native-lighttpd-definitions.inc"] = lighttpd_native_definitions(
            definition, matching, native
        )
    if sidecar is not None:
        result["native-lighttpd-sidecar-types.inc"] = lighttpd_sidecar_types(
            definition, sidecar
        )
        result["native-lighttpd-sidecar-definitions.inc"] = lighttpd_sidecar_definitions(
            definition, sidecar
        )
    return result


def write_lighttpd_includes(parts: dict[str, str], output: Path) -> dict[str, str]:
    allowed = {
        "native-lighttpd-definitions.inc",
        "native-lighttpd-sidecar-types.inc",
        "native-lighttpd-sidecar-definitions.inc",
    }
    if (
        not parts
        or not set(parts) <= allowed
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


def spop_runtime_unity_includes(product: Path) -> str:
    """Return include lines for the Parent SPOP runtime: main file, then modules."""
    root = Path(__file__).resolve().parents[3]
    helper = runpy.run_path(str(root / _SPOP_RUNTIME_SOURCE_PATH))
    return helper["runtime_unity_includes"](product / _SPOP_RUNTIME)


def common_runtime_unity_includes(product: Path) -> str:
    """Return include lines for the Parent Common runtime: main file, then modules."""
    root = Path(__file__).resolve().parents[3]
    helper = runpy.run_path(str(root / _COMMON_RUNTIME_SOURCE_PATH))
    return helper["runtime_unity_includes"](product / _COMMON_RUNTIME)


def spop_fixture_helper() -> str:
    """Read the exact extracted Framework helper used by the real caller fixture."""
    root = Path(__file__).resolve().parents[3]
    definition = runpy.run_path(
        str(root / _C_SOURCE_CONTRACT_PATH)
    )["function_definition"]
    source = (
        root
        / "connector_native_tests/connectors/haproxy/src/haproxy_spop_diagnostic_runtime.inc"
    ).read_text()
    return definition(source, "payload_has_set_var_blocked_true")
