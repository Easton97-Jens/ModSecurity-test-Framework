"""Focused source contract checks for the HAProxy transaction adapter."""
from modsecurity_test_framework.connector_context import connector_root, source_path

from modsecurity_connector_tests.c_source_contract import function_definition


SOURCE = (
    connector_root()
    / "connectors"
    / "haproxy"
    / "src"
    / "haproxy_modsecurity_binding.c"
).read_text(encoding="utf-8")



TRANSPORT_HEADER = (
    connector_root()
    / "common"
    / "runtime"
    / "response_companion_transport.h"
).read_text(encoding="utf-8")


def test_mapping_rejection_is_terminal_and_not_ignored() -> None:
    request_start = SOURCE.index("static int validate_common_mapped_request(")
    request_end = SOURCE.index("static int begin_transaction_protocol(", request_start)
    request_mapper = SOURCE[request_start:request_end]
    assert "haproxy_modsecurity_map_owned_request" in request_mapper
    assert "return 0;" in request_mapper
    assert "common request mapper validation skipped" not in request_mapper

    response_helper_start = SOURCE.index("static int map_response_for_transaction(")
    response_helper_end = SOURCE.index(
        "static int add_response_headers(", response_helper_start
    )
    response_mapper = SOURCE[response_helper_start:response_helper_end]
    response_start = SOURCE.index(
        "int haproxy_modsecurity_transaction_process_response_headers("
    )
    response_end = SOURCE.index(
        "int haproxy_modsecurity_transaction_append_response_body_chunk(",
        response_start,
    )
    response_stage = SOURCE[response_start:response_end]
    assert "haproxy_modsecurity_map_owned_response" in response_mapper
    assert "transaction_failure(transaction, decision, MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR" in response_mapper
    failure = function_definition(SOURCE, "transaction_failure")
    retained = function_definition(SOURCE, "retain_transaction_failure")
    assert "retain_transaction_failure(transaction, decision, error_class)" in failure
    assert "msconnector_transaction_contract_fail(&transaction->contract, error_class, 0U)" in retained
    assert "if (!map_response_for_transaction(transaction, response, decision))" in response_stage
    assert "return 1;" in response_stage
    assert "common response mapper validation skipped" not in response_mapper


def test_body_chunks_use_full_chunks_and_contract_phases() -> None:
    assert "request body exceeds Common limit" not in SOURCE
    assert "response body exceeds Common limit" not in SOURCE
    assert "SIZE_MAX - (size_t)body_len" in SOURCE
    assert "msconnector_transaction_contract_begin_phase" in SOURCE
    assert "msconnector_transaction_contract_complete_phase" in SOURCE
    assert "msconnector_transaction_contract_record_body" in SOURCE


def test_body_preconditions_are_shared_without_changing_phase_specific_messages() -> None:
    helper_start = SOURCE.index("static int validate_body_preconditions(")
    helper_end = SOURCE.index("static int append_body_chunk(", helper_start)
    helper = SOURCE[helper_start:helper_end]
    append_start = SOURCE.index("static int append_body_chunk(")
    append_end = SOURCE.index("static int finish_body(", append_start)
    finish_start = append_end
    finish_end = SOURCE.index("static int load_rules_file(", finish_start)
    append = SOURCE[append_start:append_end]
    finish = SOURCE[finish_start:finish_end]

    assert "phase->missing_message" in helper
    assert "phase->headers_required_message" in helper
    assert "body_processed_message" in helper
    assert append.count("validate_body_preconditions(transaction, decision, phase,") == 1
    assert finish.count("validate_body_preconditions(transaction, decision, phase,") == 1
    assert "phase->append_after_eos_message" in append
    assert "phase->finish_once_message" in finish


def test_body_accounting_precedes_the_native_engine_sink() -> None:
    start = SOURCE.index("static int append_body_chunk(")
    end = SOURCE.index("static int finish_body(", start)
    body_append = SOURCE[start:end]
    common_record = body_append.index(
        "msconnector_transaction_contract_record_body(&transaction->contract,"
    )
    native_append = body_append.index("phase->append_body(transaction->transaction")

    assert common_record < native_append
    assert "MSCONNECTOR_TRANSACTION_TRANSITION_OK" in body_append[common_record:native_append]
    assert "Common body phase is not active" in body_append
    assert "Common body accounting failed" in body_append
    assert "MSCONNECTOR_TRANSACTION_ERROR_PHASE_SEQUENCE" in body_append
    assert "MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE" in body_append[native_append:]
    assert "(void)msconnector_transaction_contract_record_body" not in body_append


def test_body_eos_requires_the_same_active_common_phase_before_native_finish() -> None:
    start = SOURCE.index("static int finish_body(")
    end = SOURCE.index("static int load_rules_file(", start)
    body_finish = SOURCE[start:end]
    phase_check = body_finish.index("Common body phase is not active before EOS")
    native_finish = body_finish.index("phase->finish_body(transaction->transaction)")

    assert phase_check < native_finish
    assert "MSCONNECTOR_TRANSACTION_ERROR_PHASE_SEQUENCE" in body_finish[:native_finish]
    assert "MSCONNECTOR_TRANSACTION_ERROR_INVALID_ENGINE_RESPONSE" in body_finish[native_finish:]
    assert "contract_phase, 0U" in body_finish


def test_common_decision_recording_failures_propagate_to_host_callbacks() -> None:
    helper_start = SOURCE.index("static int record_contract_decision(")
    helper_end = SOURCE.index("static int begin_contract_phase(", helper_start)
    helper = SOURCE[helper_start:helper_end]
    assert "return msconnector_transaction_contract_record_decision(" in helper
    assert "(void)msconnector_transaction_contract_record_decision" not in helper

    p1_start = SOURCE.index("static int begin_transaction_protocol(")
    p1_end = SOURCE.index("int haproxy_modsecurity_transaction_begin_request_with_profile(", p1_start)
    p1 = SOURCE[p1_start:p1_end]
    p3_start = SOURCE.index("int haproxy_modsecurity_transaction_process_response_headers(")
    p3_end = SOURCE.index("int haproxy_modsecurity_transaction_append_response_body_chunk(", p3_start)
    p3 = SOURCE[p3_start:p3_end]
    body_start = SOURCE.index("static int finish_body(")
    body_end = SOURCE.index("static int load_rules_file(", body_start)
    body_finish = SOURCE[body_start:body_end]

    assert "failed to record Common P1 decision" in p1
    assert "failed to record Common P3 decision" in p3
    assert "failed to record Common body decision" in body_finish
    assert p1.count("record_contract_decision(transaction, decision)") == 1
    assert p3.count("record_contract_decision(transaction, decision)") == 1
    assert body_finish.count("record_contract_decision(transaction, decision)") == 1


def test_htx_selects_its_own_canonical_profile() -> None:
    htx_source = (
        connector_root()
        / "connectors"
        / "haproxy"
        / "htx-overlay"
        / "haproxy_modsecurity_htx_filter.c"
    ).read_text(encoding="utf-8")
    assert "haproxy_modsecurity_transaction_begin_request_with_profile" in SOURCE
    assert '"haproxy-htx"' in SOURCE
    assert "haproxy_modsecurity_transaction_begin_request_with_profile" in htx_source
    assert '"haproxy-htx"' in htx_source


def test_htx_uses_direct_request_and_response_routes() -> None:
    start = SOURCE.index("static int profile_has_haproxy_phase_routes(")
    end = SOURCE.index("int haproxy_modsecurity_transaction_begin_request(", start)
    profile_validation = SOURCE[start:end]
    assert "if (!profile_has_haproxy_phase_routes(profile)) {" in profile_validation
    assert "MSCONNECTOR_TRANSACTION_PHASE_ROUTE_DIRECT" in profile_validation
    assert "required direct P1/P2 and owned P3/P4 routes" in profile_validation
    self_test = source_path("connectors/haproxy/src/haproxy_modsecurity_binding_self_test.c").read_text(encoding="utf-8")
    direct_lifecycle = function_definition(self_test, "run_direct_body_lifecycle")
    assert '"haproxy-htx"' in direct_lifecycle
    assert "test->observed" in direct_lifecycle
    assert "test->transaction" in direct_lifecycle
    assert "haproxy_modsecurity_transaction_abort(transaction);" in self_test


def test_finish_reports_incomplete_contract_before_cleanup() -> None:
    finish_start = SOURCE.index("int haproxy_modsecurity_transaction_finish(")
    finish_end = SOURCE.index("void haproxy_modsecurity_transaction_abort(", finish_start)
    finish_path = SOURCE[finish_start:finish_end]
    assert "msconnector_transaction_contract_finish" in finish_path
    assert "msc_process_logging(transaction->transaction)" in finish_path
    assert "msconnector_native_phase_succeeded(logging_result)" in finish_path
    assert "transaction_cleanup(transaction, 0)" in finish_path
    assert "return result;" in finish_path


















def test_htx_companion_registers_request_data_filter_for_p2_and_eos() -> None:
    """Companion mode must expose the native request EOS callback without a second engine."""
    source = (
        connector_root()
        / "connectors"
        / "haproxy"
        / "htx-overlay"
        / "haproxy_modsecurity_htx_filter.c"
    ).read_text(encoding="utf-8")
    # Request P2/EOS registration is authoritative in the request-header
    # handler.  The generic HTTP-header dispatcher only selects request versus
    # response and must not be treated as the companion implementation.
    companion_start = source.index(
        "static int haproxy_modsecurity_htx_handle_request_headers("
    )
    companion_start = source.index("if (ctx->companion.mode) {", companion_start)
    companion_end = source.index(
        "    if (haproxy_modsecurity_htx_capture_request_headers",
        companion_start,
    )
    companion_path = source[companion_start:companion_end]
    assert "register_data_filter(s, msg->chn, filter);" in companion_path
    assert "request EOS" in companion_path










LIFETIME_SCENARIO_IDS = ("response_headers", "response_eos")






def test_htx_early_response_uses_common_phase_error_path() -> None:
    htx_source = (
        connector_root()
        / "connectors"
        / "haproxy"
        / "htx-overlay"
        / "haproxy_modsecurity_htx_filter.c"
    ).read_text(encoding="utf-8")
    assert "response_started_before_request_eos" not in htx_source
    # Response processing is owned by the response-header handler; the generic
    # dispatcher only routes the callback and is not the phase implementation.
    response_headers = htx_source[htx_source.index(
        "static int haproxy_modsecurity_htx_handle_response_headers") :
        htx_source.index("static int haproxy_modsecurity_htx_handle_request_headers")]
    assert "haproxy_modsecurity_htx_process_response_headers(s, filter, msg)" in response_headers
    assert "leave this response uninspected" not in response_headers


def test_binding_keeps_one_validated_transaction_id_for_common_and_native() -> None:
    helper_start = SOURCE.index("static int copy_valid_haproxy_transaction_id(")
    helper_end = SOURCE.index("static void init_decision(", helper_start)
    helper = SOURCE[helper_start:helper_end]
    assert "bounded_cstring_length(value, out_size, &length)" in helper
    assert "msconnector_transaction_contract_validate_transaction_id_bytes(value," in helper

    begin_start = SOURCE.index("static int begin_request_with_scope(")
    begin_end = SOURCE.index("int haproxy_modsecurity_transaction_begin_request(", begin_start)
    begin = SOURCE[begin_start:begin_end]
    assert "invalid HAProxy transaction id" in begin
    assert "create_request_transaction_with_id(engine->modsec," in begin
    assert "engine->rules, created->request_id)" in begin

    self_test = source_path("connectors/haproxy/src/haproxy_modsecurity_binding_self_test.c").read_text(encoding="utf-8")
    assert "run_request_id_boundary_self_test" in self_test
    assert "maximum-length transaction id" in self_test
    assert "overlong transaction id" in self_test
    assert "control-character transaction id" in self_test



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    for name, value in sorted(globals().items()):
        if name.startswith("test_") and callable(value):
            value()
    print("HAProxy transaction contract binding tests: PASS")
