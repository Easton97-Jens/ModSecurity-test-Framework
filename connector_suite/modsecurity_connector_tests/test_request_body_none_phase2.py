"""Regression contract for Phase 2 when request-body buffering is disabled."""
from modsecurity_test_framework.connector_context import source_path
from modsecurity_connector_ci.lib.common_runtime_source import read_common_runtime
from modsecurity_connector_tests.c_source_contract import function_definition


SOURCE = read_common_runtime()


def test_body_mode_none_finishes_modsecurity_request_body_phase() -> None:
    none_branch = SOURCE.index(
        "runtime->body_policy.request_body_mode == MSCONNECTOR_BODY_MODE_NONE",
        SOURCE.index("static int begin_request_body_processing"),
    )
    buffered_branch = SOURCE.index(
        "runtime->body_policy.request_body_mode == MSCONNECTOR_BODY_MODE_BUFFERED",
        none_branch,
    )
    branch = SOURCE[none_branch:buffered_branch]

    assert "msconnector_runtime_transaction_finish_request_body" in branch
    assert "mark_flow(transaction, MSCONNECTOR_PHASE_REQUEST_BODY" not in branch


def test_finish_request_body_does_not_skip_none_mode() -> None:
    finish_body = function_definition(
        SOURCE, "msconnector_runtime_transaction_finish_request_body"
    )
    finish_in_engine = function_definition(SOURCE, "finish_request_body_in_engine")

    assert "!finish_request_body_in_engine(transaction, decision, error)" in finish_body
    assert "msconnector_modsecurity_finish_request_body(" in finish_in_engine
    for definition in (finish_body, finish_in_engine):
        assert "MSCONNECTOR_BODY_MODE_NONE" not in definition
    assert finish_body.index("finish_request_body_in_engine(") < finish_body.index(
        "transaction->request_body.finished = 1;"
    )

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)
