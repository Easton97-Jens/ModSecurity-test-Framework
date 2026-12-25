"""Focused static contracts for the fail-closed paths of the HTX filter."""
from modsecurity_test_framework.connector_context import connector_root, source_path

import unittest

from modsecurity_connector_tests.c_source_contract import function_definition, holds_responses

HOLDS_RESPONSES = holds_responses(connector_root())
SOURCE = source_path("connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c")
class HtxFilterFailClosedContractTest(unittest.TestCase):
    def test_filter_opens_no_socket_of_its_own(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertNotIn("response-companion", source)
        self.assertNotIn("socket(", source)
        self.assertNotIn("send(", source)
        self.assertNotIn("recv(", source)

    def test_header_and_body_failures_have_host_actions(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn("haproxy_modsecurity_htx_fail_closed_precommit", source)
        self.assertIn("haproxy_modsecurity_htx_fail_closed_postcommit", source)
        self.assertIn('"request headers"', source)
        self.assertIn('"request body"', source)
        self.assertIn('"response body"', source)
        self.assertIn("http_reply_and_close(s, (short)status", source)
        self.assertIn("stream_shutdown(s, SF_ERR_KILLED)", source)

    def test_missing_phase_endings_and_direct_p3_fail_closed(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn("response headers without request transaction", source)
        self.assertIn("request body eos without request phase", source)
        self.assertIn("response body eos without response phase", source)
        self.assertIn("duplicate request body eos", source)
        self.assertIn("duplicate response body eos", source)

    def test_direct_disruptive_precommit_decisions_never_disable_and_forward(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn(
            "haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed",
            source,
        )
        self.assertIn('"request disruptive decision"', source)
        self.assertIn('"request-body disruptive decision"', source)
        self.assertIn('"response-header disruptive decision"', source)
        self.assertIn(
            "every other case receives the deterministic 500 path",
            source,
        )

    def test_direct_phase4_safe_is_log_only_and_strict_requests_abort(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn('host_action = action == MSCONNECTOR_LATE_INTERVENTION_LOG_ONLY', source)
        self.assertIn('? "log_only" : "abort_connection"', source)
        self.assertIn("if (late_action != MSCONNECTOR_LATE_INTERVENTION_LOG_ONLY)", source)
        self.assertIn("MSCONNECTOR_PHASE4_MODE_STRICT", source)
        self.assertIn("stream_shutdown(s, SF_ERR_KILLED)", source)

    def test_direct_headers_use_common_limits_and_reject_embedded_nuls(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn("MSCONNECTOR_MAX_HEADER_NAME_LENGTH", source)
        self.assertIn("MSCONNECTOR_MAX_HEADER_VALUE_LENGTH", source)
        self.assertIn("MSCONNECTOR_MAX_TOTAL_HEADER_BYTES", source)
        self.assertIn("total_header_bytes", source)
        self.assertIn("memchr(name.ptr, '\\0', name.len)", source)
        self.assertIn("memchr(value.ptr, '\\0', value.len)", source)
        self.assertNotIn("HAPROXY_MODSECURITY_HTX_MAX_HEADER_BYTES", source)

    def test_request_phase_is_single_and_uses_host_generated_identity(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn('"duplicate request headers"', source)
        self.assertIn(
            '"haproxy-htx-%llu-%u"' if HOLDS_RESPONSES else '"haproxy-htx-%u"', source)
        self.assertNotIn('strcasecmp(header->name, "x-request-id")', source)

    def test_legitimate_bounded_body_path_remains_forward_first(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn("return (int)len;", source)

    def test_postcommit_body_failure_never_reports_borrowed_slice_as_forwarded(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn(
            'haproxy_modsecurity_htx_fail_closed_postcommit(s, ctx, "response body");\n'
            '        return -1;',
            source,
        )
        # The postcommit path closes through the shared abort helper.
        self.assertIn("haproxy_modsecurity_htx_abort_response_stream(s);",
                      function_definition(source, "haproxy_modsecurity_htx_fail_closed_postcommit"))
        self.assertIn("stream_shutdown(s, SF_ERR_KILLED)",
                      function_definition(source, "haproxy_modsecurity_htx_abort_response_stream"))
        self.assertGreaterEqual(source.count("if (ctx->lifecycle.disabled)"), 4)

# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
