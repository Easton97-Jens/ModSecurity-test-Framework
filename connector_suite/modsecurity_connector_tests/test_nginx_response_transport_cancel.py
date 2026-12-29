"""Compile the actual audit epilogue and Common FSM for interrupted neighbours."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_tests.c_source_contract import function_definition
from modsecurity_connector_tests.test_nginx_native_logging import (
    RETIREMENT_PREAMBLE, RETIREMENT_INCOMPLETE_SEAM, TRANSPORT_SEAM,
)

ROOT = connector_root()
SOURCE = source_path('connectors/nginx/src/ngx_http_modsecurity_log.c', root=ROOT)
HELPER = 'ngx_http_modsecurity_log_response_transport'

MAIN = r'''
int main(int argc, char **argv) {
    msconnector_transaction_profile profile = {
        .profile_id = 1U, .profile_name = "nginx", .connector_id = "nginx",
        .host_adapter_id = "nginx", .direct_phase_mask = MSCONNECTOR_TRANSACTION_PHASE_MASK_ALL,
        .strict_post_commit_action = 1, .private_default_binding = 1
    };
    ngx_http_modsecurity_ctx_t ctx = {0};
    read_event_t read_event = {0};
    read_event_t write_event = {0};
    connection_t connection = {.error = 1, .read = &read_event, .write = &write_event};
    ngx_pool_t pool = {0};
    ngx_http_request_t request = {&connection, &pool, 499, {200}};
    if (argc != 2) return 2;
    if (msconnector_transaction_contract_init(&ctx.contract, &profile,
            "transport", "nginx", "nginx", MSCONNECTOR_TRANSACTION_MODE_SAFE, 1U) != 0) return 3;
    for (int phase = MSCONNECTOR_PHASE_REQUEST_HEADERS; phase <= MSCONNECTOR_PHASE_REQUEST_BODY; ++phase) {
        if (msconnector_transaction_contract_begin_phase(&ctx.contract, phase, 2U) != 0 ||
            msconnector_transaction_contract_complete_phase(&ctx.contract, phase, 3U) != 0) return 4;
    }
    ctx.r = &request; ctx.lifetime.pool = &pool; ctx.modsec_transaction = &ctx;
    ctx.contract_initialized = 1; ctx.request_body_processed = 1;
    if (strcmp(argv[1], "eof") == 0) { connection.error = 0; read_event.eof = 1; }
    if (strcmp(argv[1], "read-error") == 0) { connection.error = 0; read_event.error = 1; }
    if (strcmp(argv[1], "no-status") == 0) request.err_status = 0;
    if (strcmp(argv[1], "no-transport") == 0) connection.error = 0;
    if (strcmp(argv[1], "upstream") == 0) request.err_status = 502;
    if (strncmp(argv[1], "quic-", 5) == 0) {
        request.err_status = 0; request.headers_out.status = 0;
        connection.error = 0; connection.quic = &connection; connection.close = 1;
        read_event.error = 1; read_event.eof = 1; write_event.error = 1;
        if (strcmp(argv[1], "quic-no-close") == 0) connection.close = 0;
        if (strcmp(argv[1], "quic-no-write-error") == 0) write_event.error = 0;
    }
    if ((strcmp(argv[1], "prior-failure") == 0 || strcmp(argv[1], "quic-prior-failure") == 0) &&
        msconnector_transaction_contract_fail(&ctx.contract, MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT, 4U) != 0) return 5;
    if (strcmp(argv[1], "complete") == 0) {
        for (int phase = MSCONNECTOR_PHASE_RESPONSE_HEADERS; phase <= MSCONNECTOR_PHASE_RESPONSE_BODY; ++phase) {
            if (msconnector_transaction_contract_begin_phase(&ctx.contract, phase, 5U) != 0 ||
                msconnector_transaction_contract_complete_phase(&ctx.contract, phase, 6U) != 0) return 6;
        }
    }
    const int first = ngx_http_modsecurity_log_context(&ctx);
    const int second = ngx_http_modsecurity_log_context(&ctx);
    const unsigned mask = ctx.contract.completed_phase_mask;
    const int cancelled = ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_CLIENT_CANCEL;
    const int phase_error = ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_PHASE_SEQUENCE;
    const int prior_error = ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT;
    const int healthy = ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE;
    const int cleanup = msconnector_transaction_contract_cleanup(&ctx.contract, 9U);
    printf("{\"first\":%d,\"second\":%d,\"mask\":%u,\"cancelled\":%d,"
        "\"phase_error\":%d,\"prior_error\":%d,\"healthy\":%d,\"cleanup\":%d,"
        "\"native_calls\":%d,\"diagnostics\":%d}\n", first, second, mask,
        cancelled, phase_error, prior_error, healthy, cleanup, native_calls, diagnostics);
    return 0;
}
'''


class NativeResponseTransportCancellationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        source = SOURCE.read_text(encoding='utf-8')
        preamble = RETIREMENT_PREAMBLE.replace(
            'typedef struct { void *log; } connection_t;',
            'typedef struct { int eof, error; } read_event_t;\n'
            'typedef struct { void *log; int error; read_event_t *read; int close;\n'
            '    void *quic; read_event_t *write; } connection_t;\n'
            '#define NGX_HTTP_V3 1')
        preamble = preamble.replace(
            'typedef struct { connection_t *connection; ngx_pool_t *pool; } ngx_http_request_t;',
            'typedef unsigned long ngx_uint_t;\n'
            'typedef struct { connection_t *connection; ngx_pool_t *pool; ngx_uint_t err_status;\n'
            '    struct { ngx_uint_t status; } headers_out; } ngx_http_request_t;\n'
            '#define NGX_HTTP_CLIENT_CLOSED_REQUEST 499')
        preamble = preamble.replace(
            'int contract_initialized, logged, native_logging_failed;',
            'int contract_initialized, logged, native_logging_failed, request_body_processed;')
        definitions = '\nstatic int transport_calls;\n' + TRANSPORT_SEAM + RETIREMENT_INCOMPLETE_SEAM
        if 'static void\n' + HELPER + '(' in source:
            definitions += '\nstatic void\n' + function_definition(source, HELPER)
        definitions += '\n' + '\n'.join('static ngx_int_t\n' + function_definition(source, name)
            for name in ('ngx_http_modsecurity_logging_failure', 'ngx_http_modsecurity_log_context'))
        temporary = tempfile.TemporaryDirectory(prefix='nginx-response-transport-', dir=os.environ.get('RUNNER_TEMP'))
        cls.addClassCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        fixture = directory/'transport.c'
        fixture.write_text(preamble + definitions + MAIN, encoding='utf-8')
        cls.binary = directory/'transport'
        command = shlex.split(os.environ.get('CC', 'cc')) + [
            '-std=c17', '-Wall', '-Wextra', '-Werror', '-ffunction-sections', '-fdata-sections',
            '-Wl,--gc-sections', '-I', str(source_path('common/include', root=ROOT)), str(fixture),
            str(source_path('common/src/transaction_state.c', root=ROOT)), '-o', str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        if result.returncode:
            raise AssertionError('actual native audit/Common fixture did not compile:\n' + result.stderr[-4000:])

    def observe(self, name: str) -> dict:
        result = subprocess.run([str(self.binary), name], capture_output=True, text=True, timeout=5, check=True)
        return json.loads(result.stdout)

    def test_closed_transport_is_cancelled_without_inventing_response_phases(self) -> None:
        for name in ('error', 'eof', 'read-error', 'quic-close'):
            with self.subTest(name=name):
                result = self.observe(name)
                self.assertEqual((result['first'], result['second'], result['cancelled'], result['phase_error']), (0, 0, 1, 0))
                self.assertEqual((result['mask'], result['cleanup'], result['native_calls'], result['diagnostics']), (3, 0, 1, 0))

    def test_missing_host_witnesses_keep_the_strict_phase_failure(self) -> None:
        for name in ('no-status', 'no-transport', 'upstream', 'quic-no-close', 'quic-no-write-error'):
            with self.subTest(name=name):
                result = self.observe(name)
                self.assertEqual((result['first'], result['cancelled'], result['phase_error'], result['mask']), (-1, 0, 1, 3))

    def test_existing_native_failure_is_not_relabelled_as_cancellation(self) -> None:
        for name in ('prior-failure', 'quic-prior-failure'):
            with self.subTest(name=name):
                result = self.observe(name)
                self.assertEqual((result['prior_error'], result['cancelled'], result['phase_error'], result['native_calls']), (1, 0, 0, 1))

    def test_completed_response_and_once_only_audit_remain_healthy(self) -> None:
        result = self.observe('complete')
        self.assertEqual((result['healthy'], result['cancelled'], result['mask'], result['native_calls'], result['cleanup']), (1, 0, 15, 1, 0))
