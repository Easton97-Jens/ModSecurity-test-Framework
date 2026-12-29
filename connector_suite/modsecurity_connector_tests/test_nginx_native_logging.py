"""Compile the actual native audit epilogue with controlled API/host boundaries."""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition

ROOT = connector_root()
SOURCE = source_path('connectors/nginx/src/ngx_http_modsecurity_log.c', root=ROOT)
PREAMBLE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "msconnector/native_result.h"
#include "msconnector/transaction_contract.h"
typedef int ngx_int_t;
typedef struct { int unused; } ngx_pool_t;
typedef struct ngx_http_modsecurity_conf_s ngx_http_modsecurity_conf_t;
typedef ngx_pool_t *ngx_http_modsecurity_pcre_pool_snapshot_t;
typedef struct { void *log; } connection_t;
typedef struct { connection_t *connection; ngx_pool_t *pool; } ngx_http_request_t;
typedef struct {
    msconnector_transaction_contract contract;
    void *modsec_transaction;
    ngx_http_request_t *r;
    struct {
        ngx_pool_t *pool;
        const ngx_http_modsecurity_conf_t *conf;
        const char *cleanup_method;
        const char *cleanup_uri;
    } lifetime;
    int contract_initialized, logged, native_logging_failed;
} ngx_http_modsecurity_ctx_t;
enum { NGX_OK = 0, NGX_ERROR = -1, NGX_LOG_ERR = 4 };
static ngx_http_modsecurity_ctx_t context;
static ngx_http_request_t *active_request;
static int raw_result = 1, finish_result, calls, finishes, failures, diagnostics;
static int restores, reenter, nested_result = 99, no_context, technical_events, transport_calls;
static int incomplete_audits, incomplete_result;
static ngx_int_t ngx_http_modsecurity_log_technical_failure(ngx_http_request_t *r,
        ngx_http_modsecurity_ctx_t *ctx, enum msconnector_phase phase,
        msconnector_transaction_error_class cause, ngx_int_t http_status) {
    if (r == NULL || ctx == NULL || phase != MSCONNECTOR_PHASE_LOGGING ||
        cause == MSCONNECTOR_TRANSACTION_ERROR_NONE || http_status != 0) abort();
    ++technical_events;
    return NGX_OK;
}
static ngx_int_t ngx_http_modsecurity_log_handler(ngx_http_request_t *request);
static ngx_int_t ngx_http_modsecurity_log_context(ngx_http_modsecurity_ctx_t *ctx);
static ngx_int_t ngx_http_modsecurity_log_request_contexts(ngx_http_request_t *r) {
    if (r == NULL) return NGX_ERROR;
    return no_context ? NGX_OK : ngx_http_modsecurity_log_context(&context);
}
static void ngx_log_error(int level, void *log, int error, const char *format, ...) {
    (void)level; (void)log; (void)error; (void)format; ++diagnostics;
}
int msconnector_transaction_contract_finish(msconnector_transaction_contract *contract, uint64_t now) {
    (void)contract; (void)now; ++finishes; return finish_result;
}
int msconnector_transaction_contract_fail(msconnector_transaction_contract *contract,
        msconnector_transaction_error_class cause, uint64_t now) {
    (void)now; ++failures; contract->error_class = cause;
    return MSCONNECTOR_TRANSACTION_TRANSITION_OK;
}
static ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *pool) { return pool; }
static void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *pool) { (void)pool; ++restores; }
static int msc_process_logging(void *transaction) {
    (void)transaction; ++calls;
    if (reenter && calls == 1) { nested_result = ngx_http_modsecurity_log_handler(active_request); }
    return raw_result;
}
'''
# Native transport classification has its own regressions. This seam checks
# the logging call boundary while the transaction is still live.
TRANSPORT_SEAM = r'''
static void ngx_http_modsecurity_log_request_body_transport(ngx_http_modsecurity_ctx_t *ctx) {
    if (ctx == NULL || ctx->modsec_transaction == NULL || !ctx->logged ||
        !ctx->native_logging_failed || transport_calls) abort();
    ++transport_calls;
}
'''
RESPONSE_TRANSPORT_SEAM = r'''
static int response_transport_calls;
static void ngx_http_modsecurity_log_response_transport(ngx_http_modsecurity_ctx_t *ctx) {
    if (ctx == NULL || ctx->modsec_transaction == NULL || !ctx->logged ||
        !ctx->native_logging_failed || response_transport_calls) abort();
    ++response_transport_calls;
}
'''
# The audit of an incomplete response has its own compiled regression below.
INCOMPLETE_SEAM = r'''
static ngx_int_t ngx_http_modsecurity_audit_incomplete_response(ngx_http_modsecurity_ctx_t *ctx) {
    if (ctx == NULL || ctx->modsec_transaction == NULL || finishes || calls) abort();
    ++incomplete_audits;
    return incomplete_result;
}
'''
MAIN = r'''
int main(int argc, char **argv) {
    connection_t connection = {NULL};
    ngx_pool_t pool = {0};
    ngx_http_request_t request = {&connection, &pool};
    int first, second;
    if (argc != 3) { return 2; }
    raw_result = (int)strtol(argv[2], NULL, 10);
    active_request = &request;
    context.modsec_transaction = &context;
    context.contract_initialized = 1;
    context.r = &request;
    context.lifetime.pool = &pool;
    if (strcmp(argv[1], "cleanup") == 0) { request.pool = NULL; }
    if (strcmp(argv[1], "missing") == 0) { context.modsec_transaction = NULL; }
    if (strcmp(argv[1], "disabled") == 0) { no_context = 1; }
    if (strcmp(argv[1], "reentry") == 0) { reenter = 1; }
    if (strcmp(argv[1], "sequence") == 0) { finish_result = MSCONNECTOR_TRANSACTION_TRANSITION_INVALID; }
    if (strcmp(argv[1], "prior") == 0) { context.contract.error_class = MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL; }
    if (strcmp(argv[1], "null-request") == 0) { active_request = NULL; }
    if (strcmp(argv[1], "incomplete-failed") == 0) { incomplete_result = NGX_ERROR; }
    first = ngx_http_modsecurity_log_handler(active_request);
    second = ngx_http_modsecurity_log_handler(active_request);
    printf("{\"first\":%d,\"second\":%d,\"calls\":%d,\"finishes\":%d,"
        "\"failures\":%d,\"diagnostics\":%d,\"restores\":%d,\"nested\":%d,"
        "\"logged\":%d,\"failed\":%d,\"cause\":%d,\"technical_events\":%d,\"transport_calls\":%d,\"incomplete_audits\":%d}\n",
        first, second, calls, finishes, failures, diagnostics, restores, nested_result,
        context.logged, context.native_logging_failed, context.contract.error_class, technical_events, transport_calls,
        incomplete_audits);
    return 0;
}
'''


class NativeLoggingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compiler = shlex.split(os.environ.get("CC", "cc"))
        if not compiler or shutil.which(compiler[0]) is None:
            raise RuntimeError("a C compiler is required for native logging regressions")
        temporary = tempfile.TemporaryDirectory(prefix="nginx-audit-", dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        cls.binary = directory / "audit"
        source = SOURCE.read_text(encoding="utf-8")
        cls.has_transport = "ngx_http_modsecurity_log_request_body_transport(ctx)" in function_definition(
            source, "ngx_http_modsecurity_log_context")
        transport = TRANSPORT_SEAM if cls.has_transport else ""
        if "ngx_http_modsecurity_log_response_transport(ctx)" in source:
            transport += RESPONSE_TRANSPORT_SEAM
        functions = ("ngx_http_modsecurity_logging_failure", "ngx_http_modsecurity_log_context",
                     "ngx_http_modsecurity_log_handler")
        fixture = directory / "audit.c"
        fixture.write_text(PREAMBLE + transport + INCOMPLETE_SEAM + "\n" + "\n".join(
            "static ngx_int_t\n" + function_definition(source, name) for name in functions
        ) + MAIN, encoding="utf-8")
        result = subprocess.run(compiler + ["-std=c17", "-Wall", "-Wextra", "-Werror",
            "-I", str(source_path('common/include', root=ROOT)), str(fixture), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30, check=False)
        if result.returncode:
            raise AssertionError("native audit fixture failed to compile:\n" + result.stderr[-4000:])

    def case(self, scenario: str = "normal", result: int = 1) -> dict:
        run = subprocess.run([str(self.binary), scenario, str(result)],
                             capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_transport_observation_precedes_finish_once_with_live_native_owner(self) -> None:
        if not self.has_transport:
            self.skipTest("selected Parent has no request-body transport logging hook")
        for mode, expected in (("normal", 1), ("reentry", 1), ("missing", 0), ("disabled", 0)):
            with self.subTest(mode=mode):
                self.assertEqual(self.case(mode)["transport_calls"], expected)
        source = SOURCE.read_text(encoding="utf-8")
        function = function_definition(source, "ngx_http_modsecurity_log_context")
        self.assertLess(function.index("ngx_http_modsecurity_log_request_body_transport(ctx)"),
                        function.index("msconnector_transaction_contract_finish("))

    def test_success_is_one_native_call_and_one_completion(self) -> None:
        event = self.case()
        self.assertEqual((event["first"], event["second"]), (0, 0))
        self.assertEqual((event["calls"], event["finishes"], event["restores"]), (1, 1, 1))
        self.assertEqual((event["logged"], event["failed"]), (1, 0))
        self.assertEqual(event["technical_events"], 0)

    def test_zero_negative_and_undocumented_positive_are_persistent_failures(self) -> None:
        for native in (0, -1, -2, 2, 99):
            with self.subTest(native=native):
                event = self.case(result=native)
                self.assertEqual((event["first"], event["second"]), (-1, -1))
                self.assertEqual((event["calls"], event["restores"]), (1, 1))
                self.assertEqual((event["failed"], event["failures"], event["diagnostics"]), (1, 1, 1))
                self.assertEqual(event["technical_events"], 1)

    def test_missing_native_transaction_is_not_dereferenced_or_retried(self) -> None:
        event = self.case("missing")
        self.assertEqual((event["first"], event["second"]), (-1, -1))
        self.assertEqual((event["calls"], event["finishes"]), (0, 0))
        self.assertEqual(event["diagnostics"], 1)

    def test_native_success_does_not_repair_failed_contract_completion(self) -> None:
        event = self.case("sequence")
        self.assertEqual((event["first"], event["second"]), (-1, -1))
        self.assertEqual((event["calls"], event["finishes"]), (1, 1))
        self.assertEqual(event["failed"], 1)

    def test_incomplete_response_is_audited_once_before_the_logging_phase(self) -> None:
        self.assertEqual(self.case()["incomplete_audits"], 1)
        self.assertEqual(self.case("missing")["incomplete_audits"], 0)
        event = self.case("incomplete-failed")
        self.assertEqual((event["first"], event["second"]), (-1, -1))
        self.assertEqual((event["incomplete_audits"], event["calls"], event["finishes"]), (1, 1, 1))
        self.assertEqual((event["failed"], event["technical_events"]), (1, 1))

    def test_existing_failure_class_survives_native_audit_failure(self) -> None:
        control = self.case("prior")
        failed = self.case("prior", 0)
        self.assertEqual(failed["cause"], control["cause"])
        self.assertEqual(failed["failures"], 0)
        self.assertEqual(failed["failed"], 1)

    def test_native_callback_cannot_reenter_the_audit_phase(self) -> None:
        event = self.case("reentry")
        self.assertEqual(event["nested"], -1)
        self.assertEqual(event["calls"], 1)
        self.assertEqual((event["first"], event["second"]), (0, 0))

    def test_cleanup_fallback_uses_retained_pool_after_request_pool_is_cleared(self) -> None:
        event = self.case("cleanup")
        self.assertEqual((event["first"], event["second"]), (0, 0))
        self.assertEqual((event["calls"], event["finishes"], event["restores"]), (1, 1, 1))

    def test_disabled_context_remains_noop(self) -> None:
        event = self.case("disabled")
        self.assertEqual((event["first"], event["second"]), (0, 0))
        self.assertEqual(event["calls"], 0)

    def test_missing_request_is_rejected(self) -> None:
        event = self.case("null-request")
        self.assertEqual((event["first"], event["second"]), (-1, -1))
        self.assertEqual(event["calls"], 0)



RETIREMENT_PREAMBLE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "msconnector/native_result.h"
#include "msconnector/transaction_contract.h"
typedef int ngx_int_t;
typedef struct { int unused; } ngx_pool_t;
typedef struct ngx_http_modsecurity_conf_s ngx_http_modsecurity_conf_t;
typedef ngx_pool_t *ngx_http_modsecurity_pcre_pool_snapshot_t;
typedef struct { void *log; } connection_t;
typedef struct { connection_t *connection; ngx_pool_t *pool; } ngx_http_request_t;
typedef struct {
    msconnector_transaction_contract contract;
    void *modsec_transaction;
    ngx_http_request_t *r;
    struct {
        ngx_pool_t *pool;
        const ngx_http_modsecurity_conf_t *conf;
        const char *cleanup_method;
        const char *cleanup_uri;
    } lifetime;
    int contract_initialized, logged, native_logging_failed;
} ngx_http_modsecurity_ctx_t;
enum { NGX_OK = 0, NGX_ERROR = -1, NGX_LOG_ERR = 4 };
static int native_calls, diagnostics;
static ngx_int_t ngx_http_modsecurity_log_technical_failure(ngx_http_request_t *r,
    ngx_http_modsecurity_ctx_t *ctx, enum msconnector_phase phase,
    msconnector_transaction_error_class cause, ngx_int_t status) {
    (void)r; (void)ctx; (void)phase; (void)cause; (void)status; return NGX_OK;
}
static void ngx_log_error(int level, void *log, int error, const char *format, ...) {
    (void)level; (void)log; (void)error; (void)format; ++diagnostics;
}
static ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *pool) { return pool; }
static void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *pool) { (void)pool; }
static int msc_process_logging(void *transaction) {
    (void)transaction; ++native_calls; return 1;
}
"""
RETIREMENT_INCOMPLETE_SEAM = r"""
static ngx_int_t ngx_http_modsecurity_audit_incomplete_response(ngx_http_modsecurity_ctx_t *ctx) {
    return ctx == NULL || ctx->modsec_transaction == NULL ? NGX_ERROR : NGX_OK;
}
"""
RETIREMENT_MAIN = r"""
int main(int argc, char **argv) {
    msconnector_transaction_profile profile = {
        .profile_id = 1U, .profile_name = "nginx", .connector_id = "nginx",
        .host_adapter_id = "nginx",
        .direct_phase_mask = MSCONNECTOR_TRANSACTION_PHASE_MASK_ALL,
        .strict_post_commit_action = 1, .private_default_binding = 1
    };
    msconnector_transaction_contract before;
    ngx_http_modsecurity_ctx_t ctx = {0};
    connection_t connection = {0};
    ngx_pool_t pool = {0};
    ngx_http_request_t request = {&connection, NULL};
    int retirement = 99, equal, audit_result, cleanup_result;
    if (argc != 2) return 2;
    if (strcmp(argv[1], "request-only") == 0) {
        profile.direct_phase_mask = MSCONNECTOR_TRANSACTION_PHASE_MASK_P1 |
            MSCONNECTOR_TRANSACTION_PHASE_MASK_P2;
    }
    if (msconnector_transaction_contract_init(&ctx.contract, &profile,
        "retirement", "nginx", "nginx", MSCONNECTOR_TRANSACTION_MODE_SAFE, 1U) != 0) return 3;
    if (msconnector_transaction_contract_begin_phase(&ctx.contract,
        MSCONNECTOR_PHASE_REQUEST_HEADERS, 2U) != 0 ||
        msconnector_transaction_contract_complete_phase(&ctx.contract,
        MSCONNECTOR_PHASE_REQUEST_HEADERS, 3U) != 0) return 4;
    if (strcmp(argv[1], "incomplete") != 0) {
        if (msconnector_transaction_contract_begin_phase(&ctx.contract,
            MSCONNECTOR_PHASE_REQUEST_BODY, 4U) != 0 ||
            msconnector_transaction_contract_complete_phase(&ctx.contract,
            MSCONNECTOR_PHASE_REQUEST_BODY, 5U) != 0) return 5;
    }
    if (strcmp(argv[1], "active") == 0 &&
        msconnector_transaction_contract_begin_phase(&ctx.contract,
            MSCONNECTOR_PHASE_RESPONSE_HEADERS, 6U) != 0) return 6;
    if (strcmp(argv[1], "committed") == 0) ctx.contract.response_committed = 1;
    if (strcmp(argv[1], "blocked") == 0 &&
        msconnector_transaction_contract_record_decision(&ctx.contract,
            MSCONNECTOR_TRANSACTION_DECISION_BLOCK, "900001", 6U) != 0) return 7;
    before = ctx.contract;
    if (strcmp(argv[1], "missing-transfer") != 0)
        retirement = msconnector_transaction_contract_supersede_response(&ctx.contract, 7U);
    equal = memcmp(&ctx.contract, &before, sizeof(before)) == 0;
    ctx.r = &request; ctx.lifetime.pool = &pool;
    ctx.modsec_transaction = &ctx; ctx.contract_initialized = 1;
    audit_result = ngx_http_modsecurity_log_context(&ctx);
    (void)ngx_http_modsecurity_log_context(&ctx);
    cleanup_result = msconnector_transaction_contract_cleanup(&ctx.contract, 9U);
    printf("%d %d %d %d %u %d %d %d %d\n", retirement, equal, audit_result,
        cleanup_result, ctx.contract.completed_phase_mask, ctx.contract.error_class,
        ctx.native_logging_failed, native_calls, diagnostics);
    return 0;
}
"""


class NativeSupersededScopeTests(unittest.TestCase):
    """Run the real Common FSM together with the actual native audit epilogue."""

    @classmethod
    def setUpClass(cls) -> None:
        compiler = shlex.split(os.environ.get("CC", "cc"))
        if not compiler or shutil.which(compiler[0]) is None:
            raise RuntimeError("a C17 compiler is required for superseded-scope regressions")
        temporary = tempfile.TemporaryDirectory(prefix="nginx-superseded-", dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        source = SOURCE.read_text(encoding="utf-8")
        fixture = directory / "scope.c"
        transport = ("\nstatic int transport_calls;\n" + TRANSPORT_SEAM
                     if "ngx_http_modsecurity_log_request_body_transport(ctx)" in function_definition(
                         source, "ngx_http_modsecurity_log_context") else "")
        if "ngx_http_modsecurity_log_response_transport(ctx)" in source:
            transport += RESPONSE_TRANSPORT_SEAM
        fixture.write_text(RETIREMENT_PREAMBLE + transport + RETIREMENT_INCOMPLETE_SEAM + "\n" + "\n".join(
            "static ngx_int_t\n" + function_definition(source, name)
            for name in ("ngx_http_modsecurity_logging_failure", "ngx_http_modsecurity_log_context")
        ) + RETIREMENT_MAIN, encoding="utf-8")
        cls.binary = directory / "scope"
        build = subprocess.run(compiler + ["-std=c17", "-Wall", "-Wextra", "-Werror",
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            "-I", str(source_path('common/include', root=ROOT)),
            "-I", str(Path(__file__).resolve().parent), str(fixture),
            str(source_path('common/src/transaction_state.c', root=ROOT)), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30, check=False)
        if build.returncode:
            raise AssertionError("real Common scope regression failed to compile:\n" + build.stderr[-4000:])

    def observe(self, scenario: str) -> tuple[int, ...]:
        result = subprocess.run([str(self.binary), scenario], capture_output=True,
                                text=True, check=True, timeout=5)
        return tuple(int(value) for value in result.stdout.split())

    def test_superseded_request_owner_audits_and_cleans_without_inventing_response_phases(self) -> None:
        observed = self.observe("superseded")
        self.assertEqual(observed[:8], (0, 0, 0, 0, 3, 0, 0, 1))
        self.assertEqual(observed[8], 0)

    def test_ordinary_finish_stays_strict_without_an_explicit_transfer(self) -> None:
        observed = self.observe("missing-transfer")
        self.assertEqual(observed[2], -1)
        self.assertEqual(observed[4], 3)
        self.assertNotEqual(observed[5], 0)
        self.assertEqual(observed[6:8], (1, 1))

    def test_active_committed_partial_request_only_and_blocked_owners_cannot_be_superseded(self) -> None:
        for scenario in ("active", "committed", "incomplete", "request-only", "blocked"):
            with self.subTest(scenario=scenario):
                observed = self.observe(scenario)
                self.assertEqual(observed[:2], (-1, 1))


INCOMPLETE_PREAMBLE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "msconnector/config.h"
#include "msconnector/native_result.h"
#include "msconnector/transaction_contract.h"
#include "ngx_http_modsecurity_engine_call_budget.h"
#define ngx_memzero(pointer, length) memset(pointer, 0, length)
#define NGX_CONF_UNSET_UINT ((ngx_uint_t)-1)
typedef int ngx_int_t;
typedef unsigned long ngx_uint_t;
typedef struct { int unused; } ngx_pool_t;
typedef ngx_pool_t *ngx_http_modsecurity_pcre_pool_snapshot_t;
typedef struct { int status, disruptive; char *url, *log; } ModSecurityIntervention;
typedef struct { ngx_uint_t engine_call_budget_ms; msconnector_config common_config; }
    ngx_http_modsecurity_conf_t;
typedef struct { void *log; } connection_t;
typedef struct request_s { connection_t *connection; struct request_s *main; } ngx_http_request_t;
typedef struct {
    msconnector_transaction_contract contract;
    void *modsec_transaction;
    ngx_http_request_t *r;
    struct { ngx_pool_t *pool; const ngx_http_modsecurity_conf_t *conf; } lifetime;
    enum msconnector_phase native_event_phase;
    int native_event_phase_active, response_headers_forwarded, response_headers_seen;
    int no_response_body, phase4_processed, intervention_triggered;
    int request_policy_superseded, response_body_truncated;
} ngx_http_modsecurity_ctx_t;
enum { NGX_OK = 0, NGX_ERROR = -1, NGX_LOG_ERR = 4, NGX_LOG_WARN = 5 };
static ngx_http_modsecurity_ctx_t context;
static int native_result = 1, intervention_result, disruptive;
static int calls, interventions, cleanups, restores, warnings, rule_logs, clock_calls, clock_failure;
static long elapsed_ms;
static int fixture_clock(clockid_t id, struct timespec *value) {
    if (id != CLOCK_MONOTONIC || value == NULL) abort();
    ++clock_calls;
    if (clock_failure == clock_calls) return -1;
    value->tv_sec = 10;
    value->tv_nsec = clock_calls == 1 ? 0 : elapsed_ms * 1000000L;
    return 0;
}
#define clock_gettime fixture_clock
static void ngx_log_error(int level, void *log, int error, const char *format, ...) {
    (void)log; (void)error; (void)format;
    if (level == NGX_LOG_WARN) ++warnings; else ++rule_logs;
}
int msconnector_transaction_contract_fail(msconnector_transaction_contract *contract,
        msconnector_transaction_error_class cause, uint64_t now) {
    (void)now; contract->error_class = cause;
    return MSCONNECTOR_TRANSACTION_TRANSITION_OK;
}
static ngx_pool_t *ngx_http_modsecurity_pcre_malloc_init(ngx_pool_t *pool) {
    if (pool == NULL) abort();
    return pool;
}
static void ngx_http_modsecurity_pcre_malloc_done(ngx_pool_t *pool) { (void)pool; ++restores; }
static int msc_process_response_body(void *transaction) {
    if (transaction == NULL || !context.native_event_phase_active ||
        context.native_event_phase != MSCONNECTOR_PHASE_RESPONSE_BODY) abort();
    ++calls;
    return native_result;
}
static int msc_intervention(void *transaction, ModSecurityIntervention *out) {
    if (transaction == NULL || out->status != 200 || context.native_event_phase_active) abort();
    ++interventions;
    out->disruptive = disruptive;
    out->log = malloc(8U);
    if (out->log == NULL) exit(3);
    memcpy(out->log, "matched", 8U);
    return intervention_result;
}
static void msc_intervention_cleanup(ModSecurityIntervention *out) {
    ++cleanups; free(out->log); out->log = NULL;
}
"""
INCOMPLETE_MAIN = r"""
int main(int argc, char **argv) {
    connection_t connection = {NULL};
    ngx_pool_t pool = {0};
    ngx_http_request_t main_request = {&connection, NULL};
    ngx_http_request_t subrequest = {&connection, &main_request};
    ngx_http_modsecurity_conf_t config;
    const char *mode;
    int first, second;
    if (argc != 5) return 2;
    mode = argv[1];
    native_result = (int)strtol(argv[2], NULL, 10);
    intervention_result = (int)strtol(argv[3], NULL, 10);
    disruptive = (int)strtol(argv[4], NULL, 10);
    memset(&config, 0, sizeof(config));
    config.common_config.use_error_log = MSCONNECTOR_BOOL_ON;
    main_request.main = &main_request;
    context.modsec_transaction = &context;
    context.r = &main_request;
    context.lifetime.pool = &pool;
    context.lifetime.conf = &config;
    context.response_headers_forwarded = 1;
    context.response_headers_seen = 1;
    if (strcmp(mode, "subrequest") == 0) context.r = &subrequest;
    if (strcmp(mode, "not-forwarded") == 0) context.response_headers_forwarded = 0;
    if (strcmp(mode, "headers-unseen") == 0) context.response_headers_seen = 0;
    if (strcmp(mode, "no-body") == 0) context.no_response_body = 1;
    if (strcmp(mode, "processed") == 0) context.phase4_processed = 1;
    if (strcmp(mode, "intervened") == 0) context.intervention_triggered = 1;
    if (strcmp(mode, "superseded") == 0) context.request_policy_superseded = 1;
    if (strcmp(mode, "prior-error") == 0)
        context.contract.error_class = MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL;
    if (strcmp(mode, "missing-config") == 0) context.lifetime.conf = NULL;
    if (strcmp(mode, "unset-budget") == 0) config.engine_call_budget_ms = NGX_CONF_UNSET_UINT;
    if (strcmp(mode, "quiet") == 0) config.common_config.use_error_log = MSCONNECTOR_BOOL_OFF;
    if (strncmp(mode, "budget", 6U) == 0) config.engine_call_budget_ms = 5U;
    if (strcmp(mode, "budget-over") == 0) elapsed_ms = 6L;
    if (strcmp(mode, "budget-start") == 0) clock_failure = 1;
    if (strcmp(mode, "budget-end") == 0) clock_failure = 2;
    first = ngx_http_modsecurity_audit_incomplete_response(&context);
    second = ngx_http_modsecurity_audit_incomplete_response(&context);
    printf("{\"first\":%d,\"second\":%d,\"calls\":%d,\"interventions\":%d,\"cleanups\":%d,"
        "\"restores\":%d,\"warnings\":%d,\"rule_logs\":%d,\"truncated\":%d,\"timeout\":%d}\n",
        first, second, calls, interventions, cleanups, restores, warnings, rule_logs,
        context.response_body_truncated,
        context.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT);
    return 0;
}
"""


class IncompleteResponseAuditTests(unittest.TestCase):
    """A client or backend may end a response early. The engine still sees the
    delivered part once, and the audit never changes what the client got."""

    @classmethod
    def setUpClass(cls) -> None:
        compiler = shlex.split(os.environ.get("CC", "cc"))
        if not compiler or shutil.which(compiler[0]) is None:
            raise RuntimeError("a C17 compiler is required for incomplete-response regressions")
        temporary = tempfile.TemporaryDirectory(prefix="nginx-incomplete-", dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        fixture = directory / "incomplete.c"
        fixture.write_text(INCOMPLETE_PREAMBLE + "static ngx_int_t\n" + function_definition(
            SOURCE.read_text(encoding="utf-8"), "ngx_http_modsecurity_audit_incomplete_response",
        ) + INCOMPLETE_MAIN, encoding="utf-8")
        cls.binary = directory / "incomplete"
        build = subprocess.run(compiler + ["-std=gnu17", "-Wall", "-Wextra", "-Werror",
            "-I", str(source_path('common/include', root=ROOT)), "-I", str(SOURCE.parent),
            str(fixture), "-o", str(cls.binary)],
            capture_output=True, text=True, timeout=30, check=False)
        if build.returncode:
            raise AssertionError("incomplete-response regression failed to compile:\n" + build.stderr[-4000:])

    def case(self, mode: str = "normal", native: int = 1, intervention: int = 0,
             disruptive: int = 0) -> dict:
        run = subprocess.run([str(self.binary), mode, str(native), str(intervention), str(disruptive)],
                             capture_output=True, text=True, timeout=5, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)

    def test_delivered_part_is_inspected_exactly_once(self) -> None:
        for mode in ("normal", "budget"):
            with self.subTest(mode=mode):
                event = self.case(mode)
                self.assertEqual((event["first"], event["second"]), (0, 0))
                self.assertEqual((event["calls"], event["interventions"]), (1, 1))
                self.assertEqual((event["cleanups"], event["restores"]), (1, 1))
                self.assertEqual((event["truncated"], event["warnings"]), (1, 0))

    def test_late_match_is_logged_but_not_applied(self) -> None:
        event = self.case(intervention=1, disruptive=1)
        self.assertEqual((event["first"], event["warnings"], event["rule_logs"]), (0, 1, 1))
        self.assertEqual(event["cleanups"], 1)
        quiet = self.case("quiet", intervention=1, disruptive=1)
        self.assertEqual((quiet["first"], quiet["warnings"], quiet["rule_logs"]), (0, 1, 0))
        passive = self.case(intervention=1)
        self.assertEqual((passive["first"], passive["warnings"], passive["rule_logs"]), (0, 0, 0))

    def test_complete_or_already_decided_responses_are_left_alone(self) -> None:
        for mode in ("subrequest", "not-forwarded", "headers-unseen", "no-body",
                     "processed", "intervened", "superseded", "prior-error"):
            with self.subTest(mode=mode):
                event = self.case(mode)
                self.assertEqual((event["first"], event["second"]), (0, 0))
                self.assertEqual((event["calls"], event["truncated"]), (0, 0))

    def test_unusable_configuration_or_clock_never_calls_the_engine(self) -> None:
        for mode in ("missing-config", "unset-budget", "budget-start"):
            with self.subTest(mode=mode):
                event = self.case(mode)
                self.assertEqual((event["first"], event["calls"]), (-1, 0))

    def test_engine_failures_are_reported_and_cleaned_up(self) -> None:
        for native, intervention in ((0, 0), (-1, 0), (2, 0), (1, -1), (1, 2)):
            with self.subTest(native=native, intervention=intervention):
                event = self.case(native=native, intervention=intervention)
                self.assertEqual(event["first"], -1)
                self.assertEqual((event["calls"], event["cleanups"], event["restores"]), (1, 1, 1))
                self.assertEqual(event["timeout"], 0)

    def test_exceeded_budget_is_a_timeout_and_a_failed_clock_is_not(self) -> None:
        over = self.case("budget-over")
        self.assertEqual((over["first"], over["timeout"], over["cleanups"]), (-1, 1, 1))
        broken = self.case("budget-end")
        self.assertEqual((broken["first"], broken["timeout"], broken["cleanups"]), (-1, 0, 1))
        self.assertEqual(self.case("budget-over", native=0)["timeout"], 0)


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
