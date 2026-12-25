"""NGINX response-limit ownership unit tests and source-wiring contracts.

The compiled test uses the actual planner, metadata expression, and Common
body-policy implementation with small NGINX state doubles. It verifies that
all valid Phase-4 modes leave WAF response limits to libModSecurity while
the connector keeps its own accounting. It is not a native
NGINX/libModSecurity integration or HTTP transport test.
"""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition

ROOT = connector_root()
NGINX_SOURCE = source_path('connectors/nginx/src', root=ROOT)
BODY = NGINX_SOURCE / "ngx_http_modsecurity_body_filter.c"
HEADER = NGINX_SOURCE / "ngx_http_modsecurity_header_filter.c"
PREAMBLE = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "msconnector/body_policy.h"
#include "msconnector/options.h"
#include "msconnector/limits.h"
#include "msconnector/transaction_contract.h"

typedef int ngx_int_t;
#define NGX_OK 0
#define NGX_ERROR (-1)
typedef struct {
    uint64_t response_body_bytes_seen;
    uint64_t response_body_bytes_inspected;
    int response_body_seen;
    int response_body_truncated;
    msconnector_transaction_contract contract;
} ngx_http_modsecurity_ctx_t;
typedef struct {
    unsigned long phase4_mode;
} ngx_http_modsecurity_conf_t;
int msconnector_transaction_contract_fail(
    msconnector_transaction_contract *contract,
    msconnector_transaction_error_class error, uint64_t now)
{
    (void)now;
    contract->error_class = error;
    return 0;
}
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)
"""
CASES = r"""
int main(int argc, char **argv)
{
    ngx_http_modsecurity_ctx_t ctx = {0};
    ngx_http_modsecurity_conf_t conf = {0};
    size_t allowed = 999U;
    const size_t limit = 1048576U;
    unsigned long modes[] = {
        MSCONNECTOR_PHASE4_MODE_SAFE, MSCONNECTOR_PHASE4_MODE_STRICT
    };
    size_t i;
    CHECK(argc == 2);

    if (strcmp(argv[1], "off-large") == 0) {
        conf.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
        CHECK(ngx_http_modsecurity_account_response_body(
            &ctx, &conf, limit + 1U, &allowed) == NGX_OK);
        CHECK(allowed == limit + 1U);
        CHECK(ctx.response_body_bytes_seen == limit + 1U);
        CHECK(ctx.response_body_seen && !ctx.response_body_truncated);
        CHECK(ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
        CHECK(ctx.response_body_bytes_inspected == 0U);
    } else if (strcmp(argv[1], "off-multiple") == 0) {
        conf.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
        for (i = 0U; i < 3U; ++i) {
            CHECK(ngx_http_modsecurity_account_response_body(
                &ctx, &conf, limit, &allowed) == NGX_OK);
            CHECK(allowed == limit);
            ctx.response_body_bytes_inspected += allowed;
        }
        CHECK(ctx.response_body_bytes_seen == 3U * limit);
        CHECK(!ctx.response_body_truncated);
    } else if (strcmp(argv[1], "safe-strict-boundary") == 0) {
        for (i = 0U; i < sizeof(modes) / sizeof(modes[0]); ++i) {
            memset(&ctx, 0, sizeof(ctx));
            conf.phase4_mode = modes[i];
                CHECK(ngx_http_modsecurity_account_response_body(
                &ctx, &conf, limit, &allowed) == NGX_OK);
            CHECK(allowed == limit);
            ctx.response_body_bytes_inspected += allowed;
            CHECK(ngx_http_modsecurity_account_response_body(
                &ctx, &conf, 1U, &allowed) == NGX_OK);
            CHECK(allowed == 1U);
            CHECK(ctx.response_body_bytes_seen == limit + 1U);
            CHECK(!ctx.response_body_truncated);
            CHECK(ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
        }
    } else if (strcmp(argv[1], "safe-strict-large") == 0) {
        for (i = 0U; i < sizeof(modes) / sizeof(modes[0]); ++i) {
            memset(&ctx, 0, sizeof(ctx));
            conf.phase4_mode = modes[i];
            CHECK(ngx_http_modsecurity_account_response_body(
                &ctx, &conf, limit + 1U, &allowed) == NGX_OK);
            CHECK(allowed == limit + 1U);
            CHECK(ctx.response_body_bytes_seen == limit + 1U);
            CHECK(ctx.response_body_bytes_inspected == 0U);
            CHECK(!ctx.response_body_truncated);
            CHECK(ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
        }
    } else if (strcmp(argv[1], "off-overflow") == 0) {
        conf.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
        ctx.response_body_bytes_seen = UINT64_MAX - 1U;
        ctx.response_body_bytes_inspected = UINT64_MAX - 1U;
        CHECK(ngx_http_modsecurity_account_response_body(
            &ctx, &conf, 2U, &allowed) == NGX_OK);
        CHECK(allowed == 2U);
        CHECK(ctx.response_body_bytes_seen == UINT64_MAX);
        CHECK(ctx.response_body_bytes_inspected == UINT64_MAX - 1U);
        CHECK(!ctx.response_body_truncated);
        CHECK(ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_NONE);
    } else if (strcmp(argv[1], "off-invalid-accounting") == 0) {
        conf.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
        ctx.response_body_bytes_inspected = 1U;
        CHECK(ngx_http_modsecurity_account_response_body(
            &ctx, &conf, 1U, &allowed) == NGX_ERROR);
        CHECK(allowed == 0U);
        CHECK(ctx.response_body_bytes_seen == 0U);
        CHECK(!ctx.response_body_truncated);
        CHECK(ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR);
    } else if (strcmp(argv[1], "null-inputs") == 0) {
        conf.phase4_mode = MSCONNECTOR_PHASE4_MODE_OFF;
        CHECK(ngx_http_modsecurity_account_response_body(
            NULL, &conf, 1U, &allowed) == NGX_ERROR);
        CHECK(allowed == 0U);
        allowed = 999U;
        CHECK(ngx_http_modsecurity_account_response_body(
            &ctx, NULL, 1U, &allowed) == NGX_ERROR);
        CHECK(allowed == 0U);
        CHECK(ngx_http_modsecurity_account_response_body(
            &ctx, &conf, 1U, NULL) == NGX_ERROR);
        CHECK(!ctx.response_body_seen);
    } else if (strcmp(argv[1], "empty") == 0) {
        for (i = 0U; i < 3U; ++i) {
            memset(&ctx, 0, sizeof(ctx));
            conf.phase4_mode = i;
            CHECK(ngx_http_modsecurity_account_response_body(
                &ctx, &conf, 0U, &allowed) == NGX_OK);
            CHECK(allowed == 0U);
            CHECK(!ctx.response_body_seen && !ctx.response_body_truncated);
        }
    } else {
        return 2;
    }
    return 0;
}
"""


def unit_program(body: str, header: str) -> str:
    planner = function_definition(body, "ngx_http_modsecurity_account_response_body")
    return PREAMBLE + "\nstatic ngx_int_t\n" + planner + CASES


class NginxPhase4BudgetUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compiler = shlex.split(os.environ.get("CC", "cc"))
        if not compiler or shutil.which(compiler[0]) is None:
            raise RuntimeError("a C compiler is required for Phase-4 budget unit tests")
        temporary = tempfile.TemporaryDirectory(prefix="nginx-phase4-budget-")
        cls.addClassCleanup(temporary.cleanup)
        source = Path(temporary.name) / "budget.c"
        cls.binary = Path(temporary.name) / "budget"
        source.write_text(unit_program(
            BODY.read_text(encoding="utf-8"),
            HEADER.read_text(encoding="utf-8"),
        ), encoding="utf-8")
        result = subprocess.run(
            compiler + [
                "-std=c17", "-Wall", "-Wextra", "-Werror",
                "-I", str(source_path('common/include', root=ROOT)),
                str(source), str(source_path('common/src/body_policy.c', root=ROOT)),
                "-o", str(cls.binary),
            ],
            text=True, capture_output=True, timeout=30, check=False,
        )
        if result.returncode:
            raise AssertionError(f"budget unit compilation failed:\n{result.stderr}")

    def run_case(self, name: str) -> None:
        result = subprocess.run(
            [str(self.binary), name], text=True, capture_output=True,
            timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_off_allows_large_buffer_and_has_no_secondary_contract_budget(self) -> None:
        self.run_case("off-large")

    def test_off_accounts_for_multiple_buffers_above_configured_budget(self) -> None:
        self.run_case("off-multiple")

    def test_safe_and_strict_do_not_enforce_the_legacy_connector_limit(self) -> None:
        self.run_case("safe-strict-boundary")

    def test_safe_and_strict_accept_a_buffer_above_the_legacy_limit(self) -> None:
        self.run_case("safe-strict-large")

    def test_byte_counter_saturates_and_never_ends_a_long_response(self) -> None:
        self.run_case("off-overflow")

    def test_off_still_rejects_inconsistent_accounting(self) -> None:
        self.run_case("off-invalid-accounting")

    def test_null_planner_inputs_fail_without_dereferencing(self) -> None:
        self.run_case("null-inputs")

    def test_empty_buffers_do_not_mark_body_started(self) -> None:
        self.run_case("empty")



FILE_PREAMBLE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include "msconnector/options.h"
#include "msconnector/transaction_contract.h"
#define NGX_OK 0
#define NGX_ERROR (-1)
#define NGX_LOG_ERR 4
#define ngx_errno 5
typedef int ngx_int_t;
typedef unsigned char u_char;
typedef struct { int unused; } ngx_file_t;
typedef struct { off_t file_pos, file_last; ngx_file_t *file; } ngx_buf_t;
typedef struct { void *log; } connection_t;
typedef struct { void *pool; connection_t *connection; } ngx_http_request_t;
typedef struct { unsigned long phase4_mode; } ngx_http_modsecurity_conf_t;
typedef struct {
    uint64_t response_body_bytes_seen, response_body_bytes_inspected;
    int response_body_seen;
    msconnector_transaction_contract contract;
    struct { u_char *phase4_file_scratch; } scratch_buffers;
} ngx_http_modsecurity_ctx_t;
static u_char scratch[NGX_HTTP_MODSECURITY_PHASE4_FILE_READ_CHUNK];
static int allocations, allocation_fails, reads, failing_read, read_failure, appends, failing_append;
static off_t expected_offset;
static size_t largest;
static void ngx_log_error(int level, void *log, int error, const char *format, ...) {
    (void)level; (void)log; (void)error; (void)format;
}
int msconnector_transaction_contract_fail(msconnector_transaction_contract *contract,
    msconnector_transaction_error_class error, uint64_t now) {
    (void)now; contract->error_class = error; return 0;
}
static void *ngx_pnalloc(void *pool, size_t size) {
    (void)pool; ++allocations;
    if (size != sizeof(scratch)) abort();
    return allocation_fails ? NULL : scratch;
}
static ssize_t ngx_read_file(ngx_file_t *file, u_char *data, size_t size, off_t offset) {
    if (file == NULL || data != scratch || size > sizeof(scratch) || offset != expected_offset) abort();
    if (++reads == failing_read) return read_failure == 0 ? (ssize_t)size - 1 : -1;
    memset(data, 'a', size); expected_offset += (off_t)size;
    return (ssize_t)size;
}
static ngx_int_t ngx_http_modsecurity_append_response_body_chunk(
    ngx_http_modsecurity_ctx_t *ctx, const u_char *data, size_t bytes) {
    if (data != scratch || bytes == 0U || data[bytes - 1U] != 'a') abort();
    if (++appends == failing_append) return NGX_ERROR;
    if (bytes > largest) largest = bytes;
    ctx->response_body_bytes_inspected += bytes;
    return NGX_OK;
}
"""
FILE_MAIN = r"""
int main(int argc, char **argv) {
    static ngx_http_modsecurity_ctx_t ctx;
    ngx_http_modsecurity_conf_t conf = {0};
    ngx_file_t file = {0};
    connection_t connection = {0};
    ngx_http_request_t request = {&ctx, &connection};
    ngx_buf_t buffer = {5, 5 + 2 * (off_t)sizeof(scratch) + 3, &file};
    const char *mode;
    int result;
    if (argc != 2) return 2;
    mode = argv[1]; expected_offset = buffer.file_pos;
    if (strcmp(mode, "empty") == 0) { buffer.file_last = buffer.file_pos; buffer.file = NULL; }
    if (strcmp(mode, "negative") == 0) buffer.file_pos = -1;
    if (strcmp(mode, "reversed") == 0) buffer.file_last = buffer.file_pos - 1;
    if (strcmp(mode, "missing-file") == 0) buffer.file = NULL;
    if (strcmp(mode, "no-memory") == 0) allocation_fails = 1;
    if (strcmp(mode, "short") == 0) failing_read = 2;
    if (strcmp(mode, "failed") == 0) { failing_read = 2; read_failure = 1; }
    if (strcmp(mode, "engine") == 0) failing_append = 2;
    result = ngx_http_modsecurity_append_file_response_body(&request, &ctx, &conf,
        strcmp(mode, "no-buffer") == 0 ? NULL : &buffer);
    if (strcmp(mode, "twice") == 0) {
        expected_offset = buffer.file_pos;
        result += ngx_http_modsecurity_append_file_response_body(&request, &ctx, &conf, &buffer);
    }
    printf("%d %d %d %d %llu %llu %zu %d\n", result, allocations, reads, appends,
        (unsigned long long)ctx.response_body_bytes_seen,
        (unsigned long long)ctx.response_body_bytes_inspected, largest,
        ctx.contract.error_class == MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR);
    return 0;
}
"""


class NginxPhase4FileBodyTests(unittest.TestCase):
    """A file-backed body is read in bounded parts; only read bytes count."""

    CHUNK = 32768

    @classmethod
    def setUpClass(cls) -> None:
        compiler = shlex.split(os.environ.get("CC", "cc"))
        if not compiler or shutil.which(compiler[0]) is None:
            raise RuntimeError("a C compiler is required for file-body unit tests")
        temporary = tempfile.TemporaryDirectory(prefix="nginx-phase4-file-", dir=os.environ.get("RUNNER_TEMP"))
        cls.addClassCleanup(temporary.cleanup)
        body = BODY.read_text(encoding="utf-8")
        chunk = re.search(r"#define NGX_HTTP_MODSECURITY_PHASE4_FILE_READ_CHUNK .+", body)
        if chunk is None:
            raise AssertionError("the file read chunk is not defined")
        source = Path(temporary.name) / "file.c"
        cls.binary = Path(temporary.name) / "file"
        source.write_text(chunk.group(0) + FILE_PREAMBLE + "\n".join(
            "static ngx_int_t\n" + function_definition(body, name) for name in (
                "ngx_http_modsecurity_account_response_body",
                "ngx_http_modsecurity_append_accounted_response_body",
                "ngx_http_modsecurity_append_file_response_body")) + FILE_MAIN, encoding="utf-8")
        result = subprocess.run(compiler + ["-std=gnu17", "-Wall", "-Wextra", "-Werror",
            "-I", str(source_path('common/include', root=ROOT)), str(source), "-o", str(cls.binary)],
            text=True, capture_output=True, timeout=30, check=False)
        if result.returncode:
            raise AssertionError(f"file-body unit compilation failed:\n{result.stderr}")

    def case(self, mode: str) -> list[int]:
        """result, allocations, reads, appends, seen, inspected, largest part, connector error"""
        result = subprocess.run([str(self.binary), mode], text=True, capture_output=True,
                                timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [int(value) for value in result.stdout.split()]

    def test_large_file_is_read_in_bounded_parts_with_one_scratch_buffer(self) -> None:
        size = 2 * self.CHUNK + 3
        self.assertEqual(self.case("normal"), [0, 1, 3, 3, size, size, self.CHUNK, 0])
        self.assertEqual(self.case("twice"), [0, 1, 6, 6, 2 * size, 2 * size, self.CHUNK, 0])

    def test_empty_range_needs_neither_file_nor_memory(self) -> None:
        self.assertEqual(self.case("empty"), [0] * 8)

    def test_unusable_ranges_and_missing_memory_fail_before_reading(self) -> None:
        for mode, allocations in (("no-buffer", 0), ("negative", 0), ("reversed", 0),
                                  ("missing-file", 0), ("no-memory", 1)):
            with self.subTest(mode=mode):
                self.assertEqual(self.case(mode), [-1, allocations, 0, 0, 0, 0, 0, 1])

    def test_short_or_failed_read_hands_no_stale_bytes_to_the_engine(self) -> None:
        for mode in ("short", "failed"):
            with self.subTest(mode=mode):
                self.assertEqual(self.case(mode),
                                 [-1, 1, 2, 1, self.CHUNK, self.CHUNK, self.CHUNK, 1])

    def test_engine_failure_stops_reading(self) -> None:
        self.assertEqual(self.case("engine"),
                         [-1, 1, 2, 2, 2 * self.CHUNK, self.CHUNK, self.CHUNK, 0])


class NginxPhase4BudgetWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.body = BODY.read_text(encoding="utf-8")

    def test_all_modes_share_common_accounting_without_manual_increment(self) -> None:
        planner = function_definition(
            self.body, "ngx_http_modsecurity_account_response_body"
        )
        self.assertNotIn("msconnector_body_limit_plan_chunk(", planner)
        self.assertNotIn("msconnector_phase4_effective_body_limit(", planner)
        self.assertIn("msconnector_transaction_counter_add(", planner)
        self.assertNotIn("+=", planner)
        self.assertIn("*allowed = len;", planner)
        self.assertNotIn("mcf->phase4_mode", planner)

    def test_off_does_not_remove_engine_ingestion_or_finalization(self) -> None:
        append = function_definition(
            self.body, "ngx_http_modsecurity_append_response_body_chunk"
        )
        final = function_definition(
            self.body, "ngx_http_modsecurity_process_final_response_body"
        )
        self.assertIn("msc_append_response_body(", append)
        self.assertIn("msconnector_transaction_contract_record_body(", append)
        self.assertLess(
            final.index("msc_process_response_body("),
            final.index("mcf->phase4_mode == MSCONNECTOR_PHASE4_MODE_OFF"),
        )

    def test_missing_configuration_fails_before_phase4_dereferences(self) -> None:
        for name in (
            "ngx_http_modsecurity_phase4_log_event",
            "ngx_http_modsecurity_phase4_handle_intervention",
        ):
            with self.subTest(function=name):
                source = function_definition(self.body, name)
                match = re.search(
                    r"if\s*\(mcf == NULL\)\s*\{\s*return NGX_ERROR;\s*\}",
                    source,
                )
                self.assertIsNotNone(match)
                self.assertLess(match.end(), source.index("mcf->"))



# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
