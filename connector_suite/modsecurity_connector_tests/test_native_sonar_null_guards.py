"""Six host-free native unit inputs; no lighttpd process or campaign.

Positive probes extract productive helper bodies unchanged; omission variants
remove only the selected guard. Host and runtime
callbacks are explicit controlled seams, not evidence of native SDK operation.
These core tests compile/run local unit executables and cannot use the separate
Python-only offline exception's process-denial guard.
"""
from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from modsecurity_connector_tests.c_source_contract import function_definition, optional_functions

ROOT = connector_root()
LIGHTTPD = "connectors/lighttpd/module/mod_msconnector.c"
COMMON = ("decision.c", "decision_action.c", "intervention.c", "block_statuses.c",
          "error.c", "status.c", "late_intervention.c", "http_status.c",
          "event.c", "json_escape.c", "transaction_state.c")
LIGHTTPD_FUNCTIONS = (
    "mod_msconnector_response_body_committed",
    "mod_msconnector_finish_request_body",
    "mod_msconnector_reject_request_body_gate_conflict",
    "mod_msconnector_prepare_request_body",
    "mod_msconnector_finish_response_body",
)

LIGHTTPD_SEAMS = r'''
#include "common/runtime/msconnector_runtime.h"
#include "msconnector/late_intervention.h"
#include "msconnector/response_hold.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
typedef enum { HANDLER_GO_ON, HANDLER_FINISHED, HANDLER_ERROR,
               HANDLER_WAIT_FOR_EVENT } handler_t;
typedef enum { PLUGIN_BODY_HOOK_CONTINUE, PLUGIN_BODY_HOOK_ERROR,
               PLUGIN_BODY_HOOK_ABORT } plugin_body_hook_result;
typedef struct request_st request_st;
typedef struct { handler_t (*reqbody_read)(request_st *); int fd; } connection;
typedef struct { const char *ptr; size_t length; } buffer;
struct request_st {
    struct { void *errh; int stream_request_body; } conf;
    struct { off_t bytes_out; } write_queue;
    size_t resp_header_len;
    int http_status, http_version, http_method, keep_alive;
    off_t reqbody_length;
    connection *con;
};
struct msconnector_runtime { enum msconnector_phase4_mode mode; };
struct msconnector_runtime_transaction { unsigned marker; };
typedef struct { msconnector_runtime *runtime; int request_body_hooks_enabled; } plugin_data;
typedef struct {
    msconnector_runtime_transaction *transaction;
    int technical_failed, api_failed, request_body_finished, request_intervened;
    int request_body_gate_rejected, response_body_finished;
    off_t response_body_next_offset;
} handler_ctx;
#define HTTP_VERSION_1_1 1
#define FDEVENT_STREAM_REQUEST 1
#define FDEVENT_STREAM_REQUEST_BUFMIN 2
#define HTTP_HEADER_INCREMENTAL 1
#define HTTP_HEADER_UPGRADE 2
#define HTTP_HEADER_CONTENT_TYPE 3
#define HTTP_METHOD_CONNECT 9
#define CONST_STR_LEN(x) (x), sizeof(x)-1U
static int native_calls, commits, host_calls, decision_calls, read_calls, header_calls;
static char log_buffer[1024];
/* No null or healthy Allow input may reach held-response policy/transport
 * work. Keep the actual product helpers below; trap unexpected host calls. */
#define shutdown(fd, how) ((void)(fd), (void)(how), \
    assert(0 && "null/Allow inputs must not close a held connection"), -1)
static inline size_t buffer_clen(const buffer *value) { return value->length; }
static inline const buffer *http_header_response_get(const request_st *r, int name,
        const char *text, size_t size) {
    (void)r; (void)name; (void)text; (void)size;
    assert(0 && "null/Allow inputs must not inspect held-response headers");
    return NULL;
}
#define log_error(h,f,l,...) ((void)(h),(void)(f),(void)(l), \
    (void)snprintf(log_buffer,sizeof(log_buffer),__VA_ARGS__))
static handler_t mod_msconnector_fail_request(request_st *r, msconnector_runtime *p,
        handler_ctx *ctx, msconnector_error_code code) {
    (void)r; (void)p; (void)ctx; (void)code; ++host_calls; return HANDLER_ERROR;
}
static handler_t mod_msconnector_apply_decision(request_st *r, const plugin_data *p,
        handler_ctx *ctx, const msconnector_decision *decision) {
    (void)r; (void)p; (void)ctx;
    assert(!msconnector_decision_is_disruptive(decision));
    ++decision_calls;
    return HANDLER_GO_ON;
}
static plugin_body_hook_result mod_msconnector_abort_committed_response(
        request_st *r, const plugin_data *p, handler_ctx *ctx,
        msconnector_decision *decision) {
    (void)r; (void)p; (void)ctx; (void)decision;
    assert(0 && "null/Safe unit inputs must not abort a committed response");
    return PLUGIN_BODY_HOOK_ERROR;
}
static handler_t http_status_set_err(request_st *r, int status) {
    ++host_calls; r->http_status=status; return HANDLER_FINISHED;
}
static const void *http_header_request_get(request_st *r, int name,
        const char *text, size_t size) {
    (void)r; (void)name; (void)text; (void)size; ++header_calls; return NULL;
}
static handler_t read_body(request_st *r) {
    (void)r; ++read_calls; return HANDLER_GO_ON;
}
enum msconnector_phase4_mode msconnector_runtime_phase4_mode(const msconnector_runtime *r) {
    return r->mode;
}
int msconnector_runtime_transaction_finish_request_body(msconnector_runtime_transaction *t,
        msconnector_decision *d, msconnector_error *e) {
    assert(t != NULL && t->marker == 42U); (void)e; ++native_calls;
    msconnector_decision_init(d); return 1;
}
int msconnector_runtime_transaction_finish_response_body(msconnector_runtime_transaction *t,
        msconnector_decision *d, msconnector_error *e) {
    assert(t != NULL && t->marker == 42U); (void)e; ++native_calls;
    msconnector_decision_init(d); return 1;
}
int msconnector_runtime_transaction_set_response_commit_state_checked(
        msconnector_runtime_transaction *t, int headers, int body, msconnector_error *e) {
    assert(t != NULL && t->marker == 42U); assert(headers == 0 && body == 0);
    (void)e; ++commits; return 1;
}
int msconnector_runtime_transaction_record_host_action(msconnector_runtime_transaction *t,
        const msconnector_decision *d, msconnector_decision_action action, int status,
        const char *transport, int aborted, msconnector_error *e) {
    (void)t; (void)d; (void)action; (void)status; (void)transport; (void)aborted;
    (void)e; ++host_calls; return 1;
}
'''

class NativeSonarNullGuardTests(unittest.TestCase):
    def setUp(self):
        from modsecurity_connector_ci.lib.active_test_inventory import validate_output_root
        storage = validate_output_root(ROOT, Path(os.environ["RUNNER_TEMP"]))
        self.temporary = tempfile.TemporaryDirectory(prefix="native-null-unit-", dir=storage)
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def _compile_and_run(self, source, *, common=False, arguments=(), expect_failure=False):
        path = self.directory / "controlled-native-unit.c"
        path.write_text(source, encoding="utf-8")
        binary = self.directory / "controlled-native-unit"
        command = [*shlex.split(os.environ.get("CC", "cc")), "-std=c17", "-Wall", "-Wextra",
                   "-Werror", "-UNDEBUG", "-pthread", "-I", str(ROOT), "-I", str(source_path('common/include', root=ROOT)), str(path)]
        if common:
            command += [str(source_path('common/src', root=ROOT) / name) for name in COMMON]
        command += ["-o", str(binary)]
        built = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(built.returncode, 0, built.stderr)
        result = subprocess.run([str(binary), *arguments], capture_output=True, text=True,
                                timeout=10, cwd=self.directory)
        if expect_failure:
            self.assertNotEqual(result.returncode, 0, "null-guard omission mutation survived")
            return result
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "controlled-native-unit:pass")
        return result

    def _lighttpd(self, operation, null_context, assertion, *, source=None, expect_failure=False):
        source = (ROOT / LIGHTTPD).read_text() if source is None else source
        definitions = optional_functions(source, "mod_msconnector_response_started",
                                         "mod_msconnector_abort_held_connection",
                                         "mod_msconnector_complete_held_response")
        definitions += "\n\n".join(function_definition(source, name) for name in LIGHTTPD_FUNCTIONS)
        main = r'''
int main(int argc, char **argv) {
    assert(argc == 3);
    msconnector_runtime runtime={.mode=MSCONNECTOR_PHASE4_MODE_SAFE};
    msconnector_runtime_transaction transaction={.marker=42U};
    handler_ctx ctx={.transaction=&transaction};
    plugin_data p={.runtime=&runtime,.request_body_hooks_enabled=1};
    connection con={.reqbody_read=&read_body};
    request_st r={.http_version=HTTP_VERSION_1_1,.http_status=200,.con=&con};
    handler_ctx *selected = strcmp(argv[2], "null") == 0 ? NULL : &ctx;
    int result;
    if (strcmp(argv[1], "finish-request") == 0)
        result = mod_msconnector_finish_request_body(&r, &p, selected);
    else if (strcmp(argv[1], "prepare-request") == 0)
        result = mod_msconnector_prepare_request_body(&r, &p, selected);
    else {
        assert(strcmp(argv[1], "finish-response") == 0);
        result = mod_msconnector_finish_response_body(&r, &p, selected);
    }
    __ASSERT__
    assert(host_calls == 0 && read_calls == 0 && header_calls == 0);
    assert(log_buffer[0] == '\0' && r.http_status == 200);
    puts("controlled-native-unit:pass"); return 0;
}
'''
        self._compile_and_run(LIGHTTPD_SEAMS + definitions + main.replace(
            "__ASSERT__", assertion), common=True,
            arguments=(operation, "null" if null_context else "normal"),
            expect_failure=expect_failure)

    def test_lighttpd_finish_request_rejects_null_context(self):
        self._lighttpd("finish-request", True,
                      "assert(result == HANDLER_ERROR && native_calls == 0 && commits == 0 && decision_calls == 0);")

    def test_lighttpd_finish_request_preserves_normal_completion(self):
        self._lighttpd("finish-request", False,
                      "assert(result == HANDLER_GO_ON && native_calls == 1 && commits == 0 && decision_calls == 1);"
                      "assert(ctx.request_body_finished == 1 && ctx.request_intervened == 0);")

    def test_lighttpd_prepare_request_rejects_null_context(self):
        self._lighttpd("prepare-request", True,
                      "assert(result == HANDLER_ERROR && native_calls == 0 && commits == 0 && decision_calls == 0);")

    def test_lighttpd_prepare_request_preserves_empty_body_completion(self):
        self._lighttpd("prepare-request", False,
                      "assert(result == HANDLER_GO_ON && native_calls == 1 && commits == 0 && decision_calls == 1);"
                      "assert(ctx.request_body_finished == 1 && ctx.request_body_gate_rejected == 0);")

    def test_lighttpd_finish_response_rejects_null_context(self):
        self._lighttpd("finish-response", True,
                      "assert(result == PLUGIN_BODY_HOOK_ERROR && native_calls == 0 && commits == 0 && decision_calls == 0);")

    def test_lighttpd_finish_response_preserves_normal_completion(self):
        self._lighttpd("finish-response", False,
                      "assert(result == PLUGIN_BODY_HOOK_CONTINUE && native_calls == 1 && commits == 1 && decision_calls == 0);"
                      "assert(ctx.response_body_finished == 1);")

    def test_lighttpd_null_guard_omissions_are_detected(self):
        source = (ROOT / LIGHTTPD).read_text()
        for operation, name in (
            ("finish-request", "mod_msconnector_finish_request_body"),
            ("prepare-request", "mod_msconnector_prepare_request_body"),
            ("finish-response", "mod_msconnector_finish_response_body"),
        ):
            with self.subTest(operation=operation):
                original = function_definition(source, name)
                self.assertIn("ctx == NULL", original)
                changed = original.replace("ctx == NULL", "0", 1)
                expected = "PLUGIN_BODY_HOOK_ERROR" if operation == "finish-response" else "HANDLER_ERROR"
                self._lighttpd(operation, True, f"assert(result == {expected} && native_calls == 0);",
                               source=source.replace(original, changed, 1), expect_failure=True)


if os.environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)


if __name__ == "__main__":
    unittest.main()
