"""Source-level regression checks for HTX fail-closed payload handling."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path
from modsecurity_connector_ci.lib.haproxy_spop_runtime_source import RUNTIME, runtime_file_defining
from modsecurity_connector_tests.c_source_contract import has_response_companion

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = connector_root()
FILTER = source_path('connectors/haproxy/htx-overlay/haproxy_modsecurity_htx_filter.c', root=ROOT)


def _function_body(name: str) -> str:
    source = FILTER.read_text(encoding="utf-8")
    match = re.search(
        rf"static (?:int|void) {re.escape(name)}\(.*?\n}}\n\nstatic ",
        source,
        re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"HTX helper is missing: {name}")
    return match.group(0)


def _request_payload_body() -> str:
    return _function_body("haproxy_modsecurity_htx_filter_request_payload")


def _response_payload_body() -> str:
    return _function_body("haproxy_modsecurity_htx_filter_response_payload")


def _request_headers_body() -> str:
    return _function_body("haproxy_modsecurity_htx_handle_request_headers")


def _response_headers_body() -> str:
    return _function_body("haproxy_modsecurity_htx_handle_response_headers")


class HAProxyHTXFilterSecurityContractTest(unittest.TestCase):
    def test_request_append_failure_cannot_return_forward_length(self) -> None:
        body = _request_payload_body()
        self.assertRegex(
            body,
            r"(?s)haproxy_modsecurity_htx_append_request_payload\(filter, msg, offset, len\) != 0\)\s*\{.*?return -1;",
        )

    def test_response_append_failure_cannot_return_forward_length(self) -> None:
        body = _response_payload_body()
        self.assertRegex(
            body,
            r"(?s)haproxy_modsecurity_htx_append_response_payload\(filter, msg, offset, len\) != 0\)\s*\{.*?return -1;",
        )

    def test_disabled_pass_through_is_distinct_from_append_failure(self) -> None:
        request = _request_payload_body()
        response = _response_payload_body()
        self.assertRegex(
            request,
            r"(?s)if \(ctx->lifecycle\.disabled\) \{\s*return \(int\)len;",
        )
        self.assertRegex(
            request,
            r"(?s)haproxy_modsecurity_htx_append_request_payload\(filter, msg, offset, len\) != 0\).*?return -1;",
        )
        self.assertRegex(
            response,
            r"(?s)haproxy_modsecurity_htx_append_response_payload\(.*?\) != 0\).*?return -1;",
        )

    def test_missing_transaction_is_not_merged_with_disabled_pass_through(self) -> None:
        body = _request_payload_body()
        self.assertRegex(
            body,
            r"(?s)if \(ctx->lifecycle\.disabled\) \{.*?return \(int\)len;.*?"
            r"if \(!ctx->transaction \|\|.*?return -1;",
        )

    def test_response_payload_without_headers_fails_closed(self) -> None:
        body = _response_payload_body()
        self.assertRegex(
            body,
            r"(?s)if \(!ctx->transaction \|\| !ctx->response\.headers_seen \|\|.*?return -1;",
        )

    def test_htx_full_chunks_preserve_overflow_without_body_policy(self) -> None:
        source = FILTER.read_text(encoding="utf-8")
        self.assertNotIn("request.body_limit", source)
        self.assertNotIn("response.body_limit", source)
        append_data = _function_body("haproxy_modsecurity_htx_append_data")
        self.assertIn("SIZE_MAX - value.len", append_data)
        self.assertIn("value.len > UINT_MAX", append_data)
        self.assertRegex(
            append_data,
            r"\*body_bytes_seen\s*=\s*msconnector_transaction_counter_add\("
            r"\s*\*body_bytes_seen,\s*value\.len\s*\)\s*;",
        )
        config_start = source.index("struct haproxy_modsecurity_htx_filter_config {")
        config = source[config_start:source.index("};", config_start)]
        payloads = [append_data, *(_function_body(name) for name in (
            "haproxy_modsecurity_htx_append_payload",
            "haproxy_modsecurity_htx_append_request_payload",
            "haproxy_modsecurity_htx_append_response_payload"))]
        # Canonical error-reason strings may name native limits. Connector
        # budget members or limit policy in the actual append path may not.
        for body in [config, *payloads]:
            self.assertNotIn("request_body_limit", body)
            self.assertNotIn("response_body_limit", body)
        self.assertNotRegex(source, r"(?:\.|->)\s*(?:request_body_limit|response_body_limit)\b")

    def test_request_setup_failure_aborts_before_a_payload_callback_can_pass(self) -> None:
        body = _request_headers_body()
        self.assertRegex(
            body,
            r"(?s)haproxy_modsecurity_htx_capture_request_headers\(filter, msg\) != 0\s*\|\|\s*"
            r"haproxy_modsecurity_htx_begin_request\(s, filter\) != 0\)\s*\{\s*"
            r"haproxy_modsecurity_htx_fail_closed_request_phase\(s, ctx,\s*"
            r"\"request headers\"\);",
        )

    def test_request_setup_uses_only_real_frontend_endpoint_metadata(self) -> None:
        source = FILTER.read_text(encoding="utf-8")
        begin = source[source.index(
            "static int haproxy_modsecurity_htx_begin_request("
        ):source.index(
            "static int haproxy_modsecurity_htx_append_payload(",
            source.index("static int haproxy_modsecurity_htx_begin_request("),
        )]
        endpoint_start = source.index(
            "static int haproxy_modsecurity_htx_capture_request_endpoints("
        )
        endpoints = source[endpoint_start:source.index(
            "static int haproxy_modsecurity_htx_begin_request(", endpoint_start
        )]

        self.assertIn("#include <haproxy/sc_strm.h>", source)
        self.assertIn("sc_src(s->scf)", endpoints)
        self.assertIn("sc_dst(s->scf)", endpoints)
        self.assertIn("addr_to_str(client_endpoint, client_address", endpoints)
        self.assertIn("addr_to_str(server_endpoint, server_address", endpoints)
        self.assertIn("get_host_port(client_endpoint)", endpoints)
        self.assertIn("get_host_port(server_endpoint)", endpoints)
        self.assertIn("client_family <= 0 || server_family <= 0", endpoints)
        self.assertNotIn('"127.0.0.1"', endpoints)
        self.assertNotIn("49152", endpoints)
        self.assertRegex(
            begin,
            r"(?s)haproxy_modsecurity_htx_capture_request_endpoints\(s, &request,\s*"
            r"client_address, server_address\) != 0\) \{\s*return -1;",
        )

    def test_setup_failure_marks_context_fail_closed_before_payload_gate(self) -> None:
        source = FILTER.read_text(encoding="utf-8")
        request_headers = _request_headers_body()
        response_headers = _response_headers_body()
        request_payload = _request_payload_body()
        self.assertIn("int fail_closed;", source)
        self.assertRegex(
            request_headers,
            r"(?s)if \(haproxy_modsecurity_htx_set_transaction_id\(s, ctx\) != 0 \|\|\s*"
            r"haproxy_modsecurity_htx_capture_request_headers\(filter, msg\) != 0 \|\|\s*"
            r"haproxy_modsecurity_htx_begin_request\(s, filter\) != 0\) \{\s*"
            r"haproxy_modsecurity_htx_fail_closed_request_phase\(s, ctx,\s*\"request headers\"\);",
        )
        self.assertRegex(
            response_headers,
            r"(?s)haproxy_modsecurity_htx_process_response_headers\(s, filter, msg\) != 0\) \{.*?"
            r"\(void\)haproxy_modsecurity_htx_fail_closed_precommit\(s, ctx,\s*\"response headers\"\);",
        )
        self.assertRegex(
            source,
            r"(?s)static int haproxy_modsecurity_htx_filter_http_headers\(.*?"
            r"if \(ctx->lifecycle\.fail_closed\) \{\s*"
            r"return -1;\s*\}\s*"
            r"if \(msg->chn->flags & CF_ISRESP\)",
        )
        self.assertRegex(
            request_payload,
            r"(?s)haproxy_modsecurity_htx_append_request_payload\(filter, msg, offset, len\) != 0\) \{?"
            r".*?ctx->lifecycle\.fail_closed = 1;.*?return -1;",
        )

    def test_unmappable_request_intervention_fails_closed_instead_of_disabling(self) -> None:
        begin = _function_body("haproxy_modsecurity_htx_begin_request")
        self.assertRegex(
            begin,
            r'if\s*\(\s*decision\.disruptive\s*&&\s*'
            r'!haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed\('
            r's,\s*ctx,\s*&decision,\s*"request disruptive decision"\)\s*\)'
            r'\s*\{\s*return -1;\s*\}',
        )
        dispatch = _function_body("haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed")
        self.assertIn("haproxy_modsecurity_htx_apply_precommit_decision(s, ctx, decision)", dispatch)
        self.assertIn("haproxy_modsecurity_htx_fail_closed_request_phase(s, ctx, stage);", dispatch)
        self.assertIn("MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR", dispatch)

    def test_unmappable_response_intervention_fails_closed_instead_of_disabling(self) -> None:
        headers = _function_body("haproxy_modsecurity_htx_process_response_headers")
        self.assertRegex(
            headers,
            r'if\s*\(\s*decision\.disruptive\s*&&\s*'
            r'!haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed\('
            r's,\s*ctx,\s*&decision,\s*"response-header disruptive decision"\)\s*\)'
            r'\s*\{\s*return -1;\s*\}',
        )
        dispatch = _function_body("haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed")
        self.assertIn("haproxy_modsecurity_htx_fail_closed_request_phase(s, ctx, stage);", dispatch)

    def test_request_body_finalization_error_latches_fail_closed(self) -> None:
        source = FILTER.read_text(encoding="utf-8")
        self.assertRegex(
            source,
            r"(?s)static int haproxy_modsecurity_htx_finish_request\(.*?"
            r"haproxy_modsecurity_transaction_finish_request_body\(\s*"
            r"ctx->transaction, &decision\) != 0\) \{\s*"
            r"ctx->lifecycle.error = decision;\s*"
            r"haproxy_modsecurity_htx_fail_closed_request_phase\(s, ctx,\s*"
            r"\"request body eos\"\);",
        )

    def test_unmappable_precommit_request_body_intervention_latches_fail_closed(self) -> None:
        finish = _function_body("haproxy_modsecurity_htx_finish_request")
        self.assertRegex(finish, r'(?s)if \(!ctx->response\.headers_seen\) \{\s*\(void\)haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed\(s, ctx,\s*&decision, "request-body disruptive decision"\);')
        self.assertIn("haproxy_modsecurity_htx_fail_closed_postcommit", finish)
        dispatch = _function_body("haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed")
        self.assertIn("haproxy_modsecurity_htx_fail_closed_request_phase(s, ctx, stage);", dispatch)



COMPANION_CLEANUP_PRELUDE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "common/runtime/response_companion_client.h"
#include "msconnector/config.h"
#include "msconnector/late_intervention.h"

struct stream { struct { int status; } *txn; };
struct filter { void *conf; };
struct http_msg { void *chn; };
struct haproxy_modsecurity_htx_filter_config { msconnector_config common_config; };
struct haproxy_modsecurity_htx_filter_context {
    struct { int disabled; int fail_closed; char transaction_id[64]; } lifecycle;
    struct { int finished; int headers_seen; } response;
    struct { msconnector_response_companion_client client; int terminal; int terminal_result; } companion;
};
#define FLT_CONF(filter) ((filter)->conf)
static int clean_logs, technical_errors, aborts, unregisters;
static void ha_warning(const char *format, ...) {
    assert(strstr(format, "phase-4") != NULL);
    ++clean_logs;
}
static msconnector_response_companion_cancel_cause
haproxy_modsecurity_htx_companion_cancel_cause_from_error(const msconnector_error *error) {
    (void)error;
    return MSCONNECTOR_RESPONSE_COMPANION_CANCEL_CONNECTOR_ERROR;
}
"""

COMPANION_CLEANUP_STUBS = r"""
static void haproxy_modsecurity_htx_abort_context(struct haproxy_modsecurity_htx_filter_context *ctx) {
    (void)haproxy_modsecurity_htx_companion_cancel_and_close(ctx, NULL);
    ctx->lifecycle.disabled = 1;
}
static void haproxy_modsecurity_htx_abort_response_stream(struct stream *s) {
    (void)s;
    ++aborts;
}
static void unregister_data_filter(struct stream *s, void *channel, struct filter *filter) {
    (void)s; (void)channel; (void)filter;
    ++unregisters;
}
static void haproxy_modsecurity_htx_fail_closed_postcommit(struct stream *s,
    struct haproxy_modsecurity_htx_filter_context *ctx, const char *stage) {
    assert(strcmp(stage, "response-companion terminal cleanup") == 0);
    ++technical_errors;
    ctx->lifecycle.fail_closed = 1;
    haproxy_modsecurity_htx_abort_context(ctx);
    haproxy_modsecurity_htx_abort_response_stream(s);
}
static int haproxy_modsecurity_htx_companion_record_terminal_outcome(
    struct haproxy_modsecurity_htx_filter_context *ctx, msconnector_decision_action action,
    int status, int aborted, int record) {
    (void)ctx; (void)action; (void)status; (void)aborted; (void)record;
    assert(!"Strict/Reject must never fabricate OUTCOME");
    return 0;
}
"""

COMPANION_CLEANUP_FIXTURE = r"""
struct peer { int fd; int failure; int native_limit; int releases; };
static void write_all(int fd, const unsigned char *data, size_t size) {
    while (size != 0U) {
        ssize_t count = send(fd, data, size, MSG_NOSIGNAL);
        assert(count > 0);
        data += count; size -= (size_t)count;
    }
}
static void read_frame(int fd, unsigned char opcode) {
    unsigned char frame[12];
    size_t offset = 0;
    while (offset != sizeof(frame)) {
        ssize_t count = recv(fd, frame + offset, sizeof(frame) - offset, 0);
        assert(count > 0); offset += (size_t)count;
    }
    assert(memcmp(frame, "MRC1", 4) == 0);
    assert(frame[4] == MSCONNECTOR_RESPONSE_COMPANION_TRANSPORT_PROTOCOL_VERSION);
    assert(frame[5] == opcode && frame[8] == 0 && frame[9] == 0 && frame[10] == 0 && frame[11] == 0);
}
static void reply(struct peer *peer, unsigned char opcode) {
    unsigned char frame[31] = {0};
    int rule_size = opcode == 4 && !peer->native_limit ? 7 : 0;
    memcpy(frame, "MRC1", 4);
    frame[4] = MSCONNECTOR_RESPONSE_COMPANION_TRANSPORT_PROTOCOL_VERSION;
    frame[5] = 128;
    frame[11] = (unsigned char)(12 + rule_size);
    frame[12] = opcode;
    frame[14] = opcode == 4 ? MSCONNECTOR_DECISION_KIND_DENY : MSCONNECTOR_DECISION_KIND_ERROR;
    if (opcode == 4) {
        frame[15] = (unsigned char)peer->native_limit;
        frame[16] = 1; frame[17] = 147; /* 403 */
        frame[23] = (unsigned char)rule_size;
        if (rule_size) memcpy(frame + 24, "1100301", 7);
    } else if (peer->failure == 1) {
        frame[13] = 1;
        frame[19] = MSCONNECTOR_ERROR_INTERNAL;
    }
    write_all(peer->fd, frame, 24U + (size_t)rule_size);
}
static void *peer_main(void *argument) {
    struct peer *peer = argument;
    unsigned char extra;
    read_frame(peer->fd, 4);
    reply(peer, 4);
    read_frame(peer->fd, 7);
    ++peer->releases;
    if (peer->failure == 2) {
        const struct timespec delay = {0, 100000000L};
        assert(nanosleep(&delay, NULL) == 0);
    } else {
        reply(peer, 7);
    }
    /* The EOS RELEASE is unique; no inferred OUTCOME, retry or CANCEL. */
    assert(recv(peer->fd, &extra, 1, 0) == 0);
    assert(close(peer->fd) == 0);
    return NULL;
}
int main(void) {
    for (int native_limit = 0; native_limit < 2; ++native_limit) {
      for (int mode = 0; mode < 3; ++mode) {
        if (!native_limit && mode != 2) continue;
        for (int failure = 0; failure < 3; ++failure) {
            int sockets[2];
            pthread_t thread;
            struct peer peer = {.failure = failure, .native_limit = native_limit};
            struct haproxy_modsecurity_htx_filter_context ctx = {0};
            struct haproxy_modsecurity_htx_filter_config config = {0};
            struct filter filter = {.conf = &config};
            struct stream stream = {0};
            struct http_msg message = {0};
            assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
            peer.fd = sockets[1];
            ctx.companion.client.socket_fd = sockets[0];
            ctx.companion.client.timeout_ms = failure == 2 ? 20U : 1000U;
            ctx.companion.client.opened = ctx.companion.client.claimed = 1;
            ctx.companion.client.response_headers = ctx.companion.client.committed = 1;
            ctx.response.headers_seen = 1;
            strcpy(ctx.lifecycle.transaction_id, "native-cleanup-test");
            config.common_config.phase4_mode = mode == 0 ? MSCONNECTOR_PHASE4_MODE_OFF :
                mode == 1 ? MSCONNECTOR_PHASE4_MODE_SAFE : MSCONNECTOR_PHASE4_MODE_STRICT;
            clean_logs = technical_errors = aborts = unregisters = 0;
            assert(pthread_create(&thread, NULL, peer_main, &peer) == 0);
            assert(haproxy_modsecurity_htx_finish_companion_response(&stream, &filter, &message, &ctx) == -1);
            assert(pthread_join(thread, NULL) == 0);
            assert(peer.releases == 1);
            assert(ctx.companion.terminal == 1 && ctx.companion.terminal_result == (failure == 0));
            assert(ctx.companion.client.closed && ctx.companion.client.socket_fd == -1);
            assert(clean_logs == (failure == 0) && technical_errors == (failure != 0));
            assert(ctx.lifecycle.fail_closed && aborts == 1 && unregisters == 1);
        }
      }
    }
    puts("Strict/Reject native EOS cleanup: PASS (success, RELEASE rejection, timeout)");
    return 0;
}
"""

@unittest.skipUnless(has_response_companion(ROOT), "the Connector has no response companion")
class HAProxyCompanionTerminalCleanupTest(unittest.TestCase):
    def test_strict_and_native_reject_require_successful_release(self) -> None:
        compiler = shutil.which(os.environ.get("CC", "cc"))
        self.assertIsNotNone(compiler, "C compiler required")
        output_root = Path(os.environ["RUNNER_TEMP"])
        output_root.mkdir(parents=True, exist_ok=True)
        def definition(name: str) -> str:
            # HTX definitions use a column-zero closing brace; comments can
            # separate the next function from the source-contract regex.
            return _function_body(name).split("\n}\n", 1)[0] + "\n}\n"
        pieces = [COMPANION_CLEANUP_PRELUDE]
        pieces.extend(definition(name) for name in (
            "haproxy_modsecurity_htx_companion_result_reset",
            "haproxy_modsecurity_htx_companion_cancel_and_close",
        ))
        pieces.append(COMPANION_CLEANUP_STUBS)
        pieces.extend(definition(name) for name in (
            "haproxy_modsecurity_htx_companion_result_is_forwardable",
            "haproxy_modsecurity_htx_report_companion_intervention",
            "haproxy_modsecurity_htx_finish_companion_response",
        ))
        pieces.append(COMPANION_CLEANUP_FIXTURE)
        with tempfile.TemporaryDirectory(prefix="h1-cleanup-", dir=output_root) as directory:
            temporary = Path(directory)
            source = temporary / "cleanup.c"
            binary = temporary / "cleanup"
            source.write_text("\n".join(pieces), encoding="utf-8")
            command = ["rtk", "bypass", compiler, "-std=c17", "-Wall", "-Wextra", "-Werror", "-pthread",
                       "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                       "-I", str(ROOT), "-I", str(ROOT / "common/include"), str(source)]
            command.extend(str(ROOT / path) for path in (
                "common/runtime/response_companion_client.c", "common/src/error.c",
                "common/src/decision.c", "common/src/decision_action.c",
                "common/src/intervention.c", "common/src/block_statuses.c",
                "common/src/http_status.c", "common/src/late_intervention.c",
            ))
            command.extend(["-o", str(binary)])
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(["rtk", "bypass", str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("Strict/Reject native EOS cleanup: PASS", completed.stdout)


BRIDGE_LIMIT_PRELUDE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "connectors/haproxy/src/haproxy_spop_response_companion_backend.h"

/* The functions under test use only these owner-task fields. Command and
 * decision storage retain their real public types and bounded text sizes. */
typedef struct spop_bridge_task_context {
    haproxy_spop_response_companion_owner_command command;
    msconnector_decision decision;
    msconnector_error error;
} spop_bridge_task_context;
"""

BRIDGE_LIMIT_FIXTURE = r"""
int main(void) {
    for (int variant = 0; variant < 12; ++variant) {
        spop_bridge_task_context owner = {0};
        haproxy_spop_response_companion_decision_storage native_storage = {0};
        haproxy_spop_response_companion_decision_storage copied_storage = {0};
        haproxy_modsecurity_decision native = {0};
        msconnector_decision copied;
        msconnector_error error;
        owner.command.decision_storage = &native_storage;
        msconnector_error_init(&owner.error);
        msconnector_error_init(&error);
        native.disruptive = 1;
        native.status = 403;
        native.phase = 4;
        native.body_limit = 1;
        native.error_class = MSCONNECTOR_TRANSACTION_ERROR_BODY_LIMIT;
        strcpy(native.action, "deny");
        strcpy(native.log_message, "bounded native policy reason");
        switch (variant) {
        case 1:
            native.body_limit = 0;
            native.error_class = MSCONNECTOR_TRANSACTION_ERROR_NONE;
            native.rule_id = 1250931;
            break;
        case 2:
            native.body_limit = 0;
            native.error_class = MSCONNECTOR_TRANSACTION_ERROR_NONE;
            native.disruptive = 0;
            native.status = 200;
            break;
        case 3: native.body_limit = 2; break;
        case 4: native.phase = 3; break;
        case 5: native.disruptive = 0; break;
        case 6: native.status = 451; break;
        case 7: native.error_class = MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR; break;
        case 8: strcpy(native.action, "redirect"); break;
        case 9: strcpy(native.redirect_url, "/redirect"); break;
        case 10: native.rule_id = 1250931; break;
        case 11: native.error_class = MSCONNECTOR_TRANSACTION_ERROR_NONE; break;
        default: break;
        }
        if (variant >= 3) {
            assert(!set_bridge_native_decision(&owner, &native));
            assert(owner.error.code == MSCONNECTOR_ERROR_INTERNAL);
            continue;
        }
        assert(set_bridge_native_decision(&owner, &native));
        assert(owner.error.code == MSCONNECTOR_ERROR_NONE);
        assert(owner.decision.body_limit == (variant == 0));
        assert(owner.decision.phase == MSCONNECTOR_PHASE_RESPONSE_BODY);
        assert(copy_spop_bridge_decision(&copied, &copied_storage, &owner.decision, &error));
        assert(error.code == MSCONNECTOR_ERROR_NONE);
        assert(copied.body_limit == (variant == 0));
        assert(copied.kind == (variant == 2 ? MSCONNECTOR_DECISION_KIND_ALLOW :
            MSCONNECTOR_DECISION_KIND_DENY));
        assert(copied.phase == MSCONNECTOR_PHASE_RESPONSE_BODY);
        if (variant != 2) {
            assert(copied.http_status == 403);
            assert(copied.reason != owner.decision.reason);
            assert(strcmp(copied.reason, "bounded native policy reason") == 0);
            memset(native_storage.log_message, 'X', sizeof(native_storage.log_message));
            assert(strcmp(copied.reason, "bounded native policy reason") == 0);
        }
    }
    puts("native SPOP owner Reject and bounded queue copy: PASS");
    return 0;
}
"""


class HAProxyNativeOwnerDecisionTest(unittest.TestCase):
    def test_native_reject_type_survives_owner_conversion_and_queue_copy(self) -> None:
        compiler = shutil.which(os.environ.get("CC", "cc"))
        self.assertIsNotNone(compiler, "C compiler required")
        # The native bridge is a private part or, in the module layout, a module.
        bridge = runtime_file_defining(source_path(RUNTIME, root=ROOT), "int copy_spop_bridge_decision(")
        body = bridge.read_text(encoding="utf-8")
        pieces = [BRIDGE_LIMIT_PRELUDE]
        for name in ("copy_bridge_native_decision_text", "copy_spop_bridge_decision",
                     "bridge_phase_from_native_decision", "set_bridge_native_decision"):
            match = re.search(rf"^static [^\n]*\b{re.escape(name)}\(", body, re.MULTILINE)
            self.assertIsNotNone(match, f"native owner helper is missing: {name}")
            start = match.start()
            pieces.append(body[start:body.index("\n}\n", start) + 3])
        pieces.append(BRIDGE_LIMIT_FIXTURE)
        output_root = Path(os.environ["RUNNER_TEMP"])
        output_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="h1-owner-limit-", dir=output_root) as directory:
            temporary = Path(directory)
            source = temporary / "owner-limit.c"
            binary = temporary / "owner-limit"
            source.write_text("\n".join(pieces), encoding="utf-8")
            command = ["rtk", "bypass", compiler, "-std=c17", "-Wall", "-Wextra", "-Werror",
                       "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                       "-I", str(ROOT), "-I", str(ROOT / "common/include"), str(source)]
            command.extend(str(ROOT / path) for path in (
                "common/src/error.c", "common/src/decision.c", "common/src/decision_action.c",
                "common/src/intervention.c", "common/src/block_statuses.c", "common/src/http_status.c",
            ))
            command.extend(["-o", str(binary)])
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(["rtk", "bypass", str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("native SPOP owner Reject and bounded queue copy: PASS", completed.stdout)


# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
