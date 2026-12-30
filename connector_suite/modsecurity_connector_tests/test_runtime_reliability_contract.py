#!/usr/bin/env python3
"""Focused source contracts for current Sonar reliability repairs."""

from __future__ import annotations
from modsecurity_test_framework.connector_context import connector_root, source_path

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path



ROOT = connector_root()


class RuntimeReliabilityContractTests(unittest.TestCase):
    def test_traefik_result_payload_uses_fail_closed_bounded_copies(self) -> None:
        source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        send_result = source[source.index("static int traefik_engine_send_result") :]

        helper_start = source.index("static int traefik_engine_copy_bounded_text")
        helper_end = source.index("\n}\n\nstatic uint16_t", helper_start)
        helper = source[helper_start:helper_end]

        self.assertNotIn("traefik_engine_empty_text", source)
        self.assertIn("if (size == 0U)", helper)
        self.assertIn("if (destination == NULL || source == NULL)", helper)
        self.assertIn("for (size_t offset = 0U; offset < size; ++offset)", helper)
        self.assertIn("destination[offset] = (unsigned char)source[offset];", helper)
        for field in ("transaction_id", "rule_id", "redirect"):
            self.assertIn(f"const char *{field} = NULL;", send_result)
            self.assertIn(f"{field}_size", send_result)

        self.assertEqual(send_result.count("traefik_engine_copy_bounded_text("), 3)
        self.assertNotIn("memcpy(payload + offset", send_result)

        self.assertIn("const char *const runtime_transaction_id", send_result)
        self.assertIn("const char *const decision_rule_id", send_result)
        self.assertIn("const char *const decision_redirect", send_result)

    def test_traefik_result_payload_wire_contract_for_optional_text(self) -> None:
        compiler = shutil.which("cc")
        if compiler is None:
            self.skipTest("requires a C compiler")

        engine_source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        )
        harness_source = r'''
#define main traefik_engine_service_program_main
#include "__ENGINE_SOURCE__"
#undef main

#include <assert.h>

static const char *test_runtime_transaction_id = NULL;

const char *msconnector_runtime_transaction_id(
    const msconnector_runtime_transaction *transaction)
{
    (void)transaction;
    return test_runtime_transaction_id;
}

static void read_exact(int fd, unsigned char *out, size_t size)
{
    size_t offset = 0U;

    while (offset < size) {
        ssize_t received = recv(fd, out + offset, size - offset, 0);

        assert(received > 0);
        offset += (size_t)received;
    }
}

static void assert_result_frame(int fd, uint8_t command, uint8_t result_code,
    uint8_t action, uint8_t phase, uint16_t status, uint16_t flags,
    const char *transaction_id, const char *rule_id, const char *redirect)
{
    unsigned char header[TRAEFIK_ENGINE_PROTOCOL_HEADER_SIZE];
    unsigned char payload[4096U];
    size_t transaction_id_size = strlen(transaction_id);
    size_t rule_id_size = strlen(rule_id);
    size_t redirect_size = strlen(redirect);
    size_t expected_size = 14U + transaction_id_size + rule_id_size + redirect_size;
    size_t offset = 14U;

    assert(expected_size <= sizeof(payload));
    read_exact(fd, header, sizeof(header));
    assert(memcmp(header, "MSE1", 4U) == 0);
    assert(header[4] == TRAEFIK_ENGINE_PROTOCOL_VERSION);
    assert(header[5] == TRAEFIK_ENGINE_PROTOCOL_RESULT);
    assert(header[6] == 0U && header[7] == 0U);
    assert(traefik_engine_read_u32(header + 8U) == expected_size);
    read_exact(fd, payload, expected_size);
    assert(payload[0] == command);
    assert(payload[1] == result_code);
    assert(payload[2] == action);
    assert(payload[3] == phase);
    assert(traefik_engine_read_u16(payload + 4U) == status);
    assert(traefik_engine_read_u16(payload + 6U) == flags);
    assert(traefik_engine_read_u16(payload + 8U) == transaction_id_size);
    assert(traefik_engine_read_u16(payload + 10U) == rule_id_size);
    assert(traefik_engine_read_u16(payload + 12U) == redirect_size);
    assert(memcmp(payload + offset, transaction_id, transaction_id_size) == 0);
    offset += transaction_id_size;
    assert(memcmp(payload + offset, rule_id, rule_id_size) == 0);
    offset += rule_id_size;
    assert(memcmp(payload + offset, redirect, redirect_size) == 0);
}

int main(void)
{
    int sockets[2];
    traefik_engine_session session;
    msconnector_decision decision;
    unsigned char copy_probe[2U] = {0xa5U, 0x5aU};
    char maximum_transaction_id[TRAEFIK_ENGINE_PROTOCOL_MAX_TRANSACTION_ID + 1U];
    char maximum_rule_id[TRAEFIK_ENGINE_PROTOCOL_MAX_RULE_ID + 1U];
    char maximum_redirect[TRAEFIK_ENGINE_PROTOCOL_MAX_REDIRECT + 1U];

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    assert(traefik_engine_copy_bounded_text(copy_probe, NULL, 0U) == 1);
    assert(traefik_engine_copy_bounded_text(copy_probe, NULL, 1U) == 0);
    assert(copy_probe[0] == 0xa5U && copy_probe[1] == 0x5aU);
    memset(&session, 0, sizeof(session));
    session.transaction = (msconnector_runtime_transaction *)(uintptr_t)1U;
    memset(&decision, 0, sizeof(decision));
    test_runtime_transaction_id = NULL;
    assert(traefik_engine_send_result(sockets[0],
        TRAEFIK_ENGINE_PROTOCOL_BEGIN, TRAEFIK_ENGINE_PROTOCOL_RESULT_OK,
        &session, &decision) == 1);
    assert_result_frame(sockets[1], TRAEFIK_ENGINE_PROTOCOL_BEGIN,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_OK, MSCONNECTOR_DECISION_KIND_ALLOW,
        MSCONNECTOR_PHASE_CONNECTION, 0U, 0U, "", "", "");

    test_runtime_transaction_id = "transaction-7";
    memset(&decision, 0, sizeof(decision));
    decision.kind = MSCONNECTOR_DECISION_KIND_REDIRECT;
    decision.phase = MSCONNECTOR_PHASE_RESPONSE_HEADERS;
    decision.http_status = 307;
    decision.rule_id = "942100";
    decision.redirect_url = "https://example.test/blocked";
    decision.disruptive = 1;
    decision.late_intervention = 1;
    assert(traefik_engine_send_result(sockets[0],
        TRAEFIK_ENGINE_PROTOCOL_RESPONSE_HEADERS,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_RUNTIME, &session, &decision) == 1);
    assert_result_frame(sockets[1], TRAEFIK_ENGINE_PROTOCOL_RESPONSE_HEADERS,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_RUNTIME,
        MSCONNECTOR_DECISION_KIND_REDIRECT,
        MSCONNECTOR_PHASE_RESPONSE_HEADERS, 307U,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_DISRUPTIVE |
            TRAEFIK_ENGINE_PROTOCOL_RESULT_LATE,
        "transaction-7", "942100", "https://example.test/blocked");

    memset(maximum_transaction_id, 't',
        TRAEFIK_ENGINE_PROTOCOL_MAX_TRANSACTION_ID);
    maximum_transaction_id[TRAEFIK_ENGINE_PROTOCOL_MAX_TRANSACTION_ID] = '\0';
    memset(maximum_rule_id, 'r', TRAEFIK_ENGINE_PROTOCOL_MAX_RULE_ID);
    maximum_rule_id[TRAEFIK_ENGINE_PROTOCOL_MAX_RULE_ID] = '\0';
    memset(maximum_redirect, 'u', TRAEFIK_ENGINE_PROTOCOL_MAX_REDIRECT);
    maximum_redirect[TRAEFIK_ENGINE_PROTOCOL_MAX_REDIRECT] = '\0';
    test_runtime_transaction_id = maximum_transaction_id;
    decision.rule_id = maximum_rule_id;
    decision.redirect_url = maximum_redirect;
    assert(traefik_engine_send_result(sockets[0],
        TRAEFIK_ENGINE_PROTOCOL_RESPONSE_HEADERS,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_RUNTIME, &session, &decision) == 1);
    assert_result_frame(sockets[1], TRAEFIK_ENGINE_PROTOCOL_RESPONSE_HEADERS,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_RUNTIME,
        MSCONNECTOR_DECISION_KIND_REDIRECT,
        MSCONNECTOR_PHASE_RESPONSE_HEADERS, 307U,
        TRAEFIK_ENGINE_PROTOCOL_RESULT_DISRUPTIVE |
            TRAEFIK_ENGINE_PROTOCOL_RESULT_LATE,
        maximum_transaction_id, maximum_rule_id, maximum_redirect);

    assert(close(sockets[0]) == 0);
    assert(close(sockets[1]) == 0);
    return 0;
}
'''.replace("__ENGINE_SOURCE__", engine_source.as_posix())
        temporary_parent = os.environ.get("TMPDIR")
        with tempfile.TemporaryDirectory(
            prefix="traefik-result-optional-text-", dir=temporary_parent
        ) as temporary_directory:
            temporary_root = Path(temporary_directory)
            harness = temporary_root / "traefik_result_optional_text.c"
            binary = temporary_root / "traefik_result_optional_text"
            harness.write_text(harness_source, encoding="utf-8")
            compile_result = subprocess.run(
                [
                    compiler,
                    "-std=c17",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-ffunction-sections",
                    "-fdata-sections",
                    "-I",
                    str(ROOT),
                    "-I",
                    str(source_path('common/include', root=ROOT)),
                    "-I",
                    str(source_path('common/runtime', root=ROOT)),
                    "-I",
                    str(source_path('connectors/traefik', root=ROOT)),
                    "-I",
                    str(source_path('connectors/traefik/src', root=ROOT)),
                    str(harness),
                    "-Wl,--gc-sections",
                    "-pthread",
                    "-o",
                    str(binary),
                ],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            run_result = subprocess.run(
                [str(binary)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run_result.returncode, 0, run_result.stderr)

    def test_authorization_listener_initializes_peer_and_local_socket_state(self) -> None:
        source = (
            source_path('common/runtime/http_authorization_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        self.assertIn("struct sockaddr_in local = {0};", source)
        self.assertIn("struct sockaddr_in peer = {0};", source)

    def test_traefik_runtime_lock_pairs_keep_stable_service_references(self) -> None:
        source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        destroy_start = source.index("static void traefik_engine_session_destroy")
        destroy_end = source.index(
            "\n}\n\nstatic int traefik_engine_handle_begin", destroy_start
        )
        destroy = source[destroy_start:destroy_end]
        begin_start = destroy_end
        begin_end = source.index(
            "\n}\n\nstatic int traefik_engine_handle_request_chunk", begin_start
        )
        begin = source[begin_start:begin_end]

        self.assertNotIn("traefik_engine_lock_runtime", source)
        self.assertNotIn("traefik_engine_unlock_runtime", source)
        self.assertIn("traefik_engine_service *service;", destroy)
        self.assertIn("service = session->service;", destroy)
        self.assertIn("pthread_mutex_lock(&service->runtime_lock)", destroy)
        self.assertIn("pthread_mutex_unlock(&service->runtime_lock)", destroy)
        self.assertNotIn("session->service->runtime_lock", destroy)
        self.assertEqual(destroy.count("session->service"), 1)
        self.assertIn("traefik_engine_service *service;", begin)
        self.assertIn("service = session->service;", begin)
        self.assertIn("pthread_mutex_lock(&service->runtime_lock)", begin)
        self.assertIn("pthread_mutex_unlock(&service->runtime_lock)", begin)
        self.assertIn(
            "msconnector_runtime_transaction_begin_request_stream(service->runtime,",
            begin,
        )
        self.assertLess(
            begin.index("pthread_mutex_lock(&service->runtime_lock)"),
            begin.index("msconnector_runtime_transaction_begin_request_stream("),
        )
        self.assertLess(
            begin.index("msconnector_runtime_transaction_begin_request_stream("),
            begin.index("pthread_mutex_unlock(&service->runtime_lock)"),
        )
        self.assertNotIn("session->service->runtime_lock", begin)
        self.assertEqual(begin.count("session->service"), 1)

    def test_traefik_unread_peer_send_path_has_a_monotonic_deadline(self) -> None:
        source = (
            source_path('connectors/traefik/src/traefik_engine_service.c', root=ROOT)
        ).read_text(encoding="utf-8")
        remaining_start = source.index(
            "static int traefik_engine_deadline_remaining_milliseconds"
        )
        remaining_end = source.index(
            "\n}\n\nstatic int traefik_engine_wait_for_socket_event",
            remaining_start,
        )
        remaining = source[remaining_start:remaining_end]
        wait_start = source.index(
            "static int traefik_engine_wait_for_socket_event", remaining_end
        )
        wait_end = source.index(
            "\n}\n\nstatic int traefik_engine_send_deadline", wait_start
        )
        wait = source[wait_start:wait_end]
        send_start = source.index(
            "static int traefik_engine_send_deadline", wait_end
        )
        send_end = source.index(
            "\n}\n\n/* Returns 1 for a complete read", send_start
        )
        send = source[send_start:send_end]
        frame_start = source.index("static int traefik_engine_send_frame")
        frame_end = source.index(
            "\n}\n\nstatic int traefik_engine_reader_u16", frame_start
        )
        frame = source[frame_start:frame_end]

        self.assertIn("#include <time.h>", source)
        self.assertIn("TRAEFIK_ENGINE_SOCKET_TIMEOUT_SECONDS", source)
        self.assertIn("clock_gettime(CLOCK_MONOTONIC, &now)", remaining)
        self.assertIn("milliseconds > INT_MAX", remaining)
        self.assertIn(
            "traefik_engine_deadline_remaining_milliseconds(deadline, &timeout)",
            wait,
        )
        self.assertIn("poll(&descriptor, 1U, timeout)", wait)
        self.assertIn("descriptor.events = events", wait)
        self.assertIn("clock_gettime(CLOCK_MONOTONIC, &deadline)", frame)
        self.assertIn(
            "deadline.tv_sec += TRAEFIK_ENGINE_SOCKET_TIMEOUT_SECONDS;", frame
        )
        self.assertIn("MSG_NOSIGNAL | MSG_DONTWAIT", send)
        self.assertIn(
            "traefik_engine_wait_for_socket_event(socket_fd, POLLOUT, deadline)",
            send,
        )
        self.assertIn(
            "if (written >= 0 || (errno != EINTR && errno != EAGAIN &&\n"
            "                errno != EWOULDBLOCK)) {",
            send,
        )
        self.assertIn(
            "traefik_engine_send_deadline(socket_fd, header, sizeof(header)",
            frame,
        )
        self.assertIn(
            "traefik_engine_send_deadline(socket_fd, payload, payload_size,",
            frame,
        )

    def test_oracle_handles_a_missing_optional_json_string_without_dereference(self) -> None:
        source = (source_path('ci/tools/native_modsecurity_oracle.c', root=ROOT)).read_text(
            encoding="utf-8"
        )
        self.assertIn("if (value == NULL)", source)
        self.assertIn('fputs("\\\"\\\"", out);', source)
        self.assertIn("cursor = (const unsigned char *)value;", source)
        self.assertIn("json_string(out, result->whoami);", source)
        self.assertNotIn('json_string(out, result->whoami ? result->whoami : "");', source)

    def test_oracle_result_context_keeps_phase_processing_out_of_main(self) -> None:
        source = (source_path('ci/tools/native_modsecurity_oracle.c', root=ROOT)).read_text(
            encoding="utf-8"
        )
        main = source[source.index("int main(int argc, char **argv)") :]

        self.assertIn("struct result_context {", source)
        self.assertIn("static void write_result(const struct result_context *result,", source)
        self.assertNotIn("static void write_result(const char *path", source)
        self.assertIn("static const char *process_request(Transaction *transaction,", source)
        self.assertIn("request_error = process_request(transaction, &request, &observed, &body);", main)
        self.assertNotIn("msc_process_connection(transaction", main)
        self.assertNotIn("msc_process_uri(transaction", main)
        self.assertNotIn("msc_process_request_headers(transaction", main)
        self.assertNotIn("msc_process_request_body(transaction", main)



    def test_common_error_descriptions_are_private_and_keyed(self) -> None:
        source = (source_path('common/src/error.c', root=ROOT)).read_text(encoding="utf-8")
        descriptions = source[
            source.index("const char *msconnector_error_code_name") : source.index(
                "enum msconnector_status msconnector_error_status"
            )
        ]

        self.assertIn("typedef struct msconnector_error_description", source)
        self.assertIn(
            "static const msconnector_error_description msconnector_error_descriptions[]",
            source,
        )
        self.assertIn(
            "msconnector_error_descriptions[index].code == code",
            source,
        )
        self.assertIn("return &msconnector_error_descriptions[index];", source)
        self.assertNotIn("msconnector_error_descriptions[code]", source)
        self.assertNotIn("switch (code)", descriptions)
        self.assertIn("msconnector_error_description_for_code(code)", descriptions)
        self.assertIn("return description->name;", descriptions)
        self.assertIn("return description->default_message;", descriptions)
        self.assertIn('return "internal";', descriptions)
        self.assertIn('return "Internal connector error";', descriptions)








# Parent default discovery uses the one admitted active-case inventory.
if __import__("os").environ.get("ON_DEMAND_TESTS") != "1":
    def load_tests(loader, standard_tests, pattern):
        from modsecurity_connector_ci.lib.active_test_inventory import module_load_tests
        return module_load_tests(loader, standard_tests, pattern)

if __name__ == "__main__":
    unittest.main()
