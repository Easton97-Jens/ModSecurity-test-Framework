/* Test assertions may carry required side effects; keep assert() active
 * even when a build defines NDEBUG. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#define _POSIX_C_SOURCE 200809L

#include <assert.h>

/* TEST_REQUIRE() always evaluates its argument (unlike assert() under
 * NDEBUG), so fixture I/O, resource release and the operation under test
 * still run and are checked. */
#ifndef TEST_REQUIRE
#define TEST_REQUIRE(condition) do { if (!(condition)) { \
    (void)fprintf(stderr, "%s:%d: requirement failed: %s\n", \
        __FILE__, __LINE__, #condition); \
    abort(); } } while (0)
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common/runtime/msconnector_runtime.h"
#include "connectors/profile_registry.h"
#include "transaction_phase_test_support.h"

#define TEST_PATH_SIZE 4096U

static char test_private_root[TEST_PATH_SIZE];

static const char *test_private_directory(void)
{
    struct stat directory_stat;

    if (test_private_root[0] == '\0') {
        char tmpdir[TEST_PATH_SIZE];
        TEST_REQUIRE(getcwd(tmpdir, sizeof(tmpdir)) != NULL);
        TEST_REQUIRE(snprintf(test_private_root, sizeof(test_private_root),
            "%s/msconnector-transaction-events-XXXXXX", tmpdir) > 0);
        TEST_REQUIRE(mkdtemp(test_private_root) != NULL);
        assert(stat(test_private_root, &directory_stat) == 0);
        TEST_REQUIRE(directory_stat.st_uid == geteuid());
        assert((directory_stat.st_mode & 0777U) == 0700U);
    }
    return test_private_root;
}

static void create_fixture_files(char config_path[TEST_PATH_SIZE],
    char event_path[TEST_PATH_SIZE], char rules_path[TEST_PATH_SIZE],
    const char *rules_text, const char *phase4_mode) {
    const char *directory = test_private_directory();
    FILE *config;
    FILE *rules;
    int config_fd;
    int event_fd;
    int rules_fd;

    TEST_REQUIRE(snprintf(config_path, TEST_PATH_SIZE,
        "%s/msconnector-transaction-contract-config-XXXXXX", directory) > 0);
    TEST_REQUIRE(snprintf(event_path, TEST_PATH_SIZE,
        "%s/msconnector-transaction-contract-events-XXXXXX", directory) > 0);
    TEST_REQUIRE(snprintf(rules_path, TEST_PATH_SIZE,
        "%s/msconnector-transaction-contract-rules-XXXXXX", directory) > 0);
    config_fd = mkstemp(config_path);
    assert(config_fd >= 0);
    event_fd = mkstemp(event_path);
    assert(event_fd >= 0);
    TEST_REQUIRE(close(event_fd) == 0);
    rules_fd = mkstemp(rules_path);
    assert(rules_fd >= 0);
    rules = fdopen(rules_fd, "w");
    assert(rules != NULL);
    assert(rules_text != NULL);
    assert(phase4_mode != NULL);
    TEST_REQUIRE(fputs("SecRequestBodyLimit 1048576\n"
        "SecRequestBodyNoFilesLimit 1048576\n"
        "SecRequestBodyLimitAction Reject\n"
        "SecResponseBodyLimit 1024\n"
        "SecResponseBodyLimitAction Reject\n", rules) != EOF);
    TEST_REQUIRE(fputs(rules_text, rules) != EOF);
    TEST_REQUIRE(fclose(rules) == 0);
    config = fdopen(config_fd, "w");
    assert(config != NULL);
    TEST_REQUIRE(fprintf(config,
        "enabled=on\n"
        "rules_file=%s\n"
        "transaction_id_header=x-request-id\n"
        "request_body_mode=none\n"
        "response_body_mode=none\n"
        "phase4_mode=%s\n"
        "default_block_status=403\n"
        "default_error_status=500\n"
        "max_header_count=32\n"
        "max_header_name_size=128\n"
        "max_header_value_size=512\n"
        "max_total_header_bytes=4096\n"
        "max_event_json_bytes=16384\n"
        "event_path=%s\n", rules_path, phase4_mode,
        event_path) > 0);
    TEST_REQUIRE(fclose(config) == 0);
}

static void read_event_contents(const char *event_path, char *contents,
    size_t capacity) {
    FILE *event_file;
    size_t size;

    event_file = fopen(event_path, "r");
    assert(event_file != NULL);
    size = fread(contents, 1U, capacity - 1U, event_file);
    TEST_REQUIRE(ferror(event_file) == 0);
    TEST_REQUIRE(fclose(event_file) == 0);
    contents[size] = '\0';
}

typedef struct runtime_fixture {
    msconnector_runtime *runtime;
    char config_path[TEST_PATH_SIZE];
    char event_path[TEST_PATH_SIZE];
    char rules_path[TEST_PATH_SIZE];
} runtime_fixture;

/* Use a route from the product registry, so that the adapter identity in the
 * events is one that a shipped connector really has. */
static void create_runtime_fixture(runtime_fixture *fixture,
    const char *rules_text) {
    const msconnector_transaction_profile *profile =
        msconnector_profile_registry_find("lighttpd-patched");

    assert(profile != NULL);
    create_fixture_files(fixture->config_path, fixture->event_path,
        fixture->rules_path, rules_text, "safe");
    TEST_REQUIRE(msconnector_runtime_create(profile->connector_id,
        fixture->config_path, &fixture->runtime, NULL, 0U));
    TEST_REQUIRE(msconnector_runtime_set_event_integration_mode(
        fixture->runtime, profile->host_adapter_id));
    TEST_REQUIRE(msconnector_runtime_set_transaction_profile(
        fixture->runtime, profile));
}

static void remove_fixture_files(const runtime_fixture *fixture) {
    TEST_REQUIRE(unlink(fixture->config_path) == 0);
    TEST_REQUIRE(unlink(fixture->event_path) == 0);
    TEST_REQUIRE(unlink(fixture->rules_path) == 0);
}

static void test_regular_block_emits_one_terminal_event(void) {
    static const char blocking_rules[] =
        "SecRuleEngine On\n"
        "SecRule REQUEST_URI \"@streq /blocked\" \"id:1001,phase:1,deny,status:403,log\"\n";
    runtime_fixture fixture = {0};
    msconnector_runtime_transaction *transaction = NULL;
    msconnector_runtime_transaction_snapshot snapshot;
    msconnector_decision decision;
    msconnector_error error;
    char contents[16384];

    create_runtime_fixture(&fixture, blocking_rules);
    TEST_REQUIRE(msconnector_test_begin_transaction(fixture.runtime, "/blocked", "rule-block",
        &transaction, &decision, &error));
    assert(transaction != NULL);
    assert(msconnector_decision_action_from_decision(&decision) ==
        MSCONNECTOR_DECISION_ACTION_DENY);
    assert(msconnector_runtime_transaction_snapshot_get(transaction, &snapshot));
    assert(snapshot.contract.created_at_ms > 0U);
    assert(snapshot.contract.completed_at_ms >= snapshot.contract.created_at_ms);
    assert(msconnector_runtime_transaction_finish(transaction, &error));
    msconnector_runtime_transaction_destroy(&transaction);
    msconnector_runtime_destroy(&fixture.runtime);

    read_event_contents(fixture.event_path, contents, sizeof(contents));
    assert(strstr(contents, "MSCONN_EVENT_ENGINE_DECISION") != NULL);
    assert(strstr(contents, "MSCONN_EVENT_CONNECTOR_ERROR") == NULL);
    assert(strstr(contents, "\"transaction_id\":\"rule-block\"") != NULL);
    assert(strchr(contents, '\n') == strrchr(contents, '\n'));
    remove_fixture_files(&fixture);
}

static void test_invalid_byte_event_is_losslessly_written(void) {
    static const char blocking_rules[] =
        "SecRuleEngine On\n"
        "SecRule REQUEST_URI \"@streq /blocked\" \"id:1002,phase:1,deny,status:403,log\"\n";
    static const char invalid_client_address[] = {
        '1', '2', '7', '.', '0', '.', '0', '.', (char)0x80, '\0'
    };
    runtime_fixture fixture = {0};
    msconnector_runtime_transaction *transaction = NULL;
    msconnector_request request;
    msconnector_decision decision;
    msconnector_error error;
    char contents[16384];

    create_runtime_fixture(&fixture, blocking_rules);

    memset(&request, 0, sizeof(request));
    request.method = "GET";
    request.uri = "/blocked";
    request.http_version = "HTTP/1.1";
    request.client.address = invalid_client_address;
    request.client.port = 12345;
    request.server.address = "127.0.0.1";
    request.server.port = 9191;
    msconnector_error_init(&error);
    msconnector_decision_init(&decision);
    /* A malformed UTF-8 byte has a reversible JSON byte escape; it is not
     * serialization loss when the complete escaped value fits the field. */
    assert(msconnector_runtime_transaction_begin(fixture.runtime, &request, "escaped-event",
        &transaction, &decision, &error));
    assert(transaction != NULL);
    assert(msconnector_decision_action_from_decision(&decision) ==
        MSCONNECTOR_DECISION_ACTION_DENY);
    assert(msconnector_runtime_transaction_finish(transaction, &error));
    msconnector_runtime_transaction_destroy(&transaction);
    msconnector_runtime_destroy(&fixture.runtime);
    read_event_contents(fixture.event_path, contents, sizeof(contents));
    assert(strstr(contents, "\"client_ip\":\"127.0.0.\\u0080\"") != NULL);
    assert(strstr(contents, "\"phase\":\"request_headers\"") != NULL);
    assert(strstr(contents, "\"rule_id\":\"1002\"") != NULL);
    assert(strstr(contents, "\"truncated\":false") != NULL);
    assert(strstr(contents, "\"previous_event_hash\":0") != NULL);
    assert(strstr(contents, "\"event_hash\":0") == NULL);
    assert(strchr(contents, '\n') == strrchr(contents, '\n'));
    remove_fixture_files(&fixture);
}

static void test_oversized_metadata_is_bounded_marked_and_chained(void) {
    static const char blocking_rules[] =
        "SecRuleEngine On\n"
        "SecRule REQUEST_URI \"@streq /blocked\" \"id:1002,phase:1,deny,status:403,log\"\n";
    /* Eleven byte escapes need 66 bytes, exceeding the serializer's 64-byte
     * client-IP field, although the raw input fits the Runtime metadata. Ten
     * escapes fit. The Runtime keeps this prefix and marks the event, so that
     * client metadata cannot suppress a rule decision or its record. */
    char oversized_escaped_address[12];
    runtime_fixture fixture = {0};
    msconnector_runtime_transaction *transaction = NULL;
    msconnector_request request = {0};
    msconnector_decision decision;
    msconnector_error error;
    char contents[16384];
    char *second_event;
    const char *cursor;
    size_t escapes = 0U;

    memset(oversized_escaped_address, 0x80, sizeof(oversized_escaped_address) - 1U);
    oversized_escaped_address[sizeof(oversized_escaped_address) - 1U] = '\0';
    create_runtime_fixture(&fixture, blocking_rules);
    request.method = "GET";
    request.uri = "/blocked";
    request.http_version = "HTTP/1.1";
    request.client.address = oversized_escaped_address;
    request.client.port = 12345;
    request.server.address = "127.0.0.1";
    request.server.port = 9191;
    msconnector_error_init(&error);
    msconnector_decision_init(&decision);
    TEST_REQUIRE(msconnector_runtime_transaction_begin(fixture.runtime, &request,
        "oversized-metadata", &transaction, &decision, &error));
    assert(transaction != NULL);
    assert(msconnector_decision_action_from_decision(&decision) ==
        MSCONNECTOR_DECISION_ACTION_DENY);
    TEST_REQUIRE(msconnector_runtime_transaction_finish(transaction, &error));
    msconnector_runtime_transaction_destroy(&transaction);

    TEST_REQUIRE(msconnector_test_begin_transaction(fixture.runtime, "/blocked",
        "after-oversized", &transaction, &decision, &error));
    assert(transaction != NULL);
    assert(msconnector_decision_action_from_decision(&decision) ==
        MSCONNECTOR_DECISION_ACTION_DENY);
    TEST_REQUIRE(msconnector_runtime_transaction_finish(transaction, &error));
    msconnector_runtime_transaction_destroy(&transaction);
    msconnector_runtime_destroy(&fixture.runtime);

    read_event_contents(fixture.event_path, contents, sizeof(contents));
    second_event = strchr(contents, '\n');
    assert(second_event != NULL);
    *second_event++ = '\0';
    for (cursor = strstr(contents, "\\u0080"); cursor != NULL;
         cursor = strstr(cursor + 1, "\\u0080")) {
        ++escapes;
    }
    assert(escapes == 10U);
    assert(strstr(contents, "\"transaction_id\":\"oversized-metadata\"") != NULL);
    assert(strstr(contents, "\"rule_id\":\"1002\"") != NULL);
    assert(strstr(contents, "\"truncated\":true") != NULL);
    assert(strstr(contents, "\"previous_event_hash\":0") != NULL);
    assert(strstr(second_event, "\"transaction_id\":\"after-oversized\"") != NULL);
    assert(strstr(second_event, "\"truncated\":false") != NULL);
    assert(strstr(second_event, "\"previous_event_hash\":0") == NULL);
    assert(strchr(second_event, '\n') == strrchr(second_event, '\n'));
    remove_fixture_files(&fixture);
}

typedef int (*terminal_action)(msconnector_runtime_transaction *transaction,
    msconnector_error *error);

static int cancel_for_client(msconnector_runtime_transaction *transaction,
    msconnector_error *error) {
    return msconnector_runtime_transaction_cancel(transaction, 0, error);
}

static int fail_for_protocol(msconnector_runtime_transaction *transaction,
    msconnector_error *error) {
    return msconnector_runtime_transaction_fail(transaction,
        MSCONNECTOR_TRANSACTION_ERROR_PROTOCOL, error);
}

/* A transaction that a host ends without a rule decision leaves exactly one
 * event that names the reason and carries no body content. */
static void test_host_termination_emits_one_named_event(void) {
    static const struct {
        const char *transaction_id;
        const char *event;
        terminal_action terminate;
    } cases[] = {
        {"host-timeout", "\"event\":\"engine_timeout\"",
            msconnector_runtime_transaction_timeout},
        {"host-cancel", "\"event\":\"client_cancel\"", cancel_for_client},
        {"host-protocol", "\"event\":\"protocol_error\"", fail_for_protocol}
    };

    for (size_t index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        runtime_fixture fixture = {0};
        msconnector_runtime_transaction *transaction = NULL;
        msconnector_decision decision;
        msconnector_error error;
        char contents[16384];

        create_runtime_fixture(&fixture, "SecRuleEngine DetectionOnly\n");
        TEST_REQUIRE(msconnector_test_begin_transaction(fixture.runtime,
            "/phase-contract", cases[index].transaction_id, &transaction,
            &decision, &error));
        assert(transaction != NULL);
        TEST_REQUIRE(cases[index].terminate(transaction, &error));
        msconnector_runtime_transaction_destroy(&transaction);
        msconnector_runtime_destroy(&fixture.runtime);

        read_event_contents(fixture.event_path, contents, sizeof(contents));
        assert(strstr(contents, cases[index].event) != NULL);
        assert(strstr(contents, cases[index].transaction_id) != NULL);
        assert(strstr(contents, "\"body_payload\"") == NULL);
        assert(strchr(contents, '\n') == strrchr(contents, '\n'));
        remove_fixture_files(&fixture);
    }
}

/* Strict mode needs a route that can still act after the response has
 * started. The Runtime must refuse the profile of any other route. */
static void test_strict_profile_admission_is_fail_closed(void) {
    runtime_fixture fixture = {0};
    size_t profile_count = 0U;
    const msconnector_transaction_profile *profiles =
        msconnector_profile_registry_all(&profile_count);

    assert(profiles != NULL && profile_count > 0U);
    create_fixture_files(fixture.config_path, fixture.event_path,
        fixture.rules_path, "SecRuleEngine DetectionOnly\n", "strict");
    for (size_t index = 0U; index < profile_count; ++index) {
        for (int capable = 0; capable <= 1; ++capable) {
            msconnector_transaction_profile profile = profiles[index];

            profile.strict_post_commit_action = capable;
            TEST_REQUIRE(msconnector_runtime_create(profile.connector_id,
                fixture.config_path, &fixture.runtime, NULL, 0U));
            TEST_REQUIRE(msconnector_runtime_set_event_integration_mode(
                fixture.runtime, profile.host_adapter_id));
            assert(msconnector_runtime_set_transaction_profile(
                fixture.runtime, &profile) == capable);
            msconnector_runtime_destroy(&fixture.runtime);
        }
    }
    remove_fixture_files(&fixture);
}

int main(void) {
    test_strict_profile_admission_is_fail_closed();
    test_regular_block_emits_one_terminal_event();
    test_invalid_byte_event_is_losslessly_written();
    test_oversized_metadata_is_bounded_marked_and_chained();
    test_host_termination_emits_one_named_event();
    TEST_REQUIRE(rmdir(test_private_root) == 0);
    return 0;
}
