#define _POSIX_C_SOURCE 200809L
/* Opt-in test link wrapper: enable Common native cleanup/decision records.
 * Provenance labels are literal observer scope, never HTTP-derived authority.
 * Physical connection/reuse is proved independently by the H2 wire client. */
#include "common/runtime/msconnector_runtime.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
int __wrap_msconnector_runtime_transaction_begin_request_stream(
    msconnector_runtime *runtime, const msconnector_request *request,
    const char *host_request_id, msconnector_runtime_transaction **out,
    msconnector_decision *decision, msconnector_error *error)
{
    const char *run_id = getenv("TRAEFIK_NATIVE_H2_OBSERVER_RUN_ID");
    if (run_id == NULL || strlen(run_id) != 32U ||
        strspn(run_id, "0123456789abcdef") != 32U) return 0;
    const msconnector_runtime_trusted_provenance provenance = {
        run_id, "native-h2-opt-in", "engine-observer-scope", 0
    };
    return msconnector_runtime_transaction_begin_request_stream_with_trusted_provenance(
        runtime, request, host_request_id, &provenance, out, decision, error);
}

/* Explicit negative control on this test-linked executable only. */
int __real_fputs(const char *text, FILE *stream);
int __wrap_fputs(const char *text, FILE *stream)
{
    const char *fault = getenv("TRAEFIK_NATIVE_H2_FAULT_EVENT_WRITER");
    if (fault != NULL && strcmp(fault, "1") == 0 &&
        stream != stdout && stream != stderr) {
        errno = ENOSPC;
        return EOF;
    }
    return __real_fputs(text, stream);
}

/* Observe the real engine result without changing its decision or return path. */
int __real_msconnector_runtime_transaction_finish_response_body(
    msconnector_runtime_transaction *transaction, msconnector_decision *decision,
    msconnector_error *error);
int __wrap_msconnector_runtime_transaction_finish_response_body(
    msconnector_runtime_transaction *transaction, msconnector_decision *decision,
    msconnector_error *error)
{
    const int result = __real_msconnector_runtime_transaction_finish_response_body(
        transaction, decision, error);
    const char *path = getenv("TRAEFIK_NATIVE_H2_LIMIT_OBSERVATIONS");
    const char *run = getenv("TRAEFIK_NATIVE_H2_OBSERVER_RUN_ID");
    const char *id = msconnector_runtime_transaction_id(transaction);
    struct stat status;
    char line[512];
    int fd;
    int size;
    if (path == NULL || result != 1 || decision == NULL || run == NULL ||
        strlen(run) != 32U || strspn(run, "0123456789abcdef") != 32U ||
        id == NULL || strlen(id) == 0U || strlen(id) > 127U ||
        strspn(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != strlen(id)) return result;
    fd = open(path, O_WRONLY | O_APPEND | O_NOFOLLOW);
    if (fd < 0) return result;
    if (fstat(fd, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_uid != geteuid() || (status.st_mode & 0777) != 0600 || status.st_nlink != 1) {
        (void)close(fd);
        return result;
    }
    size = snprintf(line, sizeof(line),
        "{\"event\":\"native_response_eos_observed\",\"run_id\":\"%s\","
        "\"transaction_id\":\"%s\",\"body_limit\":%s}\n", run, id,
        msconnector_decision_is_body_limit(decision) ? "true" : "false");
    if (size > 0 && (size_t)size < sizeof(line)) (void)write(fd, line, (size_t)size);
    (void)close(fd);
    return result;
}
