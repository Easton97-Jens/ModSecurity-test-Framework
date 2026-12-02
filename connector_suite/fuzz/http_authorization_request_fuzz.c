/*
 * libFuzzer target for the Common HTTP authorization request parser
 * (review item B10). The Parent translation unit is included so the static
 * parser chain is exercised exactly as read_http_request() runs it after the
 * socket read: header end, request line, header lines, body framing, URI
 * selection, security-header duplicates and Host.
 */
#include AUTH_SOURCE

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_INPUT_LIMIT 16384U
#define FUZZ_HEADER_COUNT_LIMIT 64U

static const char *const fuzz_original_uri_headers[] = {
    "X-Forwarded-Uri",
    "X-Original-Uri"
};

static const msconnector_http_authorization_profile fuzz_profile = {
    .connector_name = "fuzz",
    .integration_mode = "fuzz",
    .original_uri_headers = fuzz_original_uri_headers,
    .original_uri_header_count =
        sizeof(fuzz_original_uri_headers) / sizeof(fuzz_original_uri_headers[0]),
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parsed_http_request request;
    char error[256];
    const char *header_end;
    char *first_line_end;

    if (size > FUZZ_INPUT_LIMIT) {
        return 0;
    }
    memset(&request, 0, sizeof(request));
    request.header_buffer = malloc(size + 1U);
    if (request.header_buffer == NULL) {
        return 0;
    }
    if (size > 0U) {
        memcpy(request.header_buffer, data, size);
    }
    request.header_buffer[size] = '\0';
    request.header_buffer_size = size;
    header_end = find_header_end(request.header_buffer, size);
    first_line_end = header_end == NULL ? NULL : strstr(request.header_buffer, "\r\n");
    if (first_line_end != NULL && first_line_end < header_end) {
        *first_line_end = '\0';
        if (parse_request_line(&request, request.header_buffer, error, sizeof(error)) &&
            parse_header_lines(&request, first_line_end, header_end,
                FUZZ_HEADER_COUNT_LIMIT, error, sizeof(error))) {
            const char *body_start = header_end + 4;
            const size_t buffered = size - (size_t)(body_start - request.header_buffer);

            (void)prepare_request_body(&request, body_start, buffered, error, sizeof(error));
            (void)request_uri(&request, &fuzz_profile);
            (void)security_header_duplicates_are_rejected(&request, &fuzz_profile,
                error, sizeof(error));
            (void)request_hostname(&request, error, sizeof(error));
        }
    }
    parsed_request_destroy(&request);
    return 0;
}
