/*
 * libFuzzer target for the HAProxy SPOP frame payload decoders (review item
 * B10). The build passes the Parent SPOA runtime as SPOP_SOURCE: a generated
 * header that includes the main file and its modules (main() renamed by the
 * build), so the HELLO and NOTIFY decoders run exactly as the agent calls
 * them for a received frame payload. The first input byte
 * selects the decoder; the rest is the frame payload.
 */
#include SPOP_SOURCE

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0U || size - 1U > SPOP_FRAME_MAX) {
        return 0;
    }
    if ((data[0] & 1U) == 0U) {
        hello_info hello;

        (void)parse_hello_payload(data + 1, size - 1U, &hello);
    } else {
        notify_request request;

        (void)parse_notify_payload(data + 1, size - 1U, &request);
        free_notify_request(&request);
    }
    return 0;
}
