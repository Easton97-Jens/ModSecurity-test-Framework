/*
 * libFuzzer target for the Traefik native engine protocol (review item B10).
 * The Parent engine service translation unit is included (its main() renamed
 * by the build) so the static BEGIN and RESPONSE_HEADERS payload decoders run
 * exactly as traefik_engine_process_frame() calls them. The first input byte
 * selects the decoder; the rest is the frame payload.
 */
#include ENGINE_SOURCE

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0U || size - 1U > TRAEFIK_ENGINE_PROTOCOL_MAX_FRAME_PAYLOAD) {
        return 0;
    }
    if ((data[0] & 1U) == 0U) {
        traefik_engine_request_input input;

        memset(&input, 0, sizeof(input));
        (void)traefik_engine_parse_begin(data + 1, size - 1U, &input);
        traefik_engine_request_input_free(&input);
    } else {
        traefik_engine_response_input input;

        memset(&input, 0, sizeof(input));
        (void)traefik_engine_parse_response_headers(data + 1, size - 1U, &input);
        traefik_engine_response_input_free(&input);
    }
    return 0;
}
