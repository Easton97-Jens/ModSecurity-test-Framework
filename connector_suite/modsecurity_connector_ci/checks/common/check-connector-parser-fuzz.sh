#!/bin/sh
# Bounded libFuzzer campaign for connector protocol parsers (review item B10):
# the Common HTTP authorization request parser, the Traefik native engine
# protocol decoders and the HAProxy SPOP HELLO/NOTIFY payload decoders.
# Each target includes its Parent translation unit and links the pinned
# libModSecurity (MODSECURITY_INCLUDE_DIR, MODSECURITY_LIB_DIR).
: "${TEST_ROOT:?TEST_ROOT is required explicitly}"
: "${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}"
: "${CONNECTOR_REVISION:?CONNECTOR_REVISION is required explicitly}"
# shellcheck source=/dev/null
. "$TEST_ROOT/ci/lib/path-bootstrap.sh"
set -eu

REPO_ROOT=${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}
VERIFIED_RUN_ROOT="${VERIFIED_RUN_ROOT:-${RUNNER_TEMP:-${TMPDIR:-/var/tmp}}/ModSecurity-conector-verified}"
VERIFIED_BUILD_ROOT="${VERIFIED_BUILD_ROOT:-$VERIFIED_RUN_ROOT/build}"
BUILD_ROOT="${BUILD_ROOT:-$VERIFIED_BUILD_ROOT}"
OUT_DIR="$BUILD_ROOT/connector-parser-fuzz"
FUZZ_SECONDS="${FUZZ_SECONDS:-30}"
PYTHON="${PYTHON:-python3}"

blocked() {
    echo "connector_parser_fuzz: $1"
    exit 77
}

case "$BUILD_ROOT" in
    /*) ;;
    *) blocked "BUILD_ROOT must be absolute: $BUILD_ROOT" ;;
esac
BUILD_ROOT_RESOLVED=$(
    CDPATH=
    if cd "$BUILD_ROOT" 2>/dev/null; then
        pwd 2>/dev/null
    else
        printf '%s' "$BUILD_ROOT"
    fi
)
case "$BUILD_ROOT_RESOLVED" in
    "$REPO_ROOT"|"$REPO_ROOT"/*) blocked "BUILD_ROOT must not be inside the checkout: $BUILD_ROOT" ;;
    *) ;;
esac
case "$FUZZ_SECONDS" in
    ''|*[!0-9]*) blocked "FUZZ_SECONDS must be a positive integer" ;;
    *) ;;
esac
[ "$FUZZ_SECONDS" -gt 0 ] || blocked "FUZZ_SECONDS must be a positive integer"
: "${MODSECURITY_INCLUDE_DIR:?MODSECURITY_INCLUDE_DIR is required}"
: "${MODSECURITY_LIB_DIR:?MODSECURITY_LIB_DIR is required}"
[ -f "$MODSECURITY_INCLUDE_DIR/modsecurity/modsecurity.h" ] || blocked "missing libModSecurity headers"
[ -f "$MODSECURITY_LIB_DIR/libmodsecurity.so" ] || blocked "missing libmodsecurity.so"
CLANG_BIN=$(command -v clang 2>/dev/null || true)
[ -n "$CLANG_BIN" ] || blocked "missing clang with libFuzzer support"

FUZZ_DIR="$TEST_ROOT/connector_suite/fuzz"
# The Common runtime is one file or a main file plus its modules; the glob
# covers exactly the translation units in both layouts.
COMMON_SOURCES=""
for source in "$REPO_ROOT"/common/runtime/msconnector_runtime*.c "$REPO_ROOT"/common/src/*.c; do
    COMMON_SOURCES="$COMMON_SOURCES $source"
done

build_target() {
    target=$1
    harness=$2
    shift 2
    # shellcheck disable=SC2086
    "$CLANG_BIN" -std=c17 -Wall -Wextra -Werror -g -O1 -fno-omit-frame-pointer \
        -fsanitize=fuzzer,address,undefined \
        -I"$REPO_ROOT" -I"$REPO_ROOT/common/include" -I"$REPO_ROOT/common/runtime" \
        -I"$MODSECURITY_INCLUDE_DIR" "$@" "$FUZZ_DIR/$harness" $COMMON_SOURCES \
        -L"$MODSECURITY_LIB_DIR" -Wl,-rpath,"$MODSECURITY_LIB_DIR" -lmodsecurity \
        -lstdc++ -pthread -o "$OUT_DIR/$target"
}

run_target() {
    target=$1
    corpus="$OUT_DIR/corpus-$target"
    rm -rf "$corpus"
    mkdir -p "$corpus"
    for seed in $("$PYTHON" -I "$FUZZ_DIR/parser_fuzz_seeds.py" "$target" --list); do
        case "$seed" in
            *[!a-z0-9-]*|'') blocked "unexpected seed name for $target: $seed" ;;
            *) ;;
        esac
        "$PYTHON" -I "$FUZZ_DIR/parser_fuzz_seeds.py" "$target" "$seed" > "$corpus/$seed"
    done
    (
        cd "$OUT_DIR"
        "$OUT_DIR/$target" \
            -max_total_time="$FUZZ_SECONDS" \
            -timeout=5 \
            -rss_limit_mb=2048 \
            -workers=1 \
            -artifact_prefix="$OUT_DIR/$target-" \
            "$corpus"
    )
    echo "connector_parser_fuzz: $target passed ($FUZZ_SECONDS s)"
}

mkdir -p "$OUT_DIR"
# The SPOP runtime is a main file plus separately compiled modules; the
# harness includes all of them through one generated unity header. The
# script only prints the header; this recipe writes the file.
SPOP_UNITY="$OUT_DIR/haproxy_spop_runtime_unity.h"
CONNECTOR_ROOT="$REPO_ROOT" "$PYTHON" -I \
    "$TEST_ROOT/connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py" > "$SPOP_UNITY"
build_target http-authorization-request http_authorization_request_fuzz.c \
    "-DAUTH_SOURCE=\"$REPO_ROOT/common/runtime/http_authorization_service.c\""
build_target traefik-engine-protocol traefik_engine_protocol_fuzz.c \
    -I"$REPO_ROOT/connectors/traefik/src" -Dmain=traefik_engine_service_main_unused \
    "-DENGINE_SOURCE=\"$REPO_ROOT/connectors/traefik/src/traefik_engine_service.c\"" \
    "$REPO_ROOT/connectors/profile_registry.c"
build_target haproxy-spop-payload haproxy_spop_payload_fuzz.c \
    -I"$REPO_ROOT/connectors/haproxy/src" -Dmain=haproxy_spoa_runtime_main_unused \
    "-DSPOP_SOURCE=\"$SPOP_UNITY\"" \
    "$REPO_ROOT/connectors/haproxy/src/haproxy_modsecurity_binding.c" \
    "$REPO_ROOT/connectors/haproxy/src/haproxy_modsecurity_mapper.c" \
    "$REPO_ROOT/connectors/haproxy/src/haproxy_spop_response_companion_backend.c" \
    "$REPO_ROOT/common/runtime/response_companion_transport.c" \
    "$REPO_ROOT/common/runtime/response_companion_client.c" \
    "$REPO_ROOT/connectors/profile_registry.c"

for target in http-authorization-request traefik-engine-protocol haproxy-spop-payload; do
    run_target "$target"
done
echo "connector_parser_fuzz: PASS"
