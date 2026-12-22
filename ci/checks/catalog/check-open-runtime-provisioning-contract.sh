#!/bin/sh
# shellcheck shell=sh disable=SC2016
set -eu

SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
. "$SCRIPT_DIR/../../lib/path-bootstrap.sh"
COMMON_SH="$CI_ROOT/lib/common.sh"
LIGHTTPD_PREPARE_SH="$CI_ROOT/provisioning/prepare-lighttpd-runtime.sh"
RUNTIME_COMPONENT_SYNC_TOOL="$CI_ROOT/tools/sync-runtime-components.py"
RUNTIME_MANIFEST="$CI_ROOT/provisioning/runtime-components.manifest.json"
PYTHON_BIN=${PYTHON:-python3}
CHECK_ROOT="${TMPDIR:-/tmp}/modsecurity-open-runtime-contract-$$"

failures=0

fail() {
    printf 'open_runtime_provisioning_contract: FAIL: %s\n' "$*" >&2
    failures=$((failures + 1))
}

assert_equal() {
    actual=$1
    expected=$2
    label=$3
    if [ "$actual" != "$expected" ]; then
        fail "$label: expected '$expected', got '$actual'"
    fi
}

assert_function() {
    function_name=$1
    if ! command -v "$function_name" >/dev/null 2>&1; then
        fail "missing function definition: $function_name"
    fi
}

assert_pin() {
    component=$1
    case "$component" in
        LIGHTTPD)
            version=$LIGHTTPD_VERSION
            sha256=$LIGHTTPD_SHA256
            ;;
        *)
            fail "unknown runtime component: $component"
            return
            ;;
    esac

    if ! printf '%s\n' "$version" \
        | grep -Eq '^[0-9]+([.][0-9]+){2}([+.-][0-9A-Za-z.-]+)?$'; then
        fail "${component}_VERSION is not an exact release pin: '$version'"
    fi
    if [ "${#sha256}" -ne 64 ]; then
        fail "${component}_SHA256 is not a 64-character digest"
    else
        case "$sha256" in
            *[!0-9A-Fa-f]*) fail "${component}_SHA256 is not hexadecimal" ;;
            *) : ;;
        esac
    fi
}

assert_exported() {
    variable_name=$1
    expected_value=$2
    case "$variable_name" in
        LIGHTTPD_SOURCE_DIR) actual_value=${LIGHTTPD_SOURCE_DIR-} ;;
        LIGHTTPD_INCLUDE_DIR) actual_value=${LIGHTTPD_INCLUDE_DIR-} ;;
        *)
            fail "assert_exported received an unsupported variable: $variable_name"
            return
            ;;
    esac
    if [ "$actual_value" != "$expected_value" ] \
        || ! env | grep -Fx -- "$variable_name=$expected_value" >/dev/null; then
        fail "$variable_name is not exported with value '$expected_value'"
    fi
}

assert_output_line() {
    output=$1
    expected_line=$2
    if ! printf '%s\n' "$output" | grep -Fx -- "$expected_line" >/dev/null; then
        fail "build path output is missing: $expected_line"
    fi
}

assert_contains() {
    path=$1
    expected_text=$2
    label=$3
    if ! grep -F -- "$expected_text" "$path" >/dev/null; then
        fail "$label"
    fi
}

assert_function_contains() {
    function_name=$1
    expected_text=$2
    label=$3
    if ! awk -v function_name="$function_name" '
            $0 == function_name "() {" { in_function = 1 }
            in_function { print }
            in_function && $0 == "}" { exit }
        ' "$COMMON_SH" | grep -F -- "$expected_text" >/dev/null
    then
        fail "$label"
    fi
}

assert_function_not_contains() {
    function_name=$1
    forbidden_text=$2
    label=$3
    if awk -v function_name="$function_name" '
            $0 == function_name "() {" { in_function = 1 }
            in_function { print }
            in_function && $0 == "}" { exit }
        ' "$COMMON_SH" | grep -F -- "$forbidden_text" >/dev/null
    then
        fail "$label"
    fi
}

# Ignore caller overrides so this check verifies the repository defaults.
unset LIGHTTPD_VERSION LIGHTTPD_SHA256 LIGHTTPD_COMPONENT_ROOT LIGHTTPD_SOURCE_DIR LIGHTTPD_BUILD_ROOT
unset LIGHTTPD_INCLUDE_DIR LIGHTTPD_CONNECTOR_BUILD_ROOT LIGHTTPD_MODULE_DIR LIGHTTPD_BIN
unset CACHE_ROOT VERIFIED_COMPONENT_CACHE CONNECTOR_COMPONENT_CACHE VERIFIED_RUN_ROOT BUILD_ROOT

CONNECTOR_ROOT=$FRAMEWORK_ROOT
VERIFIED_RUN_ROOT=$CHECK_ROOT
BUILD_ROOT=$CHECK_ROOT/build
export FRAMEWORK_ROOT CONNECTOR_ROOT VERIFIED_RUN_ROOT BUILD_ROOT

# common.sh is deliberately passive. Sourcing it and printing/exporting paths
# must not create the configured runtime root.
# shellcheck source=ci/lib/common.sh
. "$COMMON_SH"

for function_name in \
    lighttpd_build_paths require_or_provision_lighttpd
do
    assert_function "$function_name"
done

for component in LIGHTTPD; do
    assert_pin "$component"
done

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    fail "missing Python interpreter for runtime manifest guard: $PYTHON_BIN"
elif ! PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" "$RUNTIME_COMPONENT_SYNC_TOOL" --check \
    --common-sh "$COMMON_SH" --manifest "$RUNTIME_MANIFEST" \
    --lock "$CI_ROOT/provisioning/runtime-component-lock.json"
then
    fail 'runtime manifest/lock do not match the canonical common.sh tuples'
fi

if ! ci_runtime_version_matches 1.2.3 'runtime v1.2.3'; then
    fail 'exact runtime version matching rejected v1.2.3'
fi
if ci_runtime_version_matches 1.2.3 'runtime v1.2.30'; then
    fail 'runtime version matching accepted the prefix 1.2.3 from 1.2.30'
fi
if [ -x /bin/echo ]; then
    if ! ci_runtime_binary_matches_version /bin/echo 1.2.3 1.2.3; then
        fail 'runtime binary version matching rejected an exact version token'
    fi
    if ci_runtime_binary_matches_version /bin/echo 1.2.3 1.2.30; then
        fail 'runtime binary version matching accepted a longer cached version'
    fi
fi

assert_function_contains require_or_provision_lighttpd \
    'ci_runtime_binary_matches_version "$LIGHTTPD_BIN" "$LIGHTTPD_VERSION" -v' \
    'require_or_provision_lighttpd does not verify the cached binary version'

lighttpd_paths=$(lighttpd_build_paths)
lighttpd_build_paths >/dev/null
assert_equal "$LIGHTTPD_SOURCE_DIR" "$LIGHTTPD_CONNECTOR_BUILD_ROOT/src/lighttpd-$LIGHTTPD_VERSION" LIGHTTPD_SOURCE_DIR
assert_equal "$LIGHTTPD_INCLUDE_DIR" "$LIGHTTPD_SOURCE_DIR/src" LIGHTTPD_INCLUDE_DIR
assert_exported LIGHTTPD_SOURCE_DIR "$LIGHTTPD_SOURCE_DIR"
assert_exported LIGHTTPD_INCLUDE_DIR "$LIGHTTPD_INCLUDE_DIR"
assert_output_line "$lighttpd_paths" "LIGHTTPD_SOURCE_DIR=$LIGHTTPD_SOURCE_DIR"
assert_output_line "$lighttpd_paths" "LIGHTTPD_INCLUDE_DIR=$LIGHTTPD_INCLUDE_DIR"

# Keep the lighttpd preparer aligned with the path contract without executing
# its download/build branches.
assert_contains "$LIGHTTPD_PREPARE_SH" \
    'LIGHTTPD_SOURCE_STAGE_DIR="${LIGHTTPD_SOURCE_STAGE_DIR:-${LIGHTTPD_SOURCE_DIR:-$LIGHTTPD_COMPONENT_ROOT/src/lighttpd-$LIGHTTPD_VERSION}}"' \
    'prepare-lighttpd-runtime.sh does not consume LIGHTTPD_SOURCE_DIR'
assert_contains "$LIGHTTPD_PREPARE_SH" \
    '[ -d "$LIGHTTPD_SOURCE_STAGE_DIR" ]' \
    'prepare-lighttpd-runtime.sh can accept a staged source tree'
assert_contains "$COMMON_SH" \
    '[ -f "$LIGHTTPD_INCLUDE_DIR/plugin.h" ]' \
    'require_or_provision_lighttpd does not require exported lighttpd headers'

if [ -e "$CHECK_ROOT" ]; then
    fail "passive path checks created the runtime root: $CHECK_ROOT"
fi

if [ "$failures" -ne 0 ]; then
    exit 1
fi

printf 'open_runtime_provisioning_contract: PASS\n'
