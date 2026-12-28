#!/bin/sh
: "${TEST_ROOT:?TEST_ROOT is required explicitly}"
set -eu

connector=${1:?connector is required}
stage=${2:?stage is required}

CONNECTOR_ROOT=${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}
FRAMEWORK_ROOT=${TEST_ROOT:?TEST_ROOT is required explicitly}
VERIFIED_RUN_ROOT=${VERIFIED_RUN_ROOT:-${RUNNER_TEMP:-${TMPDIR:-/var/tmp}}/ModSecurity-conector-verified}
BUILD_ROOT=${BUILD_ROOT:-$VERIFIED_RUN_ROOT/build}
CACHE_ROOT=${CACHE_ROOT:-$VERIFIED_RUN_ROOT/cache-v2}
VERIFIED_COMPONENT_CACHE=${VERIFIED_COMPONENT_CACHE:-$CACHE_ROOT/shared}
CONNECTOR_COMPONENT_CACHE=${CONNECTOR_COMPONENT_CACHE:-$VERIFIED_COMPONENT_CACHE}
TMP_ROOT=${TMP_ROOT:-$BUILD_ROOT/tmp}
LOG_ROOT=${LOG_ROOT:-$BUILD_ROOT/logs}
RESULTS_DIR=${RESULTS_DIR:-$BUILD_ROOT/stages/$connector/$stage/results}
RUNTIME_REPORT_OUTPUT_ROOT=${RUNTIME_REPORT_OUTPUT_ROOT:-$BUILD_ROOT/runtime-component-reports}
PYTHON=${PYTHON:-python3}
NO_CRS_ARTIFACT_PROFILE=${NO_CRS_ARTIFACT_PROFILE:-generic}
FIVE_CONNECTOR_PROFILE=${FIVE_CONNECTOR_PROFILE:-}
FULL_LIFECYCLE_HOST_PROFILE=${FULL_LIFECYCLE_HOST_PROFILE:-}
FULL_LIFECYCLE_EXECUTED_TARGET=${FULL_LIFECYCLE_EXECUTED_TARGET:-}
NO_CRS_SELECTED_CASES_MISSING_MESSAGE='FAIL: capability-selected No-CRS runner cases are missing'
readonly NO_CRS_SELECTED_CASES_MISSING_MESSAGE

case "${NO_CRS_SELECTION_PROFILE:-full_catalog}" in
    full_catalog|apache_h1_v1) ;;
    *) echo "FAIL: unsupported native NoCRS selection profile" >&2; exit 2 ;;
esac

case "$connector" in
    apache|nginx|haproxy|lighttpd) ;;
    *) echo "usage: $0 apache|nginx|haproxy|lighttpd build|config_load|start_smoke|minimal_runtime_smoke|no_crs_baseline" >&2; exit 2 ;;
esac
case "$stage" in
    build|config_load|start_smoke|minimal_runtime_smoke|no_crs_baseline) ;;
    *) echo "usage: $0 apache|nginx|haproxy|lighttpd build|config_load|start_smoke|minimal_runtime_smoke|no_crs_baseline" >&2; exit 2 ;;
esac

# The minimal runtime stage retains its real configuration/start/shutdown.
# Separate request-free invocations are archived and do not earn active PASS.
case "$connector:$stage" in
    apache:config_load|nginx:config_load|haproxy:config_load|lighttpd:config_load|*:start_smoke)
        [ "${ON_DEMAND_TESTS:-0}" = 1 ] || {
            echo "FAIL: standalone lifecycle diagnostic is archived; explicit ON_DEMAND_TESTS=1 is required" >&2
            exit 2
        }
        ;;
    *:build|*:minimal_runtime_smoke|*:no_crs_baseline)
        # Both values were validated above; these stages are not archived.
        :
        ;;
    *)
        echo "FAIL: unsupported connector lifecycle stage: $connector:$stage" >&2
        exit 2
        ;;
esac

# A profile-selected stage has no fallback route.  The shared generic runner
# still serves the existing master connector targets when no profile is set,
# while the reusable four-connector workflow gets one closed source of truth
# before any host-specific dispatch can start.
if [ -n "$FIVE_CONNECTOR_PROFILE" ]; then
    FIVE_CONNECTOR_PROFILE_RESOLVER=$TEST_ROOT/connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py
    [ -f "$FIVE_CONNECTOR_PROFILE_RESOLVER" ] || {
        echo "FAIL: four-connector profile resolver is missing: $FIVE_CONNECTOR_PROFILE_RESOLVER" >&2
        exit 1
    }
    "$PYTHON" "$FIVE_CONNECTOR_PROFILE_RESOLVER" \
        --profile "$FIVE_CONNECTOR_PROFILE" \
        --verify-connector \
        --connector "$connector"
fi

expected_full_lifecycle_profile() {
    requested_connector=$1
    case "$requested_connector" in
        apache) printf '%s\n' native-httpd-module ;;
        nginx) printf '%s\n' native-nginx-http-module ;;
        haproxy) printf '%s\n' native-htx-filter ;;
        lighttpd) printf '%s\n' patched-native ;;
        *) return 1 ;;
    esac
}

expected_full_lifecycle_target() {
    requested_connector=$1
    case "$requested_connector" in
        apache) printf '%s\n' full-lifecycle-apache ;;
        nginx) printf '%s\n' full-lifecycle-nginx ;;
        haproxy) printf '%s\n' full-lifecycle-haproxy-htx ;;
        lighttpd) printf '%s\n' full-lifecycle-lighttpd-patched ;;
        *) return 1 ;;
    esac
}

# Full-lifecycle evidence may never fall through to a request-only or stock
# compatibility runner. Every connector below dispatches a profile-specific
# native host route; any case without matching raw host evidence remains
# non-promoted instead of borrowing compatibility evidence.
if [ "$stage" = no_crs_baseline ] && [ "$NO_CRS_ARTIFACT_PROFILE" = full_lifecycle ]; then
    expected_profile=$(expected_full_lifecycle_profile "$connector")
    expected_target=$(expected_full_lifecycle_target "$connector")
    if [ "$FULL_LIFECYCLE_HOST_PROFILE" != "$expected_profile" ] || \
       [ "$FULL_LIFECYCLE_EXECUTED_TARGET" != "$expected_target" ]; then
        echo "FAIL: full-lifecycle stage profile/target mismatch for $connector" >&2
        exit 1
    fi
fi

[ -f "$FRAMEWORK_ROOT/ci/lib/common.sh" ] || {
    echo "BLOCKED: framework common.sh is missing: $FRAMEWORK_ROOT/ci/lib/common.sh" >&2
    exit 77
}

case "$BUILD_ROOT" in
    /*) ;;
    *) echo "BLOCKED: BUILD_ROOT must be absolute: $BUILD_ROOT" >&2; exit 77 ;;
esac
case "$BUILD_ROOT" in
    "$CONNECTOR_ROOT"|"$CONNECTOR_ROOT"/*)
        echo "BLOCKED: BUILD_ROOT must be outside the checkout: $BUILD_ROOT" >&2
        exit 77
        ;;
    *) ;;
esac

export CONNECTOR_ROOT FRAMEWORK_ROOT VERIFIED_RUN_ROOT BUILD_ROOT CACHE_ROOT VERIFIED_COMPONENT_CACHE CONNECTOR_COMPONENT_CACHE TMP_ROOT LOG_ROOT RESULTS_DIR
export RUNTIME_REPORT_OUTPUT_ROOT RUNTIME_ROOT RUNTIME_BASE PYTHON RUNTIME_COMPONENT_ENV_SNAPSHOT
case "$connector" in
    apache|nginx|haproxy) RUNTIME_COMPONENT_TARGET=$connector ;;
    lighttpd) RUNTIME_COMPONENT_TARGET=shared ;;
    *)
        echo "FAIL: unsupported connector runtime-component target: $connector" >&2
        exit 2
        ;;
esac
export RUNTIME_COMPONENT_TARGET

run_framework_host() {
    framework_script=$1
    smoke_stage=$2
    shift 2
    host_script=$FRAMEWORK_ROOT/ci/runtime/$framework_script
    if [ "$connector:$stage" = nginx:no_crs_baseline ]; then
        host_script=$TEST_ROOT/connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-nginx-selected-host.sh
        # Reassert an explicit caller prefix after component provisioning. If
        # absent, retain the real prefix exported by the component snapshot.
        if [ "${NGINX_PREFIX+x}" = x ]; then
            set -- "NGINX_PREFIX=$NGINX_PREFIX" "$@"
        fi
    fi
    exec "$TEST_ROOT/connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh" env \
        CONNECTOR_ROOT="$CONNECTOR_ROOT" \
        FRAMEWORK_ROOT="$FRAMEWORK_ROOT" \
        VERIFIED_RUN_ROOT="$VERIFIED_RUN_ROOT" \
        VERIFIED_COMPONENT_CACHE="$VERIFIED_COMPONENT_CACHE" \
        CACHE_ROOT="$CACHE_ROOT" \
        CONNECTOR_COMPONENT_CACHE="$CONNECTOR_COMPONENT_CACHE" \
        BUILD_ROOT="$BUILD_ROOT" \
        TMP_ROOT="$TMP_ROOT" \
        LOG_ROOT="$LOG_ROOT" \
        RESULTS_DIR="$RESULTS_DIR" \
        RUNTIME_REPORT_OUTPUT_ROOT="$RUNTIME_REPORT_OUTPUT_ROOT" \
        RUNTIME_COMPONENT_TARGET="$RUNTIME_COMPONENT_TARGET" \
        RUNTIME_COMPONENT_ENV_SNAPSHOT="${RUNTIME_COMPONENT_ENV_SNAPSHOT:-}" \
        NO_CRS_BASELINE=1 \
        NO_CRS_SELECTED_CASE_IDS="${NO_CRS_SELECTED_CASE_IDS:-}" \
        NO_CRS_SELECTED_CASES="${NO_CRS_SELECTED_CASES:-}" \
        NO_CRS_RUN_ID="${NO_CRS_RUN_ID:-}" \
        NGINX_DOCROOT_PROJECTION_PARENT="${NGINX_DOCROOT_PROJECTION_PARENT:-}" \
        FIVE_CONNECTOR_PARENT_COMMIT="${FIVE_CONNECTOR_PARENT_COMMIT:-}" \
        FIVE_CONNECTOR_FRAMEWORK_COMMIT="${FIVE_CONNECTOR_FRAMEWORK_COMMIT:-}" \
        NGX_NATIVE_INPUT_FAULT_LIBRARY="${NGX_NATIVE_INPUT_FAULT_LIBRARY:-}" \
        NGX_NATIVE_BEGIN_FAULT_LIBRARY="${NGX_NATIVE_BEGIN_FAULT_LIBRARY:-}" \
        NGX_NATIVE_WRITE_FAULT_LIBRARY="${NGX_NATIVE_WRITE_FAULT_LIBRARY:-}" \
        NGX_NATIVE_FINISH_FAULT_LIBRARY="${NGX_NATIVE_FINISH_FAULT_LIBRARY:-}" \
        NGX_NATIVE_ENGINE_BUDGET_FAULT_LIBRARY="${NGX_NATIVE_ENGINE_BUDGET_FAULT_LIBRARY:-}" \
        MODSECURITY_TEST_VARIANT=no-crs \
        MODSECURITY_MRTS_VARIANT=no-mrts \
        MODSECURITY_RULE_PREAMBLE_FILE="${NO_CRS_RULES_FILE:-}" \
        MSCONNECTOR_SMOKE_STAGE="$smoke_stage" \
        "$@" sh "$host_script"
}

run_remaining_connector() {
    target=$1
    exec env \
        CONNECTOR_ROOT="$CONNECTOR_ROOT" \
        FRAMEWORK_ROOT="$FRAMEWORK_ROOT" \
        VERIFIED_RUN_ROOT="$VERIFIED_RUN_ROOT" \
        VERIFIED_COMPONENT_CACHE="$VERIFIED_COMPONENT_CACHE" \
        CACHE_ROOT="$CACHE_ROOT" \
        CONNECTOR_COMPONENT_CACHE="$CONNECTOR_COMPONENT_CACHE" \
        BUILD_ROOT="$BUILD_ROOT" \
        TMP_ROOT="$TMP_ROOT" \
        LOG_ROOT="$LOG_ROOT" \
        RESULTS_DIR="$RESULTS_DIR" \
        RUNTIME_ROOT="${RUNTIME_ROOT:-$BUILD_ROOT/runtime}" \
        RUNTIME_BASE="${RUNTIME_BASE:-$BUILD_ROOT/runtime}" \
        RUNTIME_REPORT_OUTPUT_ROOT="$RUNTIME_REPORT_OUTPUT_ROOT" \
        RUNTIME_COMPONENT_TARGET="$RUNTIME_COMPONENT_TARGET" \
        RUNTIME_COMPONENT_ENV_SNAPSHOT="${RUNTIME_COMPONENT_ENV_SNAPSHOT:-}" \
        sh "$TEST_ROOT/connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-remaining-connector-target.sh" "$connector" "$target"
}

run_full_lifecycle_haproxy_htx() {
    RUNTIME_ROOT=${RUNTIME_ROOT:-$BUILD_ROOT/stages/haproxy/$stage/host-runtime}
    export RUNTIME_ROOT
    # The overlay build is connector-local while its pinned source and
    # libmodsecurity prerequisites remain in Cache-v2 shared components.
    # Its raw native HTX records are collected only from this selected host.
    # The native HTX runtime target is a specialist native lifecycle route;
    # this helper is the single explicit authorization point for it, so the
    # closed four-connector profile and the full-lifecycle target share one
    # gate instead of each carrying its own.
    case "$PYTHON" in
        /*) python_bin=$PYTHON ;;
        */*) python_bin=$CONNECTOR_ROOT/$PYTHON ;;
        *) python_bin=$PYTHON ;;
    esac
    # shellcheck disable=SC2016 # The explicitly invoked inner shell expands this script.
    exec "$TEST_ROOT/connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh" env PYTHON="$python_bin" ON_DEMAND_TESTS=1 sh -eu -c '
        : "${HAPROXY_SOURCE_DIR:?HAProxy source was not provisioned}"
        : "${MODSECURITY_INCLUDE_DIR:?libmodsecurity headers were not provisioned}"
        : "${MODSECURITY_LIB_DIR:?libmodsecurity library was not provisioned}"
        make -C "$CONNECTOR_ROOT/connectors/haproxy" runtime-smoke-haproxy-htx \
            BUILD_ROOT="$BUILD_ROOT" REPO_ROOT="$CONNECTOR_ROOT" \
            HAPROXY_HTX_SOURCE_DIR="$HAPROXY_SOURCE_DIR" \
            HAPROXY_HTX_RUNTIME_ROOT="$RUNTIME_ROOT" \
            HAPROXY_HTX_BUILD_DIR="$RUNTIME_ROOT/overlay-build" \
            HAPROXY_HTX_BIN="$RUNTIME_ROOT/overlay-build/worktree/haproxy" \
            HAPROXY_HTX_EVENT_LOG_PATH="$RUNTIME_ROOT/events.jsonl" \
            PYTHON="$PYTHON"
    '
}

# The selected native host routes are specialist native lifecycle targets in
# the Parent connector Makefiles.  Only the closed four-connector profile and
# the full-lifecycle targets reach them, and both authorize them explicitly
# through this narrow dispatch; all supported connector stages use their native host routes.
run_remaining_connector_native() {
    # run_remaining_connector always execs, so this explicit authorization
    # export cannot leak into a later stage of the same shell.
    ON_DEMAND_TESTS=1
    export ON_DEMAND_TESTS
    run_remaining_connector "$@"
}

case "$connector:$stage" in
    apache:build)
        run_framework_host run-apache-smoke.sh build
        ;;
    nginx:build)
        run_framework_host run-nginx-smoke.sh build
        ;;
    haproxy:build)
        # Build the filter into the provisioned HAProxy source, not a SPOP agent.
        exec "$TEST_ROOT/connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh" sh -eu -c '
            : "${HAPROXY_SOURCE_DIR:?HAProxy source was not provisioned}"
            : "${MODSECURITY_INCLUDE_DIR:?libmodsecurity headers were not provisioned}"
            : "${MODSECURITY_LIB_DIR:?libmodsecurity library was not provisioned}"
            make -C "$CONNECTOR_ROOT/connectors/haproxy" build-htx-overlay \
                BUILD_ROOT="$BUILD_ROOT" REPO_ROOT="$CONNECTOR_ROOT" \
                HAPROXY_HTX_SOURCE_DIR="$HAPROXY_SOURCE_DIR" \
                HAPROXY_HTX_BUILD_DIR="$BUILD_ROOT/stages/haproxy/build/overlay-build" \
                PYTHON="$PYTHON"
        '
        ;;
    lighttpd:build)
        run_remaining_connector_native build-lighttpd-patched-host
        ;;
    apache:config_load|nginx:config_load)
        run_framework_host "run-$connector-smoke.sh" config_load \
            RUN_ONE_CASE=1 TEST_CASE=allow_without_marker
        ;;
    apache:start_smoke|nginx:start_smoke)
        run_framework_host "run-$connector-smoke.sh" start_smoke \
            RUN_ONE_CASE=1 TEST_CASE=allow_without_marker
        ;;
    haproxy:config_load|haproxy:start_smoke)
        # The native HTX smoke verifies configuration and starts the patched host.
        run_full_lifecycle_haproxy_htx
        ;;
    lighttpd:config_load)
        run_remaining_connector_native check-lighttpd-patched-host
        ;;
    lighttpd:start_smoke)
        run_remaining_connector_native runtime-smoke-lighttpd-patched
        ;;
    apache:minimal_runtime_smoke)
        run_framework_host "run-$connector-smoke.sh" minimal_runtime_smoke \
            RUN_ONE_CASE=0 SMOKE_CASES="allow_without_marker deny_header_marker_403"
        ;;
    nginx:minimal_runtime_smoke)
        run_framework_host "run-nginx-smoke.sh" minimal_runtime_smoke \
            RUN_ONE_CASE=0 SMOKE_CASES="allow_without_marker deny_header_marker_403" \
            NGINX_PHASE4_LOG_SCOPE=location_if_missing
        ;;
    haproxy:minimal_runtime_smoke)
        run_full_lifecycle_haproxy_htx
        ;;
    lighttpd:minimal_runtime_smoke)
        run_remaining_connector_native runtime-smoke-lighttpd-patched
        ;;
    haproxy:no_crs_baseline)
        [ -n "${NO_CRS_SELECTED_CASES:-}" ] || {
            echo "$NO_CRS_SELECTED_CASES_MISSING_MESSAGE" >&2
            exit 1
        }
        run_full_lifecycle_haproxy_htx
        ;;
    lighttpd:no_crs_baseline)
        [ -n "${NO_CRS_SELECTED_CASES:-}" ] || {
            echo "$NO_CRS_SELECTED_CASES_MISSING_MESSAGE" >&2
            exit 1
        }
        run_remaining_connector_native runtime-smoke-lighttpd-patched
        ;;
    nginx:no_crs_baseline)
        [ -n "${NO_CRS_SELECTED_CASES:-}" ] || {
            echo "$NO_CRS_SELECTED_CASES_MISSING_MESSAGE" >&2
            exit 1
        }
        run_framework_host "run-nginx-smoke.sh" minimal_runtime_smoke \
            RUN_ONE_CASE=0 SMOKE_CASES="$NO_CRS_SELECTED_CASES" \
            NGINX_PHASE4_LOG_SCOPE=location_if_missing
        ;;
    apache:no_crs_baseline)
        [ -n "${NO_CRS_SELECTED_CASES:-}" ] || {
            echo "$NO_CRS_SELECTED_CASES_MISSING_MESSAGE" >&2
            exit 1
        }
        run_framework_host "run-$connector-smoke.sh" minimal_runtime_smoke \
            RUN_ONE_CASE=0 SMOKE_CASES="$NO_CRS_SELECTED_CASES"
        ;;
    *)
        echo "FAIL: unsupported native connector stage dispatch: $connector:$stage" >&2
        exit 2
        ;;
esac
