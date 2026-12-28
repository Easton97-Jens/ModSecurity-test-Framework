#!/bin/sh
# Execute only the inventoried pinned-CRS profile, never a catalog discovery.
set -eu
SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
CONNECTOR_ROOT=${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}
connector=${1:?an inventoried connector is required}

run_native_haproxy_crs() {
    FRAMEWORK_ROOT=${TEST_ROOT:?TEST_ROOT is required explicitly}
    PYTHON=${PYTHON:-python3}
    : "${SOURCE_ROOT:?SOURCE_ROOT is required for pinned CRS}"
    : "${CRS_SOURCE_DIR:?CRS_SOURCE_DIR is required for pinned CRS}"
    export FRAMEWORK_ROOT
    # shellcheck disable=SC1091
    . "$FRAMEWORK_ROOT/ci/lib/common.sh"
    native_crs_run_id=${CRS_RUNTIME_RUN_ID:-native-htx-crs-$(date -u +%Y%m%dT%H%M%SZ)-$$}
    case "$native_crs_run_id" in
        ''|*[!A-Za-z0-9._-]*) echo "FAIL: invalid native CRS run id" >&2; exit 2 ;;
        *) ;;
    esac
    case "$native_crs_run_id" in
        [A-Za-z0-9]*) ;;
        *) echo "FAIL: native CRS run id must start with an alphanumeric" >&2; exit 2 ;;
    esac
    [ "${#native_crs_run_id}" -le 48 ] || { echo "FAIL: native CRS run id is too long" >&2; exit 2; }
    NATIVE_HAPROXY_CRS_RUN_ROOT=${VERIFIED_RUN_ROOT:-${RUNNER_TEMP:-${TMPDIR:-/var/tmp}}/ModSecurity-conector-verified}/runs/haproxy/$native_crs_run_id
    assert_safe_runtime_path "$NATIVE_HAPROXY_CRS_RUN_ROOT" NATIVE_HAPROXY_CRS_RUN_ROOT || exit 77
    [ ! -e "$NATIVE_HAPROXY_CRS_RUN_ROOT" ] && [ ! -L "$NATIVE_HAPROXY_CRS_RUN_ROOT" ] || {
        echo "FAIL: native CRS runtime run already exists" >&2; exit 1;
    }
    umask 077
    mkdir -p "$(dirname "$NATIVE_HAPROXY_CRS_RUN_ROOT")"
    mkdir "$NATIVE_HAPROXY_CRS_RUN_ROOT"
    BUILD_ROOT=$NATIVE_HAPROXY_CRS_RUN_ROOT/build
    TMP_ROOT=$BUILD_ROOT/tmp
    RUNTIME_REPORT_OUTPUT_ROOT=$BUILD_ROOT/runtime-component-reports
    CRS_RUNTIME_DIR=$NATIVE_HAPROXY_CRS_RUN_ROOT/crs
    RUNTIME_COMPONENT_TARGET=haproxy
    export NATIVE_HAPROXY_CRS_RUN_ROOT BUILD_ROOT TMP_ROOT RUNTIME_REPORT_OUTPUT_ROOT
    export CRS_RUNTIME_DIR RUNTIME_COMPONENT_TARGET PYTHON
    sh "$FRAMEWORK_ROOT/ci/provisioning/prepare-crs.sh"
    "$PYTHON" "$FRAMEWORK_ROOT/ci/checks/catalog/five_connectors_with_crs_no_mrts.py" \
        verify-fixture --source-root "$SOURCE_ROOT"
    # The existing component snapshot supplies pinned HAProxy source and SDK.
    # shellcheck disable=SC2016
    sh "$FRAMEWORK_ROOT/connector_suite/modsecurity_connector_ci/provisioning/cache/with-runtime-components.sh" \
        env ON_DEMAND_TESTS=1 sh -eu -c '
            : "${HAPROXY_SOURCE_DIR:?pinned HAProxy source is required}"
            make -C "$CONNECTOR_ROOT/connectors/haproxy" build-htx-overlay \
                REPO_ROOT="$CONNECTOR_ROOT" FRAMEWORK_ROOT="$FRAMEWORK_ROOT" \
                BUILD_ROOT="$NATIVE_HAPROXY_CRS_RUN_ROOT/build" \
                HAPROXY_HTX_SOURCE_DIR="$HAPROXY_SOURCE_DIR" \
                HAPROXY_HTX_BUILD_DIR="$NATIVE_HAPROXY_CRS_RUN_ROOT/overlay-build"
        '
    "$PYTHON" "$FRAMEWORK_ROOT/connector_suite/adapters/haproxy/harness/haproxy_htx_smoke_helper.py" \
        crs-runtime --runtime-root "$NATIVE_HAPROXY_CRS_RUN_ROOT" \
        --haproxy-bin "$NATIVE_HAPROXY_CRS_RUN_ROOT/overlay-build/worktree/haproxy" \
        --rules-file "$CRS_RUNTIME_DIR/modsecurity-crs-preamble.conf" --run-id "$native_crs_run_id"
}

case "$connector" in
    apache)
        exec make -C "$CONNECTOR_ROOT" verified-apache-case \
            CASE=crs_sqli_anomaly_block CRS=with-crs MRTS=no-mrts
        ;;
    nginx)
        echo "BLOCKED: native NGINX with-CRS case has no verified runtime target" >&2
        exit 77
        ;;
    haproxy)
        run_native_haproxy_crs
        ;;
    lighttpd)
        : "${CRS_RUNTIME_RUN_ID:?the workflow must bind its private runtime run ID}"
        exec sh "$SCRIPT_DIR/run-with-crs-no-mrts.sh" lighttpd "$CRS_RUNTIME_RUN_ID"
        ;;
    *) echo "FAIL: connector is not in the active native CRS inventory" >&2; exit 2 ;;
esac
