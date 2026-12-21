#!/bin/sh
# Execute only the inventoried pinned-CRS profile, never a catalog discovery.
set -eu
SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
CONNECTOR_ROOT=${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}
connector=${1:?an inventoried connector is required}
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
        echo "BLOCKED: native HAProxy HTX with-CRS case has no verified runtime target" >&2
        exit 77
        ;;
    lighttpd)
        : "${CRS_RUNTIME_RUN_ID:?the workflow must bind its private runtime run ID}"
        exec sh "$SCRIPT_DIR/run-with-crs-no-mrts.sh" lighttpd "$CRS_RUNTIME_RUN_ID"
        ;;
    *) echo "FAIL: connector is not in the active native CRS inventory" >&2; exit 2 ;;
esac
