#!/bin/sh
# Resolve test infrastructure only from the explicitly selected Framework.
: "${TEST_ROOT:?TEST_ROOT is required explicitly}"
: "${CONNECTOR_ROOT:?CONNECTOR_ROOT is required explicitly}"
: "${CONNECTOR_REVISION:?CONNECTOR_REVISION is required explicitly}"
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
. "$TEST_ROOT/ci/lib/path-bootstrap.sh"
# One named policy boundary/input per admitted behavioral case.
set -eu
SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
case "${1:-}" in python-allowed|python-blocked|shell-allowed|shell-blocked) ;; *) echo "FAIL: unknown active runtime-path case" >&2; exit 2 ;; esac
selected_case=$1
shift
product=
expected=
development=
invalid_options() {
    echo "FAIL: invalid explicit runtime-path product options" >&2
    exit 2
}
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || invalid_options
    case "$1" in
        --product-contract)
            [ -z "$product" ] || invalid_options
            case "$2" in legacy-c|rust-product-v1) product=$2 ;; *) invalid_options ;; esac ;;
        --expected-product-contract)
            [ -z "$expected" ] || invalid_options
            case "$2" in legacy-c|rust-product-v1) expected=$2 ;; *) invalid_options ;; esac ;;
        --development-framework-revision)
            [ -z "$development" ] || invalid_options
            case "$2" in ''|*[!0-9a-f]*) invalid_options ;; esac
            [ "${#2}" -eq 40 ] || invalid_options
            development=$2 ;;
        *) invalid_options ;;
    esac
    shift 2
done
selected_product=${product:-legacy-c}
[ -z "$expected" ] || [ "$expected" = "$selected_product" ] || invalid_options
if [ "$selected_product" = rust-product-v1 ]; then
    [ "$expected" = rust-product-v1 ] || invalid_options
else
    [ -z "$development" ] || invalid_options
fi
set -- --case "$selected_case"
[ -z "$product" ] || set -- "$@" --product-contract "$product"
[ -z "$expected" ] || set -- "$@" --expected-product-contract "$expected"
[ -z "$development" ] || set -- "$@" --development-framework-revision "$development"
exec "${PYTHON:-python3}" -P "$SCRIPT_DIR/check-runtime-path-policy.py" "$@"
