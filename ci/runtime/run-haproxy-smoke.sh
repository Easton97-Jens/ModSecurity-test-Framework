#!/bin/sh
set -eu
# Historical compatibility entrypoint; no host or provisioning fallback.
echo "BLOCKED: the retired HAProxy compatibility cell has no transferred HTX qualification; select the separate native HTX lane" >&2
exit 77
