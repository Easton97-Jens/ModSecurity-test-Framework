# Native connector Framework scope

**Language:** English | [Deutsch](CR-20261220-native-framework-scope.de.md)

The active No-CRS profile, inventory, configuration reference, extractable
native tests, and CI action now select Apache, NGINX, HAProxy HTX, and patched
lighttpd. The standard HAProxy component preparation no longer requires a
SPOA binary. The capabilities and documentation checks use four hosts.

The selected With-CRS/no-MRTS gate requires two real native receipts, Apache
and patched lighttpd, and reports NGINX and HAProxy HTX as blocked until
their native CRS evidence is qualified. Its summary gives a 16-row
disposition: 2 passed, 4 blocked, 10 not run. Historical specialist fixtures
remain outside the active gate and require explicit on-demand selection.

Local checks: Secrets scans on changed files and active inventory sources,
full active inventory admission, Python workflow contract, four-host
capabilities, No-CRS documentation, CRS matrix semantics, syntax, and
git diff --check. No specialist host runtime was executed.
