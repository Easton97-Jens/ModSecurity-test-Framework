# Change Record: CR-20261214-nginx-h1-h2-lane

**Language:** English | [Deutsch](CR-20261214-nginx-h1-h2-lane.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-nginx-h1-h2-lane |
| UTC | 2026-12-14 |
| Framework base | `5cb133c` (master after #297) |

## Motivation and problem statement

The NGINX TODO and the prior evaluation recorded that the canonical NGINX host lacked `--with-http_v2_module`, so no HTTP/2 lane was applicability-recorded. The provisioning already supports the `h1-h2` protocol profile, and a local `h1-h2` build validated the flags (`--with-http_ssl_module --with-http_v2_module`, pinned libModSecurity 3.0.17); the CI lane still built `h1`.

## Affected components and security boundaries

`ci/tools/sync-runtime-components.py` (new lock descriptor), `ci/provisioning/runtime-component-lock.json` (regenerated profile entry, same SHA-256), `.github/actions/connector-ci/test-nginx/nginx-structure/action.yml` (preflight profile), `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-no-crs-case.sh` (NGINX default profile). Security boundary: build-flag and applicability evidence only; no runtime behavior or check is weakened.

## Acceptance criteria

The reviewed lock gains the `nginx-h1-h2` profile (same pinned 1.31.8 source tuple), the NGINX preflight evidence collector selects it, and the canonical NGINX No-CRS case builds the host with `NGINX_PROTOCOL_PROFILE=h1-h2` unless a caller overrides it. The harness verifies the required build flags and records the HTTP/2 applicability from `nginx -V`. The runtime transport and case selection stay unchanged in this change; HTTP/2-transport runtime evidence remains separate follow-up work.

