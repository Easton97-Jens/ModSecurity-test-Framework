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


The same change renews every drifted host pin per the 2026-12-14 version audit, because the h1-h2 lane must build against the reviewed pins: NGINX `release-1.31.8` -> `release-1.31.11` (vulnerability fixes, SHA-256 `70a9423c...`), libModSecurity `v3.0.17` -> `v3.0.18` (security-fix release, approved commit `98f35453fc7e555bf7e2a1ed663e4b908bbada55`; the release moves its libinjection gitlink to `40946c5c6a0800a6d6c77d829635e66a6353a934`, so the approved submodule literal was renewed with it), generic HAProxy `3.2.26` -> `3.2.28`; the HTX tuple stays `3.2.26` because the Parent overlay version contract pins its Makefile patch to that source, Traefik `3.7.17` -> `3.7.22`, httpd `2.4.71` -> `2.4.72`, Python `3.15.2` -> `3.15.3`, Go `1.27.4` -> `1.27.5`. Envoy and lighttpd are current and unchanged. The canonical sync tool propagated the NGINX handoff consumers (exact-head action, provisioning, broker scripts, evidence writer) and regenerated the lock and manifest; the immutable integration authority was renewed for both edited action sources.
## Alternatives considered

Switching the runtime transport to HTTP/2 in the same change was rejected: the H2 transport cases need their own validated run, and the build-flag lane is the prerequisite the evaluation asked for.

## Implementation decision

Env-default at the single No-CRS entry point for NGINX plus an explicit lock profile, so the pinned provenance of the h1-h2 lane stays reviewable and the harness's flag verification fails closed on a wrong build.

## Changed files and tests

- `ci/lib/common.sh`, `.go-version`, `.python-version`, `tests/ci_security/test_component_sbom.py` (pin values and the ninth lock row)
- `ci/tooling/connector-actions.lock.json` and `ci/checks/security/connector_action_pins.py`: the reviewed integration authority is renewed for the edited NGINX action source (digest + sources-section digest), per the CR-20261103 reviewed-source-contract renewal precedent.
- `ci/tools/sync-runtime-components.py`
- `ci/provisioning/runtime-component-lock.json`
- `.github/actions/connector-ci/test-nginx/nginx-structure/action.yml`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-no-crs-case.sh`
- `connector_suite/config/testing/active-cases.json` (digest refresh)
- this EN/DE Change Record pair

## Commands and results

- `sync-runtime-components.py --check`: PASS against the regenerated lock (after `--write` propagated the NGINX handoff consumers).
- Local `h1-h2` build against the new pins (nginx 1.31.11 sources, libModSecurity v3.0.18 security-fix commit): result recorded before merge.
- `check-common-versions.py --validate-canonical`: PASS after the authority renewal; `sync-canonical-workflow-pins.py --check`: PASS; `tests.ci_security.test_sync_canonical_workflow_pins`: OK, 14 tests.
- `test_runtime_component_lock`: OK, 13 tests.
- `update-inventory-bindings.py --apply`: verified.
- Local `h1-h2` NGINX build (Parent master sources, pinned libModSecurity from the Codex cache): PASS; `nginx -V` shows `--with-http_ssl_module --with-http_v2_module`.
- `test_collect_hostruntime_preflight_evidence`: OK, 6 tests.
- `test_hostruntime_workflow_evidence_contract`: 8 pre-existing failures reproduced unchanged against pristine Parent master (the test expects the collector call inside the Parent workflow text, while the workflows now route it through the composite actions) — not caused by this change.
- Change Record contract: PASS.

## Security impact

No check is weakened: the harness fails closed when the built binary lacks the profile's required flags, and the lock keeps the exact pinned source tuple for both nginx profiles.

## Documentation and runtime evidence

The local `h1-h2` build is component evidence, not host-runtime proof. HTTP/2 transport runtime cases remain open TODO evidence; this change makes the lane available and recorded.

## Checks not run

No local smoke host run in this change and no framework matrix; the NGINX CI lane validates the preflight and build after the pin chain.

## Limitations and residual risk

The runtime transport stays HTTP/1.1 in the canonical cases; the applicability record now shows the HTTP/2 lane. The pre-existing `test_hostruntime_workflow_evidence_contract` mismatch needs its own Framework follow-up to align with the composite-action routing.

## Final diff and review status

Draft for review. Framework-only change.
