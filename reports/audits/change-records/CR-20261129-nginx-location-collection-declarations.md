# Change Record: CR-20261129-nginx-location-collection-declarations

**Language:** English | [Deutsch](CR-20261129-nginx-location-collection-declarations.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261129-nginx-location-collection-declarations |
| Date (UTC) | 2026-11-29 |
| Base revision | `2b82eec80fc600ef4ff6ed73a286c9b68bcdb775` |

## Motivation and problem statement

SonarCloud reports two MINOR `c:S1659` code smells ("Define each identifier
in a dedicated statement") in the Parent NGINX change of Parent PR #464:
`ngx_uint_t port, https;` in `ngx_http_modsecurity_location()` and
`ngx_str_t key, value;` in `ngx_http_modsecurity_add_response_headers()`.
The second declaration is part of the reviewed #423 collection contract that
Framework PR #189 added to `check-nginx-common-adoption.py` (Change Record
`CR-20261128-nginx-location-collection-contract`), so the Parent cannot split
it until the contract accepts that form.

## Affected components and security boundaries

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/reports/testing/test-selection-archive.generated.json`

Boundary: unchanged. The validated Common response-header sink still receives
each chained header exactly once, and the Location helper stays read-only.

## Acceptance criteria

- The Location-mirroring prologue accepts `ngx_str_t key; ngx_str_t value;`
  as well as `ngx_str_t key, value;`; nothing else changes in the contract.
- A third declared copy is rejected.
- The pre-#423 collection is still accepted.

## Alternatives considered

- Accepting only the split form: rejected, because a Parent tree with the
  merged #423 form would fail after a Framework pin update; accepting both
  keeps the merge order free.
- Suppressing the Sonar rule: rejected; the code is changed instead.

## Implementation decision

The prologue regular expression gains an alternation between the split and
the combined declaration. The test constants use the split form; the
combined form stays as an accepted variant, and the fixture conversions
recognise both. The new test `test_location_collection_declaration_forms`
covers both forms and rejects an extra declared copy. The specialist archive
is regenerated with `update-test-archive.py` for the new test definition.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/reports/testing/test-selection-archive.generated.json`
- this Change Record pair

## Commands and results

The Parent-provisioned Framework-lock environment `venvs/framework` below the
external Codex state root (Python 3.15.2) was used.

| Command | Parent tree | Result |
| --- | --- | --- |
| `check-nginx-common-adoption.py` | Parent branch `claude/nginx-upstream-sync-20261128` with both declarations split | 77 PASS, 0 FAIL |
| `check-nginx-common-adoption.py` | Parent `master` `0c2698a2f75993510be85403827524f3d1958b77` (pre-#423 shape) | 77 PASS, 0 FAIL |
| `python -m unittest` with the four collection tests | both trees | OK; one earlier run on the `master` tree ended with one error at a host load of about 25 on 8 cores, and the repeat passed without a timeout |
| `update-test-archive.py --check`, `update-inventory-bindings.py --check`, `py_compile` | n/a | passed |
| `make check-documentation` | n/a | passed |

## Security impact

None beyond the accepted declaration form: the contract still requires the
same guarded Location substitution, the validated wrapper and the read-only
helper.

## Documentation and runtime evidence

No reader-facing documentation describes these contract patterns. No runtime
evidence is claimed; the Parent NGINX runtime evidence is recorded in the
Parent Change Record `CR-20261128-nginx-upstream-access-and-response-headers`.

## Checks not run

- The full archived `test_nginx_common_adoption.py` module (about 27 minutes
  per tree); the four collection tests and the checker ran on both trees.
- Framework runtime or matrix runs: static contract change only.

## Limitations and residual risk

The combined declaration stays accepted until a later change retires it.

## Final diff and review status

The diff covers the checker, its test module, the regenerated specialist
archive and this Change Record pair, and was reviewed before commit. The
checks above passed. Pull-request CI and the SonarCloud Quality Gate are
evaluated on the PR head and recorded in the pull request. A Framework merge
does not update the Parent gitlink; that is a separate Parent step.
