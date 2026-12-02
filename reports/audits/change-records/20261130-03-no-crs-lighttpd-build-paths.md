# Change record

**Language:** English | [Deutsch](20261130-03-no-crs-lighttpd-build-paths.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261130-03-no-crs-lighttpd-build-paths |
| UTC date | 2026-11-30 |
| Framework base revision | `9f55598e5c8fcf22cf7c1d7f290a380d89bfc00d`, merged with `master` `8d5e702` |
| Issue or pull request | Framework pull request for branch `claude/no-crs-lighttpd-build-paths-20261130` |

## Motivation and problem statement

The weekly Parent workflow `all-connectors-no-crs.yml` has failed every week
since 2026-10-28. In its lighttpd job there were two consecutive Framework
causes:

1. The step `Resolve` / `verify_connector` rejected the lighttpd row after the
   Parent manifest changed `capabilities.phase4.state` to
   `implemented_not_asserted` (Parent #472). The closed No-CRS row keeps
   `phase4_mode: not_applicable`, and the check accepted only
   `not_implemented` and `unsupported_by_host_model`. Parent run
   `46435674675` on master `48407429` stopped with
   `FAIL: not_applicable row requires an unavailable Phase-4 manifest state`.
2. Once past that check, the action step `Build connector` ran
   `make build-lighttpd` without the lighttpd source and build paths that
   `prepare-lighttpd-runtime-build` had staged. The Parent build stopped with
   `lighttpd_connector_build: BLOCKED: LIGHTTPD_SOURCE_DIR is required`
   (Parent run `45621270900`).

The HAProxy job of the same baseline is a separate cause and is not changed
here.

## Affected components and security boundaries

- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `ci/checks/security/connector_action_pins.py` (reviewed digest amendment)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/config/testing/active-cases.json` (one source digest slot)

The action keeps its permissions, runner labels, action pins and conditions;
only the shell body of one step changes. The reviewed-source digest anchor stays
`8e3b30d2…`; only the amendment's current digest is replaced. Parent gitlink
unchanged; MRTS read-only.

## Acceptance criteria

- A not_applicable row accepts `implemented_not_asserted` only when its
  `evidence_scope` excludes the response-body host path
  (`no-native-body-host-path`, `no-response-body-host-path`,
  `no-response-host-path`). Every other present state, a missing state, and a
  body-reaching scope still fail with the existing message.
- For lighttpd, the build step exports exactly the paths of
  `lighttpd_build_paths` from `ci/lib/common.sh`; the other four connectors still
  run `make build-<connector>` with no lighttpd variables.
- All five rows verify against the current Parent manifests.

## Alternatives considered

- Changing the lighttpd row to `phase4_mode: safe` was rejected: the No-CRS lane
  uses the stock lighttpd 1.4.85 host, while every Phase-4 capability in the
  manifest names the patched identity entity callback. The receipt would claim a
  Phase-4 mode the lane does not exercise.
- Accepting any implemented state for not_applicable rows was rejected: an
  asserted or exercised Phase-4 state must still force requalification of the
  row.
- Exporting the paths from the Parent lighttpd Makefile was rejected: the
  path contract lives in Framework `ci/lib/common.sh`, which the with-CRS runtime
  path already uses through `run-remaining-connector-target.sh`.

## Implementation decision

`verify_connector` now separates unavailable states from the unasserted state
and admits the latter only for the three scopes that exclude the response-body
host path. The build step sources `ci/lib/common.sh` in a child shell, calls
`lighttpd_build_paths`, and executes `make build-lighttpd` with the exported
variables, as the runtime lifecycle does. The action digest amendment records
the new bytes with a combined reason.

## Changed files and tests

- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `ci/checks/security/connector_action_pins.py`
- `connector_suite/config/testing/active-cases.json`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`:
  new `test_not_applicable_row_admits_only_unasserted_phase4_outside_body_scope`
  (three accepted states, three rejected states, rejected body-reaching scope).
- `tests/ci_security/test_connector_action_pins.py`: updated amendment anchor;
  new `test_no_crs_build_step_exports_staged_lighttpd_paths` and
  `test_no_crs_build_step_keeps_other_connectors_unchanged`, which execute the
  reviewed step body with a recording `make` stand-in.
- `reports/audits/change-records/20261130-03-no-crs-lighttpd-build-paths.md` and `.de.md`

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -m unittest tests.ci_security.test_connector_action_pins -v` | 0 | 12 tests OK | `no-crs-lighttpd-20261130` |
| Same lighttpd build test against the base action | 1 | `KeyError: 'LIGHTTPD_SOURCE_DIR'` (regression detected) | `no-crs-lighttpd-20261130` |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_five_connector_no_crs_profile -v` | 0 | 9 tests OK | `no-crs-lighttpd-20261130` |
| `five-connector-no-crs-profile.py --profile no-crs --verify-connector --connector <c>` for all five against Parent `0c8252d1` manifests | 0 | all five pass; base script: lighttpd exit 2 with the CI message | `no-crs-lighttpd-20261130` |
| `update-inventory-bindings.py --apply`, then `--check` | 0 | one slot updated, `INVENTORY_BINDINGS_VERIFIED` | `no-crs-lighttpd-20261130` |
| Framework repository checks | see final section | see final section | `no-crs-lighttpd-20261130` |

## Security impact

No security remediation. The build step change adds no credential, permission,
network or path input beyond the existing job environment. The profile change
narrowly widens one evidence-label rule; asserted Phase-4 states still fail.

## Documentation and runtime evidence

No reader-facing documentation changes. No host runtime evidence was collected
locally; the Parent No-CRS workflow on a Parent branch that pins this Framework
commit is the runtime check.

## Checks not run

- The full Parent No-CRS lane was not run locally (it provisions and builds all
  host components).
- The HAProxy No-CRS failure is outside this change.

## Limitations and residual risk

The not_applicable rule now relies on the row's checked-in `evidence_scope`.
A future row that reaches the response body must use a different scope or
`phase4_mode: safe`.

## Final diff and review status

Reviewed staged diff and whitespace before commit; the commit contains only
Framework files. Parent gitlink disposition: `update_required` after merge.
