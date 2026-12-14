# Change record

**Language:** English | [Deutsch](CR-20261214-framework-ci-schedules.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-ci-schedules |
| UTC date | 2026-12-14 |
| Framework base revision | `148f300c359b4de2200983257bbd879a965b1703` |
| Issue or pull request | Framework pull request for branch `claude/fw-ci-schedules-20261214` (not yet created; worktree `/var/tmp/codex/worktrees/claude-fw-cisched-20261214-a1`, no commit made by this run) |
| Run ID | `claude-fw-cisched-20261214-a1` |

## Motivation and problem statement

Two gaps in the scheduled CI surface:

1. Every execution listed in the canonical inventory's
   `offline_unit_exceptions` (1,154 executions at this base) runs only on
   demand, outside the admitted 100-case default suite. The nightly
   `on-demand-triage.yml` runs each *module* once and sorts outcomes, but it
   does not execute the admitted per-execution selectors against the
   Framework and Connector master heads in bounded, rotating groups. A
   partitioned nightly run closes that gap without one oversized job.
2. The weekly Parent `all-connectors-no-crs.yml` baseline covers five
   connectors; NGINX is the only connector missing from that runtime matrix,
   although `connector_suite/connector.mk` already ships the NGINX
   No-CRS targets (`NO_CRS_CONNECTORS` includes `nginx`) and the Parent
   manifest `connectors/nginx/capabilities.json` already declares
   `integration_mode: native-nginx-http-module`.

## Affected components and security boundaries

- `.github/workflows/on-demand-execution-slices.yml` (new nightly,
  `schedule` + `workflow_dispatch`, `permissions: contents: read`,
  commit-pinned actions, `persist-credentials: false`, `submodules: false`)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
  (profile boundary extended by the NGINX row)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/aggregate-five-connector-no-crs.py`
  (error wording only; the row set stays resolver-driven)
- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
  (NGINX branches; digest amendment updated)
- `.github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml`
  (expected artifact count derived from the emitted connector list; new
  digest amendment)
- `ci/checks/security/connector_action_pins.py` and
  `tests/ci_security/test_connector_action_pins.py` (reviewed digest anchors)
- `ci/lib/common.sh` and `ci/tooling/security-tools.lock.yml` (new canonical
  `CI_ACTION_SETUP_GO_*` group, sourced from the Parent's
  `ci/tooling/security-tools.lock.yml` record)
- `ci/tools/check-common-versions.py` (the new workflow joins
  `GENERATED_CANONICAL_VIEW_PATHS`)
- Contract tests: `test_all_connectors_no_crs_workflow_contract.py`,
  `test_five_connector_no_crs_profile.py`,
  `test_collect_no_crs_source_helpers.py`

The Parent gitlink, the Parent workflow texts and the with-CRS profile are
untouched. All new and changed jobs remain unprivileged (`contents: read`),
and every new `uses:` reference is a full-commit-hash pin.

## Acceptance criteria

- The nightly workflow resolves exactly one slice per run: slices 0-5 carry
  the Python `offline_unit_exceptions` selectors bucketed by
  `sha256(execution_id) % 6`; slice 6 carries the 7 Go and 1 native
  specialist selectors. Slice selection is `day-of-year % 7`, or an explicit
  `slice` input matched against `[0-6]`. Identifier shape, duplicate IDs, an
  empty slice and an out-of-range input fail the run closed.
- The workflow runs the admitted selectors through the existing dispatcher
  (`modsecurity_test_framework.connector` →
  `modsecurity_connector_ci.lib.active_test_inventory --on-demand
  --keep-going --execution …`, `ON_DEMAND_TESTS=1`) and publishes a bounded
  summary plus artifacts; a missing summary or non-passing execution fails
  visibly.
- The closed No-CRS profile admits exactly six rows, NGINX being
  `native-nginx-http-module` / `http1` / `not_applicable` /
  `header-compatibility` / `no-native-body-host-path`; every non-member
  connector, including `unknown-host`, is still rejected.
- The Parent-side no-CRS reusable workflow text keeps containing no NGINX
  handling (isolation boundary unchanged); the resolver-backed matrix is the
  only path that carries the NGINX row into the weekly baseline.
- The reviewed integration-source registry (both amended actions) validates
  against the immutable migration snapshot with the recorded amendments.

## Alternatives considered

- Renaming `five-connector*` to `six-connector*` was rejected: the historical
  file paths are pinned by Parent workflows and by the Framework source map
  (`ci/runtime/lifecycle/…` → `connector_suite/modsecurity_connector_ci/…`);
  the profile module itself documents that the row inventory, not the name,
  is the profile boundary.
- Putting NGINX into the with-CRS five-connector profile was rejected: out of
  scope, and that profile's `exact_five` contract is a separate closed lane.
- Switching weekly No-CRS routes to native runtimes (HTX/ext_proc/UDS/
  lighttpd) was rejected: explicitly out of scope.
- Keeping `actions/setup-go` out of the canonical pin set was rejected: the
  canonical sync discovers canonical groups from `ci/lib/common.sh` and every
  workflow-level action must be a canonical, full-commit pin, so the
  `SETUP_GO` group was added from the Parent's existing lock record.
- A separate nightly workflow per connector was rejected: one bounded,
  rotating slice job keeps cost and failure surface predictable.

## Implementation decision

1. New workflow `on-demand-execution-slices.yml` (nightly 23:17 UTC, manual
   dispatch with optional slice input). It clones the Parent master shallow,
   mounts this checkout as the Framework at the Connector's submodule path,
   resolves the slice in a heredoc that only reads the canonical inventory,
   runs the selected `--execution` selectors with `ON_DEMAND_TESTS=1`, and
   publishes a job summary plus bounded artifacts. Go setup runs only on the
   Go/native slice.
2. NGINX joins the No-CRS profile as the row above; the no-CRS composite
   action routes NGINX through the existing `build-nginx`,
   `runtime-smoke-nginx`, `evidence-check-nginx` targets; the aggregate step
   derives the expected artifact count from `--emit-connectors`.
3. The `assertNotIn("nginx", …)` contract on the *expanded* reusable
   workflow was narrowed to the unexpanded Parent caller text: the isolation
   boundary is what the Parent repository itself contains; the expanded view
   legitimately inlines Framework-owned composite branches whose rows are
   reviewed Framework-side.

### Partition plan and estimated cost

| Slice | Kind | Executions (measured at this base) |
| --- | --- | --- |
| 0 | python | 221 |
| 1 | python | 195 |
| 2 | python | 165 |
| 3 | python | 176 |
| 4 | python | 188 |
| 5 | python | 201 |
| 6 | go/native | 8 |

One slice runs per night (`day-of-year % 7`), so the full 1,154-execution
sweep completes weekly; the average nightly slice is ≈165 executions. Every
execution is an offline unit case (no host build, no runtime traffic); the
job is one Linux runner per night with a 180-minute bound, i.e. roughly one
additional runner-job per night (≈7 per week, comparable to the existing
nightly `on-demand-triage.yml`). The Parent master clone per night is
shallow (`--depth=1 --no-tags`). No matrix expansion, no per-execution jobs.

Parent-side wiring (consuming the composite actions and running the new
workflow's Parent-side counterpart, if any) is a separate Parent PR; this
change is Framework-first and needs no Parent file change.

## Changed files and tests

- `.github/workflows/on-demand-execution-slices.yml` (new)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/aggregate-five-connector-no-crs.py`
- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `.github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml`
- `ci/checks/security/connector_action_pins.py`
- `tests/ci_security/test_connector_action_pins.py`
- `ci/lib/common.sh`
- `ci/tooling/security-tools.lock.yml`
- `ci/tools/check-common-versions.py`
- `connector_suite/modsecurity_connector_tests/test_all_connectors_no_crs_workflow_contract.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`
- `connector_suite/modsecurity_connector_tests/test_collect_no_crs_source_helpers.py`

Tests: the three contract test modules above plus
`tests/ci_security/test_connector_action_pins.py`,
`tests/ci_security/test_framework_ci_security_contract.py` and
`modsecurity_connector_tests.test_python_version_contract.WorkflowActionPinsTest`.

## Commands and results

Raw logs under `/var/tmp/codex/ModSecurity-conector/runs/claude-fw-cisched-20261214-a1/`.
Python: `/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python -P`;
`TEST_ROOT` = the worktree, `CONNECTOR_ROOT` = Parent checkout
`/root/git/ModSecurity-conector` (master `04527454`, gitlink `148f300c`).

- `unittest … test_all_connectors_no_crs_workflow_contract
  test_five_connector_no_crs_profile test_collect_no_crs_source_helpers
  test_lint_workflows` — 56 tests, 2 failures. Both failures
  (`test_makefile_keeps_absent_apr_util_variables_absent`,
  `test_matrix_is_resolver_backed_and_every_row_is_revalidated`) were
  reproduced identically on a clean base-`148f300c` worktree against the same
  Parent checkout, i.e. pre-existing Parent/Framework drift, not introduced
  here.
- `unittest tests.ci_security.test_connector_action_pins
  tests.ci_security.test_framework_ci_security_contract` — 26 tests, OK.
- `unittest modsecurity_connector_tests.test_python_version_contract.WorkflowActionPinsTest` — OK.
- `connector_suite/modsecurity_connector_ci/tools/lint_workflows.py` — pass.
- `ci/tools/sync-canonical-workflow-pins.py --check` — PASS.
- `ci/checks/security/check-github-actions-workflows.py --check all` — ok for
  every workflow including the new one.
- Reviewed `actionlint` on the new workflow — ok; `zizmor --offline` on the
  new workflow — no findings (1 suppressed).
- Ruff on all changed Python files — 13 findings, byte-identical set at the
  clean base (pre-existing, baselined unused imports).
- Slice-resolution heredoc exercised for slices 0-6 and for the rotation —
  counts as in the table above, no identifier/duplicate/empty-slice errors.
- End-to-end single-execution smoke
  (`… --on-demand --keep-going --execution offline.apache-ledger.…`) —
  fail-closed `ACTIVE_INVENTORY_REJECTED: reviewed source digest mismatch:
  ci/runtime/lifecycle/five-connector-no-crs-profile.py`, i.e. the digest
  gate correctly refuses execution until the inventory binding refresh below
  is applied.

## Security impact

- New workflow: `permissions: contents: read` only, no secrets, no persisted
  checkout credentials, commit-pinned actions, `cancel-in-progress`
  concurrency, `submodules: false`; the Parent master clone is a read-only
  public-URL clone (`credential.helper=` cleared) and the tested Framework is
  a detached worktree of the audited checkout, so the executed code is the
  pinned revision under test.
- The NGINX isolation boundary is preserved: the Parent workflow text stays
  NGINX-free; the contract test now pins that boundary on the unexpanded
  Parent text while the expanded view may inline the Framework-reviewed
  composite branches.
- Both changed composite actions are digest-amended in the reviewed
  registry; `validate_source` passes for all 24 locked sources.
- The new workflow is registered as a generated canonical view so the
  canonical consumer scan keeps classifying its pin literals as generated
  content, not as drifted consumers.

## Documentation and runtime evidence

- No runtime evidence is claimed: the nightly slices are drift detection,
  not canonical runtime results; the job summary says so.
- The partition plan and cost estimate are documented in this record; the
  workflow header comment states the same scope.
- The generated maintenance views that embed the changed sources now differ
  and must be refreshed before commit (see below).

## Not executed checks

- `update-inventory-bindings.py --apply`,
  `update-test-archive.py` (write mode) and `build-migration-map.py`
  (write mode) were **blocked by the local auto-mode permission check**
  (tracked-source overwrite without an explicit user naming the target).
  Until they run, `update-inventory-bindings.py --check` reports
  `SOURCE_DIGEST_DRIFT` (`ci/runtime/lifecycle/five-connector-no-crs-profile.py`)
  and `update-test-archive.py --check` reports archive drift; the drift is
  caused by this change (the clean base verifies clean).
- The full `check-ci-security-contract` and `check-common-versions` target
  runs (heavy, include tool fetches) were not executed; the pin-relevant
  subsets above were.
- No nightly workflow was executed on GitHub Actions; the slice-resolution
  logic was exercised locally against the real inventory.

## Limitations and residual risk

- The two pre-existing contract-test failures above still fail in this
  environment and must be resolved separately (Parent-side workflow/Makefile
  drift versus Framework expectations).
- Slice runtimes are unmeasured on a real runner; a slow slice could
  approach the 180-minute job timeout and fail visibly rather than silently.
- The Go/native slice requires the pinned Go toolchain on the hosted runner
  via `actions/setup-go` with `go-version-file: .go-version` (Parent pin
  1.27.4); if the runner image or pin drifts, slice 6 fails visibly.
- Until the three maintenance writes run, any on-demand execution (and any
  default run touching the drifted source digest) fails closed by design.

## Final diff and review status

- Diff reviewed hunk by hunk against the approved scope (nightly partitioned
  ON_DEMAND runs; NGINX added to the weekly No-CRS matrix; routes unchanged).
- The previous agent's uncommitted work was completed and corrected: the
  collector boundary test, the integration-source digest amendments, the
  expanded-view NGINX exclusion and the canonical `SETUP_GO` pin group were
  missing and are now part of this change.
- No commit was made; the branch carries the uncommitted working tree only.
