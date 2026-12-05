# Accept readiness reports without a selected-core run

**Language** | [Deutsch](CR-20261204-b2-readiness-without-core-run.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261204-b2-readiness-without-core-run |
| UTC date | 2026-12-04 |
| Framework base revision | `4d49db8178d8707d44a2ece8c5e9388cdc51bd2b` |

## Motivation and problem statement

Review item B2: the Parent's `reports/current/readiness(.de).md` and `reports/current/core-completion(.de).md` quote `PASS` results of the selected-core run of 2026-07-12. `common/` and `connectors/` changed after it, so the reports carry `status=stale`. The operator decided not to rerun the core for now and to delete the stale evidence instead.

`check-no-crs-doc-consistency.py` requires the core completion pair and a `PASS` for every connector in the readiness table. Without this change the Parent cannot remove the stale results: the check fails on the missing pair.

## Affected components and security boundaries

The change touches two documentation checks that the Parent `make lint` runs, and adds one on-demand test module. It changes no product code, harness, workflow, or runtime evidence.

## Acceptance criteria

- With the core completion pair present, both checks behave as before.
- Without the pair, no selected-core run is on record: each connector row in `reports/current/readiness.md` must contain `NOT EXECUTED` and no `PASS` cell.
- One file of the pair without its language partner still fails.
- `check-remaining-connectors-claim-policy.py` requires `PASS` only while the core completion report exists.

## Alternatives considered

Keeping the reports with `status=stale` is the current state that the operator rejected. Removing the readiness report as well would break the claim boundary that both checks and many documents rely on.

## Implementation decision

- `core_completion_documents` returns no documents and no run ID when neither file of the pair exists.
- `check_connector_rows` applies the `NOT EXECUTED`-only rule without the pair and the existing eight-`PASS` and `PASS`/`NOT EXECUTED` rules with it.
- The claim policy reads `reports/current/core-completion.md` to decide whether `PASS` is required.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py`
- `connector_suite/modsecurity_connector_ci/checks/connectors/all/check-remaining-connectors-claim-policy.py`
- New: `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py` (5 cases, on demand like other new modules).
- `connector_suite/reports/testing/test-selection-archive.generated.json`: regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_readiness_core_evidence` | 0 | 5 tests OK | `b2stale` |
| Parent `make check-no-crs-doc-consistency` and `check-remaining-connectors-claim-policy` with this branch, Parent without the core completion pair (B2 branch) | 0 | PASS, ok | `b2stale` |
| Same, Parent with the pair (`master` plus B5) | 0 | PASS, ok | `b2stale` |
| `check-no-crs-doc-consistency` with Framework `master` against the Parent without the pair | 2 | fails on the missing core completion report, as expected before this change | `b2stale` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` after regeneration | 0 | verified, archive matches | n/a |
| SonarQube Cloud round 1: `python:S3776` (cognitive complexity 17 of 15) in `check_connector_rows`; the row rules moved into `check_row_with_core_run` and `check_row_without_core_run`, then the unit tests and both Parent checks above ran again | 0 | 5 tests OK, PASS, ok | `b2stale` |

## Security impact

None at runtime. The checks keep rejecting a `PASS` that no core completion report backs, so removing evidence cannot leave an unbacked runtime claim.

## Documentation and runtime evidence

The Parent pull request deletes the core completion pair, sets every readiness row to `NOT EXECUTED` and stamps the reports with `status=none`. No runtime run took place.

## Checks not run

Host runtime runs and the selected-core run: the operator deferred them.

## Limitations and residual risk

A new selected-core run must add the core completion pair again; the existing rules then apply unchanged.

## Final diff and review status

Review both checks, the new test module, and the archive digest together.
