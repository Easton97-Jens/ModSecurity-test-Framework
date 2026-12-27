# Change Record: CR-20261214-framework-coverage-summary-refresh

**Language:** English | [Deutsch](CR-20261214-framework-coverage-summary-refresh.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-coverage-summary-refresh |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation and problem statement

A repository evaluation found the root coverage summary stale since 2026-07-13. This change regenerates the canonical coverage summary and its generated companions from the current `tests/cases` tree with the repository's own generator.

## Affected components and security boundaries

Generated reporting only: `TEST-COVERAGE-SUMMARY.md`, `docs/testing/test-coverage-overview.md`, and the generated coverage/runtime documents under `docs/testing/generated/`. No test case, validator, CI gate, active inventory, or generated report under `reports/` was changed. MRTS stayed read-only (the generator reads the pinned MRTS checkout).

## Acceptance criteria

`make generate-test-matrix` writes all changed files; `make check-coverage-summary-freshness` passes with a stamp binding the summary to the exact HEAD `tests/cases` tree ID; the German companion keeps its design-mandated stamped-only state.

## Alternatives considered

Hand-editing the summaries, regenerating the German companion by translation, and `--mark-stale` were rejected: the summaries are generator-owned, the German companion is stamped-only by design (its stamp stays idempotent), and marking stale would discard the fresh numbers.

## Implementation decision

Regenerated with the canonical path `make generate-test-matrix` under the with-MRTS canonical profile (feature demo excluded; see checks not run). The English stamp now reads `revision=148f300c… cases-tree=3b5ebbf5… generated=2026-12-14 status=current`; the freshness line reports current as of 2026-12-14.

## Changed files and tests

11 generator-written files (+2,330/−2,315): root summary, testing overview, five coverage generated docs, four runtime generated docs. The German summary has no diff by design. Notable number deltas versus the 2026-07-13 state: total YAML cases 559→554 (MRTS imported 399→383; feature-demo 16→0, see checks not run), former xfail 95→98, response-body category 28→36/37→45, MRTS golden drift unchanged (upstream tests/rules 157|157|157|0 and 15|15|15|0), runtime matrix PASS Apache/NGINX/HAProxy 54/60/105→53/56/103.

## Commands and results

- `make generate-test-matrix` (pinned env, run-scoped build roots): exit 0.
- `make check-coverage-summary-freshness`: `coverage summary freshness: ok`.
- All temporary build/package data under the task run directory; main checkouts verified clean.

## Security impact

None; reporting-only regeneration. No check, validator, or gate is weakened, and no generated file was hand-edited.

## Documentation and runtime evidence

The generated runtime documents reflect the tracked historical runtime snapshot counts (attempted counts unchanged); no new host runtime evidence is claimed.

## Checks not run

`MODSECURITY_MRTS_INCLUDE_FEATURE_DEMO=1` is BLOCKED at the current MRTS pin (`feature-demo has duplicate rule IDs with upstream-config-tests`, MRTS-side collision check); the 16 feature-demo cases of the old report are therefore absent from the fresh numbers until the MRTS side resolves the duplicate IDs. MRTS is read-only in this task, so no MRTS fix was attempted.

## Limitations and residual risk

The German companion remains stamped `stale` (design: stamped-only); readers should follow the English summary for current numbers until the repository decides otherwise. The feature-demo gap is MRTS-owned.

## Final diff and review status

Draft for review. Generator written and freshness check passed; no commit on `master`, no merge, no Parent or gitlink change.
