# Bound MRTS selection per job

**Language:** English | [Deutsch](20261203-01-mrts-per-job-selection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261203-01-mrts-per-job-selection` |
| UTC date | 2026-12-03 |
| Framework base revision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Related work | [Connector PR #335](https://github.com/Easton97-Jens/ModSecurity-conector/pull/335) |

## Motivation and problem statement

Each connector job needs its own case limit and a summary that shows which MRTS
cases ran. The limit applies to expanded FTW case IDs in that job.

## Affected components and security boundaries

The Framework reads selections and go-ftw results under the approved runtime
root. The summary emits validated case IDs and result labels.

## Acceptance criteria

- Accept two independent selections of 100 cases each and reject 101 cases in one job.
- Reject empty selections, invalid IDs, and duplicate cases.
- Report `NOT_OBSERVED` for selected cases without a result.
- Reject duplicate JSON keys, unexpected case IDs, and invalid evidence.

## Alternatives considered

Counting files would undercount YAML files containing multiple cases. The
Framework counts the expanded IDs from the same directory passed to go-ftw.

## Implementation decision

The opt-in `check-job-selection` and `summarize-job` commands reuse the
bounded selection and result readers. Existing result normalization continues
to support native MRTS runs with larger inventories.

## Changed files and tests

- `ci/lib/mrts_results.py` adds selection and summary commands.
- `tests/security_regression/test_mrts_result_integrity.py` covers the limits,
  isolated selections, malformed evidence, and missing observations.
- `docs/mrts-preparation.md` and its German companion document both commands.
- `connector_suite/reports/testing/test-selection-archive.generated.json` records
  the two new on-demand test definitions and their source digest.

## Commands and results

| Check | Result |
| --- | --- |
| `python -m unittest discover -s tests/security_regression -p test_mrts_result_integrity.py` | 25 passed |
| Pinned MRTS package | Selected four expanded cases and rejected the full unfiltered directory |
| Inventory and archive generator checks | Passed after regenerating the specialist archive. The active inventory was unchanged. |

## Security impact

The case limit and bounded readers constrain the output. The Summary accepts
only validated IDs and known labels, with invalid evidence causing an error.

## Documentation and runtime evidence

The English and German MRTS documentation shows how to admit and summarize a
job selection. Package and result-format checks cover this change.

## Checks not run

Connector host runs and hosted checks for the final commit are pending.

## Limitations and residual risk

Callers must supply the same private selection to go-ftw and the summary.
The executable path and runtime evidence for each connector are prerequisites
for publishing observed connector coverage.

## Final diff and review status

The Framework selection and summary change is scoped for independent review.

### Conflict and Sonar follow-up

The follow-up integrates Framework master
`4113b27fe30121cd7adf7c14d560cddb5e5ed3b1`. The conflicting specialist archive
was regenerated with its canonical generator. The active inventory is identical
to that master revision. Sonar `python:S3776` is addressed by extracting the
existing per-case ID and limit validation into a small helper; validation order,
duplicate rejection, error messages, and the unbounded caller behavior are preserved.

All 25 result-integrity tests passed again on the integrated tree under Python
3.15.2. Inventory/archive, Framework contract-catalog, and diff checks passed.
Local RTK and local Sonar were waived by the user for this correction; the fresh
SonarQube Cloud result remains pending. No Parent or MRTS source is changed.
