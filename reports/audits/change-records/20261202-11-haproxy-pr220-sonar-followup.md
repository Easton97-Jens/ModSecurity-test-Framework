# Close new HAProxy findings in Framework PR #220

**Language:** English | [Deutsch](20261202-11-haproxy-pr220-sonar-followup.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-11-haproxy-pr220-sonar-followup |
| UTC date | 2026-12-02 |
| Framework base revision | `53498a1` plus current master `89d437b` |
| Issue or pull request | Framework PR #220 |

## Motivation and problem statement

The first PR head had 19 new OPEN SonarQubeCloud issues: two S8705 vulnerabilities in the H2 bundle Git boundary and 17 code smells in the bundle, collector, catalog, receipt and receipt tests. The new-code Security Rating was C, below the required A. The separate catalog import failure also required the paired record 20261202-10.

## Affected components and security boundaries

Framework evidence validators and their tests. Parent product source and its gitlink remain unchanged; MRTS remains read-only. This change does not declare any new host capability or canonical result.

## Acceptance criteria

Reject malformed H2 source roots and revision selectors before Git dispatch; preserve all source, transaction, artifact and cleanup validation. Resolve all 19 new PR issues through a new exact-head CI and Cloud analysis. The user requires zero new OPEN or CONFIRMED issues.

## Alternatives considered

Disabling rules, suppressing findings, accepting arbitrary Git options, or reducing evidence checks would weaken the existing gates. The implementation retains the checks and reduces complexity through small helpers.

## Implementation decision

The H2 bundle requires absolute existing source roots without aliases and permits only fixed revision selectors; Git receives fixed argument vectors and an explicit working directory. H2 report, receipt and case admission were split into helpers. Receipt and collector functions were split without relaxing identity or path checks. Repeated strings and regular expressions were made explicit while preserving ASCII process and socket semantics. The catalog uses `dict.fromkeys` for the same all-true dimensions.

## Changed files and tests

`haproxy_h2_bundle.py`, its focused test, `hostruntime_receipt.py`, its focused test, `collect-no-crs-source.py`, its focused test, `no_crs_baseline.py`, generated inventory/archive, and this EN/DE record pair. The import-context correction has its own paired record.

## Commands and results

On isolated source slices, H2 bundle tests passed 11/11, receipt tests 10/10, and collector/receipt tests 59 passed with 3 existing skips out of 62. The CI import correction passed both originally failing contract modules 39/39. The final integrated generator, documentation, host and CI results must be recorded separately; this record is not a Cloud Quality Gate PASS.

## Security impact

Malformed or ambiguous H2 source paths and unsupported Git selectors are rejected before subprocess execution. The original host artifact, transaction, receipt, process and cleanup checks remain required. The new code has no local manual Sonar scan or hook by explicit user instruction; CI Cloud analysis remains the delivery gate.

## Documentation and runtime evidence

This record has a complete German companion. Earlier native H2 host evidence belongs to Framework `53498a1`; a later Framework commit requires fresh revision-bound host evidence before any current-head runtime claim.

## Checks not run

No final-head Cloud Quality Gate, zero-issue readback, full active suite, or Parent pin is claimed here. These are coordinator tasks after integration and CI.

## Limitations and residual risk

Cloud issue closure can only be confirmed by analysis of the newly pushed PR head. Static refactors and local tests alone cannot establish that the gate is green.

## Final diff and review status

The source changes were integrated additively into the draft branch. Generated contracts, final diff review and current-head CI/Cloud evaluation remain required before delivery.
