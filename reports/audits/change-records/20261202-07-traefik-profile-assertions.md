# Traefik H1 selection regression assertions

**Language:** English | [Deutsch](20261202-07-traefik-profile-assertions.de.md)


## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-07-traefik-profile-assertions |
| UTC date | 2026-12-02 |
| Framework base revision | 5b83900b607452231ddf0f5ad287f51f04889d0d |
| Issue or pull request | None; coordinated local Framework follow-up |

## Motivation and problem statement

The lifecycle profile regression still expected six Native and five MRC1 cases and excluded the positive P4 sentinel after both selectors had added that obligation.

## Affected components and security boundaries

The Framework selection regression owns this check. Parent, MRTS and runtime promotion are outside this change.

## Acceptance criteria

Assert exactly seven Native and six MRC1 case IDs, including the Phase-4 allow sentinel rule1100399. Wrong connector, stage, artifact, downstream and host contexts and a catalog without the sentinel remain rejected.

## Alternatives considered

Updating only the counts would miss a substituted obligation. Explicit independent ID sets and sentinel semantics preserve the closed selection contract.

## Implementation decision

Replace stale count/exclusion assertions with exact expected sets and sentinel phase, allow outcome, status and rule assertions. Add context and missing-obligation negative checks.

## Changed files and tests

connector_suite/modsecurity_connector_tests/test_full_lifecycle_profiles.py, this paired record/index and the generated specialist archive.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| rtk bypass Python unittest modsecurity_connector_tests.test_full_lifecycle_profiles | 0 | 9 focused tests PASS | profile-assertions |
| rtk bypass make check-no-crs-catalog check-framework-contract-catalog check-documentation | 0 | PASS | profile-assertions |

## Security impact

No product security change. The regression continues to require the exact adapter context and all selected obligations.

## Documentation and runtime evidence

This paired record documents the contract repair. No host runtime evidence was collected by this change.

## Checks not run

Full host acceptance and hosted CI/SonarCloud belong to the coordinating task. Local Sonar is suspended by the user.

## Limitations and residual risk

Selection assertions prove the closed catalog contract only. They do not establish host phase or wire PASS.

## Final diff and review status

Focused tests9/9, catalog169, public catalog, documentation, archive and whitespace checks passed. Isolated Framework commit only; Parent gitlink unchanged; MRTS read-only.
