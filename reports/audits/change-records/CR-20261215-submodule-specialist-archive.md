# Change Record: CR-20261215-submodule-specialist-archive

**Language:** English | [Deutsch](CR-20261215-submodule-specialist-archive.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-submodule-specialist-archive |
| UTC date | 2026-12-15 |
| Framework base revision | `d243b1a6f596336117def6e95dd61ded1065f995` |
| Issue or pull request | [Parent candidate validation job 152332619843](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49483482511/job/152332619843) |

## Motivation and problem statement

The Parent Update submodules workflow resolved Framework revision `d243b1a6f596336117def6e95dd61ded1065f995` and verified the candidate contract, then failed at `check-active-inventory` with "Specialist archive differs from its inventory/source generator inputs". The archived NGINX common-adoption test file digest and definition list were stale after the V105 adoption change (Framework revision `c1c32a6a0f46bf09ffce22305edd63b46cad96d4`).

## Affected components and security boundaries

Framework owns the specialist test-selection archive and its generator. The Parent read-only candidate validation, inventory, source binding, and exact revision checks are not modified.

## Acceptance criteria

The archive reflects the exact tracked test-source bytes and the two retained V105 definitions. Its total is consistent with the source rows. Active execution selectors, native source entries, case catalogues, and existing inventory digest remain unchanged. The existing archive check must pass in the integrated candidate.

## Alternatives considered

Skipping the archive check, weakening candidate validation, or adding specialist definitions to the active selection would alter the contract. Regenerating the derived archive from the existing generator and current inputs fixes the actual inconsistency.

## Implementation decision

Use the generator's `_archive_sources` helper to recompute the three changed test sources since the Parent's pinned baseline. The first two already match; only the NGINX source row and total require correction. The two additional definitions remain on-demand only.

## Changed files and tests

`connector_suite/reports/testing/test-selection-archive.generated.json` and this bilingual Change Record. No test source, generator, default selection, workflow, Parent gitlink or MRTS file is changed.

## Commands and results

| Procedure | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| Parent candidate validation | 2 | Archive mismatch reproduced by existing check | [Run 49483482511](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49483482511/job/152332619843) |
| Isolated differential generator probe | 0 | All three changed test files checked; NGINX on-demand definitions 131 to 133; total 9752 to 9754; other rows, selection and native/case paths unchanged | Exact base and candidate Git trees and verified source blobs |

## Security impact

No security remediation or check relaxation. The existing fail-closed archive comparison and isolated Parent candidate verification stay in place.

## Documentation and runtime evidence

This paired record documents source/catalogue evidence only. No native connector runtime or lifecycle result was collected.

## Checks not run

The complete native Framework checkout, RTK/project environment and full Parent quick-check were unavailable in the isolated scratch environment. The differential generator probe used verified Git blob copies and unchanged-input comparison; the complete generator and integrated Parent candidate validation remain to be run in the repository environment.

## Limitations and residual risk

The Parent updater must select the repaired, reviewed Framework master revision after Framework integration. This PR does not change the Parent gitlink. A rerun of the old candidate cannot validate the repaired archive unless the resolver selects the new revision.

## Final diff and review status

The expected archive delta is exactly two new retained definition names, the test-source digest, and the total. The paired record describes the limited change. Delivery is a dedicated Framework draft PR for CI and review, without merge.
