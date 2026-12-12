# Prepare MRTS in each matrix job's build root

**Language:** English | [Deutsch](CR-20261212-matrix-mrts-job-package.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-matrix-mrts-job-package |
| UTC | 2026-12-12 |
| Framework base | `791b980f` |

## Motivation and problem statement

The matrix prepared MRTS under a shared build directory and lost the generated package path at the end of the preparation subprocess. The job switched to its own build root and entered prepared mode without a package it could verify.

## Affected components and security boundaries

The Framework owns package creation, job dispatch, package verification and the runner fixtures. The pinned MRTS checkout supplies read-only inputs.

## Acceptance criteria

Prepare a package inside the selected job's build root. Hand its path to the host only after successful preparation. Retain the host's readback and port-specific materialization.

## Alternatives considered

The package verifier checks containment against the current build root. A shared package would need a separate authority for both roots. Per-job preparation uses the existing containment and validation contract.

## Implementation decision

Prepare the corpus after creating the job root. Pass the resulting package path and prepared flag to the host. A preparation error is recorded in the job log and stops host dispatch.

## Changed files and tests

Matrix dispatcher, scheduler fixtures, and their generated specialist archive.

## Commands and results

The 2026-12-12 integration includes the CRS handoff from PR #273 and Framework master `85e15ede0b4399a980b7baaaa543bf9b79e7ec98`; the generated specialist archive was refreshed from the combined sources. With isolated Python 3.15.1 and hash-locked PyYAML 6.0.3, the MRTS preparation-failure and CRS fetch-failure controls both passed, proving that failed preparation prevents mocked host dispatch. The snapshot-handoff fixture was skipped because the unchanged Parent gitlink selects another Framework revision. A broader scheduler fixture did not finish in this workspace and was interrupted; it is not counted as passed. Shell syntax and the pinned Ruff unused-import check passed. These checks do not qualify a native matrix cell, and current-head CI and SonarCloud remain required.

The scoped dispatch and missing-package controls passed. The pinned real corpus package separately passed preparation and manifest verification. The wider local scheduler suite had one timeout regression test fail identically on the unchanged pinned baseline and the candidate.

## Security impact

Package paths are inside the checked job build root. The host still verifies the manifest before materializing its own runtime package.

## Documentation and runtime evidence

These checks establish package preparation and dispatch. The candidate does not qualify a native MRTS matrix cell.

## Checks not run

Integration, the official Parent pin and complete native MRTS cells require their own runs.

## Limitations and residual risk

The CRS source path and the three open connectors' MRTS entry points have separate runner gaps.

## Final diff and review status

The test fixture substitutes only the package producer for the scheduler timing tests. The ordinary package reader remains active in production.
