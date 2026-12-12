# Preserve the fresh CRS source in matrix jobs

**Language:** English | [Deutsch](CR-20261212-matrix-fresh-crs-source.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-matrix-fresh-crs-source |
| Date (UTC) | 2026-12-12 |
| Base revision | `2b75cbc20eeed8a5b2d89cb8a281d38ef366091b` |

## Motivation and problem statement

Loading the runtime snapshot restored a shared CRS source path. Matrix fetch requires a fresh upstream checkout.

## Affected components and security boundaries

The matrix scheduler and runtime cache wrapper share the verified CRS path within the current matrix batch.

## Acceptance criteria

Each CRS batch obtains its own verified checkout. Jobs receive the same path after runtime snapshot loading. A failed fetch blocks the host call.

## Alternatives considered

Reusing the shared checkout conflicts with the existing fresh-source provenance contract.

## Implementation decision

Reuse the existing fresh-source preparation. Validate exact batch ownership when restoring the source path.

## Changed files and tests

The scheduler and runtime wrapper have focused tests for their handoff and rejection paths.

## Commands and results

Three targeted regressions passed in an exact local Parent and Framework pairing. They check a successful preparation, a failed fetch before dispatch, and a snapshot handoff with foreign-path and symlink rejection.

## Security impact

The origin, commit, tag and checkout verification performs the same checks as before. The handoff rejects paths outside the selected batch and the shared component cache remains separate.

## Documentation and runtime evidence

The integration uses the canonical matrix launcher and records batch fetch results before host execution.

## Checks not run

The final native matrix must run on the integrated Framework and official Parent pin.

## Limitations and residual risk

The branch follows the matrix MRTS preparation change. Additional route dispatch and complete matrix acceptance retain their own requirements.

## Final diff and review status

The runtime change is scoped to the batch-owned source, its validation and the recorded failure path.
