# Change Record: CR-20261215-reviewed-handoff-fixtures

**Language:** English | [Deutsch](CR-20261215-reviewed-handoff-fixtures.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-reviewed-handoff-fixtures |
| Framework base | `adafdf0c` |

## Motivation and problem statement

Framework #299 updated the reviewed releases; two migrated tests still listed the earlier versions.

## Affected components and security boundaries

Framework-owned fixtures, the generated source bindings and the specialist selection archive. No product or permission change.

## Acceptance criteria

The fixtures match NGINX 1.31.11 and libModSecurity 3.0.18 while retaining deliberately stale and synthetic test inputs.

## Alternatives considered

Do not skip the checks or modify the protected broker.

## Implementation decision

Update the reviewed positive fixtures and regenerate their source bindings and archive.

## Changed files and tests

Compiler-guide and candidate-verifier test modules plus generated inventory and archive.

## Commands and results

Both generator checks and 62 focused tests passed against the locally prepared matching Connector projection.

## Security impact

No check, provenance requirement or permission is relaxed.

## Documentation and runtime evidence

This paired record documents verifier and fixture consistency, not deployment readiness.

## Checks not run

No native host run or published Connector CI was executed.

## Limitations and residual risk

The Connector needs a separate reviewed handoff using the merged Framework revision.

## Final diff and review status

Draft; no merge or updater restart.
