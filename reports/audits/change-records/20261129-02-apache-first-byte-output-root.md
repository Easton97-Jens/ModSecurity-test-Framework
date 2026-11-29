# Change record for Apache First-Byte case output

[Deutsch](20261129-02-apache-first-byte-output-root.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-02-apache-first-byte-output-root |
| UTC date | 2026-11-29 |
| Framework base | 6f01f5f44b2fe999d9724dd2b307a8f068bd5e93 |

## Motivation and problem statement

The full Apache lifecycle creates a First-Byte runtime under the host runtime directory. The child harness fell back to the separate component build root for materialization and rejected the configuration write.

## Affected components and security boundaries

The Framework First-Byte wrapper passes the output root for its own Apache child. The existing materialization containment checks apply.

## Acceptance criteria

Materialize the selected Apache case files inside the approved per-run host runtime directory. Preserve the existing control-root and case-evidence guards.

## Alternatives considered

Using a broader shared output root would admit unrelated run paths.

## Implementation decision

Use the per-run host runtime directory as the explicit Apache case output root. It contains both the First-Byte runtime and its logs.

## Changed files and tests

The Apache wrapper and its existing shell-environment regression cover the child environment and output root.

## Commands and results

The focused shell-environment and output-root suite passed 13 tests. Shell syntax and Git diff validation passed.

## Security impact

The materializer continues to reject outputs that escape the supplied root. The root is specific to the selected run.

## Documentation and runtime evidence

The failing native run recorded 14 passing HTTP cases before stopping at First-Byte materialization. The follow-up run provides its own evidence.

## Checks not run

Shell-environment tests exercise the wrapper contract.

## Limitations and residual risk

Native runtime behavior is established by the selected run and its canonical evidence.

## Final diff and review status

Isolated Framework candidate.
