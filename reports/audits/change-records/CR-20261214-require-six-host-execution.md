# Change Record: CR-20261214-require-six-host-execution

**Language:** English | [Deutsch](CR-20261214-require-six-host-execution.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-require-six-host-execution |
| UTC | 2026-12-14 |
| Framework base | `39c7c574427573fafbf2786a3d6ec58346a378ef` |

## Motivation and problem statement

A successful aggregate process could previously return zero without a fresh, complete accepted host result for all six connectors.

## Affected components and security boundaries

Framework-owned native HTTP/1.1 aggregate, evidence validation and documented policy. No Parent, submodule, workflow permissions, security check or historical receipt changed.

## Acceptance criteria

Require exactly six distinct connectors, a fresh run ID, a finalized PASS for each host and successful catalog and canonical core validators. Missing or skipped required observations cannot pass.

## Alternatives considered

Deleting a status or treating process exit as execution would conceal evidence gaps. Keep archived and unselected cases truthful; separate smoke and extended scopes.

## Implementation decision

Validate the allowlisted connector set and selection profile before executing children. Preserve failure/blocked results and attempt remaining hosts. Run both existing validators after child PASS results.

## Changed files and tests

Aggregate dispatcher, nine fixture tests, regenerated selection archive, English/German guide and this record, and Framework evidence rule.

## Commands and results

Focused unittest suites: 21 passed. Shell syntax, Framework source bindings, generated archive, record contract and git diff whitespace passed.

## Security impact

Acceptance fails closed; no privilege change, attack payload, production targeting, or weakening of evidence requirements.

## Documentation and runtime evidence

Fixture tests use controlled mock runners and only assert orchestration. No native host PASS was produced.

## Checks not run

Full six native host builds, exact-head CI and runtime acceptance were not run.

## Limitations and residual risk

A later run must use the reviewed Framework pin and a fresh run ID. Unselected/historical cases are not coverage for the canonical scope.

## Final diff and review status

Draft for review. The previous historical records remain unchanged; no merge or Parent change.
