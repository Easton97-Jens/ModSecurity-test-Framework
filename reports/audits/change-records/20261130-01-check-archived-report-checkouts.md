# Validate archived report checkouts

**Language:** English | [Deutsch](20261130-01-check-archived-report-checkouts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261130-01-check-archived-report-checkouts |
| UTC date | 2026-11-30 |
| Framework base revision | `9f55598e5c8fcf22cf7c1d7f290a380d89bfc00d` |
| Issue or pull request | Framework branch `codex/archive-generated-report-checks-20261130` related to Parent #462 |

## Motivation and problem statement

Connector report checkouts can archive historical generated outputs in Git. Ordinary lint previously required those outputs even when paired archive indexes intentionally replaced them.

## Affected components and security boundaries

The archive selection affects Framework report-layout governance and No-CRS document consistency. Source policy and registered report metadata remain part of governance.

## Acceptance criteria

Accept the paired archive indexes with a wholly absent generated path in ordinary checks. Keep source checks active and reject missing files in strict evidence verification. Preserve governed validation when the output path exists.

## Alternatives considered

A broad lint opt-out would also skip source, readiness and path checks. Keeping placeholder outputs would add generated content to an intentionally archived checkout.

## Implementation decision

Recognize archive-only checkouts by both regular companion indexes and no filesystem entry at the generated path. The report checks state which archived outputs they skip. Explicit strict verification continues to require run artifacts and receipts.

## Changed files and tests

Update the two report/docs checkers and the shared archive predicate. Add two on-demand fixture regressions refresh the reviewed helper digest in the inventory and regenerate the definition archive with its existing generator. Explain archive and fresh-report behavior in both testing guides.

## Commands and results

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| `check-no-crs-doc-consistency.py` and `check-generated-report-layout.py --governance-only` | 0 | Both passed with the archived Parent #462 checkout and the candidate Framework. | Local direct checks |
| Focused Python report-evidence integrity methods | 0 | Five passed, including paired-marker/absence and source-policy/strict-output regression coverage. | Local fixture checks |
| `update-inventory-bindings.py --apply` and `--check` | 0 | Updated one reviewed helper digest without changing the test selection. | Connector inventory |
| Parent `make report-governance` | 0 | All four runtime path-policy fixtures and archived report governance passed. | Parent #462 with the candidate Framework |
| `update-test-archive.py` and `update-test-archive.py --check` | 0 | Regenerated archive matches the inventory and on-demand definitions. | Framework test-selection archive |

## Security impact

Symlinked marker paths and existing generated paths keep normal validation. Source URL policy still fails on disallowed references in archive mode. Archival status alone cannot satisfy the strict runtime evidence gate.

## Documentation and runtime evidence

The paired testing guides describe the archive convention and the explicit fresh-report commands. This work checked structure and fixture behavior without collecting connector runtime evidence.

## Checks not run

The historical runtime matrix and local Sonar were deferred. Hosted CI validates the published Framework revision.

## Limitations and residual risk

Parent consumers need a separately reviewed Framework pin before they can use this behavior. Existing explicit generation commands create fresh outputs for validation.

## Final diff and review status

The focused diff keeps Connector report conservation in the owning Framework module. The Framework draft tracks publication, reviews and CI.
