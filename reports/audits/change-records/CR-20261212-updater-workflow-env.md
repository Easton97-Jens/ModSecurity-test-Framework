# Use the workflow environment in local updater tests

**Language:** English | [Deutsch](CR-20261212-updater-workflow-env.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-updater-workflow-env |
| Date (UTC) | 2026-12-12 |
| Base revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation and problem statement

The local Git tests extract resolver and checkout steps from the Parent workflow. GitHub Actions also supplies the workflow environment to those steps.

## Affected components and security boundaries

The local resolver and checkout fixtures launch the trusted Parent shell with local test repositories.

## Acceptance criteria

The same cases must pass on the current workflow and the candidate that shares validation constants.

## Alternatives considered

Reading the actual workflow environment keeps the fixture aligned when a workflow-level variable changes.

## Implementation decision

Load the workflow environment for the two local shell fixtures and then apply their explicit local overrides.

## Changed files and tests

The local Git test, its inventory bindings and the generated specialist archive.

## Commands and results

All 13 updater tests passed against Parent `dae4edfa` and against the candidate workflow. Inventory and archive generation and their `--check` runs passed.

## Security impact

Fixture paths and mock responses retain explicit local values. Publisher subprocesses use the existing read-only stubs.

## Documentation and runtime evidence

The tests use real local repositories and exercise malformed refs, revision ancestry and publisher identity.

## Checks not run

Production host acceptance is outside this test-harness change.

## Limitations and residual risk

The checks cover the updater shell contract and local fixtures.

Framework CI and Sonar must confirm the proposed revision.

## Final diff and review status

The new inherited environment is restricted to the workflow under test and remains below the fixture overrides in precedence.

**Integration verification:**

The PR was combined with Framework `master` at `a6528e5adf0edba2809fba91601a121ff59c96d7`. Both conflicts were generated files: the current master inventory selection was retained, its updater-source digest was refreshed with `update-inventory-bindings.py --apply`, and the specialist archive was regenerated with `update-test-archive.py`. The master-side document-projection regression remains in the merged module.

All 14 updater tests passed against the unchanged external Parent checkout `2f74f9b1294aeb66b375c9b68b4b041a8ded4704`. Both generator `--check` calls and `git diff --check` passed. These local checks used the isolated Framework environment with Python 3.12.16 and the locked PyYAML dependency; they do not replace the canonical Python 3.15.1 CI run or current-head SonarCloud analysis. No Parent files or MRTS sources were changed, and the Parent Framework gitlink remains unchanged.
