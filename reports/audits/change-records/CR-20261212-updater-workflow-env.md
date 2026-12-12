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
