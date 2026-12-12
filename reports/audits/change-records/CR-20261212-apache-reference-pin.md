# Align Apache configuration references with the active Parent source

**Language** | [Deutsch](CR-20261212-apache-reference-pin.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-apache-reference-pin |
| UTC date | 2026-12-12 |
| Framework base revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation and problem statement

The candidate renderer describes the planned Apache precommit handling for an entire EOS-containing brigade. Parent `dae4edf` still separates the terminal EOS fragment, releases the prefix, and then finishes P4. The resulting three reference files differ during the official read-only Framework pin validation.

## Affected components and security boundaries

Only the Apache P4 reference inputs in the Framework renderer and their German translations are affected.

## Acceptance criteria

The Parent reference generator reports all 21 outputs current with both the existing pin and the corrected candidate. The official updater retains its isolated quick check and source-inventory verification.

## Alternatives considered

Generating candidate-dependent output inside the validation checkout would break its source-inventory contract.

## Implementation decision

Restore the reference wording for the active Apache behavior. The revised wording for the planned precommit path belongs with that product transition.

## Changed files and tests

Restore the three affected renderer strings introduced by the precommit test change. Its test cases and production code remain independent from the documentation correction.

## Commands and results

On Parent `dae4edf`, `make check-connector-config-reference` passed with Framework `b24dbe7`, failed with uncorrected `6a0e403`, and passed with the corrected candidate. All 21 checked-in generated files matched exactly.

## Security impact

The read-only candidate validation and updater publication safeguards remain in force.

## Documentation and runtime evidence

The checked-in English and German references and the JSON inventory match the active Apache code.

## Checks not run

The official updater tests the corrected revision after it becomes the Framework master candidate.

## Limitations and residual risk

The Envoy acceptance requires separate native evidence and remains open.

## Final diff and review status

The focused Framework change is ready for its normal review and CI checks.
