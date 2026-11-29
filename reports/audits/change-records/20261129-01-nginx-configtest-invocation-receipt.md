# Change record for NGINX configtest invocation evidence

[Deutsch](20261129-01-nginx-configtest-invocation-receipt.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-01-nginx-configtest-invocation-receipt |
| UTC date | 2026-11-29 |
| Framework base | ee3ae6ed09b164c933c5c93546b0c06954da444a |

## Motivation and problem statement

The native NGINX configtest driver emits an invocation record. The source collector and the canonical receipt schema rejected this known field, which interrupted lifecycle evidence collection.

## Affected components and security boundaries

The Framework collector, closed configtest receipt schema and canonical retained-bundle validator handle the new field. The receipt size limit and artifact read protections apply.

## Acceptance criteria

Preserve a valid native invocation record through collection and canonical validation. Reject an inconsistent record and retain support for receipts produced before the field was introduced.

## Alternatives considered

Dropping the invocation record would discard the producer's observations. Accepting arbitrary extra fields would allow the receipt shape to change without validation.

## Implementation decision

Describe the known invocation object in the receipt schema. For a passing native configtest, tie the reported exit and capture hashes to the receipt and bind the argument vector to the original bundle.

## Changed files and tests

The changes cover source collection, canonical receipt validation and focused configtest coverage.

## Commands and results

The focused configtest suite passed 54 tests, including receipt normalization and the driver-to-bundle path. The inventory binding and archive checks passed after regenerating two source digests.

The SonarCloud follow-up extracts the exact argument and working-directory checks into a shared validator. All 83 affected configtest and startup regressions passed after the refactor.

## Security impact

The nested record carries bounded invocation metadata. The collector and canonical validator preserve their closed-field and capture checks.

## Documentation and runtime evidence

An internally consistent record establishes contract evidence for the reported invocation. PID and working directory are reported observations. Host behavior requires runtime evidence for the selected revisions.

## Checks not run

The test harness uses isolated fixtures for the receipt contract.

## Limitations and residual risk

Process identity cannot be independently established from invocation metadata inside the receipt.

## Final diff and review status

Isolated Framework candidate.
