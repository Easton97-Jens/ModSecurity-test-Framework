# Change Record

**Language:** English | [Deutsch](CR-20261203-nginx-h1-native-work-in-progress.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-nginx-h1-native-work-in-progress |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation and problem statement

The H1 catalog needs native runner evidence for parallel connections, header boundaries, and request-body limits.

## Affected components and security boundaries

Standalone NGINX runtime fixtures, the parallel sequence reader, and source-bound catalog definitions.

## Acceptance criteria

Use actual native transactions, independent clients, verified cleanup and the exact H1 inputs. Canonical promotion requires the pinned finalizer and independent evidence validation.

## Alternatives considered

Native receipt assets provide the existing trust boundary for observed traffic and source revisions.

## Implementation decision

Add six parallel sequences with client and origin synchronization. Save the two standalone boundary runners for continuation.

## Changed files and tests

The runtime sequences and native contract readers, catalog and schema, focused tests and generated inventories, plus the standalone P2 and header drivers.

## Commands and results

The prior six parallel host probes and raw-artifact readback passed. The 24 sequence helper tests, both standalone CLI help checks and generated inventory checks passed on this snapshot.

## Security impact

Fixture data stays benign and loopback-bound. Native observations retain their source authority and cleanup requirements.

## Documentation and runtime evidence

The previous header and P2 development probes passed against Parent `9916d225`. The two Framework drivers in this snapshot still need host execution.

## Checks not run

Canonical runtime qualification, connector capabilities, and transport sidecar projection remain open.

## Limitations and residual risk

The branch is a work snapshot. The stock NGINX H1 plan cannot promote these cases from this snapshot.

## Final diff and review status

The snapshot is saved for continuation at the requested pause.
