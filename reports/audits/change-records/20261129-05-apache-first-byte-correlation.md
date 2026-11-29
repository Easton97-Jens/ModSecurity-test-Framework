# Change record for Apache First-Byte request correlation

[Deutsch](20261129-05-apache-first-byte-correlation.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-05-apache-first-byte-correlation |
| UTC date | 2026-11-29 |
| Framework base | e25df0d9b7f22a310ffb097b9ccdaf4a931158d6 |

## Motivation and problem statement

Apache reached the canonical finalizer after a real synchronized request. Three Phase-4 source rows carried no transaction identity. The collector therefore rejected their host event associations.

## Affected components and security boundaries

The Framework Apache harness and its First-Byte result writer bind the source rows to the window of their own live request. The canonical collector still checks identities, phase and rule.

## Acceptance criteria

Carry the observed request and transaction into the three derived Apache First-Byte rows. Reject an incomplete or mismatched window, client status or host event.

## Alternatives considered

Choosing a transaction from the entire host log would allow unrelated events into the case result.

## Implementation decision

Reuse the ordinary request-window reader around the synchronized request. The First-Byte writer verifies the run, source revision, case, real client status and event rule for the transaction it reopens.

## Changed files and tests

The Apache harness, First-Byte wrapper and shared source writer carry the observed request identity. The focused regression covers correlation through collection and denial of mismatched evidence.

## Commands and results

The pre-fix original run reached the finalizer with three unbound Phase-4 failures. The revision-bound result retains the successful client timing observation. Twenty-nine focused tests passed, including window and transaction rejection cases. Both shell syntax checks and diff verification passed.

## Security impact

The collector accepts only a host event for the transaction observed in this request. The existing NGINX pre-EOS binding applies to its native append event.

## Documentation and runtime evidence

Apache observes the client before upstream release and records its intervention after EOS. Its final counters describe the completed response.

## Checks not run

The native host run provides separate evidence for the patched revision.

## Limitations and residual risk

The Apache path does not expose the NGINX-style native pre-EOS append event.

## Final diff and review status

Separate Framework pull request based on the shared lifecycle work in PR #197.
