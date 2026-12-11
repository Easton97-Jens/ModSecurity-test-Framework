# Verify the Envoy P2 marker split

**Language** | [Deutsch](CR-20261211-envoy-p2-split-receipt.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-envoy-p2-split-receipt |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |

## Motivation and problem statement

The selected P2 split fixture needs evidence that the full marker traversed multiple nonempty native body callbacks.

## Affected components and security boundaries

Private Envoy loopback TLS, original host completion and Common events, sealed source receipts and canonical normalization.

## Acceptance criteria

Send the exact fixture in two writes and require native positive callback count, rule 1100101, HTTP 403 and cleanup. Reopen the retained evidence before accepting the catalog row.

## Alternatives considered

Client write timing alone cannot establish a native callback boundary.

## Implementation decision

Bind the native callback count and full fixture digest to the original rule match. Project the derived inspected bytes separately. A missing native counter fails the selected case after collecting the observable fixture and cleanup evidence.

## Changed files and tests

P2 runner, protocol driver, catalog evidence contract, case normalizer and schema, and reader regression tests.

## Commands and results

The focused reader, catalog and inventory checks and the native Envoy 1.40.2 fixture were exercised. The candidate recorded the 26-byte request in two nonempty callbacks and the client received HTTP 403.

## Security impact

Retain bounded counts, digests and the unchanged original event. Keep the catalog row selected when the old producer lacks the counter.

## Documentation and runtime evidence

Native host evidence is bound to the exact Parent and Framework sources and to the P2 completion receipt.

## Checks not run

A full qualification of the connector and delivery pipeline are separate evidence steps.

## Limitations and residual risk

The P2 split claim needs a producer that emits the nonempty callback count.

## Final diff and review status

The change only admits a verified execution of the existing P2 fixture. The SonarCloud follow-up extracts the P2 bundle admission and canonical projection, and names the fixture content type once. These changes keep the same checks and evidence fields.
