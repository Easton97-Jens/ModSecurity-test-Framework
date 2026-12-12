# Verify the retained Envoy P4 identity under Safe

**Language** | [Deutsch](CR-20261212-envoy-safe-acceptance.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-envoy-safe-acceptance |
| UTC date | 2026-12-12 |
| Framework base revision | `74c6c3f419d4b0587ea6e2322a423250fed4a302` |

## Motivation and problem statement

The retained identifier carries historical wording. Its applicable contract is the current Safe behavior after a late response intervention on an already committed response. The canonical command also needs a terminal failure exit when any of its 80 selected cases is incomplete.

## Affected components and security boundaries

Private Envoy loopback TLS, retained Common observations, and canonical result verification.

## Acceptance criteria

Verify rule 1100301, a real late deny, Safe log-only behavior, HTTP 200, normal end of stream and cleanup. Returning a complete initial plan or partial final result leaves the acceptance command unsuccessful.

## Alternatives considered

An invalid-mode configuration test alone cannot establish the positive post-commit behavior.

## Implementation decision

Schedule the native H2 Safe exchange for the retained ID. Reopen Common decision, intervention, client stream, upstream EOS, and cleanup from the same run. The H2-specific fixture validation stays with the H2 bundle opener.

## Changed files and tests

Catalog and fixture, Envoy protocol dispatcher, canonical final-run verifier, versioned expected selection, generated inventory and corruption regression tests.

## Commands and results

The catalog and generated inventory were checked and 35 focused unit tests passed. The canonical candidate completed 64 live PASS results and left 16 chosen cases unexecuted. Live P4 Safe, the 25 established protocol rows, and the P2 split were verified. The strict check exited 1.

## Security impact

The native positive claim requires the stored host and client observations. The completeness gate retains the recorded execution outcomes.

## Documentation and runtime evidence

Envoy results carry the native Safe probe and its original artifact hashes.

## Checks not run

A passed complete acceptance requires live evidence for all 80 IDs.

## Limitations and residual risk

The correction covers one previously unexecuted case. Other missing execution paths retain their existing non-passing status until genuine native evidence is collected.

## Final diff and review status

The change keeps the selected historical case identity and the independent NGINX expectation for Safe.
