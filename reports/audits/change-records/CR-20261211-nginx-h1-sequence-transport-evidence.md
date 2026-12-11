# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-sequence-transport-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-sequence-transport-evidence |
| UTC | 2026-12-11 |
| Framework base | `6caa4cfc` |

## Motivation and problem statement

The independent hardening checker requires causal transport evidence. Existing native HTTP/1.1 sequences retain this evidence in the individual sealed case bundles. Three Strict controls also needed an independently complete follow-up response.

## Affected components and security boundaries

The change covers the NGINX H1 sequence client and host driver, their original wire validator and the independent transport reader.

## Acceptance criteria

Reopen the exact NGINX sequence bundles with the original case and source authority. Bind every observed response to its native request, transaction and terminal cleanup. For a Strict abort, prove the original 200 prefix, the real rule intervention and a later complete 200 on a distinct socket.

## Alternatives considered

Reusing normalized events would omit client wire details. Sealed original sequences let each reader recheck the actual framing and native ownership.

## Implementation decision

Four Strict sequences now capture two requests and responses with separate socket identities and measured time bounds. The validator checks the partial first response and independently parses the follow-up. The hardening reader reopens the existing closed sequence cases and preserves the generic transport contract for other cases.

The Strict access log retains the actual numeric worker PID. The NGINX Common adoption checker recognizes the reviewed local first-chain P4 path and guards its eligibility, terminal handling and immediate streaming fallback.

## Changed files and tests

The change updates the runtime sequence client and driver, the sealed sequence validator, the hardening checker and their focused regression tests.

## Commands and results

The focused client and driver suite passed 45 tests. The sequence validator passed 29 tests. The independent reader reopened the 17 existing sequence bundles from the private H1 run. Strict wire captures require a new host run.

## Security impact

The reader verifies the revision authority, raw artifact seals, known case identity and exact transaction cleanup. The canonical report continues to carry hashes and derived values.

## Documentation and runtime evidence

The private r3 bundle records the original H1 host evidence. The Strict client regression uses two real loopback sockets and checks the raw response bytes.

## Checks not run

Strict native host acceptance and the full pinned H1 run are tracked separately.

## Limitations and residual risk

The current engine pin still requires a distinct Phase 1 drop action to exercise both drop and abort cases.

## Final diff and review status

This record accompanies the Framework pull request and its current-head checks.
