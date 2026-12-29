# Change Record: CR-20261229-htx-phase-completion-proof

**Language:** English | [Deutsch](CR-20261229-htx-phase-completion-proof.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261229-htx-phase-completion-proof |
| Date (UTC) | 2026-12-29 |
| Base revision | `8620f918ed7aa70e8b2920bf5f255c5e4d568225` |

## Motivation and problem statement

The native H1 mode proof rejects valid successful response-body phase completions as unexpected request-body completions. All five retained real mode cases hit this parser failure. The current native log includes the benign follow-up completion and successful high-limit/MIME-control target completions.

## Affected components and security boundaries

Framework-owned HAProxy proof parser, its focused tests and paired harness documentation. Native product code, source pins, rule inputs, wire checks, isolation and MRTS remain unchanged. The separate Parent native H1 run retains its original failure.

## Acceptance criteria

Accept successful response-body metadata only for the closed case's permitted target/follow-up, exact phase/EOS/status/action/native identity and byte/MIME contract. Reject duplicate transaction/phase pairs, foreign metadata, forbidden target success and contradictory counters. Preserve target decision, host-action, byte, barrier and cleanup checks.

## Alternatives considered

Ignoring completion rows would lose their identity and counter checks. Counting them as decisions would manufacture extra decisions. A transaction-only uniqueness key cannot represent legitimate P2 and P4 observations of the same transaction. Use exact phase-bound contracts.

## Implementation decision

Keep optional legacy request-body completion handling. Validate response-body records against the already independently checked wire body sizes and MIME selection, with exact JSON value types. Use one uniqueness key per transaction/phase. A blocked target has no successful-response contract; the small benign follow-up is uncommitted and allowed large targets are committed.

## Changed files and tests

`haproxy_htx_smoke_helper.py`, `test_haproxy_htx_smoke_helper.py`, the HAProxy harness README pair and this Change Record pair. The active inventory updates only the reviewed helper source digest; its selectors and expansions remain unchanged at 66 executions / 100 cases. The specialist archive is regenerated through its existing generator. One new on-demand regression method covers wrong identity, transaction, phase, EOS, status, commit state, counters/types and duplicates; it is not added to the default selection.

## Commands and results

The updated positive fixture fails the original parser: 39 methods, five subcase errors. The candidate passes 40 methods, including all previous checks and the targeted metadata regressions, using a Framework-owned Python 3.15.3 environment without system-site packages or installed third-party dependencies. Independent re-reading of all five retained native wire proofs passes the full existing validators. `make check-documentation`, Python syntax checks, `git diff --check`, default inventory admission and the generated specialist archive check pass. Hosted CI is pending.

## Security impact

This corrects a false failure in the test adapter; it changes no connector behavior. Additional completion metadata is checked against a closed successful-observation contract. No native errors, decisions, host actions or wire/cleanup checks are suppressed. No additional deep security assessment was performed; confidential advisories remain private.

## Documentation and runtime evidence

The README pair describes the accepted metadata and evidence limits. The five-case replay is an offline interpretation of retained original artifacts, not a fresh host run or canonical promotion. External Native source `038077dc24774dbd3a331b83dddde1b851c18609`; this does not assert a Parent pin update.

## Checks not run

Fresh canonical HAProxy evidence awaits Framework integration and official Parent pin adoption. Hosted CI has not run for this candidate yet. No unrelated historical matrix or deep security scan was added.

## Limitations and residual risk

The opt-in H1 proof is separate from H2/H3, CRS and throughput qualification. Optional legacy completion absence is not upgraded into a new native completion claim. A valid failure report and an offline replay do not become a current-head canonical PASS.

## Final diff and review status

Framework-only task branch; the scoped diff and local checks are reviewed, and hosted checks remain pending. Highest automatic endpoint is a verified PR. Parent gitlink remains unchanged; any adoption uses the official submodule updater after separately authorized Framework integration.
