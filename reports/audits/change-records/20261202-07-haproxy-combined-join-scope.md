# Scope Combined H1 results to observed host measurements

**Language:** English | [Deutsch](20261202-07-haproxy-combined-join-scope.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-07-haproxy-combined-join-scope |
| UTC date | 2026-12-02 |
| Framework base revision | `3273076` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The Combined SPOP/HTX H1 harness accepted any processed request phase-2 row, then published `p1-p2-ack-handle` among its passing checks. Ordinary current binaries do not emit original handoff handle/lease and successful HTX claim witnesses. A phase-2 decision and response status cannot prove that the request and response used the same native transaction across the companion transport.

## Affected components and security boundaries

Framework Combined H1 summary, naming of the request-only P2 assertion and focused regression tests. Parent implementation and MRTS are external read-only dependencies. Parent gitlink disposition: unchanged.

## Acceptance criteria

Successful measured host checks remain identifiable. The summary explicitly marks the companion transaction join and combined lifecycle NOT_EXECUTED with the missing witness reason. Unrelated P2 events and invented status/handle/lease labels cannot promote the absent join.

## Alternatives considered

Inferring the join from matching statuses or any phase-2 row would preserve the false claim. A full observer-build integration needs the admitted logging-only SPOP handoff/claim/owner-EOS and HTX claim observers used by the separate H2 builders, with exact source/build provenance and independent client mapping; that is follow-up implementation.

## Implementation decision

Retain the existing host operations and technical fail-closed checks. Rename the assertion to request-only P2. Publish result_scope=host_measurements_only, lifecycle_result=NOT_EXECUTED and companion_transaction_join=NOT_EXECUTED, with a precise missing-original-witness reason. Remove the unsupported p1-p2-ack-handle summary label. No IDs are fabricated.

## Changed files and tests

Combined shell runner, its focused contract test module, generated source bindings/archive and this English/German record pair. The executable negative regression runs the actual P2/summary shell functions with an unrelated transaction and with invented response handle/lease/claim labels; neither can yield a lifecycle or join PASS.

## Commands and results

Focused Framework unittest module: 24 tests PASS, no skips. Shell syntax, native inventory/archive generation and checks, documentation and diff checks are recorded in the external run report `chat05-spop-companion-join-20261202`.

## Security impact

Evidence claims are bounded to their actual witnesses. Existing runtime fail-closed checks are retained. The change neither weakens host validation nor changes connector behavior.

## Documentation and runtime evidence

Complete English/German companions describe the missing original identity witnesses and remaining observer integration. No fresh host or build was run for this bounded summary correction.

## Checks not run

No new runtime acceptance, Sonar, push, PR, CI, Cloud result or merge. Local Sonar/hooks were explicitly waived for this implementation.

## Limitations and residual risk

The full P1/P2 to ACK handle to MRC1 claim/lease to P3/P4 transaction join remains NOT_EXECUTED. A secure implementation requires original observers and exact request/client binding; current ordinary logs cannot supply it. Strict/Off/Reject and canonical SPOP lifecycle remain separate coordinating tasks.

## Final diff and review status

Framework-only focused correction in an isolated worktree. Parent and MRTS are unchanged. Final immutable commit and checks are retained in the external report; remote delivery remains coordinator-owned.
