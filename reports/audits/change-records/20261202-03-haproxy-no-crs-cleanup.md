# Complete No-CRS receipt cleanup once

**Language:** English | [Deutsch](20261202-03-haproxy-no-crs-cleanup.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-03-haproxy-no-crs-cleanup |
| UTC date | 2026-12-02 |
| Framework base revision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The new SPOE/SPOP No-CRS receipt success path explicitly cleaned and reaped its host, SPOA and backend children, completed its receipt, then exited with the original EXIT cleanup trap still active. In the actual canonical host run the second cleanup returned `cannot wait for backend during cleanup`; the child exited 1 despite its observed HTTP 200/pass row, and outer collection correctly rejected the conflict. The attempt remains a failed host run.

## Affected components and security boundaries

Framework-owned `run_haproxy_smoke.sh` success lifecycle and its executable receipt regression. The existing failure cleanup, CRS receipt boundary, Parent source and MRTS are unchanged.

## Acceptance criteria

A fully verified No-CRS receipt success must perform cleanup once and return zero. Cleanup, stopped-process and receipt-helper failures must retain EXIT cleanup and their nonzero result. The ordinary non-receipt success path must still perform its original EXIT cleanup.

## Alternatives considered

Suppressing repeated-wait errors would weaken cleanup failure detection for other paths. Making all cleanup operations globally idempotent would broaden this focused fix. The existing CRS receipt path already removes its EXIT trap after successful cleanup; the same transition fits the completed No-CRS receipt path.

## Implementation decision

Disable EXIT/INT/TERM traps only after the No-CRS branch has completed cleanup, verified stopped processes and successfully written its receipt. Every earlier failure keeps the original trap. No exception, process or validation check is ignored.

## Changed files and tests

Three source lines in the No-CRS success branch; one executable shell-corridor regression method with five success/failure scenarios; native source bindings/archive and this EN/DE pair. The regression executes the actual checked-in success block and EXIT handler with a cleanup probe that rejects a second reap. Its success scenario fails before the fix and passes after it; negative and ordinary-path scenarios preserve their expected cleanup/exit behavior.

## Commands and results

The targeted regression failed before the source fix (exit 1 instead of 0 on success), then passed after it (one test method, five scenarios). The complete focused receipt and existing HAProxy evidence/cleanup selections passed: 25 tests, exit 0 in 18.575 seconds. Exact commands, native generator/documentation results, syntax and diff checks are retained under external run ID `chat05-hostruntime-cleanup-20261202`.

## Security impact

Cleanup and stopped-process checks remain mandatory, and their failure paths still execute EXIT cleanup. Only the already-completed success transition removes the trap. No runtime gate, schema, receipt validation or security control is weakened.

## Documentation and runtime evidence

This record has a complete German companion. The triggering canonical run on external Parent `d056959c8c6ee7ff79d816ed6932481c0b58b963` / Framework `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` is terminal: make exit 2 after 1073.863 seconds, canonical FAIL with two NOT_EXECUTED cases and zero PASS. Allow HTTP 200 and its producer receipt were observed before the EXIT failure; no deny ran and no separate Hostruntime record was produced. Canonical `validate --check all` passed for the internally consistent failed artifacts. PID tracking and independent host-context scan found zero live task processes. Evidence: external run ID `chat05-hostruntime-host-20261202/spop`.

## Checks not run

No host retest was run on this follow-up by this worker; the coordinating task will test its exact combined delivery head after source integration. Local Sonar scan/hooks were waived by the user. No push, PR, CI, Cloud result or merge is claimed.

## Limitations and residual risk

A fresh real SPOE/SPOP canonical host retest remains required. Earlier native HTX and CRS runs use their separate immutable sources and evidence. The failed run is retained and cannot be relabeled PASS by this correction.

## Final diff and review status

The isolated follow-up preserves the original Framework 36af worktree used by concurrent runs. Source changes are limited to the success transition. The final local commit, checked diff and validation handoff are recorded in the external report; remote delivery remains coordinator-owned.
