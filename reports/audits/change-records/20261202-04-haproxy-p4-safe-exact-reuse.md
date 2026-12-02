# HAProxy HTX Safe phase-4 exact evidence reuse

**Language:** English | [Deutsch](20261202-04-haproxy-p4-safe-exact-reuse.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-04-haproxy-p4-safe-exact-reuse |
| UTC date | 2026-12-02 |
| Framework base revision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The native HTX H1 runner already produced a real `phase4_deny_after_commit_log_only_safe` PASS, while the narrower selected `phase4_deny_after_commit_log_only` catalog claim remained `NOT_EXECUTED`. The same real decision can satisfy both contracts when its transaction, rule, phase, Safe action, EOS and visible response are bound. A bare case name or HTTP 200 cannot establish that reuse.

## Affected components and security boundaries

Framework-owned No-CRS source collector, one focused regression module, active source binding/archive and this paired change record. Parent product, native host and MRTS are unchanged. This mapping never claims the unsupported `minimal` mode or an H2 stream result.

## Acceptance criteria

Emit the generic case only when the original Safe case passes with exactly one complete native HTX phase-4 decision on its transaction. Require native run/mode, rule 1100301, request deny/actual log-only, committed headers, body/EOS, original 200/visible 200, no abort and a verified client result. Revalidate the resulting generic case in the canonical normalizer. Foreign, incomplete, duplicate, Strict or failed source observations must not yield the alias.

## Alternatives considered

Marking the generic case PASS from the existing summary status would skip native event and transaction checks. Running an identical second host request would add cost without distinct semantics. Exact reuse preserves one observed invocation and both catalog identities.

## Implementation decision

The collector accepts only the native HTX Safe case as source and the generic log-only case as target. For both explicit case rows and the actual native summary path, it requires the complete closed phase-4 intervention and exactly one matching original decision before event deduplication and no different canonical Safe decision. The summary path also binds the canonical run ID; the row path checks client status, event metadata, rule and transaction identity. The unchanged finalizer verifies the generated observation against retained events and the generic catalog contract. A review of the initial commit found that its alias did not reach the native summary path; this follow-up closes that functional gap.

## Changed files and tests

`collect-no-crs-source.py`, `test_haproxy_p4_safe_exact_reuse.py`, active inventory digest, generated test archive, and English/German records. The six new tests cover row and native-summary collector-to-normalizer reuse, failure/foreign/missing EOS/wrong mode/duplicate original decisions, derived-transaction substitution and failed source status. The native summary path was also checked read-only against an actual current-pair HTX event; this does not establish a new-revision host PASS. Existing collector and exact-reuse tests remain applicable.

## Commands and results

Focused new test module: 6/6 PASS. Final combined collector/exact-reuse selection: 60 tests, 57 PASS and 3 existing Gitlink-context skips, exit 0. Native inventory binding and generated archive checks are part of final verification; exact terminal commands and results are retained in the task execution plan.

## Security impact

No status-only promotion, gate change, product rule change or weakening of existing receipt checks. The alias requires the same native intervention and client observation. It carries no body or credential contents.

## Documentation and runtime evidence

The paired German record describes the same scope. Existing current-pair raw HTX phase-4 event informed the contract but is not a host result for this new Framework revision. A fresh canonical host run on the integrated revision is required before counting the generic case as live PASS.

## Checks not run

Full `test-active`, CRS and H2 are separate 05 acceptances. Local Sonar scan/hooks are omitted by the user's explicit instruction. No GitHub push, CI, Cloud Gate, PR or master merge has occurred for this local slice.

## Limitations and residual risk

One generic H1 Safe log-only claim is in scope. Strict/Off/Reject, positive precommit P4 deny, H2 and the remaining selected lifecycle cases remain independent. Final host validation and combined-branch review are required before delivery.

## Final diff and review status

The change is Framework-only in an isolated worktree. Parent pin and MRTS are untouched. Final source diff and generated artifacts must be checked before combining with other HAProxy slices.
