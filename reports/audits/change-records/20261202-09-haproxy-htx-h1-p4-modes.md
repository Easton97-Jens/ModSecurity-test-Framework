# Probe native HTX H1 P4 modes and effective limits

**Language:** English | [Deutsch](20261202-09-haproxy-htx-h1-p4-modes.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-09-haproxy-htx-h1-p4-modes |
| UTC date | 2026-12-02 |
| Framework base revision | `53498a1eabb2772313900976c21a97984b8e6be3` |
| Issue or pull request | Local follow-up; no PR created for this slice |

## Motivation and problem statement

The native H1 lifecycle runner measured Safe with a real client-first-byte barrier but fixed every generated configuration to Safe. Its response was below the effective engine limit. A configured Reject directive alone cannot prove a native overflow or its postcommit client effect, and a successful body transfer cannot identify the original engine transaction.

## Affected components and security boundaries

Framework native HTX H1 helper, explicit runtime dispatch and focused tests. Parent implementation, its admitted binary and MRTS are external read-only dependencies. Parent gitlink disposition: unchanged. No compact active scenario is added.

## Acceptance criteria

An explicit opt-in invocation must measure Strict, Off, marker-free Reject32, equal-size high-limit64 and MIME-excluded controls. Each operation requires effective rules/configuration, first byte before upstream EOS, bounded client entity and terminal state, original native transaction/decision/host action and a healthy followup on a new H1 connection. Missing, foreign, duplicate or contradictory artifacts must fail.

## Alternatives considered

A larger buffer or a configured directive does not exercise Reject. Reusing the rule marker for overflow would confuse engine body-limit failure and rule1100301. Inferring Off from a Safe-labelled event would hide a Parent metadata defect. The probes keep those facts distinct and retain failed observations.

## Implementation decision

HAPROXY_HTX_P4_MODE_PROBES=1 enables five extra operations after the existing Safe barrier. Defaults and canonical summary aliases are retained. The existing synchronized upstream supplies17 prefix bytes and27 later bytes; Reject uses a marker-free tail. Effective MIME selection is cleared and set explicitly. Raw Common events, native access/host diagnostics and bounded payload-free client/upstream/barrier/cleanup files remain per case; a validator reopens them and records their hashes. Extra proofs perform no canonical promotion.

## Changed files and tests

Helper configuration, rules, bounded transfer client, opt-in driver and proof validator; shell opt-in dispatch; focused helper tests; generated inventory/archive and this English/German record pair. Positive fixtures cover all five contracts. Negative tests reject incorrect effective mode, the existing Off label defect, missing/foreign barriers and transactions, duplicate decisions, fabricated body limits/rules, truncated controls and invalid cleanup identities. The client test distinguishes incomplete chunk framing from EOS.

## Commands and results

Focused helper unittest: 30 tests PASS, no skips. Native inventory/archive generation/check, shell syntax, documentation and diff checks are recorded in external run chat05-htx-h1-p4-modes-20261202. No local build or host acceptance has been run for this slice before coordinator admission.

## Security impact

Closed mode choices and original transaction joins prevent status-only or unrelated-event promotion. A body-limit intervention requires its native error class and no invented rule ID. Client partial delivery and native host shutdown remain independent observations. Cleanup failures prevent a passing proof.

## Documentation and runtime evidence

The opt-in output lives under runtime-root/p4-modes with separate case proofs and result.json. The normal canonical Safe summary does not gain Strict, Off or Reject claims. The current Parent source emits an Off rule event before its Off return, but prepare_event labels non-Strict modes Safe; an actual Off event with that label fails the mode validator and must be fixed by the Parent owner.

## Checks not run

No fresh native build or real host run, full test-active, Sonar, push, PR update, Cloud result or merge is claimed. Local manual Sonar and hooks were waived by the user for the implementation; existing CI and Cloud gates remain coordinator-owned.

## Limitations and residual risk

Real Strict terminal framing, Reject partial transfer, Off metadata and each control still need measurement on the final admitted source pair. The followup uses a new H1 connection and does not prove keepalive reuse. The probes do not prove a precommit P4 status replacement or SPOP Companion behavior. Parent metadata defects remain failures rather than rewritten evidence.

## Final diff and review status

Isolated Framework task branch based on immutable53498a1; exact final commit and terminal validation are retained in the external report. The aggregate worktree and Parent/MRTS sources are preserved. Remote integration and host execution remain coordinator-owned.
