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

HAPROXY_HTX_P4_MODE_PROBES=1 enables five extra operations after the existing Safe barrier. Defaults and canonical summary aliases are retained. The existing synchronized upstream supplies17 prefix bytes and27 later bytes; Reject uses a marker-free tail. For explicit opt-in MIME fixtures, the copied baseline MIME directive is replaced by exactly one selected type. No Clear directive is emitted: libmodsecurity v3.0.17 merges a parsed file with its Clear flag by emptying both the destination and parsed source MIME sets, so Clear plus a subsequent MIME directive in one file does not establish the intended selection. Raw Common events, native access/host diagnostics and bounded payload-free client/upstream/barrier/cleanup files remain per case; a validator reopens them and records their hashes. It compares the complete rules and HAProxy configuration with the closed renderers, joins the Reject action on one native line to the target transaction, rejects explicit technical errors for that transaction, and reopens both original first-byte snapshots to recompute the derived barrier. Target and followup terminal states must agree with completion; cleanup requires the intentional SIGTERM return code -15 without forced kill and with closed listener/upstream. Extra proofs perform no canonical promotion.

## Changed files and tests

Helper configuration, rules, bounded transfer client, opt-in driver and proof validator; shell opt-in dispatch; focused helper tests; generated inventory/archive and this English/German record pair. Positive fixtures cover all five contracts. Negative tests reject incorrect effective mode, the existing Off label defect, missing/foreign barriers and transactions, duplicate decisions, fabricated body limits/rules, truncated controls and invalid cleanup identities. The client test distinguishes incomplete chunk framing from EOS.

## Commands and results

Focused helper unittest: 30 tests PASS, no skips. Native inventory/archive generation/check, shell syntax, documentation and diff checks are recorded in external run chat05-htx-h1-p4-modes-20261202. The initial source slice passed these checks before coordinator admission. The hardened followup passed35 focused tests and adds fully resealed negatives for all five independently reproduced integrity gaps; terminal results are recorded in the external report.

## Security impact

Closed mode choices and original transaction joins prevent status-only or unrelated-event promotion. A body-limit intervention requires its native error class and no invented rule ID. Client partial delivery and native host shutdown remain independent observations. Cleanup failures prevent a passing proof.

## Documentation and runtime evidence

The opt-in output lives under runtime-root/p4-modes with separate case proofs and result.json. The normal canonical Safe summary does not gain Strict, Off or Reject claims. The current Parent source emits an Off rule event before its Off return, but prepare_event labels non-Strict modes Safe; an actual Off event with that label fails the mode validator and must be fixed by the Parent owner.

## Checks not run

No native build or real host run on the hardened followup, full test-active, Sonar, push, PR update, Cloud result or merge is claimed. Local manual Sonar and hooks were waived by the user for the implementation; existing CI and Cloud gates remain coordinator-owned.

## Limitations and residual risk

The coordinator ran the initial Framework `cd350da` with Parent `d056959` before this hardening. All five opt-in proofs failed. Strict and Off each delivered44 bytes/EOS without a rule event; marker-free Reject delivered17 bytes with an incomplete transfer and a native body-limit event; high-limit64 delivered44 bytes/EOS; the intended MIME-excluded case also delivered17 bytes/incomplete with a body-limit event. The old validator additionally rejected intentional SIGTERM cleanup as nonzero. These are retained failed observations. The same-file Clear/MIME merge interaction explains the absent P4 rule evaluation and unintended MIME behavior; no Parent product defect is established by those facts. The corrected MIME fixture needs a new revision-bound host run.

Real Strict terminal framing, Reject partial transfer, Off metadata and each control still need measurement on the final admitted source pair. The followup uses a new H1 connection and does not prove keepalive reuse. The probes do not prove a precommit P4 status replacement or SPOP Companion behavior. Parent metadata defects remain failures rather than rewritten evidence.

## Final diff and review status

Isolated Framework task branch based on immutable53498a1; exact final commit and terminal validation are retained in the external report. The aggregate worktree and Parent/MRTS sources are preserved. Remote integration and host execution remain coordinator-owned.

The independent review found five original-artifact false-PASS cases on cd350da. The followup corrects them with fully resealed negative tests; independent recheck of the immutable followup remains coordinator-owned.
