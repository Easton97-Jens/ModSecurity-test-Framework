# Preserve original H1 SPOP request-denial controls

**Language:** English | [Deutsch](20261203-01-spop-h1-request-denial-controls.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-01-spop-h1-request-denial-controls |
| UTC date | 2026-12-03 |
| Framework base revision | `be3f05a38c2babe730e3f5d9571257d63778648f` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The named H1 observer preserved original P3 and P4 Safe companion joins but lacked separate request-denial controls. A request evaluation that passes cannot demonstrate P1/P2 denial or upstream isolation.

## Affected components and security boundaries

Framework H1 observer, receipt admission, existing original retention, focused tests and paired reader guide. Parent source/gitlink and MRTS are unchanged. Native build and runtime evidence remain separate qualifications.

## Acceptance criteria

Four explicit original cases are required. P1 header-deny and P2 body-deny must bind exact marker input, native H1 wire status and the original SPOP phase/rule/transaction. The denied target must have no upstream operation or response-owner lease. A separate legitimate follow-up must complete its original companion join and cleanup. Resealed semantic corruption is rejected. Canonical result remains NOT_EXECUTED with zero PASS.

## Alternatives considered

Reusing an allowed P2 evaluation as request-denial evidence would omit the denial and control. Inventing a response-owner target lease would contradict an early SPOP denial. Promoting the canonical lifecycle before the remaining obligations have original proof would overstate this observer.

## Implementation decision

Extend the existing exact-source observer to P1/P2 controls while retaining the existing response validator. Dedicated request validation requires one original deny plus one allowed follow-up, two distinct native transactions and client connections, an unclaimed target context detach, one follow-up response lease/claim/EOS, and exact native/SPOP cleanup sets. Receipt admission stores request controls separately from response joins. Existing collector/finalizer transport derives its closed original set from the observer and therefore reopens all four cases without accepting projected PASS records.

## Changed files and tests

Observer request generation, request proof validators and bounded projection are updated. Tests exercise exact inputs, phase/rule changes, processing flags, forged target handoff, upstream leakage, foreign/duplicate witnesses, incomplete control wire and cleanup, including resealed original corruption through admission. Generated archive and source bindings are refreshed only through their generators.

## Commands and results

`rtk bypass` with the Framework-owned interpreter executed the selected H1 observer/admission/retention/dispatch unittest modules: **29/29 PASS**, exit0 in22.220s. Inventory binding apply/check, generated archive refresh/check, contract catalog refresh/check, `make check-documentation` (394 EN/DE pairs) and `git diff --check` all exited0. The active inventory is byte-for-byte unchanged at80 executions/100 cases; the archive adds exactly five on-demand test definitions (8897→8902).

## Security impact

Request evidence cannot borrow another transaction's engine decision or response-owner lease. Unknown original sets, target upstream requests, altered marker rules, foreign transactions and missing cleanup fail closed. No canonical lifecycle promotion is added.

## Documentation and runtime evidence

The EN/DE guide describes the four-case proof and remaining Strict/Off/Reject/First-Byte obligations. Unit fixtures validate the evidence contract; no native host has run on this source revision.

## Checks not run

No native build, host, shared-cache mutation, active suite, push, merge or local Sonar analysis/hook. Fresh exact-source native builds and a new original four-case receipt remain required. CI and Cloud gates apply to any later published head.

## Limitations and residual risk

Canonical H1 obligations remain unfulfilled and the top result stays NOT_EXECUTED/zero PASS. Strict, Off, Reject and First Byte are still missing. Source-level contract tests do not establish native support. The default active inventory remains 80 executions/100 cases.

## Final diff and review status

The final source/test diff was reviewed and the focused regression, generated contracts and documentation checks passed. Independent review and native qualification remain separate coordinator steps.
