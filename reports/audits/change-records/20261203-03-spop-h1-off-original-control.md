# Preserve original SPOP H1 P4 Off control

**Language:** English | [Deutsch](20261203-03-spop-h1-off-original-control.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-03-spop-h1-off-original-control |
| UTC date | 2026-12-03 |
| Framework base revision | `9c286fc269e673eea523e7329030f570a8bdee40` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The original H1 SPOP/HTX observer had no P4 Off case. A complete Safe response does not demonstrate that Off suppresses the host intervention while retaining the same owner transaction and rule evaluation.

## Affected components and security boundaries

Framework H1 SPOP observer, bounded original receipt admission, semantic corruption tests and paired reader guide. Parent product source and gitlink are unchanged; MRTS remains read-only. Previous source revisions cannot supply a native Off result for this change.

## Acceptance criteria

An explicit fifth original case requires exact `phase4-mode off` configuration, the same-transaction disruptive owner EOS rule1100301, no terminal host intervention outcome, a complete target body and a complete legitimate follow-up on the same H1 connection. The target First Byte prefix must be observed before tail release and EOS. Retention reopens all original cases and sources; projected or resealed corruptions fail. Canonical result remains NOT_EXECUTED with zero PASS.

## Alternatives considered

An absent host block alone could also mean the engine rule never ran. A Safe result cannot replace Off configuration or its suppressed host outcome. Strict and Reject require a separate bounded incomplete-H1 response parser, original postcommit action and connection-terminal checks; they remain pending in this source slice.

## Implementation decision

Add `phase4_off` to the closed original observer case list. Use the existing rule and request/owner lease/HTX join, then require exactly the two request pass decisions while the original owner EOS still records its disruptive P4 decision. Reject any intervention outcome or postcommit failure in the native host log. The complete response parser and explicit same-connection follow-up prevent an abort or replacement connection from satisfying Off. Reuse the original First Byte barrier for this case. Admission records only the partial measured Off join and retains Strict/Reject as pending.

## Changed files and tests

Observer configuration/run/validation, partial admission, original fixture and resealed corruption tests, paired guide and generated archive. Negatives cover Safe configuration or outcome borrowed for Off, native terminal action, missing/foreign/duplicate owner EOS, incomplete or changed target entity, a replacement follow-up connection, missing cleanup and a violated First Byte release order.

## Commands and results

The Framework interpreter through `rtk bypass` ran the four H1 observer/admission/retention/dispatch modules: **38/38 PASS** in19.694s, exit0. Inventory source-binding and contract catalog checks exited0. Archive generation and `--check` exited0; it adds exactly four on-demand test definitions (8907→8911) and changes only the two test-source bindings. The active inventory is byte-for-byte identical at80 executions/100 cases. Full `make check-documentation` exited0 with398 EN/DE pairs, and `git diff --check` exited0. The earlier inherited Off tests also passed36/36 before the added semantic negatives; that log is retained separately.

## Security impact

The Off proof requires engine evaluation and the host suppression decision to describe the same original transaction. It retains source, manifest, wire, owner lease, cleanup and legitimate traffic requirements. The new response case cannot promote a canonical lifecycle result.

## Documentation and runtime evidence

The EN/DE guide describes the partial Off contract, original First Byte barrier and the open Strict/Reject gaps. No native build or connector host run was performed for this source revision; validation fixtures do not establish native support.

## Checks not run

Native builds/hosts, active suite, push, merge and local Sonar analysis/hook were not run. The new source needs fresh exact-source builds and an original five-case host receipt, then independent review and current CI/Cloud qualification.

## Limitations and residual risk

Canonical lifecycle status remains NOT_EXECUTED with zero PASS. Strict and Reject remain pending. A client parser that requires a complete Content-Length entity cannot classify their intended incomplete response/connection termination. This change only supplies the Off source contract and its tested validator.

## Final diff and review status

The scoped source/test/generated/documentation diff was reviewed and required local checks passed. Independent review, exact-source native builds and host qualification remain coordinator steps.
