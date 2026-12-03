# Preserve original SPOP H1 First Byte before EOS

**Language:** English | [Deutsch](20261203-02-spop-h1-first-byte-barrier.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-02-spop-h1-first-byte-barrier |
| UTC date | 2026-12-03 |
| Framework base revision | `d245765477e72ba9179df2a02ad89766ef1a9b6e` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

A complete original H1 response does not prove whether its first body byte arrived before upstream EOS. The existing P4 Safe original response join required the complete entity and owner decision but had no release barrier.

## Affected components and security boundaries

Framework SPOP H1 test observer, bounded receipt admission, original evidence tests and paired reader guide. Parent source/gitlink and MRTS remain unchanged. The source change cannot transfer native evidence from a previous Framework revision.

## Acceptance criteria

The Safe target upstream sends a fixed prefix, holds the remaining entity bytes until the client observes that prefix, and retains independent original observation/release/EOS records. Validation requires the exact target path/client port, fixed prefix length/hash and monotonic send/observe/release/EOS order together with the existing original same-transaction companion, wire, engine and cleanup proof. Resealed corruption and projected PASS booleans fail. Canonical result stays NOT_EXECUTED with zero PASS.

## Alternatives considered

A positive timestamp or full client response alone cannot establish the release ordering. A projected First Byte boolean would omit its original witnesses. Strict, Off and Reject need their own incomplete-response and per-mode event contracts and remain pending in this bounded slice.

## Implementation decision

Extend only the original Safe case. Its upstream writes the fixed prefix and blocks tail transmission on an event released after the H1 client records the first nonempty body observation. The original client record is also preserved in the upstream barrier. Both are reopened from retained files; strict fields, numeric types and ordering prevent unrelated or incomplete observations from satisfying the contract. The partial Safe measurement records First Byte only after all four original cases validate. The canonical envelope remains nonpromoting.

## Changed files and tests

Observer streaming and validation, admission projection, original fixture and semantic corruption tests are updated. Tests reject missing or foreign observations, changed prefix/body hash, port/path mismatch, boolean timestamps, observation at/after release, reordered EOS and a resealed projected boolean. A client test verifies that the callback occurs before receiving the tail. Generated archive refresh uses its generator.

## Commands and results

The Framework interpreter through `rtk bypass` ran the final selected original observer/admission/retention/dispatch modules: **34/34 PASS** in19.058s, exit0, including the isolated HTTP prefix-barrier toy and TCP-fragmented-prefix regression. The toy closed its socket and joined its thread. Inventory/archive/contract generation and all three check commands exited0. Active selection is byte-for-byte unchanged at80 executions/100 cases; the archive adds exactly five on-demand test definitions (8902→8907). Full `make check-documentation` passed with396 EN/DE pairs, and `git diff --check` exited0. The first documentation run rejected only the German template headings; its failure was retained and the headings corrected before the final pass.

## Security impact

The proof cannot use another request's First Byte observation or silently accept full buffering. The barrier times out when the client cannot observe the prefix before tail release. Existing original transaction, source, cleanup and claim requirements remain required.

## Documentation and runtime evidence

The EN/DE guide explains the partial Safe barrier and the open Strict/Off/Reject obligations. No native build or host run was performed for this source revision; unit fixtures exercise validation only.

## Checks not run

Native builds/hosts, active suite, push, merge and local Sonar analysis/hook were not run. Fresh source-bound builds and original four-case host evidence are required before runtime acceptance.

## Limitations and residual risk

Canonical lifecycle status remains NOT_EXECUTED with zero PASS. Strict, Off and Reject still require implementation and native qualification. First Byte runtime support is not established by this source-only slice. Active inventory remains80 executions/100 cases.

## Final diff and review status

The final source/test diff was reviewed; all focused regressions and generated checks passed. Independent review, exact-source native builds and host qualification remain coordinator steps.
