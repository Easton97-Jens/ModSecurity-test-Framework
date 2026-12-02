# Retain and revalidate original SPOP H1 observer receipts

**Language:** English | [Deutsch](20261202-14-spop-h1-original-receipt-retention.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-14-spop-h1-original-receipt-retention |
| UTC date | 2026-12-02 |
| Framework base revision | `57c28cc6` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

Receipt admission alone did not transport original evidence through the raw collector and canonical finalizer. A later derived summary could lose the exact owner transaction, lease, effective configuration or cleanup proof.

## Affected components and security boundaries

Framework-only changes add a closed NoCRS receipt descriptor and transport-only sidecar. Parent source/gitlink and MRTS remain unchanged. The observer remains test_only_observer. The collector requires all three explicit arguments: `--spop-h1-observer-receipt`, `--spop-h1-observer-sha256`, and `--spop-h1-observer-profile haproxy_spop_h1_observer_v1`.

## Acceptance criteria

One explicitly named unmixed receipt is admitted and copied, then copied again into inventory/spop-h1-observer. validate --check all reopens retained originals and rejects corruption. Aggregate status remains NOT_EXECUTED and no canonical cases become PASS.

## Alternatives considered

Rewriting absolute configuration paths would alter original evidence. Treating the observer as generic native HTX would erase producer identity and missing lifecycle obligations.

## Implementation decision

Retain the closed original leaf set, original receipt, both buildmanifest byte copies and recomputable admission projection. Bind the original producer rendering root explicitly while reading copied runtime bytes. Native manifest admission still verifies the original build trees and libraries; the copied manifest hashes must match the receipt. Their binary/source location checks are preserved.

## Changed files and tests

Admission module, observer retained-origin validation, raw collector arguments, finalizer retention/status/schema checks, result/receipt schemas, realistic round-trip and resealed-negative tests, generated inventory/archive and this EN/DE record.

## Commands and results

Focused tests exercise original collection, finalization and validate --check all with real-shaped wires and metadata. Synthetic build admission and source-cleanliness facts are mocked explicitly. The combined admission, retention, observer, collector and NoCRS suite passed 206 tests with three existing context skips (203 passed), exit0. Inventory/archive generation and checks, full documentation and diff checks passed.

## Security impact

The transport rejects mixed case sources, foreign source/run identity, escaping source roots, schema additions and derived PASS. Original bytes are copied privately and hash-bound. UUID/handle/lease/rule and cleanup semantics are independently rechecked.

## Documentation and runtime evidence

This record has a complete German companion. Unit round trips establish transport contracts only. A fresh exact-revision observer host and retained original readback remain required for a runtime claim.

## Checks not run

No native build, host, full active suite or Cloud analysis was run for this milestone. Local manual Sonar and hooks remain waived by the user; delivery gates remain applicable.

## Limitations and residual risk

No new selected lifecycle alias or host dispatch is added. P1/P2-denial controls, Strict/Off/Reject and FirstByte remain NOT_EXECUTED. The transport uses a generic NoCRS envelope with its own named receipt profile; canonical_import remains NOT_EXECUTED. Original native build trees remain validation prerequisites even after runtime evidence originals have been removed.

## Final diff and review status

The bounded independent source review found no material weakening and confirmed the actual retained readback chain and original build-path admission. A fresh exact-revision host round trip remains required before runtime promotion. Active selection remains 80 executions/100 cases; this route stays explicit opt-in.
