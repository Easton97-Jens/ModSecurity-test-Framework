# Execute the selected native HTX lowercase-header case

**Language:** English | [Deutsch](20261202-02-haproxy-htx-lowercase-header.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-02-haproxy-htx-lowercase-header |
| UTC date | 2026-12-02 |
| Framework base revision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The selected `case_insensitive_header_name` catalog operation was not dispatched by the compact HTX host runner. Repeating the existing uppercase core deny request cannot prove this operation.

## Affected components and security boundaries

Framework HTX host harness, bounded metadata helper, narrow native-summary collector mapping and focused regressions. Parent product sources and MRTS remain unchanged; Parent gitlink disposition: unchanged.

## Acceptance criteria

Send the exact lowercase header and catalog URI to the native host; retain successful legitimate control and zero target upstream requests; bind HTTP403 to native phase1/rule1100001 and its own transaction. Reject a missing or foreign client fingerprint, transaction or rule.

## Alternatives considered

Relabeling the uppercase core request would not execute the selected contract. Supplying an HTTP transaction-ID header cannot replace the native host stream identity. This slice adds an independent request.

## Implementation decision

The selected target runs only when its exact case token is selected. An independent legitimate request first advances the fresh host stream ID, keeping the target distinct from the separate core deny process. The control uses a separate upstream profile; the target retains its zero-upstream assertion. A SHA256 fingerprint binds the actual client method, URI and case-sensitive header list without retaining values. The event helper checks that fingerprint before projecting the real native deny log. Collector selection requires the named summary field and matching native transaction; normalizer still verifies the rule, phase and event identity. The catalog now requires the five event metadata fields already required by its YAML; without these, a summary could pass without a matching event. Receipt functions remain unchanged.

## Changed files and tests

HTX shell/helper, catalog metadata requirement, native-summary collector mapping and helper/collector regression tests; regenerated native inventory bindings/archive. Negative tests reject missing or changed request fingerprints and foreign transaction/rule/phase. New specialist regressions remain on-demand; default selection count is unchanged.

## Commands and results

Focused helper/collector classes: 75 tests,72passed and3existing Gitlink skips, exit0. Shell syntax passed. Final validation and host result are recorded in the coordinating report; no host PASS is claimed by this record yet.

## Security impact

No validation or product control is weakened. The new fingerprint retains digest metadata only. The existing closed event projection and raw artifact containment remain in use.

## Documentation and runtime evidence

Paired English/German record. Seven related selected cases remain open: transaction_id_present, transaction_id_generated_or_fallback, phase1_transaction_id, multiple_headers, duplicate_header_names, empty_header_value and log_only. Their non-disruptive matches need a separately reviewed audit evidence producer/correlation path; native host logs/events currently omit non-disruptive decisions. The supplied-ID catalog title also needs reconciliation with the product-owned stream identity.

## Checks not run

No full test-active, CRS, Cloud analysis, push, PR or merge is claimed. Local Sonar scan/hooks are omitted under the explicit user instruction.

## Limitations and residual risk

This slice covers one selected HTX H1 case. It does not qualify sibling profiles, resolve the seven audit-dependent cases or establish overall full-lifecycle acceptance.

## Final diff and review status

Task-owned Framework slice based on36af61b0. Review and exact-revision live host validation are required before delivery.
