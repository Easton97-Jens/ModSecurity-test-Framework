# Opt-in HAProxy H2 Off and native Reject evidence

**Language:** English | [Deutsch](20261202-14-haproxy-h2-p4-extra.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-14-haproxy-h2-p4-extra |
| UTC date | 2026-12-02 |
| Framework base revision | `74b440e2b06d8553b498a210b7d4a713fed8d8b9` |
| Issue or pull request | Isolated follow-up; no delivery in this record |

## Motivation and problem statement

The two native HAProxy H2 drivers cover Safe and Strict, while Off and native response-body Reject require separate measurements. Off must retain an engine-rule witness despite forwarding the complete response. Reject must identify an engine limit failure rather than a rule downgrade or an unrelated transport failure.

## Affected components and security boundaries

Framework HTX/SPOP H2 drivers, their paused synthetic upstream, original-bundle validator/schema and focused tests. Parent product source, MRTS and the active 80-execution/100-case selection are unchanged. The shared upstream only changes response fixtures for four explicit new scenarios.

## Acceptance criteria

The extra cases are explicitly selected with `--case phase4_off`, `--case limit_reject`, `--case limit_high_control` or `--case limit_mime_control`. Omitting `--case` retains the existing eight cases. Reopened original evidence must bind exact effective configuration/rules, an original native decision and host action where relevant, complete or bounded incomplete entities, actual terminal frames, a paused first-byte/EOS chronology, owner/handle/lease identities and complete successful peer/followup streams.

## Alternatives considered

Reusing H1 incompleteness as an H2 result cannot prove multiplexed isolation. Treating a rule ID as an engine limit, accepting a changed hash without semantic validation, or assuming a reset code would erase the required evidence boundary.

## Implementation decision

Both drivers share closed case/mode/rule rendering. Off retains the existing marker rule and full 45-byte response. Limit cases use a marker-free 45-byte response with engine Reject at32 bytes, a64-byte high-limit control, and a32-byte MIME-exclusion control. MIME is selected exactly once without `SecResponseBodyMimeTypesClear`. The Reject wire validator requires the actual incomplete prefix (at most32 bytes), an original target RST_STREAM frame and its recorded defined HTTP/2 code; it does not prescribe code8. Existing Safe/Strict expectations remain.

Native HTX Reject retains its rich body-limit event. The existing SPOP error writer exposes a typed BODY_LIMIT/phase/blocked/deny owner event but omits reason, HTTP status and commit flags. The validator binds the fields actually emitted through the original handoff/claim to the separate HTX postcommit action and external DATA/reset chronology; it does not invent an owner403 or EOS. Missing original evidence rejects validation. Technical native errors, crossed owners, inconsistent terminals, changed rules or damaged peer/followup entities cannot qualify these cases.

The follow-up to independent review records `first_chunk_write_started_monotonic` immediately before the first socket write, retaining `first_chunk_written_monotonic` as the separate write/flush completion stamp. H2 chronology uses the publication-start lower bound: client DATA can arrive while the writer is still returning from flush. The original client DATA snapshot must still precede the held-upstream release; moving the start beyond that DATA is rejected. A deterministic in-memory flush-interleaving regression covers both readers without native execution.

## Changed files and tests

The two HAProxy H2 drivers, `run-protocol-acceptance.py`, `haproxy_h2_bundle.py`, its schema, shared synthetic wire test fixture, the extra-mode test module, generated inventory/archive and this EN/DE pair. Tests cover each extra case in both profiles, the actual synthetic upstream writer, schema admission, original owner/action/body/barrier corruptions, and altered effective rules/modes after all derived hashes are resealed.

## Commands and results

The focused four-module unittest selection passed46/46 (Exit0,51.889s), including ten new extra-mode test methods. One pre-existing ResourceWarning from the SPOP failed-port-reservation fixture is retained in the log. Inventory binding generation and archive generation exited0. The execution plan records exact commands and logs. Native acceptance remains NOT_EXECUTED. Inventory/archive check and full documentation check exited0; whitespace review passed. The archive adds ten on-demand definitions with no selected definitions. The deterministic flush-race regression also passed separately (Exit0, one test).

## Security impact

This is an evidence-validation extension, with no product security remediation claim. Source/artifact admission, private runtime roots, process/UDS/preflight/cleanup and existing transaction joins remain required. Local Sonar scanning/hooks remain waived by explicit user instruction; later CI Cloud gates remain required for delivery.

## Documentation and runtime evidence

This record has a complete German companion. Extra-case host acceptance is **NOT_EXECUTED**: no native build, host, or cache work is authorized in this implementation slice. Synthetic fixture PASS is not runtime support. New exact-revision native runs and independent original CLI/cleanup checks remain necessary.

## Checks not run

Native host acceptance, full `test-active`, canonical lifecycle/CRS, current-head CI and Cloud analysis. Root coordinates native/cache execution and delivery separately.

## Limitations and residual risk

The actual Reject reset code and precise client prefix length remain unmeasured on these extra H2 routes. SPOP request sampling remains host-buffered and its owner bridge still omits forwarded RuleID. Bundles retain `catalog_promotion=not_performed`; no active inventory or generic NoCRS/H2 promotion follows from this extension.

## Final diff and review status

Focused implementation remains on a separate branch directly from the published base. Independent review is requested against an immutable commit after local checks; no push, merge or Parent pin is included.
