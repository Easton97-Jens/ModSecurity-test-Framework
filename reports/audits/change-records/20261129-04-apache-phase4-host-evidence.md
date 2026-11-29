# Change record for Apache response-phase evidence

**Language:** English | [Deutsch](20261129-04-apache-phase4-host-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261129-04-apache-phase4-host-evidence` |
| UTC date | 2026-11-29 |
| Framework delivery base revision | `2eb250a3ec35d80df5380ff9aea09701864ff535` |
| Isolated diagnostic base revision | `aaf9eee82a78381c1b17ac7fd54705d059934e86` |

## Motivation and problem statement

Apache forwards body data before its P4 decision at EOS. The custom MIME fixture expected a 403 before sending the visible prefix. The Apache H2 reader also rejected valid detached libcurl completions and depended on diagnostic wording for reset direction.

The first new H2 host run exposed an oracle error for a peer whose only DATA frame also carried END_STREAM: first data and completion correctly had the same timestamp. An independent H1 proof review found four raw-evidence validation gaps, which the collector and verifier now reject.

The first canonical H1 attempt completed native component preparation but failed before producing host-case results. Its First-Byte child used an output authority that excluded sibling runtime and result paths; the Off fixtures used parent traversal in catalogue paths; and the main stage omitted the synchronized upstream control authority. The strict path rejection exposed these Framework integration errors.

## Affected components and security boundaries

The changes cover the Apache smoke harness, custom MIME fixture, Apache TLS H2 adapter and its opt-in register entry. Tests use benign body markers on loopback. Product source and the standard test selection retain their existing contracts.

## Acceptance criteria

The MIME fixture requires a measured prefix before EOS, the complete HTTP 200 entity and a committed P4 rule 2190404 decision with action `log_only`. H2 requires verified TLS with ALPN `h2`, client-observed stream endings, received bytes and SHA-256, and healthy peer and follow-up streams on the same connection. The `off` case requires P4 body-rule evidence. Strict requires a received target `RST_STREAM`.

## Alternatives considered

The Apache progress and commit contract determines the fixture expectations. The Framework already provides a TLS frame reader for the independent stream measurements.

## Implementation decision

Load engine MIME clearing with an inline Apache directive before the separate rules-file load selects the custom MIME type. With the pinned libmodsecurity 3.0.17, combining clear and selection in one load drops the selected types during the merge. Preserve the synchronized upstream barrier and correlate the committed decision with rule, action and EOS. Reuse the common libcurl lifetime validator for the remaining H2 cases. Use one verified TLS socket with direct frame observation for response-phase and upstream-reset cases.

## Changed files and tests

- Apache H1 smoke harness and custom MIME fixture, with focused oracle corruption controls.
- Apache H2 adapter and frame reader, with detached completion and wire receipt tests.
- Apache H2 opt-in register and register test for `apache_h2_phase4_off`.
- Apache-only canonical off catalog rows, synchronized H1 proof, redacted collector projections and negative validation tests.
- Canonical H1 child environment, catalogue-contained Apache fixtures and narrowly scoped Apache case discovery, with boundary regression tests.
- Native response-limit fixtures and an independent engine/debug/client witness verifier with corruption controls.
- Shared request-window publication for synchronized Apache requests, and an Apache Strict native-to-canonical collector alias with complete-decision negative tests.

## Commands and results

| Command | Exit | Observed result |
| --- | --- | --- |
| Apache H2 adapter and wire unit discovery after the coalesced-frame fix | 0 | 14 focused tests passed |
| H2 register and shared protocol contract unit tests | 0 | 20 tests passed |
| Focused Apache H1 harness and proof tests | 0 | 26 tests passed before the final collector review fixes |
| Late Off/Strict entity and transport oracle, synchronized proof and collector regressions | 0 | 46 tests passed, including every valid entity prefix, full entity with incomplete transport, corruption and missing-proof FAIL preservation |
| Apache off collector review regressions | 0 | 4 tests passed, including forged projections, audit paths, URI prefixes, follow-up hashes and transaction IDs |
| Final focused Apache proof, limit, H1 child-boundary, H2 and register tests | 0 | 66 tests passed with explicit on-demand selection |
| Isolated candidate expanded suite including synchronized request windows and Strict collector aliases | 0 | 114 tests discovered: 111 passed, 3 skipped because the isolated layout lacked the trusted clean Framework root required by those Parent-executing collector tests |
| Native Apache component preparation | 0 | Exact pinned build, component report and nonempty runtime snapshot produced |
| Fresh Apache TLS H2 host series with final adapter source | 0 | All 9 registered cases passed with verified cleanup |
| Exact native custom-MIME Safe diagnostic | 0 | HTTP 200, 44/44 body bytes, 17-byte prefix before EOS, rule 2190404 deny → log_only after commit; cleanup verified |
| Exact native empty-deny Precommit diagnostic | 1 | Rule 2190403 matched, but HTTP 200/Content-Length 0 and committed Safe log_only; no Precommit-Deny proof; cleanup verified |
| Exact native response-limit host series after verifier review fixes | 0 | All 4 fresh cases passed: Reject 403 with exact 239-byte error entity; ProcessPartial 200/full 44 bytes with independent 8-byte engine prefix; under 7/at 8 bytes forwarded; cleanup verified |
| Native inventory binding and specialist archive generators | 0 | Final source bindings and archive regenerated and checked; active inventory 100/100 |
| Isolated candidate change records, bilingual documentation and no-CRS catalogue | 0 | Contract passed, 464 language pairs checked, 168 cases passed |

## Security impact

Client evidence persists status, frame metadata, lengths and digests. Synthetic response bytes remain in the fixture. The reader verifies the rule, request, stream, cleanup and artifact provenance before reporting a pass.

## Documentation and runtime evidence

The local run ledger records artifact admission, build identities, native host execution, protocol results and cleanup.

## Checks not run

Hosted CI and SonarQube Cloud have not yet run on the combined integration head. SonarQube Cloud analyzed the initial PR #209 head `89337234513c7fadf64deec27ba2db1e006ef235` on 2026-11-29 and reported 22 new issues (one vulnerability, 21 code smells) with a failed Quality Gate. Hosted scaffold lint also found a stale generated framework contract catalog. The local integration now includes the regenerated catalog, corrected API count assertions and focused source remediations. The combined commit has not yet been pushed; current-head Cloud and hosted CI results remain pending. Local Sonar checks remain suspended by explicit user instruction.

## Limitations and residual risk

Host proof applies to its recorded runtime, active rules and revision combination. Unit and preflight results establish their own layers.

## Final diff and review status

The changes are local to the task delivery branch based on Framework master `2eb250a3ec35d80df5380ff9aea09701864ff535`. The recorded native host diagnostics used the separate isolated candidate based on `aaf9eee82a78381c1b17ac7fd54705d059934e86`; their results apply to that recorded source combination. Final host validation on a clean delivery commit remains pending.

The Apache H1 selection maps current safe/minimal and strict catalogue aliases to existing native fixtures. It also appends two distinct opt-in off companions: a non-disruptive body sentinel (1100399) with the canonical deny removed and a late native deny (1100301). Both measure a prefix before EOS and probe an allowed follow-up on the same running host. The deny requires an interrupted client transfer containing an exact prefix of the expected entity, including at least the prefix observed before EOS; the sentinel requires the complete body. Acceptance by the canonical collector remains a host-run validation gate. Empty-body deny is a separate possible precommit control; the progressive nonempty fixture is not a precommit proof.

The progressive host can release every data bucket before the final EOS decision. Off/Strict therefore accept 17 through 44 exact entity bytes with curl partial-transfer or peer-reset termination. The synchronized proof records actual and expected entity lengths and digests, whether the full entity arrived, and the incomplete transport. New observations bind original chunked response headers and the matching client diagnostic; the independent verifier reopens these artifacts and rejects changed bytes, extra bytes, successful completion and inconsistent measurements. A full entity followed by an interrupted transport proves no truncation or prevented disclosure. Failed Off source rows without a final proof remain canonical FAIL observations instead of crashing proof promotion; a successful source row still requires its original proof.

The H1 Safe/Strict fixtures enforce the synchronized client-prefix-before-EOS barrier. Validation compares the retained prefix byte for byte and the follow-up response with the readiness entity. The audit rule and target URI must belong to one audit transaction; the connector event is checked separately by URI, rule, commit, EOS and reason. Audit and connector IDs are not assumed equal.

Off-Deny additionally retains a closed native request witness from the completed case-isolated request window, including its original source digest, request nonce, window digest and observed native transaction. Raw admission reopens the anchored window and requires exactly one native target event; collector admission also matches the independently captured raw-row transaction and request nonce. The redacted proof retains this witness and the separately verified audit transaction. Missing or duplicate target audit blocks, missing windows, changed event transactions and mismatched raw-row identities are rejected without equating the two ID namespaces.

The P4 event oracle additionally requires the actual action and effective mode. Executable Safe/Strict negative cases corrupt action, mode, target URI and follow-up response entity and must be rejected.

The H1 synchronization helper now persists a per-case prefix snapshot and a pause receipt before upstream release. The final proof binds original client status/exit, response bytes, pause/release, audit and follow-up artifacts by SHA-256; the expected follow-up digest comes from the host readiness entity. Negative tests reject a prior release, EOS, wrong prefix, changed pause record, changed identity and artifacts outside the authority root. Catalog paths are deduplicated by fixture basename.

The canonical collector validates the original audit and P4 files before its normal redaction. The retained canonical proof uses a target-specific audit witness and a whitelisted P4 event projection for those logs; the remaining file bindings continue to reference the original client, pause, release and follow-up artifacts.

The raw collector rejects pre-projected input and substitute audit paths. It requires the exact target request line in the same audit block as the rule, an independently fixed `ready\n` follow-up entity, and a bounded transaction ID unchanged by the existing sanitizer. These controls were added after an independent false-pass review; the final validator accepts only collector-produced redacted projections.

Raw and projected proof objects now have closed top-level and artifact-name sets. The collector rebuilds the canonical proof from allowed fields, and the case-result schema rejects extras. This prevents an unreviewed payload field from surviving the normal source-log redaction.

The H2 live-order oracle permits equal first-data and completion timestamps only when both describe the same received DATA+END_STREAM frame. Target cleanup, peer release and follow-up ordering remain strict. In the final nine-case host series, Strict received a target RST_STREAM code 2 with a healthy peer and follow-up on the same TLS-ALPN-h2 connection. The client had already received all 45 target entity bytes before the reset, so this run does not show truncation or prevented body disclosure. The canonical H1 host lifecycle remains a separate runtime gate.

An exact native custom-MIME Safe diagnostic confirms the committed 44-byte response and rule 2190404. The separate empty-deny diagnostic did not produce a Precommit 403: Apache had already marked even this zero-body response committed before the P4 rule decision. The progressive output filter releases preceding DATA/FLUSH brigades before processing EOS, and the Apache product contract does not promise a reliable Precommit P4 HTTP deny for ordinary responses. An EOS-only path without a preceding brigade is theoretically uncommitted but has no supported host fixture here; native limit rejection is a different condition. No Precommit-Deny PASS is claimed.

The canonical First-Byte child now receives the raw-run authority covering its runtime, logs and result siblings. The main stage receives the explicit synchronized control root already used by the separate First-Byte child. Both Off fixtures are catalogue descendants with safe relative paths. Case discovery recognizes the exact nested Apache layout and preserves Apache-only applicability; the collector continues to reject parent traversal.

Native limit diagnostics exposed stale fixture expectations. The Reject fixture selected text/plain while the static host response was text/html; selecting the actual MIME produced the native uncommitted body-limit rejection with HTTP 403. ProcessPartial inspected the first eight bytes while forwarding the complete 44-byte response with HTTP 200. Its tail-marker rule did not match. The verifier binds effective rules, one native engine transaction, the exact inspected prefix, client completion and phase events. Reject requires the known native error entity, and ProcessPartial rejects duplicate or contradictory rule evaluations. Separate seven-byte and eight-byte controls exercise below-limit and at-limit forwarding. These checks do not equate the connector's offered-byte counter with engine-inspected bytes.

The fresh four-case limit series after verifier review passed its independent outer verification. The receipt binds the exact native binary, module and source hashes, original artifact digests, host preflight and cleanup. The helper source SHA-256 was `64c959bb60df16a0b41d93a6a989b0bf77c52dc7b84f3c0de84085ebef1c3473`. The original wrong-MIME and stale-500 attempts remain failed diagnostics; these companion limit cases do not replace the canonical H1 collector gate.

Run-local limit evidence: `/var/tmp/codex/ModSecurity-conector/runs/chat04-apache-20261129.pgnh2j/h1-limit-final-v2/report.md` and its sibling `verification.json`.

Synchronized Apache requests now publish the same source- and run-bound request-window receipt as ordinary requests. The window begins before the target client starts and closes after its completion, before mode-specific follow-up requests. Behavioral regressions reject missing begin/end and changed run identity, and verify that prior and follow-up phase events remain outside the target interval.

The collector maps Apache's native `phase4_deny_after_commit_abort` case to the selected canonical `phase4_deny_after_commit_abort_strict` case only when one target intervention carries the full Strict contract: rule 1100301, committed headers/body, EOS, late strict mode, abort action, original/visible 200 and intended 403. A missing transaction ID, missing or contradictory field, duplicate intervention or another connector prevents the alias. The observation retains its native status, transaction and artifact evidence, and the existing pass gate still applies.

The current Framework master already includes the native case-identity dependency from [Framework PR #197](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/197). Registered runner paths resolve to their catalog ID through request windows, case results and child forwarding; the historical YAML name remains unchanged. This is required by the P3 redirect fixture, whose declared name differs from its catalog ID. Uncatalogued copies retain their declared name, ambiguous catalog identities are rejected, and an explicitly wrong case ID still fails. The Apache change builds on that merged dependency; its PR delta does not include those identity files or the separate NGINX changes from that PR.

The earlier delivery port on base ed2de630 passed all 15 local validation steps, including 175 focused Apache, collector, identity and migration tests with three existing skips. The first refreshed-master validation on base 4a8f645 passed all 15 steps with 177 focused tests and three existing skips; documentation checks covered 476 language pairs. After the subsequent evidence-review fixes, validation on base 4a8f645 passed all 15 steps with 183 focused tests, three existing trusted-root skips and 484 checked language pairs. Inventory and archive were regenerated and checked on that final source. These checks do not replace the final clean-head Apache host lifecycle.

The subsequent isolated H1-v3 diagnostic produced 18 raw case results. Safe and Strict reached their native P4 decisions but failed the harness audit assertion because their fixtures omitted the audit directives. The collector then stopped at the P3 redirect YAML-name/catalog-ID mismatch. The delivery port resolves the P3 identity and explicitly enables the rule audit in the two Safe/Strict fixtures. H1-v3 is not a canonical H1 PASS; a fresh delivery-source host run and collector validation are required.

The Off-Sentinel proof now requires the canonical completed request window and its source revision, begin anchor and log digests. A retained metadata witness proves the absence of target interventions after raw-log scrubbing, including events written after the request interval. Raw ingress, collector projection and finalization reject target-URI or audited-target-transaction interventions and changed windows, witnesses or revisions. A real canonical H1-v3 Sentinel proof and its projection pass this strengthened contract; the older direct Sentinel diagnostic without a request window remains historical evidence. The final 183-test run includes these mutation and collector regressions.

The delivery base was subsequently refreshed to Framework master 5dd49e2 after merged PR #203. Its NGINX runtime-evidence changes are preserved; only the Apache task delta is carried forward. The active inventory and specialist archive were regenerated from the combined source and checked. Complete local validation on this current delivery base passed all 15 steps: 183 focused tests with three existing trusted-root skips, 486 checked language pairs, catalog, records, links, shell syntax and diff checks. Final Apache H1/H2 host validation on the clean delivery commit remains pending.

The local delivery branch also incorporates Framework master `2eb250a3ec35d80df5380ff9aea09701864ff535`. Its Envoy H2 registry additions retain the nine Apache H2 cases alongside ten cases for each Envoy profile; its shared reset-validation refactor preserves the received-frame and positive-reset-code contract. The combined source still requires fresh current-head CI, Cloud and host validation.


Apache also registers `phase4_off`, `phase1_header`, `phase2_allow`,
`limit_reject`, `limit_partial`, `limit_at` and `limit_under` (15 cases).
The original URI-based `phase1` remains separate from header rule `1100001`.
The legitimate POST uses the same rule set as P2 deny and binds the complete
upstream request entity by byte count, SHA-256 and request completion. P1/P3
peer and follow-up controls use the same configuration and reject disruptive
rule matches. Native limit cases select `SecResponseBodyLimit 8` with explicit
Reject or ProcessPartial, retain native engine debug provenance, and measure
client bytes and stream completion. Reject after a seven-byte committed prefix
requires a positive target reset; partial forwarding requires the complete
synthetic entity with exactly eight engine-inspected bytes. At/under controls
forward eight/seven bytes. All cases preserve the healthy peer and follow-up
on the original TLS connection and independent native cleanup.

These new cases require fresh host qualification. The progressive Apache path
has no supported fixture that withholds original output until P4 EOS, so a
precommit P4 deny remains unqualified. A real API fault is a separate outstanding
H2 obligation: the existing `apache-i12/acceptance/fault_boundary.c` and
`build_observed_module.py` provide an instrumented test-module path with its own
source/build/capture receipts. Such a module cannot be substituted for the
native component-record module used by this adapter. Upstream reset, native
limit rejection and a rule deny retain distinct causes.

The canonical no-CRS event, case-result and aggregate P4 schemas now retain
explicit `off` alongside historical `minimal`, `safe` and `strict`. The case
CLI preserves this mode from native metadata. Unknown modes remain rejected;
the schema change does not qualify a host intervention or infer an action.
Canonical case normalization also retains explicit `off` from that metadata.

Canonical Off proofs name the original response artifact `client_entity_artifact`
in their file and digest maps. Raw ingress retains its native `body` key; the
collector verifies it before projection. The projected verifier requires the
alias in both maps, rejects duplicate or missing names, and reopens the original
entity for digest and expected-byte verification. The source publisher's payload
filter remains unchanged. Sentinel and deny regression cases pass the real
source-payload validator and reject altered original bytes or claimed digests.
