# Change record for Apache H1 collector and proof binding

**Language:** English | [Deutsch](20261202-04-apache-h1-collector-proof-followup.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261202-04-apache-h1-collector-proof-followup` |
| UTC date | 2026-12-02 |
| Framework delivery base revision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Retained follow-up revision | `2fb505234ef1ef9c0d45de9ea0cce9f361e7fbb0` |
| Issue or pull request | Follow-up to merged [Framework PR #209](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/209); no new PR assigned at record preparation |

## Motivation and problem statement

The Apache H1 smoke summary expected YAML basenames although two Phase 4 fixtures publish different runtime case IDs. The additional FirstByte child inherited the launcher's output channel and could lose its diagnostics when that channel closed. Its error could also replace an earlier stage failure.

The generic protocol gate required an intervention event for the Off sentinel, whose dedicated original proof intentionally establishes the absence of that event. Event-bound Off deny evidence also needed a source field that the generic client-identity gate rejected. Review then reproduced false acceptance through alternate case-ID fields, a mismatched canonical source, and canonical decision or catalog metadata that contradicted an otherwise valid original proof.

## Affected components and security boundaries

This Framework change covers `connector_suite/adapters/apache/harness/run_apache_smoke.sh`, `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh`, `ci/checks/catalog/no_crs_baseline.py`, their focused tests, and generated inventory/archive bindings. The boundary is evidence identity and publication: case, run, source, request, protocol, decision, original artifact authority and digests must agree before a PASS is retained. The change does not modify connector product source, the Parent gitlink or MRTS.

## Acceptance criteria

- The selected runtime IDs reach the strict summary completeness guard; missing, duplicate and unexpected results still fail.
- FirstByte output is retained through the existing sanitizer, and a previous stage error survives a later child failure.
- Valid Off sentinel and deny proofs pass their dedicated HTTP/1 checks; wrong source/run, identity aliases, catalog values, decision fields and transactions fail consistently during final validation.
- Every actual Framework case writer receives exactly one explicit validated output authority; misplaced copies and missing, wrong or duplicate arguments fail the regression test.

## Alternatives considered

Dropping the summary completeness guard, fabricating an Off sentinel event, omitting source binding or relaxing payload redaction would weaken the evidence contract. Changing a global literal count from four to three would preserve a brittle test. The selected approach uses runtime metadata, the existing original-proof verifier and captured arguments from the three actual writers.

## Implementation decision

Resolve selected IDs with `runtime_case_id(load_case(...))`. Capture FirstByte stdout/stderr in run-local files, append them to the existing raw stage logs for sanitization, and preserve the first nonzero stage status. Route only the dedicated Apache Off contracts through their original-proof validator. Resolve accepted `case_id`, `case` and `name` inputs before the source check; repeat run/source binding in final consistency validation. Bind Off deny action, mode, commit and transaction metadata to the reopened, hash-checked native event, and bind phase/rule metadata to the catalog. Admit the event-bound source field only when that dedicated proof validates.

The current Framework master is integrated as a dependency. Generated source bindings are refreshed through the native inventory and archive tools. The stable inventory-selected completeness-test name is retained with its expanded missing/duplicate/unexpected assertions.

## Changed files and tests

Focused coverage includes `test_apache_smoke_case_output_root.py`, `test_native_first_byte_shell_environment.py`, `test_result_identity_contract.py` and `test_apache_off_proof.py`. The writer test executes `case-info`, `request-window` and `materialize` with argument capture. Nine mutations remove, change or duplicate each writer's authority; a copy elsewhere cannot satisfy that writer's contract. Off regressions exercise accepted identity aliases, canonical source/run mismatch, modified decisions/transactions, catalog phase/rule mismatch, and legitimate eventless sentinel/event-bound deny controls.

## Commands and results

| Procedure | Exit | Observed result | Run-scoped reference |
| --- | --- | --- | --- |
| Focused writer-root module | 0 | 8 tests passed, including captured arguments and nine negative mutations | `writer-oracle-plan.md` |
| Focused Off module and neighboring collector modules | 0 | 29 Off tests passed; 65 collector tests OK with 3 existing skips | `off-source-guard-plan.md` |
| New Off regressions against the retained old collector | 1 | 14 assertion failures and no errors demonstrate the original gaps | `off-source-baseline-red.json` |
| Historical v8 original-proof revalidation | 0 | Legitimate sentinel and all three deny identity forms accepted; wrong source, decision and catalog mutations rejected | `off-source-native-v8-recheck.json` |
| Native inventory/archive/catalog and integration checks | 0 | 8 checks passed; 110 focused tests OK with 3 existing skips; active inventory 100/100, catalog 168 | `resume-master-integration-checks/receipt.json` |

The references are relative to the retained task run `chat04-apache-20261129.pgnh2j`. Its transition report `apache-fallledger.md` records later source freezes and host evidence. These entries describe the observed local source/proof checks; later evidence retains its own revision and run identity.

## Security impact

The repaired paths prevent inconsistent evidence from being promoted to canonical PASS. Originalproof replay covers the source-alias bypass and the alternative metadata-mutation paths, with legitimate controls. Artifact authority, digest verification, request windows, payload redaction and the sentinel's negative event witness remain enforced. The findings concern Framework evidence integrity; they do not establish an exploitable HTTP product vulnerability.

## Documentation and runtime evidence

This paired record documents the Framework changes. Native H1/H2 acceptance on the resumed source pair was a separate pending gate at source preparation. The selected external Parent input is `d056959c8c6ee7ff79d816ed6932481c0b58b963`; it requires a fresh native build/snapshot because a compiled registry input changed. Historical v8 proof replay is a validator-layer check and does not qualify that new source pair. Current host results belong in the run-scoped transition report and original bundles.

## Checks not run

This record preparation runs documentation checks only. It adds no native host run, complete H1/H2 acceptance, sanitizer build or hosted CI/Cloud analysis. Local Sonar scans remain suspended by explicit user instruction. Applicable PR CI and SonarQube Cloud checks must evaluate the eventual PR head independently.

## Limitations and residual risk

Fresh `full-lifecycle-apache`, canonical evidence validation and TLS-ALPN H2 original-bundle validation remain distinct acceptance gates. A historical PASS or a local test does not qualify another revision. Strict reset evidence must retain actual received bytes and same-connection peer/follow-up observations; no response-truncation or precommit-deny claim is added here.

## Final diff and review status

This record is prepared with the local Framework source changes and remains bound to their stated checks. The documentation commit contains only the EN/DE pair. Documentation, whitespace and staged-diff checks are recorded in the task's `change-record-plan.md`; no secrets, raw payloads or unreviewed logs are copied into the record.
