# Change record for Apache H1 collector and proof binding

**Language:** English | [Deutsch](20261202-04-apache-h1-collector-proof-followup.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | `20261202-04-apache-h1-collector-proof-followup` |
| UTC date | 2026-12-02 |
| Framework delivery base revision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Retained follow-up revision | `2fb505234ef1ef9c0d45de9ea0cce9f361e7fbb0` |
| Issue or pull request | [Framework PR #223](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/223), following merged [Framework PR #209](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/209) |

## Motivation and problem statement

The Apache H1 smoke summary expected YAML basenames although two Phase 4 fixtures publish different runtime case IDs. The additional FirstByte child inherited the launcher's output channel and could lose its diagnostics when that channel closed. Its error could also replace an earlier stage failure.

The generic protocol gate required an intervention event for the Off sentinel, whose dedicated original proof intentionally establishes the absence of that event. Event-bound Off deny evidence also needed a source field that the generic client-identity gate rejected. Review then reproduced false acceptance through alternate case-ID fields, a mismatched canonical source, and canonical decision or catalog metadata that contradicted an otherwise valid original proof.

A later supplemental MIME diagnostic on Framework `95a36485b592677fef795cce7bcc8b23e0b72611` stopped with Exit 77 before HTTPD startup: the Apache harness supplied `--body-marker`, but the synchronized MIME helper's CLI did not accept that option. This exposed a Framework invocation mismatch; it did not measure a connector MIME decision.

## Affected components and security boundaries

This Framework change covers `connector_suite/adapters/apache/harness/run_apache_smoke.sh`, `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh`, `connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache_phase4_content_type_synchronized_upstream.py`, `ci/checks/catalog/no_crs_baseline.py`, their focused tests, and generated inventory/archive bindings. The boundary is evidence identity and publication: case, run, source, request, protocol, decision, original artifact authority and digests must agree before a PASS is retained. The change does not modify connector product source, the Parent gitlink or MRTS.

## Acceptance criteria

- The selected runtime IDs reach the strict summary completeness guard; missing, duplicate and unexpected results still fail.
- FirstByte output is retained through the existing sanitizer, and a previous stage error survives a later child failure.
- Valid Off sentinel and deny proofs pass their dedicated HTTP/1 checks; wrong source/run, identity aliases, catalog values, decision fields and transactions fail consistently during final validation.
- Every actual Framework case writer receives exactly one explicit validated output authority; misplaced copies and missing, wrong or duplicate arguments fail the regression test.
- The MIME helper accepts the two registered body markers, preserves the omitted-marker default, forwards the selected bytes after the synchronization barrier, and rejects an unknown marker before publishing a listener.

## Alternatives considered

Dropping the summary completeness guard, fabricating an Off sentinel event, omitting source binding or relaxing payload redaction would weaken the evidence contract. Changing a global literal count from four to three would preserve a brittle test. The selected approach uses runtime metadata, the existing original-proof verifier and captured arguments from the three actual writers.

## Implementation decision

Resolve selected IDs with `runtime_case_id(load_case(...))`. Capture FirstByte stdout/stderr in run-local files, append them to the existing raw stage logs for sanitization, and preserve the first nonzero stage status. Route only the dedicated Apache Off contracts through their original-proof validator. Resolve accepted `case_id`, `case` and `name` inputs before the source check; repeat run/source binding in final consistency validation. Bind Off deny action, mode, commit and transaction metadata to the reopened, hash-checked native event, and bind phase/rule metadata to the catalog. Admit the event-bound source field only when that dedicated proof validates.

The current Framework master is integrated as a dependency. Generated source bindings are refreshed through the native inventory and archive tools. The stable inventory-selected completeness-test name is retained with its expanded missing/duplicate/unexpected assertions.

The MIME CLI admits only `no-crs-response-body-marker` and `no-crs-phase4-exec-sentinel` through `--body-marker`; omission retains `no-crs-response-body-marker`. The selected UTF-8 bytes become the synchronized upstream's later chunk. Existing MIME, timeout, control-root, pause/release, EOS and evidence rules remain in force.

## Changed files and tests

Focused coverage includes `test_apache_smoke_case_output_root.py`, `test_native_first_byte_shell_environment.py`, `test_result_identity_contract.py` and `test_apache_off_proof.py`. The writer test executes `case-info`, `request-window` and `materialize` with argument capture. Nine mutations remove, change or duplicate each writer's authority; a copy elsewhere cannot satisfy that writer's contract. Off regressions exercise accepted identity aliases, canonical source/run mismatch, modified decisions/transactions, catalog phase/rule mismatch, and legitimate eventless sentinel/event-bound deny controls.

`test_apache_phase4_content_type_synchronized_upstream.py` starts the real helper CLI and reads its original chunked HTTP/1 wire output for omitted/default/sentinel marker inputs. It checks the custom MIME header, 17-byte prefix while paused before EOS, marker absence before release, exact final chunk bytes, completed server evidence without persisted payload, and closed listener. Unknown input exits 2 without publishing control files.

The Apache example-guidance regression now follows the current EN/DE configuration table and generated-reference links. It checks progressive bucket forwarding and Safe log-only behavior in the concise examples, and retains the stricter no-wait-for-EOS and terminal-EOS-only retention assertions in the generated references. Whitespace normalization avoids coupling semantic guidance to Markdown line wrapping.

## Commands and results

The on-demand `test_apache_phase4_config_defaults.py` compiles `apache_phase4_config_probe.c` against the selected external Parent's actual Apache resolver header and Common configuration/status sources. Five native primitive checks cover an unmerged unset mode resolving to Off, all explicit modes, Safe/Strict parent inheritance through an unset child, explicit child Off override, and merged default Off. Byte snapshots verify that resolution and merge preserve the input configurations. A temporary wrong-default header mutation compiles but fails the unmerged-default check. These checks cover configuration semantics; fresh Parent host evidence remains required.

| Procedure | Exit | Observed result | Run-scoped reference |
| --- | --- | --- | --- |
| Focused writer-root module | 0 | 8 tests passed, including captured arguments and nine negative mutations | `writer-oracle-plan.md` |
| Focused Off module and neighboring collector modules | 0 | 29 Off tests passed; 65 collector tests OK with 3 existing skips | `off-source-guard-plan.md` |
| New Off regressions against the retained old collector | 1 | 14 assertion failures and no errors demonstrate the original gaps | `off-source-baseline-red.json` |
| Historical v8 original-proof revalidation | 0 | Legitimate sentinel and all three deny identity forms accepted; wrong source, decision and catalog mutations rejected | `off-source-native-v8-recheck.json` |
| Native inventory/archive/catalog and integration checks | 0 | 8 checks passed; 110 focused tests OK with 3 existing skips; active inventory 100/100, catalog 168 | `resume-master-integration-checks/receipt.json` |
| Synchronized MIME helper CLI module | 0 | 8 tests passed; real loopback CLI/wire, both registered markers/default, pause/release/EOS, cleanup and invalid-input checks; both changed files parse successfully | `mime-cli-fix-plan.md` |

The references are relative to the retained task run `chat04-apache-20261129.pgnh2j`. Its transition report `apache-fallledger.md` records later source freezes and host evidence. These entries describe the observed local source/proof checks; later evidence retains its own revision and run identity.

Canonical status readback requires Apache Off run/source binding for a claimed PASS, live execution, or a retained Off proof. Unexecuted catalog placeholders without proof do not claim that evidence and therefore need no run/source fields. Regression checks retain rejection of missing or foreign bindings for all three evidence claims, preserve inactive rows, and exercise completed client-observation finalization and readback.

## Security impact

The repaired paths prevent inconsistent evidence from being promoted to canonical PASS. Originalproof replay covers the source-alias bypass and the alternative metadata-mutation paths, with legitimate controls. Artifact authority, digest verification, request windows, payload redaction and the sentinel's negative event witness remain enforced. The findings concern Framework evidence integrity; they do not establish an exploitable HTTP product vulnerability.

## Documentation and runtime evidence

This paired record documents the Framework changes. Every native result retains its exact Parent/Framework revisions and original bundles. The completed r15 qualification below applies only to Parent P5 `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` / Framework F4 `0033f1c8936bd9b5c5dc6484e84acde5d61f5fcf`; later Product/Framework bindings require their own qualification. The following earlier preparation and repair paragraphs are historical snapshots, including their then-pending gates, rather than current delivery status.

**P11/F-final Cloud follow-up, 2026-12-03:** On exact Framework head `ca29c5c0a7286f5daeed7a75a3eaaa5c26962bdc`, SonarQube Cloud reported Quality Gate OK but `new_violations=1`, `new_code_smells=1`, `new_bugs=0`, and `new_vulnerabilities=0`. The sole open `python:S1192` issue points to `ci/checks/catalog/no_crs_baseline.py` in the Apache Off source-revision validator. The same 40-or-64-character lowercase revision pattern appeared in three validators. `SOURCE_REVISION_HEX_PATTERN` now holds that exact pattern; each `re.fullmatch` call, string conversion, and failure branch remains unchanged. The maintained inventory and archive are regenerated. The resulting candidate still needs a fresh exact-head Cloud 0-new-Issue/Quality-Gate result and native H1/H2 qualification. Quality Gate OK on F-final did not satisfy the user's 0-new-Issue condition.

**Completed r15 qualification, 2026-12-03:** H1 passed 21/21 selected identities, launcher Exit 0 and separate original-evidence checker Exit 0. H2 passed 15/15 with all four original stages Exit 0, 15 verified case cleanups, no forced cleanup and no open listener. Strict retained an 18/45-byte target prefix before `RST_STREAM` code 2; peer and follow-up each returned HTTP 200/26 bytes on the same h2 connection. This does not establish general prevention of disclosure. All four supplemental groups passed their four stages. The five scoped ACLs were restored byte-identically to baseline SHA256 `e6c5d7d28cbdca2ba0a8131e9745f7ffef0827556c030a70bb3a1377e9c4a167`; final cleanup observed 81 ports, 0 busy and 0 live task processes. Corrected independent audit `r15-final-independent-audit-after-strict-fix.json` passed. Its first NOT_VERIFIED receipt remains retained: an extra auditor constraint was too strict and its correction received independent review; original runtime validators and evidence were preserved.

For exactly P5/F4, Parent CI completed 59 checks (54 success/5 skip), 25/25 workflows and 6/6 required checks; Framework completed 21 checks (18 success/3 skip), 14/14 workflows. Both primary Cloud analyses reported 0 new Issues and Quality Gate OK. `r15-current-head-ci-cloud.json` retains the exact analysis revisions and results. These receipts are under retained run `chat04-apache-20261129.pgnh2j`; they do not qualify a later head. Cleanup is a point-in-time observation.

The MIME CLI repair is integrated as `88f0c7de5314765b5e5fdafec18ec7b9308e9401`. Its helper-only loopback tests establish the CLI/fixture contract. The earlier failed MIME diagnostic remains retained; native H1/H2 and supplemental MIME evidence must be freshly bound to the subsequent clean Framework source freeze and selected Parent revision.

**Native analysis recipe follow-up:**

The complete hosted 86-source capture subsequently passed at Framework `e7cd8206a7f8d8ab4c2baba51a7208c1e0d39752`, but the immutable private diagnostic action still required the older Product fixture `ad4b6b62073a647a1d9497525224836b8f06affa` and rejected the selected `eef14ff1a99fb3d18e05f991d581115581861731` before scanner startup. Update that exact fixture boundary and explicitly reject the retired revision in the offline test. Pin the reviewed action-source commit `8492e9dd4d3a1ccedf33bd74da892b2867674c24` through the canonical source, frozen implementation digest and native workflow/lock generator. Permit generator migration only from the actual previous `ed2de63098effb27933506a043cc7c55b7620568` role; unrelated and older roles remain rejected. The offline diagnostics, caller and migration controls verify this preparation. A fresh hosted scan and current-head Cloud 0-new-Issue/Quality-Gate result remain required; no local Sonar scan was run.

The newer Product input also exposed obsolete fixture accesses to `authorization_service.runtime_lock`. The HTTP request-stream fixture initializes and destroys the actual `callback_lock` used by the current shared callback path. The two direct Traefik session fixtures remove obsolete mutex lifecycle calls because the Product now gives each session one worker owner and synchronizes shared runtime events inside Common; these fixtures invoke no worker-admission lifecycle. Their decision and error assertions remain intact. All 86 current native units compiled through the existing capture recipes with C17/C++17 and the unchanged warning contract against Product `eef14ff1a99fb3d18e05f991d581115581861731`, using retained independent SDK/NGINX development headers outside the live Apache build cache. This is object-compilation evidence. Additional runtime checks exposed an existing dispatcher configuration expectation mismatch and a missing companion-test support-header include path; neither is reported as a passing runtime check.

The PR analysis stopped before scanning because the closed native recipe inventory omitted the new `apache_phase4_config_probe.c`. Add this maintained source to the existing C17 compile capture and require the exact 86-source inventory in the offline analysis contract. The probe consumes the selected Product's real `msc_config.h`; the analysis workflow and its closed workflow oracle therefore pin the accompanying Product revision `eef14ff1a99fb3d18e05f991d581115581861731` containing that resolver. Exact Product checkout and compiler-record guards remain enforced. No source exclusion, synthetic resolver, warning suppression or Quality Gate change is introduced.

The 21 offline Sonar analysis-contract tests passed after the inventory repair. The new probe also produced a nonempty object through the existing analysis compiler arguments with C17 and `-Wall -Wextra -Werror` against the selected Product headers. These are local preparation checks; the complete hosted compile capture and Cloud analysis remain required for the eventual PR head. At that preparation stage, local Sonar scans were suspended by the user; the later Secrets scans resumed.

**Cloud finding corrections:**

The hosted analysis on Framework `5aaf7931bff9ca46aca29692dc8881f5dc0ebfc5` completed after all 86 native sources compiled and reported six new Issues: one bug and five code smells, with Quality Gate ERROR. Four findings affected the Apache configuration probe (`c:S954`, `c:S5000`, and two `c:S1659`); the collector exceeded the cognitive-complexity limit (`python:S3776`), and the shell case selector used a positional parameter directly (`shell:S7679`). These are observed results for that revision; the corrections below require another hosted analysis.

The configuration probe now includes the real APR pool header before Apache's configuration header, obtains the APR flags through `apr-1-config`, compares all 14 named configuration members instead of structure padding, and declares each configuration snapshot separately. The five focused regression tests retain all nine default/inheritance scenarios; mutation checks reject changes to each of the 14 members. All 86 native sources compiled again with the existing strict capture recipe. The collector extracts only its existing reserved-client-field check into a helper, preserving the Apache Off source-revision/protocol exception and the same error text; 29 Apache Off tests, 59 identity/migration tests and 512 old/new behavior comparisons passed. The shell selector assigns its case path to a named POSIX shell variable before passing it to Python; eight harness tests and both shell syntax checks passed. These checks do not replace native H1/H2 acceptance.

The separate canonical-pin test format correction consisted of two CI-requested line wraps and the generator-owned archive digest. Its Python AST was unchanged; 14 focused tests, the maintenance generator and active 100-case admission passed. Local Ruff was unavailable at that preparation stage; later P5/F4 CI passed as stated above. Inventory and archive changes are produced by the maintained native generators. Local Sonar scans were suspended at that preparation stage; Cloud results retain their exact recorded revision. The user later resumed the mandatory Secrets scans.

## Checks not run

The earlier record preparation and the six-finding Cloud result on Framework `5aaf7931bff9ca46aca29692dc8881f5dc0ebfc5` are historical. The later P5/F4 pair completed the native H1/H2, supplemental, CI and Cloud qualification stated above. No Framework sanitizer build is claimed here. Local Sonar Secrets scans resumed by later user instruction. Every subsequent PR head requires its applicable CI, SonarQube Cloud and native evidence independently; this record does not predict those results.

## Limitations and residual risk

**Latest source synchronization:** Parent candidate `1985ee990150e25d638ac3bb05c1249c47d3f0d8` integrates master `70bec7f0ec53da41ae81e6096a376e7fe4208359`. Its new Common run-only provenance API is outside the Apache APXS source list; the task's four Apache source changes remain intact. Framework master `1b8a0905ea503240e471d5acece7e90890d4cfdf` remains integrated with its shared status/collector additions, and the generated inventory/archive were regenerated. The selected Apache H1 contract still contains 21 required cases; missing selected cases remain failures, with no `NOT_EXECUTED` suppression. The private Action fixture, workflow and oracle now bind the exact Parent candidate and reject retired `b75bce10cd96229a02223517d8d92e6f48f7680e` and earlier revisions. Local Secrets scanning has resumed. Fresh current-head CI, Cloud and host acceptance remain required.

`full-lifecycle-apache`, canonical evidence validation and TLS-ALPN H2 original-bundle validation are distinct evidence layers, passed for the exact r15 pair above. A historical PASS or local test does not qualify another revision. Strict reset evidence retains actual received bytes and same-connection peer/follow-up observations; no general prevented-disclosure or precommit-deny claim follows. Controlled engine-error probes use separately instrumented modules. Retained sanitized projections and client artifacts preserve their documented evidence boundary.

## Final diff and review status

This EN/DE record follows Framework PR #223 through source, generated metadata and Product-binding changes. The completed r15 results stay on P5/F4; subsequent exact heads are evaluated separately. Local source checks and independent Action implementation review precede each immutable pin. No merge or Parent gitlink update is implied. Documentation, whitespace checks and original receipts are retained in external task evidence; no secrets, raw payloads or unreviewed logs are copied into the record. The synchronization entries below retain the revision history and their preparation-time requirements.


**Historical master integration:**

Merge Framework master `3d7ac0666e924a1cb36118b3efa6a1e93e48c3be` into this PR without rewriting its history. Preserve the upstream inventory scenario attestations and parser fuzzers, then regenerate the active source bindings and archive. The combined native capture contract contains 89 sources: the Apache configuration probe and all three new upstream parser fuzzers remain included. Pin the Product fixture to `361cdfca9b96a093cd7dbe2474de2b18ba26b199`, which incorporates current Parent master and preserves the Apache resolver. Update the private diagnostic action guard and reject the retired Product fixture explicitly. Fresh CI, Cloud 0-new-Issue/Quality-Gate and exact-pair host acceptance remain required for the resulting heads.


**Product metadata synchronization:** Parent master advanced through metadata-only submodule update `e6006ddb5e086ef9d2e89e923cf5f04c795db94e` and documentation/policy update `4a3b358723a26f18ee67f11ecc1800019f7fc68d`. Their integration into the Product PR produces `d4d06a833d710fc15ebf01095945474f8bd49864`; the Apache and Common source trees remain byte-identical to `361cdfca9b96a093cd7dbe2474de2b18ba26b199`. Bind the exact Product fixture, private diagnostic guard, workflow oracle and generated immutable action role to this successor, rejecting the retired Product fixture. This metadata synchronization does not extend prior runtime claims to a new revision; fresh current-head CI, Cloud and host qualification remain required.

**Product source synchronization:** Parent master subsequently added a Common capacity-test formatting assertion and SPDX/upstream comment headers across Apache and Common, with an additional lint check. The Product candidate `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` incorporates master `d53dff08949dcf5e73bbd01fad951eea8438b589`. Its source hashes differ from the earlier pair; its runtime, CI and Cloud acceptance is not transferred.

**Product report synchronization:** Product successor `6150f1825d34bb9c9d108df29e87aaa5c276d144` integrates master `7c498c19b16e280bb7973491a25339b2e3f56f49`, which updates report retention, generated-output ignores and one lint prerequisite. Bind the exact fixture, diagnostic guard and workflow oracle to this successor; explicitly reject retired `9fb3b786949cb0be92cdec9b49c2dfba3ae34d01` in the offline test. Preserve all argument, warning, deadline and source-identity controls. The completed r15 acceptance remains bound to its original P5/F4 revisions; no runtime, CI or Cloud result is relabeled for this successor. Fresh qualification remains required for the resulting exact heads.

**Subsequent master synchronization:** Framework master `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` is integrated, retaining its HAProxy runtime-source reader; the two conflicting inventory/archive outputs were regenerated from combined sources. The execution graph remains unchanged. Product candidate `050b50b7a5bf163738ce8ba652b3a4d0a6f0c08a` incorporates Parent master `5e2199dc84c2848bf05251307acdb6b2c4b9a441` and a documentation follow-up that clarifies revision-bound acceptance. Bind the exact fixture, diagnostic guard and workflow oracle to it and reject retired `8b668a00b5567fec1b86222e5283a3ea7da3227d`. Preserve the existing diagnostic controls and separate immutable Action review/pin sequence. Earlier native, CI and Cloud acceptance remains revision-bound; the resulting exact heads require fresh qualification.
