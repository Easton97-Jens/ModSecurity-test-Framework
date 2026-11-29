# Lighttpd patched Strict lifecycle

**Language:** English | [Deutsch](20261129-03-lighttpd-patched-strict-lifecycle.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-03-lighttpd-patched-strict-lifecycle |
| UTC date | 2026-11-29 |
| Framework base revision | `ed2de63098effb27933506a043cc7c55b7620568` |
| Issue or pull request | Pre-publication review on `codex/lighttpd-h1-framing-strict-20261129` |

## Motivation and problem statement

The patched Lighttpd lifecycle runner covered Safe P4 but lacked a canonical Strict postcommit case. The collector also omitted the existing Strict case ID from the guard that rejects later technical failures.

## Affected components and security boundaries

Framework patched lifecycle runner, probe, result writer, profile resolver and collector. Parent H1 abort implementation is an external dependency. Preserve trusted namespace admission, source/run/transaction binding and raw host-event validation. Parent gitlink unchanged; MRTS read-only.

## Acceptance criteria

Select the existing Strict catalog case without verified capability promotion; observe a client prefix before upstream completion, incomplete declared entity followed by EOF, correlated host abort, and healthy follow-up. Reject missing/mismatched evidence and later technical faults. Retain the existing Safe case.

## Alternatives considered

A bounded connector diagnostic alone does not integrate canonical Framework selection. Marking capabilities verified without the canonical host run would overstate evidence. Bypassing namespace admission was rejected.

## Implementation decision

Run a separately configured Strict host after the Safe host inside the admitted namespace, using a bounded synchronized upstream/client probe and fail-closed writer. Make late_intervention_abort selectable as implemented_not_asserted. Carry the explicit Strict result row through generic collector ingestion and apply normal-outcome technical-fault precedence to the Strict case ID.

## Changed files and tests

`run_patched_full_lifecycle.sh`, `write_patched_lifecycle_results.py`, new `patched_strict_probe.py` and `test_patched_strict_probe.py`; lifecycle `resolve-full-lifecycle-profile.py` and `test_full_lifecycle_profiles.py`; `collect-no-crs-source.py` and `test_collect_no_crs_source.py`. `connector_suite/adapters/lighttpd/tests/test_patched_host_contract.py`: corrected Framework path resolution and Strict source-contract expectations.

## Commands and results

All commands ran through RTK using the Framework-owned Python environment.

| Command or procedure | Exit code | Result | Evidence |
| --- | --- | --- | --- |
| Focused full-lifecycle profile unittest suite | 0 | 8/8 passed | Strict profile worker results |
| `rtk bypass "${PYTHON}" -m unittest -v modsecurity_connector_tests.test_collect_no_crs_source` | 0 | 42 passed, 3 trusted-tree skips | `strict-collector-full-v2.log` |
| `sh -n` on patched lifecycle runner | 0 | Syntax passed | Runner worker results |

`rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.harness.test_patched_strict_probe`: exit 0, final helper 9/9 passed in 7.106 seconds (`patched-strict-helper-get-final.log`). Final combined command `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.harness.test_patched_strict_probe adapters.lighttpd.tests.test_patched_event_validation`: exit 0, 21/21 passed in 42.783 seconds (`patched-strict-combined-final.log`). Shell syntax, AST and diff checks passed. `rtk make check-change-records check-bilingual-docs check-doc-links PYTHON="${PYTHON}" PYTHON_ENV_AUTO=0`: exit 0; record structure, bilingual/variable documentation and links passed (`framework-strict-docs-check-v2.log`).

Final command `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.tests.test_patched_host_contract.PatchedHostContractTest`: exit 0, 34 total tests, 32 passed and two namespace skips in 5.745 seconds; no remaining class failures. Log: `patched-host-paths-class-v2.log`.

## Security impact

Collector regression reproduced all six later-fault precedence failures before correction: engine_error, host_error, timeout, short_write, upstream_reset and status:error. Legitimate abort alone remains eligible; later faults cannot preserve PASS. Namespace and event-binding gates remain required. No new Sonar pass is claimed under the user suspension.

## Documentation and runtime evidence

This EN/DE pair and the short added section in `connector_suite/adapters/lighttpd/harness/README.md` and `README.de.md` document the Framework integration. External Parent Candidate4 bounded native H1 evidence observed Strict 21/49 declared bytes, EOF and healthy follow-up. The earlier helper report under `chat08-patched-strict-probe-20261129/control/` is withdrawn as a PASS: stronger raw-event validation found a same-transaction protocol_error/status:error on its OPTIONS follow-up despite HTTP 200. The replacement bounded native run at `chat08-patched-strict-probe-20261129/control3/result.json` passed with fresh same-context preflight under UID/GID 33: Strict delivered 22/50 bytes then clean EOF and a correlated host abort; an independent ordinary GET returned its complete known 20/20 bytes with correct Content-Length, SHA-256, EOF, distinct host transaction identity and no raw technical fault. The host remained alive and was stopped. The raw Strict event retains eos_seen=false because abort occurred during body append; no Strict EOS is claimed. The prior independent Candidate4 21/49 diagnostic remains valid. This is bounded evidence, with canonical_qualification=false.

## Checks not run

Initial normal-context gate probe `rtk bypass unshare --user --map-root-user --mount --pid --fork /usr/bin/true` exited 1 with Operation not permitted. Canonical full-lifecycle host execution remains unavailable in that namespace environment. Full CI/current-head Quality Gate has not run. Record structure, bilingual documentation and links passed in the Make invocation documented above.

## Limitations and residual risk

H1 selection only; H2/H3 remain unavailable. implemented_not_asserted is not verified. Three collector tests require a clean trusted tree/regular common.sh and were skipped in this modified checkout. Parent abort behavior still requires exact-source canonical host evidence.

## Final diff and review status

Pre-publication review snapshot: the candidate is locally committed and rebased onto trusted Framework master `ed2de63098effb27933506a043cc7c55b7620568`; the integration follow-up is locally validated. The coordinator reviewed the source, pin and validation changes. Publication, current PR checks and merge have not been established by this record. Record parity, structure, bilingual documentation, links and whitespace passed. Parent gitlink and MRTS are unchanged. No raw payloads, credentials or sensitive logs are recorded.


**Current delivery candidate.**

The user selected delivery of candidate corrections while canonical acceptance remains open. The initial delivery validation used Framework base `e69e60b36fd754f64388b8c631f6492853a19dbe`; the post-bootstrap stage below supersedes that base. The Framework capability validator requires exactly `implemented_not_asserted` for the 14 implemented H1/P4 candidate capabilities; its regression rejects `verified` and `not_implemented`. Inventory source bindings and the specialist archive were refreshed through the native generator; active selection and offline exceptions are unchanged. Focused probe/host/profile/collector tests: 96 total, 91 passed, five skips (two namespace and three gitlink/trusted-tree prerequisites). Log `framework-patched.log`. Complete documentation checks and shell syntax passed. Canonical Stock attestation, the canonical patched host run and genuine engine API failure evidence remain open.

Capability contract suite including the H1 candidate regression: 19/19 passed (`framework-capabilities.log`).

After the separate trusted bootstrap PR, the unpublished candidate was transferred onto Framework master `ed2de63098effb27933506a043cc7c55b7620568`. Hosted analysis uses immutable Parent `ad4b6b62073a647a1d9497525224836b8f06affa`; the token-bearing workflow references only the already merged private action at `ed2de63098effb27933506a043cc7c55b7620568`. Source contract, native pin synchronizer and generated lock remain exactly bound. The Common adoption check requires the matched H1 abort export and recorded host action; `late_intervention_abort` and `abort_connection` remain exactly `implemented_not_asserted`. Negative tests reject missing module/core APIs and capability promotion. Workflow/security contracts: 43/43; offline action diagnostics: 44/44; native action pins and permissions passed. No local Sonar preparation or analysis ran.

Latest probe/host/profile/collector validation against stable Parent `75a1e550c3b19f3960f46c26e3705a4b8d14dc94`: 97 total, 92 passed, five unchanged namespace/trusted-tree skips. The additional Common adoption regression passes, including negative API and promotion mutations.

PR #205: both hosted CI lint failures at the first head shared one cause: the canonical action-provenance negative test replaced an obsolete SHA and therefore did not change the source. The mutation now uses the exact reviewed `COMMIT` constant and first requires its presence in the source. Corrupted provenance remains rejected; no workflow gate is weakened.

The subsequent hosted archive check detected the changed source digest of this negative test. The specialist archive was refreshed through the native generator; exactly one source digest changed, with active selection and test definitions unchanged.

Hosted native compilation then stopped before the scanner at the existing HAProxy I10 caller fixture: the updated immutable Product fixture contains three event helpers missing from the closed extraction inventory. `write_optional_late_event`, `is_optional_late_event` and `record_event_failure` are now extracted as exact productive definitions before `write_event`. The ordinary focused C17/-Werror unittest first reproduced the missing declarations; compilation and the caller matrix passed after the addition. Product code, warnings and host stubs were unchanged. This repairs the dependency closure of the Product fixture transition required for Lighttpd.

The complete focused HAProxy I10 caller class then passed 4/4 methods in 122.836 seconds, including mode/commit/reentry coverage and negative redirect, Strict transport and boundary mutations (`framework-haproxy-i10.log`).

After publication of the helper-closure fix, PR workflows were absent because the meanwhile merged Framework PR #197 introduced conflicts in the two generated test metadata files. Master `4a8f645ccfcabf57b0e51492d798ee67f3c947a4` was integrated without rewriting published history. Its active executions and offline exceptions are fully preserved; task source digests and the specialist archive were regenerated natively from this combined tree. Independent collector changes from both tasks are retained. An earlier green CI result does not verify the new merge head.

The full hosted native build passed at PR head `810e23aa48539df1d4aee27e1641b238a5659751`. Bound SonarCloud readback reported Quality Gate `OK`, zero hotspots and 13 open PR issues; the requested zero condition was therefore unmet. The harness correction extracts the unchanged prefix, acknowledgement and EOF read steps from the Strict probe and the identity check from the writer. Deadlines, byte bounds, technical-failure rejection and raw EOS metadata are preserved. The pause filename is centralized and an unused binding is removed. The shared transaction-ID pattern uses `\d` with `re.ASCII`; regressions reject Arabic-Indic and fullwidth decimal digits in the probe and both writer identities. Focused probe/host/profile/collector validation: 98 total, 93 passed, five unchanged namespace/trusted-tree skips in 19.356 seconds (`framework-patched.log`). A new hosted analysis proving zero issues remains pending for this follow-up. Canonical Stock and patched acceptance remain open.

After the Cloud corrections, Framework master `5dd49e2443fb9bac4bac8e4654eec3eaa325107d` from PR #203 was also integrated without rewriting published task history. Conflicts again affected only generated test metadata; the new master active executions and offline exceptions were retained and task source digests regenerated natively. The collector retains both the new NGINX invocation-receipt checks and Lighttpd Strict failure precedence. CI and Cloud acceptance must verify the resulting new PR head.

Exact Cloud readback at head `0601eb015b661b68eba80624576d40561cfb55b0` reported Quality Gate `OK`, zero hotspots and one remaining issue (`python:S3776`, Strict writer 16/15). The smallest follow-up extracts only the existing expected fixture-field check, including exact type comparison and identical error text, into a helper. Target/follow-up fault precedence, identity binding, event selection and raw EOS projection are preserved. A new hosted analysis proving zero issues remains pending; canonical Lighttpd acceptance remains open.

Focused validation of this final helper extraction passed with 98 total tests: 93 PASS and five unchanged namespace/trusted-tree skips in 16.768 seconds (`framework-patched.log`).

During the final writer correction, Framework master advanced to `ccc827686c20f4a7d7097edb148326e47b715129`. Normal merge integration retains the new B1 native entry with its exact `RUNTIME_SOURCE` binding, all 80 default executions and 1,150 offline exceptions including the five new AWK staging entries and expanded Python staging cases. Lighttpd and HAProxy extraction closures are preserved. The ordinary HAProxy caller control passed; the new B1 fixture compiled and linked but failed `independent_overlap` when executed against the selected Parent (0; the other three attributes 1, 96 transactions). B1 is therefore explicitly not reported as PASS; its upstream record requires the separate Parent B1 runtime implementation, while the selected older runtime serializes connection callbacks. Its test, source and gates are unchanged. The new hosted CI/Cloud state requires separate verification.

All twelve PR CI workflows subsequently passed for head `7b0e9aeceebebf70732a5e8f29c737bd4ba3971b`. Exact SonarCloud readback on 2026-11-29 at 15:05:26 UTC reported Quality Gate `OK`, zero open issues and zero hotspots. The two subsequently merged Framework changes #199 and #206 were integrated together from master `2eb250a3ec35d80df5380ff9aea09701864ff535` through a normal merge; their Envoy/H2 sources are unchanged. Conflicts were limited to generated test metadata, regenerated natively from the complete current selection. The combined new PR head requires its own fresh CI and Cloud evidence; canonical Lighttpd host acceptance remains open.
