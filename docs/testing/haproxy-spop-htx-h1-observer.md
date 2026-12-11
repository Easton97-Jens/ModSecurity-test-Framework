# On-demand HAProxy SPOP/HTX H1 observer

**Language:** English | [Deutsch](haproxy-spop-htx-h1-observer.de.md)

`make on-demand-haproxy-spop-htx-h1 ON_DEMAND_TESTS=1` selects the named `haproxy_spop_h1_observer_v1` route. Its host profile is `spop-htx-h1-test-observer`; the artifact envelope is `generic`. It runs a native observer, reopens its sealed original receipt, creates a run-specific capability manifest, initializes the canonical run, collects the originals and executes finalization plus `validate --check all`.

The target requires clean Parent and Framework checkouts and original manifests from `ci/provisioning/prepare-haproxy-h2-test-build.py` and `ci/provisioning/prepare-haproxy-spop-h2-test-build.py` for exactly the selected revisions. These builders supply transport-neutral owner witnesses used by H1. The target does not provision native components. Original build directories, binaries, transformed sources and the pinned library must remain available for validation. Strict and native response-limit Reject require the Parent's typed MRC1 v3 response-companion implementation and matching peers; v2 fallback is rejected.

Before invoking the Parent target with the explicit Framework root/interpreter, set these run-specific inputs:

| Input | Meaning |
| --- | --- |
| `HAPROXY_SPOP_H1_HTX_MANIFEST` | Absolute original HTX observer build manifest |
| `HAPROXY_SPOP_H1_SPOA_MANIFEST` | Absolute original SPOP observer build manifest |
| `HAPROXY_SPOP_H1_SOCKET_ROOT` | Fresh short private socket directory; longest case socket path must be under 100 bytes |
| `NO_CRS_RUN_ID` | Fresh run identity |
| `RUNTIME_RUN_ROOT` | External raw runtime base |
| `RUNTIME_LOG_ROOT` | Distinct sibling of the raw runtime base |
| `EVIDENCE_ROOT` | External canonical evidence base |

Use the configured external verified-run roots and the required real host execution context. Every selected raw/canonical/socket/log run directory must be fresh. Conflicting full-lifecycle/five-connector/H2 selections and missing or foreign build manifests fail before host execution.

## Seven original cases and eight canonical obligations

The producer executes P1 header denial, P2 body denial, P3 response-header denial, P4 Safe, P4 Off, P4 Strict and P4 native response-limit Reject. Every case has a separate legitimate follow-up request. The closed original set maps to these eight existing canonical IDs:

| Canonical ID | Required original observation |
| --- | --- |
| `allow_without_marker` | Successful legitimate follow-up with its own transaction and cleanup |
| `deny_header_marker_403` | P1 header marker, rule 1100001 and client 403 |
| `deny_request_body_marker_403` | P2 body marker, rule 1100101 and client 403 |
| `phase3_deny_before_commit` | Same-transaction companion P3 decision before response commit |
| `phase4_deny_after_commit_log_only_safe` | Safe owner decision, log-only host action and complete response |
| `phase4_deny_after_commit_abort_strict` | Strict owner decision, unique native abort action and incomplete original response |
| `phase4_body_reject` | Typed native body-limit Reject, bound P4/403 owner EOS and terminal host/client effect |
| `phase4_first_byte_before_response_end` | Original client prefix observed before the held upstream tail is released |

The named catalog descriptor explicitly selects the phase-1 legitimate follow-up for `allow_without_marker`. This is a bounded POST without a marker, with a completed native P2 snapshot and its own response-owner join; the generic catalog GET `/no-crs/allow` is not executed by this named route. The alternate invocation proves the same Allow obligation while preserving its original request bytes and native identity.

P4 Off is an additional producer control. It uses effective host `phase4-mode off` with the disruptive owner rule and owner EOS, rejects any terminal intervention action, forwards the complete entity and completes a legitimate follow-up on the same connection. It does not create a ninth canonical ID.

P1 uses exactly `X-Modsec-Smoke: block`; P2 uses the bounded request-body marker. Their wire status, SPOP transaction and engine phase/rule must agree. The denied target must be absent from the upstream receipt and have an unclaimed HTX context detach, without a response lease or companion claim. A legitimate follow-up must complete its own original SPOP UUID → handle hash → lease → HTX claim/response join and cleanup. Response cases preserve the same-transaction response join.

The prefix barrier binds target path, client port, prefix length/hash and monotonic order: prefix publication, client body observation, tail release, EOS. Missing, foreign, reordered or boolean-only projections fail. Strict and Reject use `H1Client.request_incomplete`; peer EOF and reset remain distinct. Complete entities, malformed framing, send errors, timeout and local deadlines fail. Chunked terminal evidence must include the original framing and prove the missing terminal chunk. The target connection is retired; its legitimate follow-up uses a fresh complete-response client. A socket observation alone keeps `intervention_verified=false`; native action and original engine/owner evidence are independently required. Strict rejects duplicate, conflicting or foreign host actions. Reject requires two healthy P2 request snapshots, the bound target P4/403 disruptive owner EOS and the typed native body-limit host abort. Technical failure cannot stand in for clean policy action; P2 request byte counters are not projected as P4 response counts.

## Canonical admission and retained validation

Only a receipt with all seven original cases, the exact eight canonical mappings, matching source/run identities and no pending obligation can enable canonical import. Native JSON fields, owner facts, host actions and client observations retain separate origin references. The alternate named evidence contract reopens the originals; it never invents missing native event fields from host/client projections.

The runner executes and admits the original host receipt before canonical initialization. It then derives a manifest for this run from the conservative source overlay. Only `late_intervention_abort`, `first_byte_before_response_end` and `response_body_limits` can be earned by the validated receipt, initially as `implemented_not_asserted`; canonical PASS records later establish the verified capability set. The manifest is written once before `init` and retained unchanged. Global Parent capabilities remain conservative. Missing, old five-case, incomplete or damaged receipts cannot enable these capabilities. Failed host/admission/version checks retain a conservative failed run.

Concrete native versions come from the hash-checked admitted HAProxy binary's bounded version output and the admitted libmodsecurity library's public `msc_who_am_i()` result. Their provenance binds the run, sources and build manifests; missing, changed or invalid version sources fail. Unit fixtures may mock this extraction explicitly, which supplies contract coverage only.

Canonical output is `EVIDENCE_ROOT/haproxy/NO_CRS_RUN_ID`. The closed original set lives under `inventory/spop-h1-observer`. Later `validate --check all` selects the retained run-specific capability manifest and reopens its original evidence and mappings. Original native build trees remain required even if disposable runtime originals or raw copies have been removed.

## Qualification boundary

The named runner can return canonical `PASS` only after all eight original-validated obligations pass; it no longer forces successful originals to `NOT_EXECUTED`. This source contract does not certify a particular native run. Fresh builds and a new original seven-case host receipt are required after source changes. The implementation's synthetic admission/retention/dispatch and observer tests establish their validation contracts. Passing these tests or compiling native components does not admit a host receipt or establish canonical PASS; a fresh complete native host run and retained replay remain required for the current source pair. The route retains `test_only_observer`, preserves the default selection of 80 executions/100 cases and does not qualify the complete H2 matrix or historical ruleset fixtures.
