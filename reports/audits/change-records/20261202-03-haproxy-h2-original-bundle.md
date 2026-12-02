# Original HAProxy H2 evidence bundles

**Language:** English | [Deutsch](20261202-03-haproxy-h2-original-bundle.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-03-haproxy-h2-original-bundle |
| UTC date | 2026-12-02 |
| Framework base revision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` (NoCRS hostruntime receipt change) |
| Delivery | Local Framework slice; no PR or merge |

## Motivation and problem statement

The two opt-in HAProxy H2 harnesses validate real native/wire behavior but previously had no closed, re-openable bundle contract. SPOP also lacked a run ID and per-case evidence hash map. A report PASS or registry result count alone cannot be imported as canonical lifecycle evidence.

## Affected components and security boundaries

Framework-owned native HTX and SPOP+HTX H2 harnesses, new bundle producer/validator, schema and on-demand corruption tests. Parent product and MRTS are read-only external boundaries. Hostruntime receipt functions, H1 producers, shared collector and NoCRS finalizer are not changed.

## Acceptance criteria

A terminal selected H2 route seals its original bounded evidence after cleanup. Validation binds exact run, logical profile, Parent/Framework/MRTS/gitlink tuple, source/build/binary/library identity, effective rules/configuration and per-case wire/access/native/upstream/process/cleanup records. Reopening must repeat the existing route-owned semantic validators. Missing, foreign, modified, duplicated or unsafe evidence fails. No generic catalog claim is promoted. Complete fixed response entities require exact byte counts/SHA256, original DATA-frame byte agreement and matching END_STREAM/RST terminals for target, peer and followup. Cleanup requires closed factual fields and successful real process returncodes, not only verified=true.

## Alternatives considered

Importing result labels or registry counts would omit semantic proof. The generic managed client bundle is negotiation-only; its stream-control gates remain intact. Existing NGINX protocol bundles retain their separate authority. A dedicated HAProxy original-bundle contract closes the producer/validator seam without changing shared catalog semantics.

## Implementation decision

The opt-in h2-bundle.json receipt has an explicit closed schema and source map. Both drivers accept an optional explicit run ID and otherwise generate a fresh native ID. SPOP request paths now include that ID, records actual owner PID/UID/starttime and per-case SHA maps; native HTX roles include actual process starttimes. The validator uses bounded no-follow regular-file reads, rejects duplicate/nonfinite JSON and unsafe paths, verifies artifact admission and effective fixed configuration, and recomputes each case proof from original leaves. A caller may bind the expected receipt digest. Results explicitly state catalog_promotion=not_performed and request_body_contract=host_buffered.

## Changed files and tests

Both HAProxy H2 Python drivers, modsecurity_test_framework/haproxy_h2_bundle.py, tests/schemas/haproxy-h2-bundle.schema.json, focused H2 bundle/adapter tests, generated source bindings/archive and this EN/DE pair. Active default selection is unchanged; new tests remain on demand.

## Commands and results

The RTK-wrapped focused unittest selection passed34 tests (9new bundle tests and25existing adapter tests) with exit0. It covers the bundle module and existing native HTX/SPOP H2 adapters, using the established Framework interpreter and external temporary/output roots. Corruption controls cover source/run/profile/receipt substitution, resealed bad wire/cleanup/roles/configuration, changed artifact, missing/symlink/oversize evidence, foreign cases and duplicate/nonfinite JSON. Native binding/archive and documentation commands are recorded with actual terminal results in the external task report under chat05-h2-bundle-20261202. No local Sonar scan/hook is run under the user's explicit exception.

## Security impact

No decision, lifetime, host action or cancellation behavior is replaced. Original native bytes and independently derived host facts stay distinct. SPOP P4 Strict uses observed native owner-EOS plus handle/lease and actual wire reset; no omitted forwarded RuleID or Common OUTCOME is invented. Evidence and process identity gates are strengthened. Both native and SPOP roles require distinct PIDs greater than1 and positive canonical decimal process starttimes. Fully resealed impossible PID/zero-starttime metadata is rejected independently of its hashes. Independent review reproduced truncated/unterminated Allow entities and contradictory cleanup facts being accepted after resealing. The follow-up rejects both for both profiles; fixture digests and complete original terminal frames are required, and master/worker/upstream/listener/socket shutdown, no forced kill and exact successful owner returncodes must agree.

## Documentation and runtime evidence

This paired record documents the producer/validator contract. Fresh real-host route validation after wiring is tracked separately in the external task report with its exact source/build/run identities. Earlier host runs do not establish this new producer/validator path. No full lifecycle or capability promotion is claimed by this record.

## Checks not run

Full lifecycle catalog, generic H2 promotion, CRS, full test-active, Reject/Off and GitHub CI/Cloud delivery checks are outside this local producer/validator slice and are not claimed. Local Sonar is omitted under explicit user direction. Fresh host receipts are bound and reported by the external task evidence.

## Limitations and residual risk

A future canonical integration must copy the bounded bundle into canonical inventory, retain checksums, bind its run/revision authority and revalidate the retained bytes before mapping explicitly matching catalog cases. The eight opt-in registry scenarios are not eight automatic generic catalog PASS claims. In particular host-buffered P2 cannot fulfill generic h2_phase2_deny with its incremental-ingest requirement. Reject/Off, other catalog cases and full profile qualification are outside this slice. CI/Cloud delivery gates remain separate.

## Final diff and review status

Local scope is independently reviewable; no Parent pin, MRTS, push, PR or master action is included. Final validation evidence and retained artifact/process status are recorded in the external task report.
