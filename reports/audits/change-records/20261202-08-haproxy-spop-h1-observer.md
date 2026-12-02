# Join original SPOP companion witnesses over HTTP/1.1

**Language:** English | [Deutsch](20261202-08-haproxy-spop-h1-observer.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-08-haproxy-spop-h1-observer |
| UTC date | 2026-12-02 |
| Framework base revision | `53498a1eabb2772313900976c21a97984b8e6be3` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The ordinary Combined H1 harness retains request and response observations but lacks original successful handoff/lease/claim witnesses. Its scoped summary therefore cannot prove that SPOP request evaluation and HTX response intervention belong to the same transaction. The existing test-only H2 observer transformations expose these native identities without changing their decisions; their separate manifests require explicit admission before reuse for H1.

## Affected components and security boundaries

Framework-owned Combined prepared-artifact admission, a separate on-demand H1 observer driver/validator and focused proof tests. Parent product source, Parent gitlink, MRTS and the active 100-case selection are external boundaries. Observer binaries keep their original `test_only_observer` identity.

## Acceptance criteria

The selected current Parent/Framework checkouts, builder transformations, binary and native library must match both original observer manifests. Two H1 cases independently join bounded POST request bytes, native request evaluation, server request and HTX IDs, SPOP handoff, matching handle hash/lease, owner claim, HTX claim and P3 or P4 intervention. Client response bytes and legitimate followup, effective rules/configuration, process identity and cleanup are mandatory. Foreign/missing/duplicate identities and summary-only status must fail.

## Alternatives considered

Ordinary Combined status cannot manufacture absent identities. Relabeling H2 observer manifests as production provenance would conceal their producer contract. Reusing H2 ALPN, stream or wire assertions would claim a different transport. The separate H1 entry reuses native owner/admission checks while parsing retained original HTTP/1.1 messages.

## Implementation decision

`observer_h1.py` admits the original manifest pair through `prepared_artifacts.validate_observer_pair`, binds exact current source identities and records a closed receipt. It exercises P3 deny and P4 Safe target requests with a legitimate followup. Validation reopens bounded owned regular originals, verifies hashes, repeats admission and derives results from native events plus request/response wires. The ordinary Combined shell remains scoped to host measurements. This entry is explicitly on-demand and performs no generic catalog promotion.

## Changed files and tests

Combined `prepared_artifacts.py`, new `observer_h1.py`, new `test_haproxy_spop_h1_observer.py`, generated test archive and this EN/DE record. The focused tests cover genuine contract fixtures, switched handles/leases/transactions, missing or duplicate claims, wrong run IDs, unrelated P2 events, effective rules, client/upstream mismatches, cleanup and impossible process identities. Retained-run tests fully reseal truncated responses, conflicting native claims, invalid leases, foreign upstream operations, invalid ports and technical engine errors, and still require semantic rejection.

## Commands and results

The new ten proof methods and existing 24 Combined contract methods passed together: 34 tests, no skips. Tests use the Framework-owned interpreter and explicit source context with a short external temporary root. Native generators/checks, documentation, syntax and final diff are recorded in the external execution plan as they complete.

## Security impact

Original request/response artifacts contain only bounded synthetic fixture data in a private external root. No handle itself is retained: observer logs carry SHA256 handles and native leases. Readback uses bounded no-follow regular-file checks, closed leaf sets, current clean source identities, exact effective inputs and independent process/client/upstream/cleanup facts. No security gate, protocol assertion or product control is weakened.

## Documentation and runtime evidence

A complete German companion documents the same contract. The explicit entry is `connector_suite/adapters/haproxy/harness/combined_spop_htx/observer_h1.py`; its required CLI flags select connector/framework roots, fresh runtime/socket roots, both original observer manifest paths and run ID. `--validate` reopens retained originals and `--receipt-sha256` binds an independently recorded receipt hash. Fresh native observer builds and a real H1 host run must use the final immutable Framework commit; test fixtures establish validator behavior only.

## Checks not run

No native build or host acceptance was run for this slice before the local commit; the coordinator owns scheduling against current admitted artifacts. Local manual Sonar and hooks were waived by the user. No remote push, PR, CI, Cloud Quality Gate, merge or Parent pin is claimed.

## Limitations and residual risk

This bounded H1 proof covers P3 deny and P4 Safe plus legitimate followup after host execution. It does not establish Strict, Off, over-limit Reject, First Byte before EOS, H2 stream isolation, CRS, a full canonical SPOP lifecycle or integrated test-active. The normal Combined summary still reports the missing join as NOT_EXECUTED. Real host execution can reveal additional producer or framing differences that unit fixtures do not prove.

## Final diff and review status

Changes remain in a separate Framework worktree based on the stated revision. Parent and MRTS are read-only. Independent review, exact local commit and validation results are handed to the coordinator in the external report; final integration and host evidence remain separate milestones.


**Readiness contract follow-up.**

The first real H1 run on Framework `ac47fe3159168ede0deca8e0344fcfd97cce0435` failed during P3 validation. The target403 and legitimate followup200 were observed, but the TCP readiness connect/close produced a third native access row: `<BADREQ>`400 with no SPOP identity. The old validator expected only two rows and stopped; P4 and retained-receipt validation did not execute. This is diagnostic evidence, not a complete host PASS.

The driver now retains the single successful readiness socket's host/local ports and zero-byte transport fact in the original client artifact. The validator requires exactly that native readiness row followed by the two bound POST rows. It rejects missing, duplicate, foreign-port, request-bearing and SPOP-bearing rows, wrong probe transport/host/byte facts, and reuse of the readiness connection for a request. Fully resealed retained-run controls still fail semantic validation. No generic `<BADREQ>` row is discarded. The final follow-up commit requires fresh native manifests and a fresh complete host run; previous runtime observations do not qualify the new source revision.

**PR #220 maintainability follow-up.**

The observer uses shared artifact-name constants and separates original process identity, effective inputs, each operation, companion joins and interventions into focused validators. Native startup, process identity capture, request exchange and bounded termination have separate helpers; request failures still close the client before host cleanup. Decimal regular expressions retain ASCII-only matching while using concise digit syntax. Exception tests precompute fixture encodings and receipt hashes outside the expected failure scope, so a fixture helper cannot satisfy the expected validator exception. Unicode lease controls and a failed-response client-close regression protect these boundaries. This source refactor requires its own CI/Cloud analysis and fresh source-bound native manifests; earlier host results are not promoted to the changed revision.
