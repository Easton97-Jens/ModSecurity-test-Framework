# Change record

**Language:** English | [Deutsch](20261212-02-haproxy-h1-writer-checker.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-02-haproxy-h1-writer-checker |
| UTC date | 2026-12-12 |
| Framework base revision | `c2c142e1bebf742e643c366353887a6b90c9e9f1` |
| Related delivery | Parent H1 PR #532 depends on this Framework checker update. |

## Motivation and problem statement

The HAProxy Common-adoption checker recognizes only the former five-argument
`decision_log_write` implementation. H1 adds a native P2 observation writer
and a request-complete wrapper. The checker therefore fails on valid H1 code,
including the mandatory metadata renderer, safe reason code and unobserved
pre-ACK host-action assertions. Those failures block broad Parent CI.

## Affected components and security boundaries

Only the Framework static HAProxy Common-adoption checker and this paired
record change. The checker is a validation boundary for decision JSONL
metadata, native P2 ownership, payload redaction and host-action claims.
Connector runtime code belongs to the Parent repository.

## Acceptance criteria

The checker accepts the existing five-argument writer and the H1
observation-writer form. It continues to require the Common event writer,
bounded reason code, unobserved actual host action and transport, and omission
of payload-bearing fields. For H1 it additionally requires the original
transaction owner and integration-mode guard before the atomic metadata row.
Removing those safeguards must fail the checker.

## Alternatives considered

Treating all writer shapes as equivalent would lose the P2 ownership
boundary. Removing the three failing assertions would weaken the existing
validation. The selected closed two-form check retains the old path and
recognizes the H1 path with explicit native P2 requirements.

## Implementation decision

Choose the active producer from the two known writer forms. Check its
metadata-renderer and Common-event calls. Inspect the complete H1 wrapper
body, require transaction ID and integration-mode binding with a fail-closed
error path, and require staged serialization followed by the physical sink.
Apply the redaction and host-action checks to the wrappers, producer and
renderer together.

## Changed files and tests

`check-haproxy-common-adoption.py` now recognizes the two writer forms and
checks the H1 P2 guard. Six isolated negative mutations were run against the
H1 source: owner comparison, guard failure return, renderer call, Common-event
call, payload field and actual host-action projection. All six were rejected;
the scratch checkout was restored. The checker also passed against the H1
candidate and the current Parent baseline.

## Commands and results

| Check | Result |
| --- | --- |
| Standalone checker, Parent H1 `bc5479ad3471c1eed388a5c48494310792780cab` | Exit 0 |
| Standalone checker, Parent baseline `9edd9f413408cf36de384a46cf91d21527e7cbf0` | Exit 0 |
| Six isolated negative mutations | Each returned a failing assertion; scratch checkout clean afterward |
| `git diff --check` | Passed |

## Security impact

The update preserves redaction and pre-ACK observability checks while
requiring the native P2 event to belong to the current transaction. Static
source checks are a CI guard; they do not prove host runtime behavior.

## Documentation and runtime evidence

This record documents the validation change. The external Parent H1 run
`h1-dec12-v4-02` passed seven original and eight canonical cases on its exact
source pair. That host result is tracked by the Parent delivery and is not
recreated by this Framework-only change.

## Checks not run

Current-head Framework CI and SonarQubeCloud gates are pending until the PR
head is pushed. This change does not itself rerun the Parent host campaign.

## Limitations and residual risk

The checker intentionally recognizes two known source forms. A later source
refactor requires an explicit checker review. Runtime and canonical evidence
still require the separate Parent and Framework delivery gates.

## Final diff and review status

The checker diff and six negative mutations were reviewed before delivery.
The paired documentation gate passed. Current-head CI results will be
checked on the PR head. No raw logs, bodies, credentials or sensitive material are recorded.
