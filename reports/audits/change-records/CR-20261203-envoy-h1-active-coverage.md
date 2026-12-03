# Exercise more Envoy no-CRS cases on the native host

**Language** | [Deutsch](CR-20261203-envoy-h1-active-coverage.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-envoy-h1-active-coverage |
| UTC date | 2026-12-03 |
| Framework base revision | `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` |

## Motivation and problem statement

The full Envoy lifecycle selected 80 cases. The last finalized report contained 26 passes and 54 unexecuted cases. The H1 runner already had some relevant client and engine observations. It lacked live probes for three phase-1 behaviors.

## Affected components and security boundaries

The change is in the Framework Envoy runner, its HTTP client, the lifecycle collector and the case normalizer. The probes use private TLS loopback and synthetic markers in the existing no-CRS fixture.

## Acceptance criteria

Observe 429 and 302 with their exact phase-1 rule and transaction IDs, verify the redirect target, and send a lowercase header name for the case-insensitivity test. Associate pre-commit phase-3 denial and phase-4 log-only with the matching client and native event. Keep the existing selection.

## Alternatives considered

A status-only summary cannot distinguish client traffic from a rule decision on another request. The collector uses the client records and native intervention events together.

## Implementation decision

The H1 baseline sends three additional requests. The collector correlates the phase-3 403 and the phase-4 first-byte witness with the respective native event. Phase-3 status reuse requires the host intervention event because Envoy also emits the separate engine decision.

## Changed files and tests

The Envoy H1 shell runner and client, no-CRS collector and finalizer, and their existing focused test modules are updated. The native inventory bindings and specialist test archive were regenerated.

## Commands and results

The focused Python tests passed with 85 tests reported and three skipped. The native build and H1 host run passed. The collector verified 15 cases. Replaying normalization and alias resolution over that run's evidence yielded 34 passing rows within the unchanged selection of 80, including every previously passing row. Five direct H2 runs on the clean pinned pair independently passed.

### Conflict and Sonar follow-up

The follow-up incorporates master `5963900cf3a89c66253dc7c9a79e6f6cbd7be70a` into original PR head `21e8fd9133f1fe6763d80512579739ba54ac4b8f`. The collector keeps the master's once-computed event evidence for both HAProxy Safe reuse and Envoy outcome cases. The source-pool union retains the master's receipt binding and all Envoy references: 536 bindings with unchanged 80-execution/100-case selection. Canonical generators refresh inventory digests and the specialist archive. The unused `listen` binding in the Strict H1 helper becomes `_` for Sonar `python:S1481`; behavior is unchanged.

With Framework Python 3.15.2, 16 focused tests passed before the subsequent NGINX writer integration: seven Envoy/normalizer checks, six HAProxy Safe-event reuse checks, two receipt-collector checks, and one canonical receipt/finalizer/writer roundtrip. These are local contract tests, not a new native host qualification.

### Integration of the merged PR227 and PR228 changes

The actual master tree `e6f5ebc27df7c6582ec47ed3dbc638a27e15fcaa` was verified to match the PR228 candidate used during local preparation; publication binds the actual master commit above as the integration parent. Only the generated specialist archive conflicted during this additional integration. Its canonical regeneration preserves the exact union of both parents' 722 retained source paths, 95 native source paths and test definitions. The inventory remains byte-identical with 536 bindings, 80 executions and 100 cases. The collector and Strict H1 Sonar correction remain byte-identical to the previously tested PR229 candidate; the shared writer exactly matches master.

Six focused shared-writer integration tests passed with Python 3.15.2: the canonical HAProxy receipt/finalizer/writer roundtrip and five explicit-evidence PASS, incomplete, BLOCKED and FAIL projection checks. Inventory, archive, Framework contract-catalog, documentation and diff checks passed. Previously verified unchanged Envoy and collector paths were not retested. Fresh SonarQube Cloud zero-issue analysis of the published head and repository-enforced gates are merge prerequisites; under the user's explicit instruction, remaining ordinary CI need not be awaited after fresh Sonar zero, while visible failures remain blockers. RTK and local Sonar are omitted under the explicit task waiver. Parent product code, its Framework gitlink and MRTS remain unchanged.

## Security impact

The normalizer requires exact run and transaction identity and a native host intervention. Negative tests cover a foreign request, a different run, conflicting intervention facts and duplicate native host interventions.

## Documentation and runtime evidence

This change produces more evidence from the existing runtime path. The local run and exported comparison retain the native and normalized observations.

### Native transport coverage

The full lifecycle invokes the five maintained H2 probes and a separate Strict H1 probe for the selected cases. An independent client observes the HTTP/2 stream terminal or the incomplete HTTP/1.1 response. The peer and follow-up are observed independently. The finalizer retains and reopens the raw client and host records and binds their digests to the exact run and source revisions. It keeps Common's engine decision and the client-observed transport facts separate.

The Safe H1 fixture also sends the P4 marker over two response chunks. The collector retains the split flag after the client observes the first part at the barrier, the correct whole entity completes, and the matching native event and completion establish the decision. The event metadata allowlist accepts only the new Boolean fact.

The private H1 lifecycle probes run a single request followed by shutdown and an uninterrupted 200/403/200 request sequence. The P1 audit fixture enables the supported transaction-ID header setting in its private service, omits header/body audit sections, and binds rule IDs to HTTP responses and native completions. Additional native observations reopen their sealed files before they satisfy selected catalog cases.

## Checks not run

The canonical target reached the host and emitted a new end report with 34 passes and 46 unexecuted selected cases. Full validation stopped at the dirty Framework provenance check. A clean candidate and complete coverage are still required for acceptance.

## Limitations and residual risk

46 selected cases have no passing record in the local H1 comparison. H2 evidence is retained separately and awaits canonical integration. The selected `minimal` P4 contract also needs review because Envoy currently admits Off, Safe and Strict.

## Final diff and review status

The candidate was validated locally against Parent `5e2199dc`. The pinned Framework commit remains `5e2dfc17`.
