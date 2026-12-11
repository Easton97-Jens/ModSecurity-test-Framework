# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-canonical-readback.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-canonical-readback |
| UTC | 2026-12-11 |
| Framework base | `526f5ed8` |

## Motivation and problem statement

The native H1 run recorded all 129 selected executions. Canonical verification rejected whole-file placeholders in transport origins and a missing measured transport phase. Two P4 results inherited another case's native receipt during legacy alias normalization.

## Affected components and security boundaries

The change covers native transport projection, canonical alias normalization and independent transport evidence validation. The sealed host and client artifacts retain their original bytes and source identities.

## Acceptance criteria

Each transport projection binds actual origin records and retains the measured phase. Each separately invoked P4 case retains its own original receipt. The independent reader reopens the authenticated original transport receipts and verifies target and control transaction ownership and terminal cleanup.

## Alternatives considered

A status code alone cannot establish cause, response completeness or cleanup. Legacy aliases intentionally reuse observations for compatible unbound cases. Native receipts name a single case and require their own case binding.

## Implementation decision

The projection references the original origin array element and the matching access and diagnostic lines. It retains the measured transport phase apart from the terminal cleanup event. Alias handling preserves native receipts under their original identity. The independent reader validates the 15 closed native transport operations against their sealed originals.

## Changed files and tests

The no-CRS baseline reader and transport hardening checker change together with the native contract and transport projection. Focused tests cover pointer and phase projection, alias provenance and native readback rejection conditions.

## Commands and results

The projection module passed ten tests and the independent transport checker passed 23 tests. Three original r3 transport bundles were reopened successfully with the corrected sources.

## Security impact

The native authority, original artifact digests, exact case identities and verified cleanup remain required. Generic rule-bound and strict transport evidence checks retain their existing contract.

## Documentation and runtime evidence

The r3 development run used Parent `6dfc166e` and Framework `f4476f6f`. It supplied the original failure diagnostics and independent raw host observations.

## Checks not run

A fresh host run on the new revision pair and official pinned acceptance are tracked separately.

## Limitations and residual risk

The two catalogued Phase 1 drop and abort cases still require a distinct action from the pinned engine. The H1 run includes additional request-sequence transport cases with their existing evidence requirements.

## Final diff and review status

The paired Change Record accompanies the Framework readback pull request.
