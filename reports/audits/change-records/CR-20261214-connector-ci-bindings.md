# Change Record: CR-20261214-connector-ci-bindings

**Language:** English | [Deutsch](CR-20261214-connector-ci-bindings.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-connector-ci-bindings |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation and problem statement

Align three Framework contracts with reviewed Connector work without suppressing a failed check.

## Affected components and security boundaries

NGINX source-shape check, Traefik Go test overlay and native Lighttpd Sonar source producer. Parent, Gitlink and MRTS are unchanged.

## Acceptance criteria

Retain exact NGINX token matching and reject invalid gates; retain the Traefik test as an exact specialist; supply relative Lighttpd sources accepted by the existing validator.

## Alternatives considered

Broad matching, compile-only substitution and accepting absolute paths in the validator were rejected. Keep the existing safety checks.

## Implementation decision

Add one exact NGINX shape, move the Traefik test to its existing bound overlay, and normalize both Lighttpd producer lists at source.

## Changed files and tests

Focused tests, related producers/checkers, inventory bindings, regenerated selection archive and this bilingual record.

## Commands and results

Pinned NGINX tests for approved and rejected variants and macro redefinition, and the Lighttpd source-list unit test passed. Focused Traefik specialist passed with race detection on the candidate and no skips. Source bindings and archive check passed.

## Security impact

The active limit stays at 100; no CI gate is silenced or weakened. Lighttpd source containment is still checked by the existing validator.

## Documentation and runtime evidence

No full host or native Sonar run was executed by this patch. Go tests are component evidence, not a production host result.

## Checks not run

Exact-head CI and full native Sonar builds remain pending.

## Limitations and residual risk

Requires review and normal Parent Framework-pin adoption. The duplicate Parent Go test must then be removed from #554 while preserving the Framework test. Do not mix with the host-first PR.

## Final diff and review status

Draft for review. Git diff whitespace and focused checks passed; no merge or Parent change.
