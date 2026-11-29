# Change record for native runner case identity

[Deutsch](20261129-03-native-runner-case-identity.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-03-native-runner-case-identity |
| UTC date | 2026-11-29 |
| Framework base | 85f95c8b81e080a46a1b561ac248577b939ec4b2 |

## Motivation and problem statement

The native NGINX lifecycle reached the collector after real HTTP traffic and First Byte. The P3 redirect result carried the historical YAML name where the collector required the case ID bound to the selected runner path. The Apache runner produced the same differing identities.

## Affected components and security boundaries

The affected Framework runners carry the selected case identity into the result. The collector continues to verify the runner path and reject conflicting identities.

## Acceptance criteria

Apache and NGINX emit the same canonical P3 redirect case ID for the selected file. The existing YAML name remains available to legacy fixture readers. A conflicting source result still fails closed.

## Alternatives considered

Changing the legacy YAML name would affect fixture readers and public catalog consumers.

## Implementation decision

Derive the emitted case identity from the Framework runner selection. Keep the historical fixture name in its display field.

## Changed files and tests

The normal host result path and its regression cover the canonical case ID and historical name independently.

## Commands and results

The native pre-fix NGINX run reproduced the collector rejection after passing First Byte. The focused identity and migration suite passed 59 tests. It covers the redirect fixture through request capture, summary and child result forwarding. Shell syntax and native inventory and archive verification passed.

## Security impact

The collector retains its existing exact-path and identity checks. The public fixture keeps its existing name.

## Documentation and runtime evidence

A canonical host result requires the complete native run through the collector and validator.

## Checks not run

The original native runs provide revision-bound evidence separately.

## Limitations and residual risk

The identity correction addresses the observed collector conflict for the P3 redirect case.

## Final diff and review status

Isolated Framework follow-up for PR #197.
