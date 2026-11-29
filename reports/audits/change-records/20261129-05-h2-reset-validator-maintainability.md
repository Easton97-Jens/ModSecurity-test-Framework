# HTTP/2 reset evidence maintainability

**Language** | [Deutsch](20261129-05-h2-reset-validator-maintainability.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-05-h2-reset-validator-maintainability |
| UTC date | 2026-11-29 |
| Framework base revision | `ed2de63098effb27933506a043cc7c55b7620568` |

## Motivation and problem statement

The hosted review of Framework PR #196 reported two complexity findings and one pointer-to-const finding in the protocol acceptance runner. [SonarQube Cloud check](https://github.com/Easton97-Jens/ModSecurity-test-Framework/runs/141352945530)

## Affected components and security boundaries

The protocol acceptance client and receipt validator preserve the connection, stream, error code, event order and received-frame checks.

## Acceptance criteria

Keep successful reset receipts and continue to reject missing, duplicate or conflicting witnesses. Compile the client with the pinned acceptance libcurl.

## Alternatives considered

The receive callback and reset validator can delegate their established operations to focused helpers with smaller control flow.

## Implementation decision

The C helper owns received reset-frame attribution and uses const request pointers. The Python helper owns grammar and error-code validation. The caller keeps aggregate witness and frame decisions.

## Changed files and tests

The C client and Python protocol validator changed. The native generators refreshed the existing source binding and specialist archive. The inventory selection and case IDs retain their existing values.

## Commands and results

All 20 existing protocol receipt methods passed. The native acceptance client built successfully with the pinned libcurl.

## Security impact

The evidence conditions and physical connection and stream attribution are preserved.

## Documentation and runtime evidence

The record covers the client build and receipt contract. Connector host qualification remains bound to its individual execution receipts.

## Checks not run

The complete host matrix and extended test catalog remain outside this focused validation.

## Limitations and residual risk

The live protocol runner requires the pinned acceptance libcurl and admitted host artifacts.

## Final diff and review status

The changes address the three reported Framework findings. Hosted verification is tracked by the follow-up PR.
