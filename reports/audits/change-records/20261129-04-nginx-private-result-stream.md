# Change record for the private NGINX result stream

[Deutsch](20261129-04-nginx-private-result-stream.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-04-nginx-private-result-stream |
| UTC date | 2026-11-29 |
| Framework base | 75f6cad7a326d0f44825589056bc7d040fcf4bae |

## Motivation and problem statement

During the native lifecycle, the ordinary NGINX harness created a result stream with mode `0644`. Ten configtest results reached that stream. The selected native operation dispatcher then rejected the stream because its existing file checks require owner-only access.

## Affected components and security boundaries

The Framework NGINX harness initializes the result stream consumed by the native dispatcher. The dispatcher validates the stream before appending.

## Acceptance criteria

Create the ordinary aggregate result stream with mode `0600` under the normal shell umask. Keep worker projection permissions and the native dispatcher’s file checks intact.

## Alternatives considered

Applying a restrictive umask to the entire lifecycle would change the permissions of worker directories.

## Implementation decision

Restrict permissions when the harness initializes the aggregate stream. Keep the restriction local to that file.

## Changed files and tests

The normal NGINX harness and the native dispatcher contract test cover the result stream initialization and append path.

## Commands and results

The original lifecycle’s Stage stderr captured the existing owner-only check rejecting the result stream. Thirteen dispatcher tests passed. The regression covers fresh creation, replacement of a public file or an alias, the process umask, and native append. Shell syntax and diff checks passed.

## Security impact

The stream contains only owner-readable and owner-writable data from creation onward. The dispatcher continues to reject unsafe input files.

## Documentation and runtime evidence

The native lifecycle reports the final stage reached and its own revision-bound result.

## Checks not run

The focused test exercises runner and dispatcher file handling.

## Limitations and residual risk

Actual native operation results remain bound to a complete host run and canonical validation.

## Final diff and review status

Isolated Framework follow-up for PR #197.
