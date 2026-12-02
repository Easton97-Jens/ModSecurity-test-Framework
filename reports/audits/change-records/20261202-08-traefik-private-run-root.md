# Change record

**Language:** English | [Deutsch](20261202-08-traefik-private-run-root.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-08-traefik-private-run-root |
| UTC date | 2026-12-02 |
| Framework base revision | 5b83900b |
| Issue or pull request | Not yet published |

## Motivation and problem statement

Canonical named Traefik H1 runs created their raw directory using the caller's
umask. With umask022 the directory became0755, and the private harness rejected
it before any host case could execute. The freshness guard also prohibits
precreating that directory.

## Affected components and security boundaries

Framework canonical runner, focused directory admission tests and specialist
archive. Parent source and gitlink unchanged. MRTS remains default read-only.

## Acceptance criteria

Both named Traefik H1 profiles create a fresh current-user-owned0700 raw root.
Existing directories and symlink paths remain rejected without chmod or reuse.
Other connector and generic-profile creation behavior remains intact.

## Alternatives considered

A caller-specific restrictive umask can mask the mismatch. Precreating or
chmodding a previous run would violate the existing freshness boundary.

## Implementation decision

For the exact Native/MRC1 named full-lifecycle profiles, create the parent
followed by exclusive mkdir with mode0700. Preserve the existing checkout,
symlink and fresh-leaf checks and the separate NGINX worker traversal contract.

## Changed files and tests

The canonical runner and a focused test module executing its actual directory
admission shell block. Tests cover restrictive root mode under umask022, owner,
existing and foreign-owned roots, symlink leaves/ancestors, checkout rejection
and generic-profile mode compatibility.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused private-root and canonical collection unittest modules | 0 | 14 tests passed in host context | External task run t07-resume-20261202 |
| sh -n canonical runner | 0 | Shell syntax passed | Same task run |

## Security impact

The new branch creates its leaf exclusively and never changes an existing
owner or mode. Existing harness checks still require exact0700 ownership and
safe path ancestors before use. Generic selection does not gain a new bypass.

## Documentation and runtime evidence

This record documents prerequisite directory creation only. Unit admission
fixtures do not attest a Traefik host case or promote connector capabilities.

## Checks not run

No host acceptance or hosted CI/SonarCloud gate was run by this worker. Local
Sonar CLI/hooks remain suspended by explicit user instruction.

## Limitations and residual risk

Canonical host acceptance remains required on the final integrated revisions.
The foreign-owner fixture requires root; normal unprivileged runs skip it.

## Final diff and review status

Scoped source, tests and paired record reviewed. Documentation, archive and
whitespace checks are recorded in the external execution plan. No push or merge.
