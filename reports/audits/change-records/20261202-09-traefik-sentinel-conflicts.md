# Change record

**Language:** English | [Deutsch](20261202-09-traefik-sentinel-conflicts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-09-traefik-sentinel-conflicts |
| UTC date | 2026-12-02 |
| Framework base revision | 5b83900b607452231ddf0f5ad287f51f04889d0d |
| Issue or pull request | Not yet published |

## Motivation and problem statement

The P4 allow sentinel validator accepted a same-transaction disruptive engine
decision followed by an allow completion and normal cleanup. The canonical
collector could therefore publish an invalid non-disruptive allow witness.

## Affected components and security boundaries

Framework shared Traefik sentinel validator and focused contract tests for the
Native and classic MRC1 adapters. Parent source and gitlink are unchanged;
MRTS remains read-only. This is an evidence-integrity correction.

## Acceptance criteria

The existing clean lifecycle remains valid. A same-transaction decision,
terminal failure, conflicting action or failed transport refuses the witness
regardless of its position around completion and cleanup. Another transaction's
failure remains distinct. The collector refuses the reproduced false PASS.

## Alternatives considered

Checking only the final completion fields discards contradictory observations.
Rewriting the native events would conceal the host evidence. Validate the
complete transaction event set before emitting the supplementary witness.

## Implementation decision

Reject disruptive decision events, blocked/error status, non-allow actions and
explicit cancellation/disconnect/abort flags for the selected transaction.
Retain the existing exact run/adapter/connector identity checks and independent
audit, rule, completion, cleanup and wire checks. Native input events stay intact.

## Changed files and tests

`traefik_sentinel_proof.py`, the new sentinel-conflict test module, generated
specialist archive and this paired Change Record. Tests cover both adapters,
conflicts before and after cleanup, terminal-error variants, foreign transaction
isolation and the canonical collector path.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Framework unittest sentinel-conflict, canonical-collection and MRC1-canonical modules | 0 | 19 tests passed after correction | External task run t07-resume-20261202 |

## Security impact

The original contradictory engine decision and alternate action/terminal/flag
variants are rejected for both adapters. The test first reproduced the false
acceptance and collector promotion, then passed with the correction. No remote
connector exploit is claimed; the rejected input is contradictory host evidence.

## Documentation and runtime evidence

English/German Change Records describe the validation boundary. Unit fixtures
prove the Framework contract. No Traefik host evidence was collected here.

## Checks not run

Hosted CI/SonarCloud and fresh host acceptance remain integration responsibilities.
Local Sonar CLI/hooks are suspended by explicit user instruction.

## Limitations and residual risk

This does not prove P4 precommit denial, full runtime matrices or connector
production readiness. A clean supplementary witness still requires all existing
rule, audit, lifecycle, identity and wire validation.

## Final diff and review status

Scoped source/test diff reviewed; documentation, archive and whitespace checks
are recorded in the external execution plan. No push, PR or master merge by this
worker. Local Secrets analysis was not run under the user's Sonar suspension.
