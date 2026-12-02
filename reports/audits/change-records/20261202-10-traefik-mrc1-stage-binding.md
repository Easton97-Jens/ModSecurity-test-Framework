# Change record

**Language:** English | [Deutsch](20261202-10-traefik-mrc1-stage-binding.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-10-traefik-mrc1-stage-binding |
| UTC date | 2026-12-02 |
| Framework base revision | 0fb60d393b38701da74554be4e040776d28bc96c |
| Issue or pull request | Not yet published |

## Motivation and problem statement

The canonical classic MRC1 target was accepted by the outer runner but rejected
by the stage guard before host execution. Its fallback transport and effective
configuration inventories also used the Native adapter identity, conflicting
with the canonical forwardAuth manifest even for an empty failed stage.

## Affected components and security boundaries

Framework stage admission, canonical orchestration and payload-free transport
inventory writer. Parent source and gitlink are unchanged; MRTS remains read-only.
The correction preserves the profile and evidence identity boundary.

## Acceptance criteria

The exact classic MRC1 profile/target pair passes stage admission. Native keeps
its own pair. Mixed, unknown and cross-connector pairs fail before provisioning.
All transport and configuration inventories retain the selected effective mode,
including empty failed-stage artifacts without inferred client observations.

## Alternatives considered

A general profile-guard exemption would admit unrelated targets. Inferring the
adapter from events fails when no event exists. Bind the stage pair explicitly
and pass the validated host profile to the inventory writer.

## Implementation decision

Admit only the classic MRC1 profile with its own canonical target. Add the writer
host-profile input with a closed connector/profile mapping; keep default Native
behavior for existing callers. Resolve the mode before CLI output creation and
use it for observations, connection lifecycle, barriers and configuration hashes.

## Changed files and tests

`run-connector-stage.sh`, `run-no-crs-baseline.sh`, the transport inventory writer,
the new MRC1 stage-binding test module, generated specialist archive and this
paired record. Tests execute the real stage-admission prefix and writer CLI;
they cover empty failure, Native and MRC1 identities, barriers, all other native
connector profiles, wrong targets and unknown/cross-connector profiles.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Framework unittest MRC1 stage-binding, MRC1 canonical and transport lifecycle modules | 0 | 21 passed, one expected gitlink trust skip | External task run t07-resume-20261202 |

## Security impact

No connector security remediation is claimed. Stage admission and artifact
identity remain closed to the selected profile. Invalid profiles fail before
output creation; empty failed stages preserve zero observed transport records.

## Documentation and runtime evidence

English/German Change Records document the binding. Focused shell-admission and
writer tests prove the Framework contract. No Traefik host was executed here.

## Checks not run

Fresh host acceptance and hosted CI/SonarCloud remain integration responsibilities.
Local Sonar CLI/hooks are suspended by explicit user instruction.

## Limitations and residual risk

Admitting the intended stage does not prove P1–P4 host outcomes, CRS, precommit
P4 denial or production readiness. Fresh canonical host receipts remain required.

## Final diff and review status

Scoped diff, documentation, generated archive and whitespace are reviewed in the
external execution plan. The isolated commit is handed to integration; no push,
PR or master merge by this worker. Local Secrets analysis remains suspended.
