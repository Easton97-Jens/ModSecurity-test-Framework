# Change record

**Language:** English | [Deutsch](20261202-13-traefik-host-version.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-13-traefik-host-version |
| UTC date | 2026-12-02 |
| Framework base revision | 02abc018fd90c5049259b7f4c969cc68a0675289 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation and problem statement

Canonical full-lifecycle Traefik inventory read an inherited binary or shared-cache default after the child staged its own pinned binary. A real successful host run could therefore finalize with host_version=not_provisioned.

## Affected components and security boundaries

Framework no-CRS inventory and its executed-shell regression. Parent source/gitlink unchanged; MRTS remains read-only. Existing no-follow, ownership, link-count and permission checks remain enforced.

## Acceptance criteria

Every Traefik artifact profile resolves only the fixed staged binary in its current connector build root. Missing, unsafe or other-stage candidates must not fall back to inherited binaries.

## Alternatives considered

Propagating child environment exports would add another mutable state channel. Reading an inherited or cache binary does not identify the host that ran.

## Implementation decision

Use the existing staged-host resolver for both generic and full-lifecycle Traefik inventory. Keep the absent/unsafe outcome not_provisioned and the final pass gate unchanged.

## Changed files and tests

`run-no-crs-baseline.sh`, `test_resolve_traefik_host_binary.py`, generated active-case digest bindings/archive and paired Change Records/index. The executed-shell regression covers both profiles, a valid stage, missing stage, symlink and wrong-stage candidate with an unrelated inherited executable present.

## Commands and results

Focused Framework-owned Python unittest run: 21 tests passed (exit 0). The expanded regression failed four full-lifecycle assertions against old source (exit 1). Exact validation and metadata/documentation checks are retained in external `t07-resume-20261202/host-version-fix/plan.md`.

## Security impact

No new binary execution authority or relaxed control. Inventory uses the established fixed-path resolver and rejects unsafe candidates rather than substituting another executable.

## Documentation and runtime evidence

Paired records document the change. Executed shell regression evidence only; this worker collected no fresh canonical host evidence.

## Checks not run

Fresh host acceptance and hosted PR/Cloud gates belong to integration. Local Sonar CLI/hooks are suspended by explicit user instruction.

## Limitations and residual risk

A concrete host version alone does not establish runtime capability, full matrix coverage or production readiness.

## Final diff and review status

Scoped source/test diff reviewed; no secrets or raw sensitive material recorded. Clean task commit prepared for integration; no push or merge by this worker.
