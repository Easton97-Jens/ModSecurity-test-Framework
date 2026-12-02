# Change record

**Language:** English | [Deutsch](20261202-12-traefik-mrc1-startup-order.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-12-traefik-mrc1-startup-order |
| UTC date | 2026-12-02 |
| Framework base revision | 1de65737668b878bff8cbec9cb46acc8f56c25c1 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation and problem statement

Canonical MRC1 startup waited for the response companion before starting Traefik. The companion listener is created only after an allowed authorization, so readiness could never trigger its creation.

## Affected components and security boundaries

Framework Traefik runner and startup regression. Parent source/gitlink unchanged; MRTS remains read-only. Private provenance validation and cleanup remain enforced.

## Acceptance criteria

Check eager provenance before host startup, then send route readiness before checking the lazy companion. The regression must reject the old ordering and related MRC1 checks must pass.

## Alternatives considered

Starting the companion eagerly in Parent would change product lifecycle. Removing the existing post-readiness check would weaken readiness validation.

## Implementation decision

Remove only the pre-host companion wait; preserve the eager provenance wait/receipt and post-route companion wait. No public configuration change.

## Changed files and tests

`runtime_smoke.py`, `test_traefik_mrc1_provenance.py`, generated active-case digest bindings/archive and paired Change Records/index. The mock startup test permits companion readiness only after the actual route-readiness call and verifies provenance readiness before host launch.

## Commands and results

Focused Framework-owned Python unittest run: 29 tests passed (exit 0). New regression failed against old source (exit 1). Initial full run with an overly long external TMPDIR hit two AF_UNIX path limits; rerun with short external TMPDIR passed. Exact commands and subsequent documentation/inventory/diff checks are retained in external `t07-resume-20261202/mrc1-start-order/plan.md`.

## Security impact

No security remediation or relaxed control. Socket identity, permissions, provenance receipt and cleanup checks remain active.

## Documentation and runtime evidence

Paired records document the change. Mock regression evidence only; this worker collected no fresh canonical host evidence.

## Checks not run

Fresh host acceptance and hosted PR/Cloud gates belong to integration. Local Sonar CLI/hooks are suspended by explicit user instruction.

## Limitations and residual risk

Unit tests verify startup ordering, not full runtime acceptance, P4 precommit denial or production readiness.

## Final diff and review status

Scoped source/test diff reviewed; no secrets or raw sensitive material recorded. Clean task commit prepared for integration; no push or merge by this worker.
