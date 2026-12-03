# Traefik selection output schemas

**Language:** English | [Deutsch](20261202-05-traefik-selection-schemas.de.md)


## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-05-traefik-selection-schemas |
| UTC date | 2026-12-02 |
| Framework base revision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue or pull request | None; coordinated local Framework follow-up |

## Motivation and problem statement

Named Traefik H1 selections reached finalization but the result, manifest and inventory schemas rejected their selection_profile values.

## Affected components and security boundaries

`tests/schemas/no-crs-baseline/` owns output admission. No Parent, MRTS, host decision or runtime promotion boundary changes.

## Acceptance criteria

Both exact implemented Traefik profile names validate in all three schemas; unknown names remain invalid; blocked finalize fixtures preserve BLOCKED.

## Alternatives considered

Removing the enum would admit unknown selections. Adding only the implemented names preserves the closed contract.

## Implementation decision

Extend the three existing enums with traefik_native_h1_v1 and traefik_mrc1_h1_v1. Other fields and runtime gates retain their contracts.

## Changed files and tests

Three output schemas and tests/no_crs/test_selected_scope_status.py. Tests cover exact names, unknown/versioned variants and full blocked output finalization.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| rtk bypass Python unittest tests.no_crs.test_selected_scope_status | 0 | 11 focused tests PASS, including both blocked finalize fixtures | profile-schema |
| rtk bypass make check-no-crs-catalog check-framework-contract-catalog check-documentation | 0 | PASS | profile-schema |

## Security impact

No security remediation. Unknown selection rejection remains enforced.

## Documentation and runtime evidence

This paired record documents the contract repair. No host runtime evidence was collected by this change.

## Checks not run

Full host acceptance and hosted CI/SonarCloud belong to the coordinating task. Local Sonar is suspended by the user.

## Limitations and residual risk

Schema acceptance proves output structure only. It does not establish any selected request or phase PASS.

## Final diff and review status

Focused tests 11/11, catalog169, public catalog, documentation and whitespace checks passed. Isolated Framework commit only; Parent gitlink unchanged; MRTS read-only.
