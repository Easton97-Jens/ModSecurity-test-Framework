# Change Record

**Language:** English | [Deutsch](CR-20261203-nginx-h1-selection-scope.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-nginx-h1-selection-scope |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation and problem statement

The Traefik Phase 4 sentinel entered the NGINX H1 selection and halted planning because it has no NGINX invocation.

## Affected components and security boundaries

The shared no-CRS case catalog and its reviewed source bindings.

## Acceptance criteria

The sentinel remains selected for both Traefik H1 profiles. NGINX plans it as not applicable and keeps the remaining H1 inventory.

## Alternatives considered

The existing connector scope expresses ownership directly and preserves validation for cases selected by NGINX.

## Implementation decision

Declare the sentinel in the Traefik connector scope. Test selection for NGINX and both Traefik H1 profiles.

## Changed files and tests

`tests/cases/no-crs-baseline/catalog.json`, `tests/no_crs/test_nginx_native_selection.py`, regenerated inventory bindings and specialist archive.

## Commands and results

The 13 native-selection tests, catalog check, inventory and archive checks passed. The H1 select CLI passed with current NGINX capabilities and retained 97 selected and 34 not executed cases.

## Security impact

The NGINX requirement for a real invocation remains enforced for every selected case.

## Documentation and runtime evidence

This is a catalog-selection repair. The runtime evidence inventory remains revision-bound.

## Checks not run

A native lifecycle run is pending the next pinned Framework build.

## Limitations and residual risk

The supported case count still depends on the connector capabilities.

## Final diff and review status

The regression reproduced the original failure before the catalog change. The final diff and whitespace were checked.
