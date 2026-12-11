# Admit canonical Traefik H1 selections in the No-CRS runner

**Language:** English | [Deutsch](20261211-01-traefik-h1-runner-selection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-01-traefik-h1-runner-selection |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue or pull request | Framework PR pending; current delivery state is tracked in GitHub and the task handoff |

## Motivation and problem statement

The No-CRS catalog and later shell dispatch already defined `traefik_native_h1_v1` and `traefik_mrc1_h1_v1`. Two earlier closed selection checks, in the outer runner and inner host stage, rejected both before a canonical host run could start. This prevented a current Native or classic MRC1 H1 Safe host retake.

## Affected components and security boundaries

The change is limited to the Framework No-CRS shell runner and inner host stage, their archived regression tests, the reviewed inventory digests, and the generated test-selection archive. The closed selector boundary continues to reject unknown names. Parent connector code and its Framework gitlink are separate and unchanged; MRTS remains read-only.

## Acceptance criteria

- Both reviewed Traefik H1 selectors pass the real outer shell entrypoint and inner host-stage selection check.
- Unknown selectors and selectors paired with the wrong connector, artifact profile, or stage stop before runtime setup.
- Catalog, inventory binding, generated archive, shell syntax, and the focused regression test pass.
- No selected case or host result is promoted by this wiring change alone.

## Alternatives considered

A broad selector wildcard would admit unreviewed profiles. A direct call to the Python catalog would bypass the shell entrypoint that caused the failure. The closed list is extended by the two already reviewed names and tested at that entrypoint.

## Implementation decision

Both early `NO_CRS_SELECTION_PROFILE` cases now include the two Traefik H1 names. The existing downstream guard still binds them to `traefik:full_lifecycle:no_crs_baseline` and HTTP/1. No mode, capability, or result mapping changed. The repository generator refreshed the shell source digest in the inventory and the archive derived from the inventory and retained test definitions.

## Changed files and tests

`run-no-crs-baseline.sh` and `run-connector-stage.sh` contain the two allowlist changes. `test_no_crs_selected_runner_wiring.py` adds hermetic outer and inner shell-entry regressions for both accepted selectors and the rejected combinations. `active-cases.json` and `test-selection-archive.generated.json` were updated with their checked-in generators. The new test is retained on demand; the default active selection budget is unchanged.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused Traefik H1 shell-entry unittests | 0 | 2 tests passed | `t07-resume-20261211` |
| `sh -n` on both No-CRS shell runners | 0 | Shell syntax passed | Same task root |
| `make check-no-crs-catalog` | 0 | 169 cases passed | Same task root |
| `update-inventory-bindings.py --check` after generator | 0 | Bindings verified | Same task root |
| `update-test-archive.py --check` after generator | 0 | Archive matches sources | Same task root |
| Full archived selected-runner test module | 1 | 12 tests ran, 6 unrelated existing fixture assertions failed; no suite PASS claimed | Same task root |

## Security impact

The closed selection boundary remains explicit and rejects unknown profiles. This is a runner-wiring correction, not a security vulnerability remediation. No validation, authentication, or evidence gate was weakened.

## Documentation and runtime evidence

This English/German record pair and both indexes document the change. A first host candidate stopped before host start at the inner selection check (Exit 2); this was the reason for the second allowlist change. No current Traefik host PASS evidence was collected at this stage.

## Checks not run

Current-head Framework CI and SonarCloud are pending PR delivery. A canonical Native or MRC1 host retake is pending the prepared runtime prerequisites. The complete Chat07 closure bundle remains blocked by unresolved obligations and missing independent proof adapters.

## Limitations and residual risk

The prior gate prevented host execution, so accepting the selectors does not establish host success. Other tests in the archived selected-runner module still fail in fixture paths outside the new selector case; those results require separate triage before any full-suite PASS claim. Parent gitlink update is required for a Parent release using this Framework change.

## Final diff and review status

The focused source and generated diffs were reviewed. Secrets and final whitespace checks, documentation checks, commit, PR and exact-head CI review are recorded in the task handoff as they occur. This record makes no full Chat07 completion claim.
