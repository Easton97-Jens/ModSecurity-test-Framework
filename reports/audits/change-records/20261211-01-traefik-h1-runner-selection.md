# Admit canonical Traefik H1 selections in the No-CRS runner

**Language:** English | [Deutsch](20261211-01-traefik-h1-runner-selection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-01-traefik-h1-runner-selection |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue or pull request | Framework PR #246; current delivery state is tracked in GitHub and the task handoff |

## Motivation and problem statement

The No-CRS catalog and later shell dispatch already defined `traefik_native_h1_v1` and `traefik_mrc1_h1_v1`. Two earlier closed selection checks, in the outer runner and inner host stage, rejected both before a canonical host run could start. This prevented a current Native or classic MRC1 H1 Safe host retake.

## Affected components and security boundaries

The change is limited to the Framework No-CRS shell runner and inner host stage, their archived regression tests, the reviewed inventory digests, and the generated test-selection archive. The closed selector boundary continues to reject unknown names. Parent connector code and its Framework gitlink are separate and unchanged; MRTS remains read-only.

## Acceptance criteria

- Both reviewed Traefik H1 selectors pass the real outer shell entrypoint and inner host-stage selection check.
- Unknown selectors and selectors paired with the wrong connector, artifact profile, or stage stop before runtime setup.
- Catalog, inventory binding, generated archive, shell syntax, the focused regression tests and the complete archived runner module pass.
- No selected case or host result is promoted by this wiring change alone.

## Alternatives considered

A broad selector wildcard would admit unreviewed profiles. A direct call to the Python catalog would bypass the shell entrypoint that caused the failure. The closed list is extended by the two already reviewed names and tested at that entrypoint.

## Implementation decision

Both early `NO_CRS_SELECTION_PROFILE` cases now include the two Traefik H1 names. The existing downstream guard still binds them to `traefik:full_lifecycle:no_crs_baseline` and HTTP/1. No mode, capability, or result mapping changed. The repository generator refreshed the shell source digest in the inventory and the archive derived from the inventory and retained test definitions.

## Changed files and tests

`run-no-crs-baseline.sh` and `run-connector-stage.sh` contain the two allowlist changes. `test_no_crs_selected_runner_wiring.py` adds hermetic outer and inner shell-entry regressions for both accepted selectors and the rejected combinations. `active-cases.json` and `test-selection-archive.generated.json` were updated with their checked-in generators. The tests are retained on demand; the default active selection budget is unchanged. Existing archived fixtures now provide explicit `TEST_ROOT`, use the current Framework dispatch path and a private socket parent, and validate the canonical manifest against the actual selected checkout. Native/engine recipe expectations follow the current Framework launchers; the Lighttpd check verifies the explicit Connector-root failure path. All hostile Make/Python/socket input assertions remain.

The root-Make regression additionally executes both Framework launch targets with a real interpreter fixture whose path contains command substitution, backticks, quotes and a semicolon. Environment and command-line inputs must preserve exact launcher arguments and produce no shell side effect; a caller-supplied executable snapshot must not override the selected interpreter. The main agent ran the new regression successfully (Exit 0), followed by the complete archived module with all 14 tests passing (Exit 0). Archive generation and its subsequent check passed (Exit 0), as did the 169-case catalog and Framework documentation checks. Within task `t07-resume-20261211`, the artifact-relative logs are `framework-tests/root-recipe/targeted.log`, `framework-tests/root-recipe/selected-full.log`, `framework-tests/root-recipe/archive-generate.log`, and `final-local-current/archive-check.log`. These checks cover the current local edits; a final committed-head retest remains required.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused Traefik H1 shell-entry unittests | 0 | 2 tests passed | `t07-resume-20261211` |
| `sh -n` on both No-CRS shell runners | 0 | Shell syntax passed | Same task root |
| `make check-no-crs-catalog` | 0 | 169 cases passed | Same task root |
| `update-inventory-bindings.py --check` after generator | 0 | Bindings verified | Same task root |
| `update-test-archive.py --check` after generator | 0 | Archive matches sources | Same task root |
| Historical full archived selected-runner test module after fixture and Parent Make repairs | 0 | All 13 tests passed; hostile-input assertions retained | Run `t07-resume-20261211`; artifact-relative `framework-tests/selected-runner-after-root-make-fix.log` and matching `.exit.json` |
| Current root-Make interpreter regression and complete archived module | 0 | Targeted regression and all 14 module tests passed on local edits | Task `t07-resume-20261211`; `framework-tests/root-recipe/targeted.log` and `framework-tests/root-recipe/selected-full.log` |
| Current archive generation and check | 0 | Generated archive matches source definitions | Same task; `framework-tests/root-recipe/archive-generate.log` and `final-local-current/archive-check.log` |

## Security impact

The closed selection boundary remains explicit and rejects unknown profiles. This is a runner-wiring correction, not a security vulnerability remediation. No validation, authentication, or evidence gate was weakened.

## Documentation and runtime evidence

This English/German record pair and both indexes document the change. A first host candidate stopped before host start at the inner selection check (Exit 2); this was the reason for the second allowlist change. Candidate `t07nativeh1safe20261211d` subsequently ran on Parent `149e9a6de88723594632e46566e46d94e4f07c34` and Framework `6367946c0a43d20f0a17172a87fa1c8102b71028`: the source stage exited 0, all 11 selected cases passed, and host process, readiness, client interaction and cleanup were verified. The canonical result remains FAIL and the enclosing command exited 2 because this Framework test file changed during the run. The result is not promoted; a clean final-commit retake is required. Within task run `t07-resume-20261211`, the artifact-relative evidence root is `host-native-safe-candidate/`; it contains `native-run-d.exit.json` and `evidence/no-crs-evidence/traefik/t07nativeh1safe20261211d/result.json`.

On PR #246 head `65b4b551`, `CI security Python quality` failed because the archived test now uses `test_root`, while `ci/checks/analysis/unused-imports.baseline.json` still listed that import as unused. The main agent fetched the checksum-verified pinned Ruff 0.17.4 and ran `check-unused-imports.py --update` successfully (Exit 0). The generated diff removes exactly that stale entry. Within task `t07-resume-20261211`, the artifact-relative logs are `framework-ci-final/python-quality.log`, `framework-ci-final/fetch-ruff.log`, and `framework-ci-final/unused-update.log`. A new commit and CI rerun are required; these results do not establish final-head CI success.

## Checks not run

The current 14-test pass uses local edits after Framework `67b093e5` and Parent `a285df1b`; a final-commit retest, current-head Framework CI and SonarCloud are pending. Clean canonical Native and MRC1 host retakes remain pending. The complete Chat07 closure bundle remains blocked by unresolved obligations and missing independent proof adapters.

## Limitations and residual risk

Selector acceptance alone does not establish host success; candidate e is a separate successful Native-H1-Safe host result for earlier clean revisions. The complete archived module now passes after fixture corrections and the separately owned Parent Make hardening; this result does not establish a full Chat07 host or matrix pass. Parent gitlink update is required for a Parent release using this Framework change.

## Final diff and review status

The focused source and generated diffs were reviewed. Secrets and final whitespace checks, documentation checks, commit, PR and exact-head CI review are recorded in the task handoff as they occur. This record makes no full Chat07 completion claim.
