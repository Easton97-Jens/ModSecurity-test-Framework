# Admit canonical Traefik H1 selections and harden closure evidence parsing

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

The Framework change covers the No-CRS shell runner and inner host stage, archived regression fixtures, inventory bindings, the generated archive, one generated unused-import baseline correction, and bounded closure-evidence readers and tests. The closed selector boundary continues to reject unknown names. Parent connector changes and its Framework gitlink have separate delivery boundaries; MRTS remains read-only.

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

The root-Make regression additionally executes both Framework launch targets with a real interpreter fixture whose path contains command substitution, backticks, quotes and a semicolon. Environment and command-line inputs must preserve exact launcher arguments and produce no shell side effect; a caller-supplied executable snapshot must not override the selected interpreter. The main agent ran the new regression successfully (Exit 0), followed by the complete archived module with all 14 tests passing (Exit 0). Archive generation and its subsequent check passed (Exit 0), as did the 169-case catalog and Framework documentation checks. Within task `t07-resume-20261211`, the artifact-relative logs are `framework-tests/root-recipe/targeted.log`, `framework-tests/root-recipe/selected-full.log`, `framework-tests/root-recipe/archive-generate.log`, and `final-local-current/archive-check.log`. These were earlier local checks; an integrated selected-runner retest on Framework `04887d37` subsequently passed all 14 tests (Exit 0).

Framework master `6da25bf4` was merged with conflicts confined to generated inventory and archive files. Both were regenerated from the combined sources. Inventory and archive checks exited 0, and the catalog passed all 169 cases. The archive was generated again after the closure tests were integrated and its check passed.

The closure groundwork from local commit `81b64e20` was integrated as `04887d370dfe5b1673d0100e4fccbac546c99602`. `chat07_closure.py` now reads original bytes under the bounded no-follow artifact root and verifies SHA-256 before parsing. JSON readers require UTF-8 without BOM, reject duplicate keys and nonfinite constants, and limit nesting to 64 containers. Parser resource errors become `ClosureError`. The narrow Native H1 normal-cleanup helper requires exact phase and message identities, P1–P4 in order, and terminal normal cleanup with explicit false failure flags. It cannot attest process reaping, socket ownership, aborts or ACKs; receipt dispatch remains blocked.

On the integrated local Framework source at `04887d37`, the complete archived runner module passed 14/14 and the closure module passed 34/34 (both Exit 0). Pinned Ruff and whitespace checks passed for the closure source before integration. Test logs and receipts are under task `t07-resume-20261211` at `framework-final-048/selected-runner.*` and `framework-final-048/test_chat07_closure.*`. An earlier selected-runner attempt before the merge commit exited 1 because the invocation omitted `CONNECTOR_REVISION`; it stopped during context setup before test selection. The final invocation supplied both exact revisions and passed.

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

The closed selection boundary remains explicit and rejects unknown profiles. The selector correction retains its closed boundary. Closure readers add bounded, digest-bound parsing without promoting any receipt; no validation, authentication, or evidence gate was weakened.

## Documentation and runtime evidence

Native H1 Safe candidate `t07nativeh1safe20261211f` ran from 20:27:25 to 20:57:04 UTC on Parent `3f7f0b6993d5734b75b40fab01e028ab114e3b58` and Framework `3b13d4b21c42cad7127bc120fb781df51a64b65a`. Both worktrees were clean at start and finalization. The outer command and canonical result exited 0 without timeout: 11/11 PASS, no FAIL, BLOCKED, NOT_EXECUTED or UNSUPPORTED cases, Traefik 3.7.17, and no pass-gate failures. Hostruntime process, readiness, interaction, config, result and cleanup were PASS. The private socket parent was empty and the host-run lock released afterward.

Under task `t07-resume-20261211`, the outer receipt is `host-native-safe-candidate-f/native-run-f.exit.json`; the canonical result is `host-native-safe-candidate-f/evidence/no-crs-evidence/traefik/t07nativeh1safe20261211f/result.json`. Candidate f proves those exact revisions. Master integration and closure changes followed it, so a final integrated-revision retake is required. Earlier candidate d remains FAIL/Exit 2 because its Framework worktree changed during execution; it is not promoted.

On PR #246 head `65b4b551`, Python quality failed on a stale `test_root` unused-import baseline entry. The checksum-verified pinned Ruff 0.17.4 and `check-unused-imports.py --update` removed exactly that entry. This correction was included in Framework `3b13d4b2`; its historical local checks do not establish current-head CI success.

## Checks not run

At this record update, Parent PR #516 had 20/22 successful workflows on `3f7f0b69`; Native-target Sonar was queued and the CRS runtime workflow was running. The Apache bootstrap retry passed after a transient external package-mirror HTTP 403. Framework PR #246 CI and SonarCloud on the integrated revision remain pending. Historical Cloud results do not establish current-head null findings.

The final Native retake, MRC1 and remaining host profiles, complete closure validation, required Cloud null findings and master delivery remain open. The full closure register has 456 unresolved obligations and 3,342 required proof instances across 14 proof kinds. No independent receipt adapter is dispatched; the complete closure result remains blocked.

## Limitations and residual risk

Candidate f is a successful Native H1 Safe host result for its recorded revisions. It does not cover the full H1/H2, mode, CRS, wire, peer, followup and cleanup matrix. A Parent release using this Framework change requires the separate prescribed submodule update workflow. Merge conditions remain unmet until the complete tests and current-head Cloud requirements pass.

## Final diff and review status

Source, generated files and this EN/DE record pair require final integrated diff, Secrets, documentation and CI review recorded in the task handoff. This record makes no full Chat07 completion claim.
