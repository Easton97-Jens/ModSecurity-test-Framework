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

The Framework change covers the No-CRS shell runner and inner host stage, archived regression fixtures, inventory bindings, the generated archive, one generated unused-import baseline correction, and bounded closure-evidence readers, one narrow Native H1 Safe allow client-artifact adapter, and tests. The closed selector boundary continues to reject unknown names. Parent connector changes and its Framework gitlink have separate delivery boundaries; MRTS remains read-only.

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

The closure groundwork from local commit `81b64e20` was integrated as `04887d370dfe5b1673d0100e4fccbac546c99602`. `chat07_closure.py` now reads original bytes under the bounded no-follow artifact root and verifies SHA-256 before parsing. JSON readers require UTF-8 without BOM, reject duplicate keys and nonfinite constants, and limit nesting to 64 containers. Parser resource errors become `ClosureError`. The narrow Native H1 normal-cleanup helper requires exact phase and message identities, P1–P4 in order, and terminal normal cleanup with explicit false failure flags. It cannot attest process reaping, socket ownership, aborts or ACKs. One narrow Native H1 Safe allow client receipt is now checked against digest-bound producer artifacts; all other proof kinds remain rejected.

On the integrated local Framework source at `04887d37`, the complete archived runner module passed 14/14 and the closure module passed 34/34 (both Exit 0). Pinned Ruff and whitespace checks passed for the closure source before integration. Test logs and receipts are under task `t07-resume-20261211` at `framework-final-048/selected-runner.*` and `framework-final-048/test_chat07_closure.*`. An earlier selected-runner attempt before the merge commit exited 1 because the invocation omitted `CONNECTOR_REVISION`; it stopped during context setup before test selection. The final invocation supplied both exact revisions and passed.

Framework master `526f5ed8` and then `2dd0f949` were merged into the isolated PR branch. Each merge conflicted only in the generated inventory and archive; both generators were applied, and their checks, the 169-case catalog, shell syntax and staged diff checks passed. The second merge is `68e24f3f`.

A separate closure commit `7e6c88d4` was integrated as `12edd73b`. Its schema-v2 adapter accepts only the Native H1 Safe `allow_without_marker` client proof after checking manifest, source-result, rules and event bytes, revisions, clean provenance, the HTTP outcome, unique transaction identity and P1–P4 normal trace. The other 13 proof kinds, other cases and all 456 unresolved producer mappings remain blocked. On the separate implementation worktree, 44/44 closure tests, pinned Ruff 0.17.4 and an isolated McCabe limit of 15 passed (Exit 0). A real candidate-f artifact probe passed; independent rebinding of the actual artifacts rejected the reported contradictions and 36 individual phase-field mutations. These checks precede the final integrated-head retest and Cloud analysis. Logs and receipts are under task `t07-resume-20261211/closure-client-adapter/` with the `phase-` prefix.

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

The closed selection boundary remains explicit and rejects unknown profiles. The selector correction retains its closed boundary. Closure readers add bounded, digest-bound parsing. The single Native H1 Safe allow client adapter validates producer bytes before accepting that proof; all other proof kinds remain rejected. No validation, authentication, or evidence gate was weakened.

## Documentation and runtime evidence

Native H1 Safe candidate `t07nativeh1safe20261211f` ran from 20:27:25 to 20:57:04 UTC on Parent `3f7f0b6993d5734b75b40fab01e028ab114e3b58` and Framework `3b13d4b21c42cad7127bc120fb781df51a64b65a`. Both worktrees were clean at start and finalization. The outer command and canonical result exited 0 without timeout: 11/11 PASS, no FAIL, BLOCKED, NOT_EXECUTED or UNSUPPORTED cases, Traefik 3.7.17, and no pass-gate failures. Hostruntime process, readiness, interaction, config, result and cleanup were PASS. The private socket parent was empty and the host-run lock released afterward.

Under task `t07-resume-20261211`, the outer receipt is `host-native-safe-candidate-f/native-run-f.exit.json`; the canonical result is `host-native-safe-candidate-f/evidence/no-crs-evidence/traefik/t07nativeh1safe20261211f/result.json`. Candidate f proves those exact revisions. Master integration and closure changes followed it, so a final integrated-revision retake is required. Earlier candidate d remains FAIL/Exit 2 because its Framework worktree changed during execution; it is not promoted.

Classic MRC1 H1 Safe candidate `t07mrc1h1safe20261211b` ran from 21:42:09 to 21:53:12 UTC on Parent `b2b6b40c6e34f2eee85079d8e97a059ba7c3cc75` and Framework `87d2940d467a0584436761f5ef00346381f69fdb`. Its outer command and canonical result exited 0 without timeout: 6/6 PASS, no FAIL, BLOCKED, NOT_EXECUTED or UNSUPPORTED case, clean worktrees at start/finalization, Traefik 3.7.17, and no pass-gate failures. Process, readiness, interaction, config, result and cleanup evidence passed; the private socket parent was empty and host lock free afterward. The outer receipt is `host-mrc1-safe-candidate-b/mrc1-run-b.exit.json` and the canonical result is `host-mrc1-safe-candidate-b/evidence/no-crs-evidence/traefik/t07mrc1h1safe20261211b/result.json`. Candidate a remains BLOCKED/Exit 77 before execution because its Response Observer build attempted a read-only Go cache. Candidate b used an external cache and succeeded. Its optional security-tool preflight still reported a Go pin mismatch; exact Go 1.27.4 is prepared for the final-code retake. Candidate b proves only its recorded revisions.

On PR #246 head `65b4b551`, Python quality failed on a stale `test_root` unused-import baseline entry. The checksum-verified pinned Ruff 0.17.4 and `check-unused-imports.py --update` removed exactly that entry. This correction was included in Framework `3b13d4b2`; its historical local checks do not establish current-head CI success.

**Current integrated progress (2026-12-11 UTC)**

Framework master advanced again to `c8730aaf` and was merged into the isolated PR branch as `b82813f0`. The generated inventory and archive were regenerated from the combined sources; the English and German Change Record indexes retain both Traefik and Lighttpd entries. Inventory binding, archive, documentation and staged diff checks passed. The full selected-runner module then passed 14/14 and the explicit Framework catalog passed 169/169 on `b82813f0`.

The narrow Native H1 Safe allow collector adapter was independently reviewed and integrated from local `16164fb9` as `ec73748f`. It reconciles the bound event bytes with the producer's exact sanitized projection, all source-case identities, seven HTTP observations and four derived results, transaction terminals, revisions and digests. The separate implementation worktree passed 56/56 closure tests, pinned Ruff 0.17.4 and McCabe 15; a real candidate-f artifact passed and 24 independently rebound mutations were rejected. This proves only that one collector proof kind for one selected case. The other proof kinds and all 456 unresolved mappings still block full closure.

Native H1 Safe retake `t07nativeh1safe20261211g` on Parent `b2b6b40c` and Framework `fc208643` ended with outer and canonical Exit 0: 11/11 PASS, zero failed, blocked, unexecuted or unsupported cases. Host cleanup, empty socket parent and release of the host lock were observed. Its optional security-tool preflight failed on a mixed Go 1.27.5/1.27.4 environment; the external wrapper now pins Go 1.27.4 including GOROOT and requires a later final-head retake. The outer receipt and canonical result are under `t07-resume-20261211/host-native-safe-candidate-g/`.

On Parent `b2b6b40c` and Framework `b82813f0`, real Native TLS/H2 acceptance passed Safe baseline 8/8, Off 2/2, Strict 2/2, and seven Safe response-policy runs 1/1 each, with outer Exit 0 and clean engine, Traefik and socket terminal states. The first H2 invocation failed before runtime creation because the external storage root was not bound; the corrected wrapper then passed. Receipts and acceptance/cleanup artifacts are under `t07-resume-20261211/native-h2-receipts/` and `native-h2-*`. These H2 runs precede the collector integration and require final-head retakes. Composite H2, CRS, the complete closure bundle, current Framework PR CI/SonarCloud and master delivery remain open. No result has been promoted across revisions.

## Checks not run

Framework PR #246 had 8/8 successful PR workflows on `87d2940d`, but its SonarCloud query returned Quality Gate OK, five new OPEN/CONFIRMED issues in closure code/tests and zero hotspots. The fixes require fresh analysis on the new integrated head. Parent PR #516 on `b2b6b40c` had 21/22 successful PR workflows at this update; the main Cloud project had Quality Gate OK, zero new OPEN/CONFIRMED issues and zero hotspots, while Native-target analysis was still running. These historical head results cannot be promoted to later revisions.

Final-code Native and MRC1 retakes, remaining host profiles, complete closure validation, current-head Cloud null findings and master delivery remain open. The full closure register has 456 unresolved obligations and 3,342 required proof instances across 14 proof kinds. One narrow client receipt adapter is available; all mappings remain unresolved and the complete closure result remains blocked.

## Limitations and residual risk

Candidate f is a successful Native H1 Safe host result for its recorded revisions. It does not cover the full H1/H2, mode, CRS, wire, peer, followup and cleanup matrix. A Parent release using this Framework change requires the separate prescribed submodule update workflow. Merge conditions remain unmet until the complete tests and current-head Cloud requirements pass.

## Final diff and review status

Source, generated files and this EN/DE record pair require final integrated diff, Secrets, documentation and CI review recorded in the task handoff. This record makes no full Chat07 completion claim.
