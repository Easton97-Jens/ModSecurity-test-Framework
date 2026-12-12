# On-demand tests: stale Parent and Framework source paths

**Language:** English | [Deutsch](20261211-02-stale-on-demand-source-paths.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-02-stale-on-demand-source-paths |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue or pull request | Framework draft pull request; F1 follow-up to Framework #239 |
| Delivery state | Draft pull request; the current PR, CI and SonarQube Cloud status is in GitHub |

## Motivation and problem statement

The nightly on-demand triage after #239 reported 126 failed modules. The
largest single cause was 45 `FileNotFoundError` results. In those, tests and a few
tools build paths themselves, for example `connector_root() / "ci/runtime/…"`,
`Path(__file__).with_name(…)` or `source_path(directory) / child`. Since the
migration (#142), these sources live partly in the Parent and partly in the
Framework. Only `source_path("<full logical path>")` resolves them through
`connector_suite/source-map.json`.

This record covers the 13 modules with that cause. Locally, all 13 failed
before the change.

The repair also exposed four defects outside the tests:

1. `adapters/envoy/harness/run_envoy_smoke.sh` sourced `path-bootstrap.sh`
   before it set `SCRIPT_DIR`, so it always stopped with exit code 2.
2. The NGINX evidence publisher (`runtime/lifecycle/i12/nginx/report.py`) only
   accepted its tracked machine artifact at the old Parent location. The file
   is now in the Framework.
3. The Traefik auth preparer read the physical file fixtures and their
   manifest from old Parent paths. File supplement binding therefore failed
   in every real run.
4. A Traefik companion probe included its test header through the old
   `tests/` prefix.

## Affected components and security boundaries

- Product and harness:
  - `adapters/envoy/harness/run_envoy_smoke.sh`
  - `modsecurity_connector_ci/runtime/lifecycle/i12/nginx/report.py`
  - `adapters/traefik/harness/i12_auth/acceptance_prepare.py`
- Tests:
  - the 13 modules listed below
  - `traefik_i12_companion_metadata_probe.c`
- Inventory:
  - `config/testing/active-cases.json`
  - the generated archive
  - the unused-import baseline

The publication boundary of the NGINX publisher is unchanged in principle. It
writes only to exactly one tracked destination. That destination is now the
owner that the source map names. The test additionally rejects the stale Parent
location.

The Traefik preparer uses `source_path(…, root=repository)`. An explicit unit
fixture root therefore stays isolated, as before.

No digest pin, secret, permission or path validation was relaxed.

## Acceptance criteria

1. Each of the 13 modules no longer fails because of a moved source.
2. Every remaining failure has a documented cause outside this record:
   - semantic drift (F7)
   - a missing operator runtime root (`CODEX_TEMP_ROOT` family)
   - a reviewed digest pin
   - a stale Parent audit helper
3. Each changed test keeps its negative controls. The Traefik digest test has a
   positive control before its mutations.
4. Inventory bindings and the generated archive are current.
5. Ruff F821/F823 and the unused-import check pass.

## Alternatives considered

| Alternative | Decision |
| --- | --- |
| Restore the old Parent paths through symlinks or copies | Rejected: it would bring back two owners for one source. |
| Remove the affected on-demand tests | Rejected: they protect real boundaries and found four real defects. |
| Repin the reviewed native Traefik helper (`acceptance_prepare.py`) in this record | Deferred: a digest pin is a security control and needs its own review decision (see limitations). |

## Implementation decision

Tests and tools stop composing paths themselves and resolve the full logical
path through `source_path`. Fixtures that replace a component in the Framework
tree now use `TEST_ROOT`, because the runner selects that component from there:

- the NGINX stage test with its controlled wrapper;
- the Traefik plan test.

The Traefik plan test copies only the mutable fixtures. It links the reviewed
contract sources unchanged, because `load_source` loads them only from the
real checkout.

The HAProxy SPOP host imports its cases module by package name. The test
therefore patches that binding rather than a separately loaded copy.

## Changed files and tests

| Module | Before | After |
| --- | --- | --- |
| `adapters/haproxy/htx-overlay/test_response_handle_contract.py` | 18 errors | 16/18; 2 failures with changed source text (F7) |
| `adapters/lighttpd/tests/test_response_splice_hook.py` | Import error | 1/1 |
| `test_apache_i12_boundaries.py` | 4 errors | 5/8; 3 need `CODEX_TEMP_ROOT` |
| `test_apache_i12_final_root_review.py` | Import error | Unchanged: stale Parent audit helper |
| `test_envoy_legacy_smoke_evidence.py` | 26 errors | 5/5 |
| `test_haproxy_i12_spop_wire.py` | 5 errors | 37/37 |
| `test_i12_nginx_security_boundaries.py` | 1 error | 24/24 |
| `test_nginx_selected_native_wiring.py` | 2 failures | 6/6 |
| `test_phase4_envoy_budget.py` | 1 error | 2/2 |
| `test_runtime_path_security.py` | 1 error | 21/21 |
| `test_traefik_i12_auth_acceptance.py` | 1 failure, 40 errors | 71/75; 1 digest pin, 3 runtime roots |
| `test_traefik_i12_companion_metadata.py` | Setup error, 0 run | 9/11; 2 semantic drifts |
| `test_traefik_i12_native_selection.py` | 2 errors | 11/11 |

Other files:

- the three product and harness files named above;
- `traefik_i12_companion_metadata_probe.c`;
- `active-cases.json` and the generated archive (rebound and regenerated);
- `ci/checks/analysis/unused-imports.baseline.json` (1,592 → 1,591);
- this record and its German pair.

## Commands and results

All runs used private `TMPDIR`, `RUNNER_TEMP` and `TEST_STORAGE_ROOT` in the
run root `fw-f1-stale-paths-20261211` outside the repository. The Parent was
`master` `981db339` with this Framework as its nested checkout.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| The 13 modules, one by one, with `python -P -m unittest`, before the change | 1 each | All 13 failed | `logs/base/` |
| Same, after the change, Traefik digest pin unchanged | 0 for 8, 1 for 5 | 8 modules pass; the rest as in the table | `logs/after/`, `logs/after-pin-reverted/` |
| `update-inventory-bindings.py --apply`, then `--check`; `update-test-archive.py`, then `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; archive current | Run log |
| Pinned Ruff 0.17.4 `check --select F821,F823 .` | 0 | No finding | Run log |
| `check-unused-imports.py --update`, then the check | 0 | 1,591 recorded, none new | Run log |
| `make check-documentation` | 0 | Passed | Run log |
| The 13 modules again after merging Framework `master` `cdb7c6bf`, with Parent `master` `57f5d626` | 0 for 8, 1 for 5 | Same result as before the merge | `logs/after-merge/` |
| The 13 modules again after merging Framework `master` `74c6c3f4` (#241, HAProxy SPOP modules) | 0 for 8, 1 for 5 | Same result as before | `logs/after-merge2/` |
| `tests.security_regression.test_ci_root_bootstrap_hardening` (reads the Envoy launcher), on this change and on base `c6f4ad2e` | 1 | 24 tests; the same 3 failures on both sides | Run log |
| `test_traefik_i12_native_acceptance`, on this change and on base `c6f4ad2e` | 1 | 62 tests; the same 1 failure and 6 errors on both sides (for example `AF_UNIX path too long`). A first run on a fresh storage root added one error: the test creates `go-cache` without its parent directory. | Run log |
| Sonar `analyze secrets` on the diff | 0 | No secret | Run log |

## Security impact

No control is weakened.

- **Envoy launcher:** it now sets `SCRIPT_DIR` before the bootstrap, like all
  other CI entrypoints. The bootstrap checks are unchanged.
- **NGINX publisher:** it still writes only to its one tracked destination and
  rejects `..`, other files and the stale Parent location.
- **Traefik preparer:** it keeps its exact manifest, fixture and digest checks.
  Only the location it reads from changes.

## Documentation and runtime evidence

No user documentation changes. No runtime evidence is produced.

## Checks not run

- **GitHub CI and SonarQube Cloud:** they run only on GitHub.
- **The full nightly triage:** it pairs Parent `master` with Framework
  `master`. The next nightly run after the merge shows the effect.

## Limitations and residual risk

- **Traefik helper pin.** `acceptance_prepare.py` (auth) pins the native helper
  `i12/native/acceptance_prepare.py` at `cdb09aa6…`. Since #142, the file has
  the digest `b788eb12…`. The diff against the pinned Parent version (before
  `a6001a09`) only replaces the `importlib` loading of the neighbor
  `prepare.py` with `load_source`. The pin stays unchanged here, so
  `native_hooks` keeps rejecting. A repin needs a separate reviewed decision.
- **Runtime roots.** Three Apache and three Traefik tests need the operator
  root `CODEX_TEMP_ROOT` or a related runtime root. That is a separate F2
  follow-up with 81 uses, including product code.
- **Semantic drift (F7).** Two HTX source-text checks and two Traefik
  companion checks fail:
  - strict is now accepted for `traefik-forwardauth`;
  - the late-annotation mutation no longer reproduces the defect.
- **Stale Parent audit helper.** `test_apache_i12_final_root_review.py` loads
  the Parent audit helper `reports/audits/apache-i12-20261020/final_review.py`.
  That helper still expects `ci/runtime/lifecycle` in the Parent. It needs
  a Parent change.

## Final diff and review status

Seventeen changed files, plus this record pair. Local review:

- **Secrets:** none found by Sonar `analyze secrets` on the diff (exit code 0).
- **Temporary files:** new file operations stay in temporary directories that
  `addCleanup` removes.
- **Symlink:** cleanup removes only the link, not its target. A local check
  confirmed this.
