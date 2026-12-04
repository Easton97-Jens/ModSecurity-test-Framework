# On-demand test triage, storage root and repository lint

**Language:** English | [Deutsch](20261204-01-test-health-on-demand-storage-lint.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261204-01-test-health-on-demand-storage-lint |
| UTC date | 2026-12-04 |
| Framework base revision | `f5358b833045565d464bd222222f5225d0895f10` |
| Issue or pull request | This record captures local preparation before PR delivery; current PR/CI status is recorded in GitHub and the completion handoff |
| Delivery state | Local preparation validation before PR delivery; current PR/CI status is recorded in GitHub and the completion handoff |

## Motivation and problem statement

A test-health review found seven problems (F1–F7). This change addresses the
Framework part of F1, F2, F4 and F5, and repairs the F7-style source anchors
that had already broken. F3, F6 and the rest of F7 are listed as follow-ups.

- **F1:** Modules behind `ON_DEMAND_TESTS=1` never ran automatically. Several
  had broken silently:
  - `test_runtime_path_policy.py` raised `UnboundLocalError`.
  - Traefik and other modules joined paths that #434 had moved into the
    Framework.
  - The Lighttpd fault-capture anchor no longer matched after a C initializer
    changed.
- **F2:** Tests and specialist tools hard-coded one host scratch path. Some
  derived paths from `HOME`, so they failed under `HOME=/root`.
- **F4:** `TEST-COVERAGE-SUMMARY.md` and its German companion looked current
  but had been generated from older case trees.
- **F5:** Ruff `F821` and `F401` ran only on a curated file list.

## Affected components and security boundaries

- New: `ci/tools/run-on-demand-triage.py` and
  `.github/workflows/on-demand-triage.yml`. The workflow is registered in the
  canonical maintenance allowlists, with an updated reviewed Draft-PR script
  digest.
- New: `modsecurity_test_framework/storage.py`, plus its callers in tests,
  harnesses, `run-no-crs-baseline.sh`, the HAProxy SPOP cache-miss script and
  the NGINX authority tools.
- New: `ci/reporting/coverage_summary_stamp.py`, plus
  `generate-case-matrix.py` and both root coverage summaries.
- New: `ci/checks/analysis/check-unused-imports.py` with its baseline, and
  the repository-wide step and path filter in `ci-security-quality.yml`.
- `Makefile`, the active inventory source bindings and the generated
  selection archive.

The security boundaries are:

- **Storage root.** It must not become shared, world-writable or derived from
  `HOME`.
- **I12 evidence roots.** They stay unchanged: the storage root does not
  authorize I12 evidence.
- **Nightly workflow permissions.** The workflow has `contents: read` only. It
  clones the public Connector master without credentials and does not persist
  checkout credentials.

The Parent Framework gitlink is unchanged, and MRTS remains read-only. The
nightly workflow only reads the Parent master. It adds no Parent change.

The repaired on-demand modules are I12 test maintenance: they fix existing
tests and add no I12 test, campaign or evidence.

## Acceptance criteria

- **Nightly triage.** A nightly and manually triggered workflow runs every
  module behind `ON_DEMAND_TESTS` once, in the canonical layout. It sorts each
  test into `passed`, `environment_missing`, `stale` or `failed`, and publishes
  `summary.json` and `summary.md`. The run gates no pull request and does not
  count towards the 100-case default suite.
- **Repaired tests.** The modules named in F1 pass in the canonical layout:
  `test_runtime_path_policy`, `test_traefik_i12_native_backend_wire` and
  `test_lighttpd_i12_offline_preparation` (with the diagnostic fault capture).
- **Storage root.**
  - The fixed host scratch path is removed from Python tools and tests. One
    variable, `TEST_STORAGE_ROOT`, selects the root.
  - Without it, `RUNNER_TEMP` applies. Without both, a private per-user
    directory below `TMPDIR` applies.
  - Nothing is derived from `HOME`.
  - Broad roots, relative paths and `..` are rejected. The private fallback
    must be owned by the user and not group- or world-writable.
- **HOME=/root.** `make test-crs-provenance-contract` passes with
  `HOME=/root`.
- **Coverage summaries.**
  - Each summary carries one stamp with revision, `tests/cases` tree, date and
    status, plus a visible freshness line.
  - `status=current` is rejected once `tests/cases` changes.
  - Regeneration stamps the English summary current. The German summary is
    marked stale until it is translated again.
- **Ruff.**
  - `F821` and `F823` pass for the whole repository and fail any new
    occurrence.
  - Every unused import (`F401`) that the baseline does not record fails the
    check. The baseline may only shrink.
  - The step runs for every change to a Python file.
- **No regressions.** Compared per test with the unchanged base in the same
  layout, no on-demand test that passed before fails after the change, except
  where the reason is documented below.

## Alternatives considered

- **Running on-demand modules in every pull request.** Rejected because it
  would break the 100-case default-suite budget. The nightly run follows the
  daily schedule already used by the Parent `fuzz-common.yml`.
- **Failing the nightly run on every missing tool or evidence store.**
  Rejected because it would hide stale tests behind environment noise, so
  those cases are classified as `environment_missing`.
- **Deleting stale modules wholesale.** Rejected. The modules named in F1, the
  Lighttpd anchor and seven more path joins are repaired. The remaining stale
  modules are reported by the nightly run, and each one needs its own decision.
- **Removing every unused import now.** Tried and withdrawn.
  - `ruff --fix` removed about 1,600 imports.
  - The per-test comparison then showed broken tests. Modules are loaded by
    path and read through their module object, for example
    `patch.object(MODULE, "sys")`, `COLLECTOR.HOSTRUNTIME_EVIDENCE_FIELDS` or
    `from focused_analysis_utils import read_json`.
  - A static search cannot prove the other removals safe.
  - Every module-level import is therefore restored, and a ratchet baseline
    enforces the rule for new code instead.
- **Replacing the Sonar diagnostic pin (F3) here.** Withdrawn. The pin is
  part of a frozen contract that the Parent workflow and Parent tools also
  hold, so changing it on one side breaks the cross-repository checks. It
  needs a paired Framework and Parent change.
- **Regenerating both coverage summaries now.** Rejected because the German
  summary is a manual translation. The stamp marks both summaries stale until
  `make generate-test-matrix` and a new translation update them.

## Implementation decision

**Triage runner**

- `run-on-demand-triage.py` finds tracked `test_*.py` files that contain both
  the gate marker and `load_tests`.
- It imports each module the way the documented `PYTHONPATH` does. Folders
  whose names are not identifiers are imported by file path.
- Each module runs in its own child process with `ON_DEMAND_TESTS=1` and a
  timeout. The child gets a short private `TEST_STORAGE_ROOT` with `TMPDIR` and
  `RUNNER_TEMP` inside it.
- A missing or malformed child result, including a stale one from an earlier
  run, counts as a crash. Errors from git and from writing the summary are
  reported as clear messages.
- The child records every test outcome with its exception type and first
  message line. A `FileNotFoundError` is stale only when its path lies inside
  one of the two checkouts.

| Outcome | Category |
| --- | --- |
| Skips, `BLOCKED` and `NOT_EXECUTABLE` markers, permission errors and documented missing-evidence messages | `environment_missing` |
| Import and name errors, syntax errors, and `substring not found` from source anchors | `stale` |
| Timeouts, crashes and assertion failures | `failed` |

- The output directory must lie outside both checkouts.

**Nightly workflow**

- It checks out the Framework at the workspace root, so `setup-python` reads
  the canonical `.python-version`.
- It clones the Connector master into `RUNNER_TEMP` and attaches the Framework
  checkout as a detached worktree at the submodule path, which gives the
  canonical layout without a second fetch.

**Storage root**

- `storage_root()` resolves `TEST_STORAGE_ROOT`, then `RUNNER_TEMP`, then a
  private per-user directory below `tempfile.gettempdir()`.
- The Makefile uses the same order and exports the result. `STATE_HOME` now
  defaults below it unless `XDG_STATE_HOME` is set.
- These paths stay unchanged:
  - Exact historical evidence paths: the Traefik acceptance seal, manifest
    strings, and JSON and patch evidence.
  - The Traefik composite action's provenance root, which a reviewed
    integration digest protects.

**Diagnostic fault capture**

The Lighttpd capture now anchors on the single
`return transaction_begin_internal(` delegation inside
`msconnector_runtime_transaction_begin`. It used to anchor on an exact
initializer line. A missing or duplicated function or delegation fails closed.

**Coverage summaries**

`coverage_summary_stamp.py` writes and checks the coverage stamp, and
`generate-case-matrix.py` calls it after writing the summary. The new
`check-coverage-summary-freshness` target is part of `check-documentation`.
Both repository summaries are now stamped stale with their real generation
revisions.

**Ruff**

- `check-unused-imports.py` runs the pinned Ruff and keys each finding by file
  and imported name, not by line.
- It fails on findings missing from the baseline and on baseline entries that
  no longer occur. `--update` only removes entries. Untrusted Ruff output, a
  path outside the repository or a malformed baseline fails closed.
- The baseline records 1,592 findings, nine fewer than the base. The
  repaired path joins now use `source_path` and `test_root`, which their
  modules had imported without using them.
- Eight test modules whose `os` import became unused through the storage
  change drop it. No other module imports these test modules.
- Two undefined names (`F821`) and one name read before assignment (`F823`)
  were fixed.

**Inventory**

The active inventory bindings and the selection archive were refreshed with
the repository generators.

## Changed files and tests

- **New tools and workflow:** the triage runner, the nightly workflow, the
  storage module, the coverage stamp and the unused-import ratchet.
- **New tests:** `tests/ci_security/test_test_health_tools.py` (21 tests)
  covers:
  - module naming and gate detection;
  - every classification path;
  - an end-to-end run on a temporary repository;
  - malformed, missing and stale child results;
  - the storage layout of the child;
  - rejection of an output directory inside a checkout;
  - the coverage stamp transitions and the repository summaries;
  - the ratchet: new, repeated and fixed findings, shrink-only update,
    untrusted output and the repository baseline;
  - storage-root precedence, the private fallback mode, unsafe roots and
    components, and a writable fallback.
- **Repaired on-demand tests:**
  - `test_runtime_path_policy` (`UnboundLocalError`, and the composite action
    path);
  - `test_traefik_i12_native_backend_wire`;
  - `test_lighttpd_i12_diagnostic_fault_capture` with four
    missing/duplicate-anchor variants;
  - seven modules with stale path joins: the Apache and NGINX empty-header
    drivers, Apache I12 config capture, the observed module builder, the
    HAProxy HTX transaction ID, and Traefik native acceptance and selection.
- **Workflow registration:** `test_canonical_maintenance` now expects 17
  generated workflow projections.
- **Documentation:**
  - `docs/connector-test-suite.md` and `.de.md` describe the triage.
  - `docs/reference/variables.md` and `.de.md` document `TEST_STORAGE_ROOT`
    and the triage variables.
  - `docs/security/ci-security-tooling.md` and `.de.md` describe the
    repository-wide Ruff step.
  - Both coverage summaries carry the stamp.

## Commands and results

The checks ran in the Framework task worktree with run-private `TMPDIR`,
`RUNNER_TEMP`, Python cache and virtual environment under the Codex run root.
The Parent revision was `017ba7ff`. The triage comparisons ran on Framework
base `6cdc21b2`. Before the push the branch was rebased onto `f5358b83`, which
adds only #236 and #237 (connector configuration reference). The generated
archive was regenerated, and one recorded unused import that #237 now uses
left the baseline.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Pinned Ruff 0.17.4: `ruff check --select F821,F823 .` | 0 | No finding in any Python file | `runs/fw-test-health-20261204` |
| `python3 -P ci/checks/analysis/check-unused-imports.py --ruff <pinned ruff>` | 0 | 1,592 recorded, none new | Same run |
| `python3 -m unittest test_test_health_tools` (in `tests/ci_security`) | 0 | 21 tests OK | Same run |
| `python3 -m unittest discover -s tests/ci_security`, before the last workflow and ratchet edits | 1 | 453 of 454 tests OK; `test_pathological_platform_is_rejected_in_linear_time` took 1.4 s instead of under 1.0 s at load 20. It fails the same way on the unchanged base. | `logs/ci-security-2.log`, `logs/ci-security-base.log` |
| `python3 -m unittest` on the eight modules that read the changed workflows, the ratchet and the timing test, after the last edits | 0 | 205 tests OK | `logs/ci-security-targeted.log` |
| `check-ci-security-contract.py`, `check-ci-security-evidence-contract.py`, `check-github-actions-workflows.py`, `check-workflow-action-pins.py`, `sync-canonical-workflow-pins.py --check` | 0 | All pass | Same run |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | Bindings and archive current | Same run |
| `make check-documentation` | 0 | Links, bilingual variables, path references, Change Records and coverage freshness pass | `logs/check-documentation-2.log` |
| `HOME=/root make test-crs-provenance-contract` | 0 | 23 tests OK | `logs/crs-provenance-homeroot.log` |
| `make test-makefile-contract` | 0 | 3 tests OK | `logs/makefile-contract.log` |
| `git diff --check` | 0 | No whitespace errors | Same run |
| gitleaks 8.30.1 on the staged diff, the worktree and every branch commit | 0 | No leaks | `gitleaks-*.json` in the run root |
| First per-test triage comparison, base `6cdc21b2` against `861cb154` | — | 251 tests passed on the base but not after. Causes: removed re-exports, the one-sided Sonar pin, the widened I12 roots, an outdated inventory binding, and the Parent gitlink not matching the tested Framework. All were fixed or withdrawn. | `triage-canon-base`, `triage-canon-after` |
| Second per-test triage comparison in the same canonical layout, with the Parent gitlink set to the tested Framework commit | pending | Updated in this record when the run completes | `triage-v2-cb`, `triage-v2-ca` |

## Security impact

No security remediation was performed.

- **Storage root.** The change narrows where tests write. The new root
  rejects shared roots, relative paths and `..`, and the private fallback is
  checked for ownership, symlinks and group/other write bits. The fixed host
  path is gone from the Python tools and tests.
- **I12 evidence roots.** They stay unchanged. An earlier draft also accepted
  `TEST_STORAGE_ROOT` there; the per-test comparison showed that this let a
  sibling path pass, so it was withdrawn.
- **Nightly workflow.** It has read-only contents permission, uses pinned
  actions, does not persist credentials and uploads only the two summary
  files. Test logs stay on the runner.
- No security check was disabled.

## Documentation and runtime evidence

English and German documentation was updated together, as listed above. No
connector runtime or lifecycle evidence was collected or changed. The triage
summaries are diagnostics and do not count as acceptance evidence.

## Checks not run

- `ruff format --check tests/ci_security` did not run locally, because a
  local command hook blocks that subcommand. The new test file was written to
  the formatter's line length and style, and CI runs the check.
- Sonar analysis and the full CI matrix run only in GitHub after the push.
- The nightly workflow itself runs only after merge on the default branch.
  Locally the same runner was executed in the canonical layout.
- No connector host runtime, I12 campaign or full matrix was run. These are
  outside this change.

## Limitations and residual risk

These items are follow-ups:

- **Remaining stale modules.** The nightly run reports the stale on-demand
  modules this change does not repair. Each needs a repair or a deletion
  decision.
- **Unused imports.** The 1,592 recorded unused imports remain. They can be
  removed per module once the module's readers are known; each removal must
  also shrink the baseline.
- **F3.** These parts remain open:
  - The Sonar diagnostic action stays pinned to `4967d2a`. Replacing it with
    master commit `4113b27` (same action tree) needs paired Framework and
    Parent changes: the Parent workflow and its pin tools hold the same
    frozen value.
  - The Parent `sonar-native-security.yml` keeps a fixed `NATIVE_CI_ROOT`.
  - Keeping the Framework version in one place and moving the native
    connector tests back to the Connector repository are separate
    cross-repository changes.
- **F6:** large files are not split here.
- **F7:** tests that read source text still depend on exact lines. Only
  anchors that had already broken were replaced. Moving these tests to
  structural or behavioural checks is a separate change.

## Final diff and review status

The branch `claude/test-health-f1-f7-20261204` was reviewed before each
commit: staged and unstaged diffs, `git diff --check`, and gitleaks on the
staged diff, the worktree and the branch range, all without findings. The
Parent Framework gitlink is unchanged; MRTS remains read-only. The current PR
and CI status is recorded in GitHub.
