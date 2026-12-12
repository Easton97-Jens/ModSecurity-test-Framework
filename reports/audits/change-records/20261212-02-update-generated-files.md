# Update submodules: carry candidate-rendered generated files

**Language:** English | [Deutsch](20261212-02-update-generated-files.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-02-update-generated-files |
| UTC date | 2026-12-12 |
| Framework base revision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |
| Issue or pull request | Framework draft pull request; unblocks Parent Update submodules (see Parent run `fw-f3-transition-20261212`) |
| Delivery state | Draft pull request; the current PR, CI and SonarQube Cloud status is in GitHub |

## Motivation and problem statement

The Parent Update submodules workflow failed on run `48976157861` before it
could open a pull request. Its private read-only quick check ended with exit 2
in `make check-connector-config-reference`:
`generate-connector-config-reference.py --check` reported three stale generated
Parent files.

The cause is structural. Framework #256 and #262 restate the short description
of `modsecurity_phase4_mode`. The configuration reference renderer lives in the
Framework, so its output depends on the Framework checkout:

- Parent CI binds the generated files to the reviewed gitlink. A Parent pull
  request that carries the new text alone therefore fails its own CI, because
  the merge preview still pins the old Framework.
- The Update workflow quick check renders with the candidate and requires the
  Parent tree to match the candidate. With the old files in the tree, the check
  fails and no update pull request is ever created.

Both rules are correct on their own; together they deadlock whenever a
Framework change moves the rendered reference.

## Affected components and security boundaries

- Parent `.github/workflows/update-submodules.yml` (checked in the paired
  Parent pull request):
  - a new validation step renders the generated files against the candidate
    before the read-only sandbox starts;
  - the publisher extracts the exact candidate object with `git archive` and
    stages the same rendered files in the update pull request;
  - the two maintenance-path allowlists admit the three generated files as
    plain content modifications only (mode changes, additions and deletions
    stay rejected).
- This Framework pull request: the contract tests that enforce the new
  behaviour, plus realigning three stale expectations with the current
  workflow (the namespace helper call now goes through
  `ci/run-trusted-framework.py`, its tool name, and the mocked `sudo` argument
  position).

No secret, permission, upstream pin, path validation or namespace boundary
changes. The sandbox source inventory still compares prepare against verify;
rendering happens before the sandbox is prepared, so the inventory stays
consistent across the quick check.

## Acceptance criteria

1. The validation job renders the generated files against the candidate and
   orders the step after the exact candidate Git state check and before the
   read-only sandbox.
2. The publisher renders from the candidate object and stages the three
   generated files with the gitlink in one commit.
3. The allowlists accept the three generated files only as mode-unchanged
   content modifications.
4. The contract tests enforce all of the above and fail closed on mutations.
5. The existing failing on-demand expectations stay as they are on the base;
   no new failures appear.

## Alternatives considered

| Alternative | Decision |
| --- | --- |
| Merge the reference refresh before the gitlink update | Rejected: the Parent CI binds the files to the gitlink, so such a pull request can never pass. |
| Let the update pull request stay stale and fix the Parent after | Rejected: Parent CI on master would fail until a second pull request landed. |
| Skip the config-reference check in the quick check | Rejected: it would remove a real boundary instead of carrying the files. |

## Implementation decision

Rendering is deterministic from the candidate object, so the validator and the
publisher render independently and produce identical bytes; no artifact
transfer is needed. The validator renders after the exact candidate Git state
check (the tree must still be clean there) and before the sandbox prepare
captures its source inventory. The publisher renders after `verify-primary`
and stages the files together with the registered component pins.

## Changed files and tests

- `test_ci_security_workflows.py`:
  - `READONLY_SUBMODULE_NAMESPACE_CALL` now matches the actual
    `ci/run-trusted-framework.py --tool readonly-namespace` invocation;
  - the mocked `sudo` case checks the wrapper path and tool name;
  - the "namespace helper removed" mutation targets the wrapper tool name;
  - new required terms and ordering for the validator render step;
  - new publisher assertions for the candidate archive render and the three
    staged generated files;
  - the fail-closed companion test covers the three generated paths.
- `active-cases.json` and the generated archive (rebound).
- This record and its German pair.

## Commands and results

All runs used private `TMPDIR` and `RUNNER_TEMP` in the run root
`fw-f3-transition-20261212` outside the repository.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| `test_ci_security_workflows` (48 tests) against the patched Parent workflow, Parent `ef831c05`, Framework `b24dbe79` checkout | 1 | 6 failures — identical tests and messages as on the unpatched base; no new failure | `logs/pa-tests/workflow-patch-after-edits.log`, base comparison `base-modsecurity_connector_tests.test_ci_security_workflows.log` |
| Same module in this worktree against Framework `791b980f` | 1 | Same 6 failures; the additional local errors come from the Parent workflow projection (gitlink `b24dbe79`) and do not occur in CI | `logs/pa-tests/genfiles-worktree.log` |
| The four targeted update-submodules contract tests | 0/1 | Publisher fail-closed and gitlink staging pass; the separation test hits the pre-existing stale expectations listed above | `logs/pa-tests/workflow-patch-targeted.log` |
| `update-inventory-bindings.py --apply/--check`; `update-test-archive.py [--check]` | 0 | `INVENTORY_BINDINGS_VERIFIED`; archive current | `logs/genfiles-checks.log` |
| Ruff F821/F823; unused imports | 0 | No finding; 1,582 recorded, none new | `logs/genfiles-checks.log` |
| Sonar `analyze secrets` on the diff | see PR | Run before publishing | – |

## Security impact

No control is weakened. The quick check still renders and verifies the
generated files — now against bytes the update itself publishes. The
allowlists remain fail-closed: only the three named generated files, only as
plain content modifications. The publisher renders from the exact candidate
object, never from a mutable tree.

## Documentation and runtime evidence

No user documentation changes. No runtime evidence is produced.

## Checks not run

- GitHub CI and SonarQube Cloud: they run only on GitHub.
- The end-to-end Update submodules run: it needs this change on Framework
  master and the paired Parent workflow change merged first.

## Limitations and residual risk

- The six pre-existing on-demand failures in `test_ci_security_workflows`
  remain (they predate this record; four of them disappear once #244's state
  is on the tested gitlink — they already disappear on `b24dbe79`).
- The rendered set is currently the three Apache reference files. If the
  renderer output grows, the allowlist needs the same one-line extension per
  file; the contract tests enforce its presence.

## Final diff and review status

One changed test file plus the rebound generated files, and this record pair.
The local review is in the pull request.
