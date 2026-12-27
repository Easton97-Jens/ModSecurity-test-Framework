# Update-submodules contract tests: realign with the run-trusted wrapper

**Language:** English | [Deutsch](20261212-02-update-generated-files.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-02-update-generated-files |
| UTC date | 2026-12-12 |
| Framework base revision | `791b980f3a8c2296565fdfc0c78d8da141be493a` (merged with `23250fc1…` master) |
| Issue or pull request | Framework draft pull request; Parent run `fw-f3-transition-20261212` |
| Delivery state | Draft pull request; the current PR, CI and SonarQube Cloud status is in GitHub |

## Motivation and problem statement

The Parent Update submodules workflow moved its sandbox invocations behind
`ci/run-trusted-framework.py --tool …`. Three contract-test expectations still
described the former direct invocation of
`run-readonly-submodule-validation-namespace.py`, so the on-demand contract
run reports a stale mismatch against every current Parent master:

1. `READONLY_SUBMODULE_NAMESPACE_CALL` spelled the direct script call; the
   workflow calls the wrapper (`sudo -n python3 -I
   ci/run-trusted-framework.py --tool readonly-namespace …`) with the
   connector context and the trusted-framework object before `--`.
2. The mocked `sudo` case asserted the old argument position (`$2` = script
   path); with the wrapper the path is `$3` and the tool name is `$5`.
3. The "namespace helper removed" mutation replaced a path that no longer
   appears in the workflow; it now targets the wrapper tool name.

This record only realigns these test expectations. It changes no workflow, no
tool and no runtime boundary. The separate question of stale generated
configuration reference files blocking Update submodules was solved on Parent
master by Parent #538 (`submodule-document-projection`); the paired Parent
draft patch #545 that had carried candidate-rendered files was closed as
superseded, and the assertions tied to it were dropped again in this pull
request.

## Affected components and security boundaries

- `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`:
  the three realignments above; otherwise unchanged.
- `config/testing/active-cases.json` and the generated archive (rebound for
  the changed source digests).

No workflow, tool, secret, permission or path validation changes. The tests
keep asserting the same security properties (single namespace invocation,
private namespace parent, no credentials in the validator job, fail-closed
mutations); they now match the wrapper call the workflow actually makes.

## Acceptance criteria

1. The on-demand `test_ci_security_workflows` run reports no new failure
   compared with the unmodified base; the stale namespace-mismatch message is
   gone.
2. The mocked-namespace diagnostics test still exercises success, candidate
   failure and missing completion, and still verifies cleanup.
3. Inventory bindings and the generated archive are current.

## Alternatives considered

| Alternative | Decision |
| --- | --- |
| Leave the stale expectations until Parent #538's own test updates | Rejected: the on-demand contract run would keep reporting a mismatch that misdirects triage. |
| Realign by weakening the assertions (drop them) | Rejected: the wrapper call keeps every security property; the assertions only needed the current call shape. |

## Implementation decision

`READONLY_SUBMODULE_NAMESPACE_CALL` now describes the exact wrapper
invocation the workflow performs, including the connector context, the
trusted-framework object separator and the sandbox arguments after `--`. The
mocked `sudo` case checks the wrapper path and tool name at their actual
argument positions. The mutation flips the wrapper tool name, so the
fail-closed behaviour is still exercised.

## Changed files and tests

- `test_ci_security_workflows.py` (three realignments as listed above);
- `active-cases.json` and the generated archive (rebound);
- this record and its German pair.

## Commands and results

All runs used private `TMPDIR` and `RUNNER_TEMP` in the run root
`fw-f3-transition-20261212` outside the repository.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| `test_ci_security_workflows` (48 tests) against Parent `ef831c05` + Framework `b24dbe79`, before and after the realignment | 1 | Same failure set minus the stale namespace mismatch: identical tests and messages to the base otherwise | `logs/pa-tests/workflow-patch-after-edits.log` (before realignment comparison), this run's log |
| Same module in this worktree against Framework `791b980f`-based projection | 1 | Same six failures; extra local errors come from the Parent workflow projection and do not occur in CI | `logs/pa-tests/genfiles-worktree.log` |
| `update-inventory-bindings.py --apply/--check`; `update-test-archive.py [--check]` | 0 | `INVENTORY_BINDINGS_VERIFIED`; archive current | `logs/genfiles-merge.log` |
| Ruff F821/F823; unused imports | 0 | No finding; 1,582 recorded, none new | `logs/genfiles-merge.log` |
| Sonar `analyze secrets` on the diff | 0 | No secret | run log |

## Security impact

No control is weakened or changed. The tests still enforce exactly one
namespace invocation with the private namespace parent, credential-free
validation, and fail-closed behaviour under mutation; they now describe the
real invocation path.

## Documentation and runtime evidence

No user documentation changes. No runtime evidence is produced.

## Checks not run

- GitHub CI and SonarQube Cloud: they run only on GitHub.
- Parent #538's projection flow end-to-end: it runs only in the GitHub-hosted
  private namespace (stated by its own record).

## Limitations and residual risk

- The remaining on-demand failures in `test_ci_security_workflows` (PyYAML
  pin, `EXPECTED_PARENT_HEAD`, publisher maintainer text) predate this record
  and need their own follow-ups.
- If the workflow's wrapper shape changes again, this constant needs the same
  one-place realignment; the mutation keeps the fail-closed check alive.

## Final diff and review status

One changed test file plus the rebound generated files, and this record pair.
The local review is in the pull request.
