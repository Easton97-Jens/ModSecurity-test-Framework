# Private Sonar action: move to the reachable revision, step 1 of 3

**Language:** English | [Deutsch](20261212-01-sonar-pin-transition.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-01-sonar-pin-transition |
| UTC date | 2026-12-12 |
| Framework base revision | `cdb7c6bfc321d4f7cd2ae2cb350c696f10e2e6d2` |
| Issue or pull request | Framework #260 (draft); F3 follow-up to Framework #223 and Parent #518 |
| Delivery state | Draft pull request; the current PR, CI and SonarQube Cloud status is in GitHub |

## Motivation and problem statement

Framework and Parent call the private Sonar action
`.github/actions/sonar-private` at the immutable revision `4967d2af…`. That
revision was a branch commit of #223. The squash merge of #223 created
`4113b27f…` on `master`. Since then, `4967d2af…` is no longer reachable from any
branch. If GitHub collects it as unreferenced, every Sonar job in both
repositories fails.

Both revisions carry the same frozen `action.yml` and `main.cjs`. The metadata
and main-script digests in the contract therefore stay valid unchanged.

The Parent cannot change its pin in the same pull request as the Framework:

- the Framework validates the Parent's `sonarqube.yml` against its own
  contract;
- the Parent validates the Framework candidate against its own pins.

The move therefore happens in three steps:

1. **This record.** The Framework moves to `4113b27f…` and, for the Parent
   only, still accepts the previous revision `4967d2af…`.
2. **Parent.** After the submodule update, the Parent moves its workflow and
   its two pin tools to `4113b27f…`.
3. **Framework.** After the next submodule update, the Framework removes the
   transition acceptance.

## Affected components and security boundaries

- Contract and validator:
  - `modsecurity_test_framework/sonar_diagnostics_contract.py`
  - `modsecurity_test_framework/workflow_sources.py`
- Pins:
  - `.github/workflows/sonarqube.yml`
  - `ci/lib/common.sh` (`CI_SONAR_DIAGNOSTIC_COMMIT`)
  - `ci/tooling/security-tools.lock.yml`
  - `ci/tools/sync-canonical-workflow-pins.py`
    (`PREVIOUS_DIAGNOSTIC_COMMIT`, `a7dc6fb0…` → `4967d2af…`)
- Tests:
  - `tests/security_regression/test_sonar_diagnostics_callers.py`
  - `test_ci_security_workflows.py`
  - `framework_sha_fixture.py`
- Inventory: `config/testing/active-cases.json` and the generated archive.

The acceptance is narrow:

- Only the owner `parent` may use the previous revision. The Framework's own
  workflow must use `4113b27f…`.
- Only exactly these two full 40-character revisions are accepted. A different
  SHA, a branch or tag name, or a different action path stays rejected.
- Every other field of the step (name, environment, upstream action, scanner
  version, arguments, mode) must still match the frozen contract exactly.
- The validator receives the accepted set only through `scanner_step`. Its
  trusted import list in the Parent sandbox therefore does not change.

## Acceptance criteria

1. The Framework workflow, `common.sh` and the security tools lock name
   `4113b27f…`.
2. The Parent `sonarqube.yml` at the old revision `4967d2af…` still passes the
   Framework workflow validation.
3. The Framework owner, a different SHA, `main` and a different action
   directory are rejected.
4. The canonical pin checks and the inventory pass.
5. Parent `master` with this Framework as its nested checkout passes the
   Parent's scaffold lint groups.

## Alternatives considered

| Alternative | Decision |
| --- | --- |
| Change both repositories at once | Not possible: each side checks the other against its own committed pins. |
| Keep `4967d2af…` and protect it with a tag or branch | Rejected: a new mutable reference would have to be protected, and the pin would still differ from the reviewed `master` history. |
| Accept any revision whose `action.yml` and `main.cjs` digests match | Rejected: it widens the trust from two reviewed revisions to an open set. |

## Implementation decision

`scanner_step` gets a `reference` parameter. It accepts `REFERENCE` for every
owner and, for `parent`, additionally the previous revision from
`PARENT_REFERENCES`. `scanner_allowed` tries every accepted reference.

`_validate_private_sonar_step` builds the expected step from the reference the
workflow actually names. An unreviewed reference makes `scanner_step` raise. The
validator reports that as the same contract error as before.

`framework_sha_fixture.py` protects both accepted references from the SHA
rewriting of the fixture, each with its own marker.

## Changed files and tests

- the four pin files and the two contract files named above;
- `test_sonar_diagnostics_callers.py`: new test
  `test_parent_may_call_the_previous_reviewed_revision_during_the_transition`
  - positive control: the Parent may call the previous revision;
  - the Framework owner may not;
  - a different SHA, `main` and a different action directory are rejected,
    each by `scanner_step` and by `expand_workflow_source`;
- `test_ci_security_workflows.py` and `framework_sha_fixture.py`;
- `active-cases.json` and the generated archive;
- this record and its German pair.

## Commands and results

All runs used private `TMPDIR` and `RUNNER_TEMP` in the run root
`fw-f3-transition-20261212` outside the repository.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| `test_sonar_diagnostics_callers`, `test_sync_canonical_workflow_pins`, `test_common_canonical_pins` | 0 | 32 tests OK | Run log |
| `make check-canonical-common-pins` | 0 | Passed | Run log |
| `make check-github-actions-workflows` | 0 | Passed | Run log |
| `check-canonical-crs-contract-pins` | 0 | Passed | Run log |
| `check-ci-security-contract.py` | 0 | Passed | Run log |
| `sync-canonical-workflow-pins.py --check` | 0 | Passed | Run log |
| `update-inventory-bindings.py --apply`, then `--check`; `update-test-archive.py`, then `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; archive current | Run log |
| `test_sonar_analysis_contract`; `make test-ci-security-contract`; `test_workflow_sources` with `ON_DEMAND_TESTS=1` | 0 | 21, 458 and 25 tests OK | `logs/fw-tests/` |
| Pinned Ruff 0.17.4 `check --select F821,F823 .`; `check-unused-imports.py` | 0 | No finding; 1,591 recorded, none new | `logs/fw-checks.log` |
| `make check-documentation` | 0 | Passed | `logs/doc.log` |
| Parent `master` `57f5d626` with this change in its nested Framework checkout: `run-active-tests.py --check` and the groups `inventory`, `supply-chain`, `common`, `protocol` | 0 | 23 of 23 entries passed | `pa/scaffold-lint.log` |
| Same pairing, `ON_DEMAND_TESTS=1`: `test_verify_framework_candidate_contract` | 0 | 40 tests OK | `logs/pa-tests/` |
| Same pairing: `test_ci_security_workflows`, `ci_security.test_update_workflow_tools`, `test_framework_workflow_pin_projection`; each also on unchanged base `cdb7c6bf` | 1 | 10 failures; 2 errors; 2 failures and 2 errors. The same tests and messages on the base, so they predate this change (see limitations) | `logs/pa-tests/` |
| Sonar `analyze secrets` on the diff | 0 | No secret | `logs/secrets.log` |
| Update-submodules simulation: Parent `master` `4a2a7872` plus candidate `ee1b8a06` as its nested checkout; `verify-framework-candidate-contract.py` before and after the sync, `sync-framework-component-versions.py --sync`, `--check` and `--verify-primary`, `generate_compiler_guides.py` | 0 | All steps pass. The Parent's `sonar-private@4967d2af…` line stays unchanged. | `sim3/sim.log`, `sim3/sim-tail.log`, `sim3/guides.log` |
| After merging Framework `master` `74c6c3f4` (#241) and naming the repeated contract error once (SonarCloud S1192): Ruff, unused imports, inventory, `test_sonar_diagnostics_callers`, `test_sonar_analysis_contract`, `test_workflow_sources` | 0 | Passed; 26 and 25 tests OK; `make test-ci-security-contract` 458 OK | `logs/s1192.log`, `logs/fw-tests/ci_security-s1192.log` |
| Same state: update-submodules simulation with Parent `master` `a09efd03` (gitlink `74c6c3f4`) and candidate `73184b23`; Parent pairing `test_verify_framework_candidate_contract` | 0 | All six simulation steps pass; the Parent's `sonar-private@4967d2af…` line stays unchanged; 40 tests OK | `sim4/sim.log`, `logs/pa-tests/s1192-verify-candidate.log` |

## Security impact

The trusted set grows by exactly one revision, for the Parent only and for a
limited time. That revision is the one the Parent already trusts today. Its
`action.yml` and `main.cjs` are identical to those of `4113b27f…`, and the
contract checks them against the same digests.

No secret, permission, upstream pin or path rule changes.

## Documentation and runtime evidence

No user documentation changes. No runtime evidence is produced.

## Checks not run

- **GitHub CI and SonarQube Cloud:** they run only on GitHub.
- **Step 2 in the Parent:** it needs this change on Framework `master` and a
  submodule update first.

## Limitations and residual risk

- Until step 3, the Parent can still call `4967d2af…`. If GitHub collects that
  revision before step 2 lands, the Parent Sonar job fails. The Framework's
  own job no longer depends on it.
- Step 3 must remove `PREVIOUS_COMMIT` and `PARENT_REFERENCES` again. The new
  transition test then has to become a negative control for `4967d2af…`.
- Three on-demand modules already failed on the base, unchanged by this
  record:
  - `test_framework_workflow_pin_projection` still expects the old revision
    `9ae8ecc4…`. Step 3 can align it with `4113b27f…` once the Parent pin
    has moved.
  - `test_ci_security_workflows` fails, for example, on PyYAML 6.0.3 versus
    6.0.4, an unset `EXPECTED_PARENT_HEAD` and the native Sonar workflow.
    Framework #244 fixes the latter.
  - `ci_security.test_update_workflow_tools` has two inventory errors.

## Final diff and review status

Eleven changed files, plus this record pair. The local review is in the
pull request.
