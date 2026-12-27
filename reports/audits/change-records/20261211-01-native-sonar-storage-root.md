# Native Sonar workflow: storage root contract

**Language:** English | [Deutsch](20261211-01-native-sonar-storage-root.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-01-native-sonar-storage-root |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue or pull request | Framework #244; paired Parent pull request Easton97-Jens/ModSecurity-conector#518 |
| Delivery state | Draft pull request; the current PR, CI and SonarQube Cloud status is in GitHub |

## Motivation and problem statement

Framework #239 (`c6f4ad2e`) replaced the fixed Codex host root of
`prepare-sonar-native-ci.py` with `storage_root()`. Without
`TEST_STORAGE_ROOT`, that root is `RUNNER_TEMP` on a GitHub runner. The
tool accepts `NATIVE_CI_ROOT` only below this root.

The Parent workflow `.github/workflows/sonar-native-security.yml` still sets
`NATIVE_CI_ROOT` to a `sonar-native-…` child of that fixed host root.
The Parent pins Framework `02db2e5f`, which still has the fixed root, so the
workflow passes today. Once Update submodules pins `c6f4ad2e` or later, both
native Sonar jobs stop with "native CI root must be a canonical private
external project child". A local probe reproduced this.

The Parent change names `TEST_STORAGE_ROOT` explicitly as the parent of
`NATIVE_CI_ROOT`. The Framework freezes that Parent workflow as a normalized
SHA-256 digest (`SONAR_NATIVE_WORKFLOW_NORMALIZED_SHA256`). This record moves
the digest to the reviewed Parent workflow.

## Affected components and security boundaries

- `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`:
  - the frozen normalized digest of the Parent native Sonar workflow;
  - one new mutation case, `different storage root`.
- `connector_suite/config/testing/active-cases.json`: the source binding of
  that test file.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  regenerated from the inventory.

Security boundary: the closed native Sonar workflow contract. The digest still
covers every step, script, argument, default, environment value and matrix
entry of the Parent workflow. The only accepted difference is one global
environment value with a fixed literal. No secret, permission, trigger or
scanner argument changes. `prepare-sonar-native-ci.py` and `storage.py` are
unchanged.

## Acceptance criteria

1. The frozen digest equals the normalized, projected Parent workflow with the
   new `TEST_STORAGE_ROOT` line. It holds both with the current gitlink
   (`02db2e5f`) and after a simulated update to `c6f4ad2e`.
2. The contract rejects any other storage root, such as the system temporary directory.
3. The native contract tests and the Parent Sonar scope test pass in the
   simulated post-update Parent.
4. Inventory bindings and the generated archive are current, and Ruff
   F821/F823 and the unused-import ratchet pass.
5. The private Sonar action pin (`4967d2af`) stays unchanged. Moving it needs
   a separate decision (see limitations).

## Alternatives considered

| Alternative | Decision |
| --- | --- |
| Let `prepare-sonar-native-ci.py` accept the old fixed root again | Rejected: it brings back the fixed host path that #239 removed. |
| Move the Parent `NATIVE_CI_ROOT` to `RUNNER_TEMP` now | Rejected for now: the pinned Framework `02db2e5f` accepts only its fixed root. The move must wait until the Parent pins `c6f4ad2e` or later. |
| Keep the old digest | Rejected: after the next update, the on-demand contract tests would fail on the reviewed Parent workflow. |

## Implementation decision

The Parent names one variable, `TEST_STORAGE_ROOT`, with the value that the
pinned Framework already uses. The old Framework ignores it and the new one
uses it, so one Parent workflow works on both sides of the next update.

The Framework accepts exactly this workflow through its digest. The mutation
list records that a different root is rejected.

## Changed files and tests

| File | Change |
| --- | --- |
| `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py` | Digest `8346bcb3…` → `c7807678…`; mutation `different storage root` |
| `connector_suite/config/testing/active-cases.json` | Rebound source digest of the test file |
| `connector_suite/reports/testing/test-selection-archive.generated.json` | Regenerated |
| This record and its German pair | New |

## Commands and results

All runs used private `TMPDIR`, `RUNNER_TEMP` and `TEST_STORAGE_ROOT` in the
run root `fw-f3-sonar-pin-20261211` outside the repository.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| Probe `external_root()` of `c6f4ad2e` with only `RUNNER_TEMP` set | 1 | Rejected: "native CI root must be a canonical private external project child" (regression reproduced) | `logs/` of the run |
| Same probe with `TEST_STORAGE_ROOT` as the parent of the root | 0 | Approved | Same run |
| Update-submodules steps on Parent `2e036865` → Framework `c6f4ad2e`: `verify-framework-candidate-contract.py` (old), `sync-framework-component-versions.py --sync`, `--check`, `verify-framework-candidate-contract.py` (new), `--verify-primary` | 0 | All passed; `FRAMEWORK_PRIMARY_VERIFIED` | `logs/sim2*.log` |
| Five native and Sonar contract tests (`ON_DEMAND_TESTS=1`) on the simulated post-update Parent | 0 | 5 tests OK | `logs/post-update-native.log` |
| Parent `run-active-tests.py --check` and `--group inventory --group supply-chain --group common --group protocol` on the Parent change with gitlink `02db2e5f` | 0 | Inventory valid; 23 of 23 executions passed (Parent `2e036865`) | `logs/pa-final-*.log` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | Current after `--apply` and regeneration | `logs/fw-*.log` |
| Pinned Ruff 0.17.4 `check --select F821,F823 .`; `check-unused-imports.py` | 0 | No finding; 1,592 recorded, none new | `logs/ruff-f821.log`, `logs/unused-imports.log` |
| Framework PR CI and SonarQube Cloud on `b86a6b32` | – | 16 checks: 13 passed, 3 advisory jobs skipped, none failed; Quality Gate OK, 0 issues, 0 hotspots | GitHub, SonarQube Cloud |
| Parent PR #518 CI and SonarQube Cloud on `2e036865` | – | 58 checks: 53 passed (all 12 native security jobs, Sonar C++17/20/23), 5 skipped, none failed; Quality Gate OK, 0 issues, 0 hotspots | GitHub, SonarQube Cloud |

## Security impact

No security control is weakened. The workflow digest still closes the whole
Parent workflow. The new mutation case also rejects a different storage root.
The value is a fixed literal with no expression input. The storage-root
validation in `storage.py` still rejects broad and world-writable roots.

## Documentation and runtime evidence

No user documentation changes. `docs/reference/variables.md` already
describes `TEST_STORAGE_ROOT`. No runtime evidence is produced. The real
native Sonar run happens on GitHub in the first Update submodules pull
request after this change.

## Checks not run

- GitHub CI, SonarQube Cloud and the real native Sonar jobs: they run only on
  GitHub.
- `scripts/generate_compiler_guides.py` of the update simulation: it needs the
  candidate source layout that the local simulation does not provide. It does
  not read either changed file.
- The scaffold-lint groups on a committed post-update Parent: the local Sonar
  pre-commit hook refused the never-pushed simulation commit. The contract
  tests ran on the uncommitted post-update state instead.

## Limitations and residual risk

- Until the Parent change merges, the on-demand contract test of this record
  fails against Parent `master`. It is on-demand only, so no pull request
  check depends on it.
- `NATIVE_CI_ROOT` and `TEST_STORAGE_ROOT` remain below the fixed Codex host root.
  Moving both to `RUNNER_TEMP` is a follow-up once the Parent pins
  `c6f4ad2e` or later.
- The private Sonar action still points to `4967d2af`. That commit is not
  reachable from any branch or pull request ref, so GitHub can drop it
  eventually. Moving the pin needs the Parent `sonarqube.yml`, both Parent
  maintenance tools and the Framework gitlink in one Parent commit. That
  conflicts with the rule that dependent Parent pull requests do not change
  the gitlink. The decision is open.
- The nightly triage combines Parent `master` with Framework `master`.
  Contract tests that compare the gitlink with the checkout therefore fail
  there with "selected Framework revision does not match its actual
  checkout".

## Final diff and review status

Three files, plus this record pair. Local review: no secret (Sonar `analyze
secrets` on the diff, exit 0), no I/O path changed, names unchanged except for
the new mutation label.
