# Isolate Connector matrix verification

**Language:** English | [Deutsch](20261130-02-isolate-connector-matrix-checks.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261130-02-isolate-connector-matrix-checks |
| UTC date | 2026-11-30 |
| Framework base revision | `9211c55c1f139e679537ba0dd92aafc1866f900d` |
| Issue or pull request | Framework branch `codex/archive-matrix-check-isolation-20261130`; external consumer: Connector PR #462 |

## Motivation and problem statement

The Connector quick-check action generated matrix reports before running lint.
In an archived checkout, those partial outputs disabled archive recognition
without supplying the full capability catalog. The subsequent No-CRS
consistency check therefore failed on a missing generated catalog.

## Affected components and security boundaries

The Framework owns the quick-check composite action, matrix helper and its
regressions. Connector source, runtime behavior and MRTS are separate scopes.
The existing output-root restrictions, archive predicate and strict evidence
checks remain applicable.

## Acceptance criteria

Run both matrix targets against the exact Connector revision, preserve failures,
compare all generated matrix files including untracked output, and leave the
original Connector and Framework checkouts unchanged. Continue quick checks in
the original Connector checkout.

The updated user acceptance also requires zero new issues, accepted issues and
security hotspots in the current PR's SonarQube Cloud analysis.

## Alternatives considered

An arbitrary output directory violates the generator's checkout-root contract.
Deleting a partial report tree after generation risks removing existing data.
Changing archive recognition would hide genuinely incomplete generated output.
A private exact-revision checkout preserves the existing generator contract.

## Implementation decision

`ci/tools/check-connector-test-matrix.py` runs the existing generation and
freshness targets in a temporary local Connector clone with the verified
Framework checkout as the explicit test source. It compares generated output
between runs under one private `VERIFIED_RUN_ID` and cleans up the owned clone.
Binding the run ID prevents clock-generated provenance differences between
the two invocations without normalizing or ignoring report content.
The action then runs its existing
quick check. The source amendment records the action's exact replacement digest
while retaining the immutable migration lock and original digest.

Cloud analysis of `bf94aa7a73a0e893eeedfd5fd937452aa9f73576` reported one
maintainability issue because the Git argument `--ignore-submodules=all` appeared
three times. The follow-up defines that argument once and reuses it at the same
three call sites, preserving all Git command behavior and repository boundaries.

## Changed files and tests

The change adds the helper and `tests/ci_security/test_isolated_test_matrix.py`,
updates the quick-check action and its reviewed source amendment, and maintains
the paired testing guide and this record. The definition archive is regenerated
with its existing tool to include the 11 new available self-test definitions and
the amended action-test digest. Framework CI discovers the new tests;
the Connector standard selection remains 100 cases.

## Commands and results

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| Two existing archived-report integrity tests | 0 | Paired regular archive markers, partial output, source policy and strict missing-output behavior passed. | Local focused tests with Python 3.12.14 |
| `tests.ci_security.test_isolated_test_matrix` | 0 | All 11 focused cases passed, including real Git/Make fixtures, failure propagation, untracked drift and source preservation. | Local Python 3.12.14 |
| `check-connector-test-matrix.py` with archived Connector PR #462 | 0 | Both existing Make targets passed; all 10 expected outputs were stable; original checkouts were unchanged and the temporary clone was removed. | Parent `7027395f18c5367b4f30cd37d8525506db9be2c2` |
| Closed action-source validation | 0 | All 24 registered integration sources validate; the immutable migration lock is unchanged. | Direct validator and independent review |
| `make check-documentation` | 0 | Links, bilingual variables, repository paths and paired Change Records passed. | Local focused checks |
| `update-inventory-bindings.py --check` | 0 | Existing source bindings verified without modification. | Connector inventory |
| `update-test-archive.py` and `--check` | 0 | Definition archive regenerated and verified; the inventory digest is unchanged. | Framework definition archive |
| Locked Ruff 0.17.4 lint and format checks | 0 | Both changed CI-security test files pass after formatting; their Python ASTs are unchanged. | Local checksum-verified CI tool |
| Locked Pyright 1.1.414 with `pyrightconfig.json` | 0 | No errors or warnings in the complete configured CI-security scope. | Local checksum-verified CI tool |

## Security impact

The original Framework bootstrap identity checks and action dependency pins are
preserved. The source amendment authenticates exact action bytes; it does not
exempt a path or relax the immutable migration authority. This change does not
claim a connector security remediation or runtime promotion.

## Documentation and runtime evidence

The English/German testing guides describe private matrix verification and the
unchanged archive boundary. Tests cover orchestration and report consistency;
they do not collect connector host runtime evidence.

## Checks not run

The historical runtime matrix was not run for this orchestration correction.
Local checks use the available Python 3.12.14; the repository-pinned Python
3.15.2 remains a hosted-CI check. The full action-pin unittest module cannot load
locally because its unchanged canonical-version dependency uses newer Python
exception syntax. Direct validation of all 24 action sources passed; hosted CI
must run that complete module. The latest user request supersedes the initial
Sonar exemption: current-head SonarQube Cloud readback must show zero findings.

## Limitations and residual risk

The consuming Connector PR needs the exact published Framework commit in its
gitlink, central revision lock and workflow references. Framework and Connector
retain separate commits and PRs. No default-branch integration is implied.

## Final diff and review status

Independent source review found no material blocker. Local whitespace and
source-binding checks passed; the staged diff contains the scoped Framework
implementation, tests and paired documentation. Published revision alignment
and current-head hosted checks are tracked by the Framework PR.
