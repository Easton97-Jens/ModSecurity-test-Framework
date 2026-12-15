# Change Record: CR-20261215-nginx-v105-adoption

**Language:** English | [Deutsch](CR-20261215-nginx-v105-adoption.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-nginx-v105-adoption |
| UTC date | 2026-12-15 |
| Framework base revision | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |
| Issue or pull request | [Framework PR #303](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/303) |

## Motivation and problem statement

Parent [PR #568](https://github.com/Easton97-Jens/ModSecurity-conector/pull/568)
selectively ports upstream NGINX v1.0.5. Its existing pinned checker rejected
nine reviewed static structure contracts. This Framework-only change admits
both the existing Parent shape and the new reviewed shape.

## Affected components and security boundaries

The Nginx Common adoption checker and its regression tests enforce static
source contracts. Native connector code, CI workflows, case inventory, MRTS
(default read-only), and the Parent gitlink remain unchanged.

## Acceptance criteria

- Preserve the original Common mapper validation, raw sink ownership,
  precommit eligibility, limits, and fail-closed paths.
- Accept only the reviewed missing-method/URI rejection and main/subrequest
  header guard, synthetic/dropped header traversal, and encoding helper
  shapes. Verify encoding header and coding literals as well as tokens.
- Observe encoded memory/file spans with no native append and no false
  completion; preserve validated ordinary memory/file delivery. Require main
  EOS and queued-replacement handling for the new precommit path.
- Reject macro replacements of new security-relevant helper/field names.
- Preserve the previously accepted legacy shape and test altered new paths
  negatively using isolated synthetic repository fixtures.

## Alternatives considered

Dropping structural checks or accepting arbitrary control flow would weaken
the contract. Requiring only the new source shape would reject compatible
older Parent revisions. Retain the previous checks and precise new variants.

## Implementation decision

Add explicit variants to the checker and positive/negative fixture coverage
for the reviewed source shape while retaining the legacy path. The follow-up
documentation correction uses the exact current bilingual template without
changing its validator or the checker implementation.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- This EN/DE Change Record pair.

Five selected unittest methods passed on each source set, including nine
v1.0.5 mutation subtests, the legacy direct path, Location traversal
variants and the precommit streaming guard.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Original and modified adoption checker | 0 / 1 | Original accepts old Parent, rejects new Parent with nine structural mismatches; modified accepts both | Local exact-source synthetic fixtures |
| Selected unittest methods (both Parent fixtures) | 0 | Five tests passed per fixture | Local synthetic fixtures |
| Python compilation (changed Python files) | 0 | Passed | Local |
| Local Change Record validator and focused unittest | 0 | Corrected pair and four contract tests passed | Local (isolated record pair) |
| Hosted scaffold-lint at initial PR head | 2 (make) | Change Record heading test failed; records corrected | [49433644081](https://github.com/Easton97-Jens/ModSecurity-test-Framework/actions/runs/49433644081) |
| Hosted SonarCloud at initial PR head | success | Quality Gate passed; zero new issues and hotspots | [PR #303](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/303/checks) |

## Security impact

No connector security remediation is performed in this repository. Static
contract coverage retains fail-closed paths; positive and negative checks
exercise reviewed variants without waiving existing guards.

## Documentation and runtime evidence

This paired Change Record documents the static test evidence. Both source
sets were fetched by exact revision; the fixture checkouts are local synthetic
Git repositories. No native runtime or lifecycle evidence was collected.

## Checks not run

No native host, protocol matrix, full Framework CI locally, RTK, or local
Sonar scan is claimed. Workstation-specific RTK/Sonar/goal-execution tools
are unavailable here; hosted checks remain in force.

## Limitations and residual risk

The pinned Parent still uses the original checker. The Framework requires
its own successful CI and secrets readback, followed by a separately reviewed
Parent `Update submodules` PR before the dependent Parent PR can inherit the
new pin. Static checks do not promote runtime capability.

## Final diff and review status

The follow-up is restricted to this documentation pair. The initial checker
and test files were reviewed and uploaded with blob hash verification. Hosted
checks are required on the corrected exact PR head; no merge is claimed at
the time of this record.
