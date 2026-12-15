# Change Record: CR-20261215-nginx-v105-adoption

**Language:** English | [Deutsch](CR-20261215-nginx-v105-adoption.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-nginx-v105-adoption |
| UTC | 2026-12-15 |
| Framework base | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |

## Motivation and scope

Parent [PR #568](https://github.com/Easton97-Jens/ModSecurity-conector/pull/568)
selectively ports upstream NGINX v1.0.5. Its existing pinned checker rejected
nine reviewed static structure contracts. This Framework-only change admits
both the existing Parent shape and the new reviewed shape without dropping the
old checks or accepting arbitrary control flow. It does not change native
connector code, CI workflows, case inventory, MRTS, or the Parent gitlink.

## Acceptance criteria and implementation

- Preserve the original Common mapper validation, raw sink ownership,
  precommit eligibility, limits, and fail-closed paths.
- Accept only the reviewed missing-method/URI rejection and main/subrequest
  header guard, synthetic/dropped header traversal, and encoding helper
  shapes. Verify the encoding header and coding literals as well as tokens.
- Observe encoded memory/file spans with no native append and no false
  completion; preserve validated ordinary memory/file delivery. Require main
  EOS and queued-replacement handling for the new precommit path.
- Reject macro replacements of new security-relevant helper/field names.
- Preserve the previously accepted legacy shape and test altered new paths
  negatively using isolated synthetic repository fixtures.

## Changed files

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- This EN/DE Change Record pair.

## Verification and limitations

The old pinned checker passed the old Parent and reproduced nine failures on
PR #568's source. The modified checker passed both materialized Parent source
sets. The new synthetic v1.0.5 variant and negative mutation tests passed
against the old and new Parent. Five selected unittest methods passed on each
source set (including nine v1.0.5 mutation subtests, legacy direct path,
Location traversal variants and precommit streaming guard). Both source sets
were fetched by exact revision; the
fixture checkouts are local synthetic Git repositories, not runtime builds.

No native host, protocol matrix, full Framework CI, local RTK or local Sonar
scan is claimed. The workstation-specific RTK/Sonar/goal-execution tools are
unavailable in this environment; hosted checks remain in force. The Framework
PR requires its own CI and Secrets readback, followed by a separately
reviewed Parent `Update submodules` PR before the dependent Parent PR can
inherit the new pin. No merge is authorized or performed.
