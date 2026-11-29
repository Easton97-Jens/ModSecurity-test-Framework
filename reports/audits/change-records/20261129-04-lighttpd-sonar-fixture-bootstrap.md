# Prepare the private Sonar action for the Lighttpd Product fixture

**Language:** English | [Deutsch](20261129-04-lighttpd-sonar-fixture-bootstrap.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-04-lighttpd-sonar-fixture-bootstrap |
| UTC date | 2026-11-29 |
| Framework base revision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue or pull request | Prepared for the Lighttpd candidate delivery; PR assigned after publication |

## Motivation and problem statement

The following Framework Lighttpd native fixtures require the new Product H1 abort and close-delimited receive helpers. The private Sonar action accepts exactly one immutable external Product fixture. Prepare its source for Product candidate `ad4b6b62073a647a1d9497525224836b8f06affa` before a later PR selects this reviewed action revision.

## Affected components and security boundaries

The private action, its offline regression and frozen local source digest change. Token-bearing CI still selects existing remote action `9ae8ecc4f686e9cc70413e5494bc098a24eb18d7` with its existing Product fixture. The workflow, canonical action lock, native recipes and Product gitlink remain unchanged in this bootstrap.

## Acceptance criteria

The future action accepts exactly the immutable candidate fixture and rejects the earlier fixture, a moving branch and an unrelated SHA. Offline diagnostics, workflow security contracts, paired documentation and whitespace checks pass. No scanner or credential is used by local validation.

## Alternatives considered

Selecting an unmerged action directly in token-bearing CI would move the trust boundary prematurely. A local action fallback would change that boundary. This minimal source bootstrap allows independent review and merge before the subsequent native pin synchronization.

## Implementation decision

Replace only the action's exact fixture constant, update the positive offline fixture and add rejection checks, then freeze the changed action SHA-256 in the local validator. Keep the active execution pin at its existing reviewed revision.

## Changed files and tests

Changed `.github/actions/sonar-private/main.cjs`, `modsecurity_test_framework/sonar_diagnostics_contract.py`, and `tests/security_regression/sonar-private-diagnostics.test.cjs`, plus this English/German record. The existing bounded log capture, redaction, environment isolation, project binding and exact argument controls are unchanged.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `rtk bypass env SONAR_DIAGNOSTIC_TEST_ROOT=<external-runtime> node --test tests/security_regression/sonar-private-diagnostics.test.cjs` | 0 | 44 tests passed | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> ci/checks/security/check-github-actions-workflows.py --check all` | 0 | 23 workflows passed | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> -m unittest discover -s tests/security_regression -p test_workflow_security_contract.py -v` | 0 | Passed | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass <Framework Python> -m unittest discover -s tests/security_regression -p test_sonar_analysis_contract.py -v` | 0 | Passed | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass make check-documentation` | 0 | Passed | lighttpd-delivery-20261129/bootstrap |
| `rtk bypass git diff --cached --check` | 0 | Passed | lighttpd-delivery-20261129/bootstrap |

## Security impact

This change selects a single immutable external input for a future action revision. It neither expands accepted arguments nor changes permissions, token handling, redaction or the currently executing action. The offline negative cases reject stale, mutable and unrelated fixture selection.

## Documentation and runtime evidence

This paired record documents the Framework trust transition. No connector host, lifecycle or canonical qualification was run for this bootstrap. Product candidate delivery and its runtime limitations remain separately owned.

## Checks not run

Local Sonar and its hook are suspended by the user. Current-head GitHub CI and SonarCloud PR readback follow publication and are required before merge. Initial Node invocations without the required diagnostic temporary-root variable stopped before test execution; the corrected invocation passed.

## Limitations and residual risk

The changed action source cannot be selected by the current workflow until an independent subsequent pin update uses its reviewed merged immutable revision and the matching Product fixture. This bootstrap does not establish canonical Lighttpd acceptance.

## Final diff and review status

The coordinator reviewed the minimal source diff. The staged diff, whitespace and paired documentation checks passed before commit. No secret, raw scanner log or runtime payload is recorded. No Parent or MRTS source is changed.
