# Late Phase 4 cases that outgrow the response hold

**Language:** English | [Deutsch](CR-20261225-late-phase4-cases.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261225-late-phase4-cases |
| Date (UTC) | 2026-12-25 |
| Base revision | 1108696afd4303826873952ae8d9538e48dd834b |

## Motivation and problem statement

The next Connectors keep up to 64 KiB of a response back until Phase 4 has decided. A
short response is then replaced by the status of the rule. Six cases for NGINX and Apache
check the opposite situation: the rule matches after the response has started, so it is
only logged, or the connection is aborted. Their responses had 27 bytes or less, so the
decision was no longer late and the hosted NGINX job reported 403 instead of 200.

## Affected components and security boundaries

The change affects the case runner, six test cases, one test, the case documentation, and
the generated test inventory. No product code, permission, or trust boundary changes.

## Acceptance criteria

- The six cases send more than 64 KiB before the marker that the rule matches.
- They give the same result with the current Connector and with the one that has the hold.
- Cases without padding send exactly the same body as before.

## Alternatives considered

Accepting 200 or 403 in these cases would have been shorter, but then no case would check
the late decision any more. Writing the filler into the YAML files was rejected, because
it hides the marker and makes the files hard to review.

## Implementation decision

- `response.padding_bytes` puts filler in front of `response.body`. The runner accepts
  whole numbers from 0 to 262144 and rejects everything else.
- The six cases use 67584 bytes, which is 2 KiB more than the hold.
- `test_late_phase4_case_contract` checks the length, the position of the marker, the
  unchanged default, and the limits.

## Changed files and tests

- `tests/runners/runner_core.py`
- `tests/cases/connector-specific/apache/`: two cases
- `tests/cases/connector-specific/nginx/`: four cases
- `tests/security_regression/test_late_phase4_case_contract.py`
- `docs/catalog-and-cases.md` and its German version
- Generated: `active-cases.json` and `test-selection-archive.generated.json`

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| Hosted NGINX Phase 4 job, `modsecurity_use_error_log` on and off, with the current Connector | 0 | Pass, status 200 and one logged late decision |
| The same with the Connector that has the hold | 0 | Pass, same result. Without the padding this case failed with 403 in the CI of the Connector change |
| `test_late_phase4_case_contract` (3 tests) | 0 | Pass |
| Nine related runner and case modules | mixed | Same result as on the base revision: seven pass; `test_nginx_functional_materialization_layout` and `test_nginx_phase4_runner_wiring` fail in the same two cases each |
| Active inventory check and the groups `apache`, `nginx`, `common`, on both Connector revisions | 0 | Pass |
| Suites `ci_security` (459 tests), `contract_api` (35), `makefile_contract` (3) | 0 | Pass |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The late decision stays covered. The accepted range limits how much filler a case file can
request.

## Documentation and runtime evidence

The case documentation describes the new field. The NGINX runs used a local build of the
pinned NGINX version on 127.0.0.1. They check the change and are not published as runtime
evidence.

## Checks not run

The two Apache cases and the NGINX cases outside the hosted job run on demand and were not
started. `gitleaks` checked the commit instead of the local Sonar secrets scan.
`build-migration-map.py` needs a historical Connector revision that is no longer
available, as in earlier changes.

## Limitations and residual risk

The cases assume a hold of 64 KiB. A Connector with a larger limit would need more padding.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
