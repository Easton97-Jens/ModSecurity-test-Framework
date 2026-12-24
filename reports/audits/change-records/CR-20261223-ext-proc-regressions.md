# Regression tests for local ext_proc failures

**Language:** English | [Deutsch](CR-20261223-ext-proc-regressions.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261223-ext-proc-regressions |
| Date (UTC) | 2026-12-23 |
| Base revision | d290d818872f2fe6cc8050a015ee500fcc7dba42 |

## Motivation and problem statement

The Connector change `CR-20261223-ext-proc-examples-and-ci` keeps a failure of one
Envoy `ext_proc` transaction inside that transaction. No Framework test checked this.
In addition, the archived workflow test required that
`test-connectors-with-crs-no-mrts.yml` runs only for pull requests against `master`. The
Connector could therefore not add its second integration branch.

## Affected components and security boundaries

The change affects Go tests for the Envoy `ext_proc` adapter, one archived Python test,
and the generated test inventory. No product code, permission, or trust boundary changes.

## Acceptance criteria

- The new Go tests fail on the Connector revision `8be16b3b` and pass on a Connector
  tree with the correction.
- After each local failure, the same service completes an ordinary transaction.
- The workflow test accepts exactly the branches `[master]` and
  `[master, ModSecurity-conectoren]`.
- No test reports a failure that the base revision does not report.

## Alternatives considered

A test with a simulated engine would run without libModSecurity, but it would not cover
the bridge to the Common runtime, where part of the correction is. Removing the branch
check would lose its coverage. Both were rejected.

## Implementation decision

- `TestCommonRuntimeLifecycleFailureStaysLocal` covers ten incomplete or limited request
  lifecycles, five for each request body limit action.
- `TestCommonRuntimeHeaderLimitStaysLocal` covers the header count, the size of one value,
  and the total size, each for requests and responses.
- Both use the real Common runtime, so they need the build tag `libmodsecurity`.
- The workflow test compares the trigger with a regular expression for the two allowed
  branch lists.

## Changed files and tests

- New: `connector_suite/adapters/envoy/ext_proc/internal/processor/local_failure_test.go`
- Changed: `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`
- Generated: `active-cases.json` with one new digest, and
  `test-selection-archive.generated.json`

## Commands and results

"Corrected tree" means the Connector commit `271c98d8`.

| Command | Exit | Result |
| --- | --- | --- |
| New Go tests with the Common runtime and libModSecurity 3.0.19 on `8be16b3b` | 1 | 11 of the 16 cases fail, as intended; the other five passed before too |
| All processor tests (93 functions, 101 subtests) with the Common runtime on the corrected tree | 0 | Pass |
| `test_ci_security_workflows` (48 tests) on the corrected tree | 0 | Pass |
| The same test with `[master, ModSecurity-conectoren]`, and with another branch | 0, 1 | The allowed list passes; the other branch is rejected |
| The two new Go tests with the race detector, and `go vet` with the build tag | 0 | Pass, no report |
| Active inventory check, Envoy, Traefik and lighttpd groups, four Go modules on the corrected tree | 0 | Pass |
| Suite `ci_security` (459 tests), each test alone, on the base revision and this change | 0 | Pass on both |
| Suite `contract_api` (35 tests) | 0 | Pass |
| Digest, workflow, and inventory modules of `security_regression` on the base revision and this change | 1 | Same result for each test; the same four tests fail on the base revision |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The tests make a return of the corrected behaviour visible. The workflow test stays
exact: any other branch list fails.

## Documentation and runtime evidence

No reader-facing documentation changes. No host runtime was started, and no runtime
evidence is claimed.

## Checks not run

Host and runtime campaigns were not run. The local Sonar secrets scan did not reach its
host; `gitleaks` checked the commit instead.

## Limitations and residual risk

The new Go tests are archived tests. The active default selection does not run them,
because it builds without libModSecurity. They run on demand and in the native Envoy
lifecycle. They fail on a Connector revision without the correction.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
