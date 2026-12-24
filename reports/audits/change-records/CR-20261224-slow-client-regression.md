# Regression test for slow sidecar clients

**Language:** English | [Deutsch](CR-20261224-slow-client-regression.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261224-slow-client-regression |
| Date (UTC) | 2026-12-24 |
| Base revision | 4c1612a02fc3b30543fe15741eaa09f75f4ac7b2 |

## Motivation and problem statement

The Connector change `CR-20261224-slow-clients` limits how long slow clients block others
in the Stock lighttpd sidecar. No Framework test checked this. In addition, the recipe
that extracts sidecar functions for the native analysis did not know the helpers of
`sidecar_wait`. One archived lighttpd test therefore did not compile, already before the
Connector change.

## Affected components and security boundaries

The change affects the extraction recipe, one C fixture, two archived Python tests, and
the generated test inventory. No product code, permission, or trust boundary changes.

## Acceptance criteria

- The new sidecar test fails on a Connector tree without the change and passes with it.
- The archived lighttpd test compiles and passes on both trees.
- A helper that is used but not defined still stops the extraction.

## Alternatives considered

A copy of the missing helpers in the fixture would compile too, but it would not test the
product source. This was rejected.

## Implementation decision

- The recipe lists the helpers of `sidecar_wait` and extracts each one that the product
  defines.
- `sidecar_exchange()` has one more parameter after the Connector change. The recipe
  detects it, and the fixture calls the matching form.
- `test_a_slow_client_yields_its_worker_only_at_capacity` holds 15 and then 16 workers
  with incomplete requests. With 15, no client is disconnected. With 16, exactly one is
  disconnected, and an ordinary request succeeds.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/modsecurity_connector_tests/fixtures/lighttpd_i10_sidecar.c`
- `connector_suite/modsecurity_connector_tests/test_lighttpd_i10_adapter_errors.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- Generated: `active-cases.json` with two new digests, and
  `test-selection-archive.generated.json`

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| New sidecar test without the Connector change | 1 | The case with 16 workers fails, as intended |
| Sidecar contract module (79 tests) with the Connector change | 1 | The new test passes. Four cases of one older test fail, as on the base revision |
| `test_lighttpd_i10_adapter_errors` (15 tests) without and with the Connector change | 0 | Pass on both, one test skipped. One test failed on the base revision |
| `test_tech_delivery_commit` with the Connector change | 0 | Pass |
| Active inventory check and lighttpd group without and with the Connector change | 0 | Pass |
| Suites `ci_security` (459 tests) and `contract_api` (35 tests) | 0 | Pass |
| `test_sonar_analysis_contract` on the base revision and this change | 1 | The same cases fail on both |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The test makes a return of the corrected behaviour visible. No check becomes weaker.

## Documentation and runtime evidence

No reader-facing documentation changes. The sidecar ran on 127.0.0.1 only, and no runtime
evidence is claimed.

## Checks not run

Host and runtime campaigns were not run. `gitleaks` checked the commit instead of the
local Sonar secrets scan.

## Limitations and residual risk

The new test is archived and runs on demand, because it needs libModSecurity. It fails on
a Connector revision without the change.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
