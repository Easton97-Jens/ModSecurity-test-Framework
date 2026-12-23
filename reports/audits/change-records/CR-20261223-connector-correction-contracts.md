# Test contracts for the open Connector corrections

**Language:** English | [Deutsch](CR-20261223-connector-correction-contracts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261223-connector-correction-contracts |
| Date (UTC) | 2026-12-23 |
| Base revision | 1b08077a06af1ef75c7a125f8f82f2631c1536d2 |

## Motivation and problem statement

The Connector change `CR-20261222-common-c-findings` left several findings open,
because Framework tests require the current behaviour exactly. The Connector cannot
correct them before the Framework accepts the corrected behaviour. Two archived Apache
cases, one archived engine test, and one lighttpd diagnostic tool also still expect
behaviour that the Connector has already changed.

## Affected components and security boundaries

The change affects Connector source checks, C and Python tests, the active test
inventory, and one archived diagnostic tool. No product code, permission, or trust
boundary changes.

## Acceptance criteria

- Every changed test passes against the current Connector revision `1bd565ea` and
  against a Connector tree that contains the corrections.
- Each test accepts exactly the older and the corrected result. Any other result fails.
- No test reports a failure that the base revision does not report.

## Alternatives considered

Expecting only the corrected behaviour would break the Connector branch as soon as it
pins this revision. Removing the checks would lose their coverage. Both were rejected.

## Implementation decision

| Finding | Accepted until the Connector is corrected |
| --- | --- |
| S1: rule ID of an ambiguous engine record, NGINX and HAProxy | The message parser alone, or the Common helper that also receives the native transaction. HAProxy must use one form in the whole path. |
| S3: invalid UTF-8 byte in event JSON | `\u00HH`, or the visible text `\\xHH`. One run must use one form in every field. |
| K1: redirect with status 399 | 399, or 302. The statuses 301, 302, 303, 307, and 308 must be kept; 300, 304, 305, and 306 must become 302. |
| K23: registry call for an entry of another connector or host | `CORRELATION_MISMATCH`, or `CORRELATION_MISSING`. The output must stay empty. |
| W1: unused log text macro | The test uses its own text, so the macro can be removed. |
| W10: unused `rule_event` module | Header and source must both exist and stay checked, or both be absent. The build list must match. |

Three parts adopt behaviour that the Connector already has:

- The Apache cases for an oversized URI expect one event with `truncated: true` and a
  shortened URI, not a dropped event.
- `transaction_phase_runtime_companion_test.c` expected that a client address with many
  escaped bytes drops the event. The Connector now shortens the address and marks the
  event. A second case uses `max_event_json_bytes` to check that an event above the
  limit is neither written nor chained. The record of the Connector change does not list
  this case, because its test selection left out the module that runs it.
- `diagnostic_configuration.py` expects the constant message
  `unknown configuration key`, which no longer repeats the key.

W19 needs no change. The Connector documents `body_bytes_inspected: 0` for request
bodies as "unknown", because the engine interface does not report how much it
inspected. The tests that expect 0 confirm this contract.

## Changed files and tests

- Checks: `check-common-helpers.sh`, `check-common-sdk-contract.py`,
  `check-haproxy-c-standard-wiring.py`, `check-haproxy-common-adoption.py`,
  `check-nginx-common-adoption.py`
- C tests: `intervention_normalization_test.c`, `event_json_utf8_smoke.c`,
  `transaction_phase_contract_test.c`, `transaction_phase_runtime_companion_test.c`
- Python tests: `test_haproxy_adoption_rule_id.py`, `test_haproxy_binding_refactor.py`,
  `test_nginx_common_adoption.py`, `test_nginx_upstream_security_contract.py`,
  `test_native_result_event_protocol.py`, `test_runtime_event_sink_failures.py`,
  `test_apache_event_sink_failures.py`
- Tool: `i12/lighttpd/diagnostic_configuration.py`
- Generated: `active-cases.json` without the two `rule_event` paths and with two new
  digests, and `test-selection-archive.generated.json`

The new cases convert the NGINX and HAProxy sources into the other reviewed form. They
also reject mixtures and calls without the real transaction.

## Commands and results

"Both trees" means the current Connector revision and the corrected Connector tree.

| Command | Exit | Result |
| --- | --- | --- |
| Compile and run the four changed C tests with `-Wall -Wextra -Werror` on both trees | 0 | Three pass. `transaction_phase_contract_test.c` reports the same two older failures as the base revision; its registry cases pass. |
| Companion C test with ASan and UBSan on the corrected tree | 0 | No report |
| Eleven source changes that break one of the new rules | 1 | The tests detect every change |
| Changed Python modules on both trees | 0 | Pass, except `test_nginx_upstream_security_contract`: the same nine cases fail on the base revision |
| `test_nginx_common_adoption`, each of the 134 tests alone, on both trees | 1 | 132 pass on each tree. Two fail on the base revision too, because they look for source text that the Connector no longer contains. Under load, up to six cases exceeded the 30-second limit of the checker call; they pass with a longer local limit. |
| 519 archived test modules (6884 tests) on both trees | 1 | No failing case more than with the base Framework on Connector `cf46509a`. Two cases failed under load and pass alone. `test_nginx_no_crs_event_sink` requires a Connector that pins this revision; its four cases pass when only this comparison is skipped locally. |
| 44 repository check scripts on both trees | 1 | Same exit codes as on the base revision: 37 pass |
| Active inventory check, Envoy, Traefik and lighttpd groups, four Go modules on both trees | 0 | Pass |
| Seven native self-tests on both trees | 0 | Pass with libModSecurity 3.0.19 |
| Suites `ci_security` (459 tests) and `contract_api` (35 tests) | 0 | Pass |
| Suites `no_crs` (710 tests) and `security_regression` (593 tests) | 1 | No failing case more than on the base revision |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The accepted alternatives are exact, so the source checks keep their protection. The
Framework change alone corrects no Connector behaviour.

## Documentation and runtime evidence

No reader-facing documentation changes. No host runtime was started, and no runtime
evidence is claimed.

## Checks not run

Host and runtime campaigns were not run, because they need a separate authorization.
The local Sonar secrets scan did not reach its host; `gitleaks` checked the commits
instead.

## Limitations and residual risk

The findings stay open in the Connector until it pins this revision and applies the
corrections. After that, a later Framework change should remove the older alternatives.
Until then, a Connector change back to the older behaviour would not be noticed.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
