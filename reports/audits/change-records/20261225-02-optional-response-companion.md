# Change record

**Language:** English | [Deutsch](20261225-02-optional-response-companion.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-02-optional-response-companion |
| UTC date | 2026-12-25 |
| Framework base revision | `b0f171ec4ca784dabfc04c66a24264815a11b188` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

The Connector will remove its response companion: a socket path to an external
agent that no longer exists. Several Framework tests include its headers or
call its functions. They would not compile against a Connector without it.

Some of these tests failed already, because they used connector profiles that
the Connector removed earlier.

## Affected components and security boundaries

Connector tests, their C fixtures, and the source mapping of the native
security analysis for HAProxy. No runner, workflow, or product code changes.

## Acceptance criteria

- The changed tests compile with the current Connector and with a Connector
  that has no response companion.
- With the current Connector no test is skipped because of this change.
- `quick-check` passes with both Connector states.

## Alternatives considered

Deleting the companion tests now would leave code on the Connector `master`
without tests. They are deleted after the Connector has removed the path.

## Implementation decision

- `has_response_companion()` and `parent_features.h` detect the path in the
  Connector. Tests that check only this path are skipped when it is missing.
- Tests that used removed profiles now use the four supported profiles.
- `build-target.py` maps the companion files only when the HAProxy overlay
  build stages them.

## Changed files and tests

- Detection: `c_source_contract.py`, `parent_features.h`.
- Skipped without the companion: the whole modules `test_i10_service_callers`
  and `test_response_companion_counters`, and single tests in
  `test_haproxy_mrc1_overlay_build_contract`,
  `test_haproxy_htx_filter_security_contract`,
  `test_haproxy_native_companion_events`, and `test_i09_common_routes`.
- Repaired, with all supported profiles:

| Module | Before, current Connector | After, both Connector states |
| --- | --- | --- |
| `test_i09_common_routes` | 64 failures | Passed |
| `test_runtime_response_observation_policy` | 31 failures | Passed |
| `test_haproxy_redirect_contract` | 6 failures | Passed |
| `test_haproxy_native_companion_events` | 13 failures | 1 failure with the current Connector, see below |
| `test_haproxy_i10_binding_callers` | 5 failures, 11 errors | Only the 11 tests of the removed SPOP agent still fail |

- Removed: `test_terminal_decision_outcome_negative_control`. Its mutation is
  reachable only through the removed profile `haproxy-spoe-spop`. The test
  passed only because the program stopped before it reached the mutation.
- Removed with the same reason: the companion variants inside
  `haproxy_i10_binding_caller_test.c`, `test_haproxy_redirect_contract`,
  `test_i09_common_routes`, and `test_runtime_response_observation_policy`.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Each changed test module with Connector `0a2b9afb` | See table | As listed above | local |
| Each changed test module with the branch of Connector pull request #607 | See table | As listed above | local |
| Each changed test module with a Connector without the companion | See table | As listed above | local |
| `make quick-check` with both Connector states | 0 | Passed | local |

## Security impact

None. The tests of the native decisions, limits, and cleanup keep their
checks and now run again.

## Documentation and runtime evidence

This record exists in English and German. No runtime evidence was collected.

## Checks not run

- The native security analysis for HAProxy was not run locally. It runs in the
  Connector pull request.

## Limitations and residual risk

- Tests of the removed SPOP agent still fail. A separate pull request deletes
  them.
- `test_real_native_outcome_event_bytes` still fails with the current
  Connector, because it starts through the removed SPOP profile.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
