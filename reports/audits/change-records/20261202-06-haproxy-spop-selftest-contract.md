# Reconnect SPOP cleanup tests to preserved native definitions

**Language:** English | [Deutsch](20261202-06-haproxy-spop-selftest-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-06-haproxy-spop-selftest-contract |
| UTC date | 2026-12-02 |
| Framework base revision | `3273076` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

Four existing on-demand SPOP cleanup checks failed against current external Parent revision `d056959c8c6ee7ff79d816ed6932481c0b58b963`. The checks still read and included only the product C file after native self-test definitions had moved into the Framework. Missing metadata helpers caused three compilation failures; a structural cleanup check could no longer find `run_self_test`. The same failures reproduce on unchanged Framework master `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654`.

## Affected components and security boundaries

Framework-owned on-demand Python test and generated test archive. The native runner already combines the external product C source with preserved Framework definitions. Parent product source and gitlink are unchanged; MRTS remains read-only.

## Acceptance criteria

All six existing methods must pass using the preserved definitions, retaining every cleanup assertion and strict C17 compiler flags. Success, repeated cleanup, partial cleanup failure and metadata ownership collisions remain executable checks. The active selection must remain unchanged.

## Alternatives considered

Restoring self-test helpers to product C would reverse the intentional ownership split. Dropping failed assertions or disabling compiler warnings would remove useful cleanup checks. The current native runner provides the correct include contract.

## Implementation decision

Each compiled harness includes product C followed by the Framework-owned native `.inc`, matching the runner translation unit. A reference to the preserved command entry keeps the complete static definition graph used under `-Werror` without executing the host self-test. The structural cleanup method reads the preserved `.inc`; its assertions are unchanged.

## Changed files and tests

`test_haproxy_spop_selftest_cleanup_contract.py`, the generated test-selection archive, and this English/German record pair. No test method is added or removed. The three compiled methods directly regress missing preserved-definition linkage while continuing to execute metadata cleanup and collision behavior.

## Commands and results

RTK-wrapped explicit on-demand unittest invocation using the Framework-owned environment: 6 tests PASS, 0 skips, exit 0 in 3.995 seconds. The tests compile C17 with `-Wall -Wextra -Werror` and execute all three harnesses. Native archive generation/check, documentation and diff checks are recorded in the external execution report `chat05-spop-selftest-20261202`.

## Security impact

Cleanup assertions, error propagation, file ownership checks and compiler warnings remain active. This correction reconnects existing checks to their current owner; it changes no runtime or evidence promotion policy.

## Documentation and runtime evidence

A complete German companion accompanies this record. These are compiled regression and structural checks; no new connector host execution or P1–P4 acceptance is claimed.

## Checks not run

No host runtime, full active suite, local Sonar scan/hooks, remote push, PR, Cloud analysis or merge was performed by this worker. Local Sonar scan/hooks were waived for the ongoing implementation.

## Limitations and residual risk

The module remains on-demand. Its PASS verifies the preserved metadata cleanup contracts against the supplied current product source and does not qualify the entire SPOP lifecycle. Coordinator-owned aggregate and runtime validation remain separate.

## Final diff and review status

The isolated follow-up is limited to the owned Framework test, generated archive and paired records. Final checks and exact local commit are retained in the external report; integration and delivery remain coordinator-owned.
