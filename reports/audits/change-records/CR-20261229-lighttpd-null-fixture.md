# Change Record: lighttpd NULL-guard fixture dependencies

**Language:** English | [Deutsch](CR-20261229-lighttpd-null-fixture.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261229-lighttpd-null-fixture |
| Date (UTC) | 2026-12-29 |
| Base revision | `5933c4b809adeb919d3565743a658fc1aa4c4a53` |

## Motivation and problem statement

Native PR #10 at 4ec35b6 cannot compile its existing lighttpd NULL-guard probe:
the extracted response finalizer now references held-response helpers that the
controlled fixture did not include. The production module already builds.

## Affected components and security boundaries

Framework-owned host-free fixture and generated test metadata only. Parent
product source, host configuration, pins and MRTS are unchanged.

## Acceptance criteria

Preserve all six existing NULL/normal inputs, strict C17 compilation with
warnings as errors and active assertions. Retain the automatic 66-execution,
100-case selection. Detect omission of each of the three NULL guards.

## Alternatives considered

Do not delete the failing case, suppress declarations or compiler warnings,
replace production helpers with successful no-ops, or bypass the inventory.

## Implementation decision

Extract the actual held-response helpers when present, include their Common
policy header and supply the required controlled host types. Unexpected header
lookups or socket shutdowns abort the fixture: these NULL/healthy Allow inputs
must never reach those operations. Negative variants remove only their selected
guard and must compile before a nonzero execution result can count as detection.
Run all unit artifacts in their own temporary directory.

## Changed files and tests

The NULL-guard test module, canonically generated metadata and this record pair.
The additional omission method remains outside automatic selection.

## Commands and results

Explicit on-demand `test_native_sonar_null_guards` runs passed seven methods
apiece against Native master33c6fb1 and PR #10 at4ec35b6. All six earlier cases
and three omission variants per source were retained. No compiler flag changed.
Canonical lighttpd selection, metadata, lint and record checks are verified
separately before delivery.

## Security impact

This is fixture compatibility maintenance, without a new product finding or
product fix. Its host seams trap unexpected operations; a host-free PASS is
not proof of native SDK or transport behavior. No protection or gate is relaxed.

## Documentation and runtime evidence

The controlled-unit scope is explicit in the module and this paired record.
Existing native traffic receipts remain separate and unchanged.

## Checks not run

Published-head CI follows the task branch push. Remaining full lighttpd host,
performance and stability qualification still requires the approved environment.

## Limitations and residual risk

The fixture does not establish namespace availability or four-host production
readiness. Actual held-response transport behavior belongs to host runtime tests.

## Final diff and review status

Only Framework-owned test compatibility is included. Additional private TODO
work is excluded. No Framework merge or Parent pin adoption is implied.
