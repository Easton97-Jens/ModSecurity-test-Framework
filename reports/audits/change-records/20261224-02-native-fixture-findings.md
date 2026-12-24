# Change record

**Language:** English | [Deutsch](20261224-02-native-fixture-findings.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261224-02-native-fixture-findings |
| UTC date | 2026-12-24 |
| Framework base revision | `03227e489b76e6ccf8f03d59720d479f5c2049e8` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

After #316, the SonarCloud analysis of `master` reported six security findings
in native test code, and the Quality Gate turned red. The pull request analysis
of #316 had passed.

## Affected components and security boundaries

Only native test programs and one preload fixture under
`connector_suite/modsecurity_connector_tests/` change. No product code is
affected.

## Acceptance criteria

- The six findings no longer occur.
- The affected tests give the same results as before.

## Alternatives considered

Marking the findings as false positives would hide them without changing the
code. Dropping the diagnostic output would make a failed test harder to
understand.

## Implementation decision

- `fixtures/nginx_engine_budget_fault.c` writes its evidence line with
  `write()`. The raw `syscall(SYS_write, ...)` call is not needed, because this
  fixture is the only preloaded library of its test and does not replace
  `write()`.
- `transaction_phase_test_support.h` has a new helper that prints a runtime
  diagnostic. It replaces every byte outside printable ASCII, so a path or
  configuration text cannot forge a log line. The two test programs use it.

## Changed files and tests

- `fixtures/nginx_engine_budget_fault.c`
- `transaction_phase_test_support.h`
- `engine_response_limit_test.c`
- `runtime_parallel_transactions_probe.c`

No test was added, removed or weakened.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `cc -std=c17 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -shared -fPIC` on the fixture | 0 | No warning | local |
| `test_i12_nginx_security_boundaries` | 0 | 24 tests passed | local |
| `test_response_companion_counters` | 0 | 3 tests passed | local |
| `test_engine_response_limits` | 1 | 3 failures, the same as on the base revision | local |
| `test_runtime_parallel_transactions` | 1 | 1 failure, the same as on the base revision | local |
| `test_sonar_analysis_contract` | 1 | 11 failing entries, the same as on the base revision | local |

## Security impact

No product security behavior changes.

## Documentation and runtime evidence

This record exists in English and German. No runtime evidence was collected.

## Checks not run

- The preload fixture was compiled, but its NGINX timeout run was not repeated.

## Limitations and residual risk

The failures in the two runtime test modules and the Sonar contract
test exist on the base revision. They still name removed products and are
repaired separately.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
