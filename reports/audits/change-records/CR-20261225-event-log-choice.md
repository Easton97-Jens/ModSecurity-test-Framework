# Accept a selectable event log and `Include` in example rules

**Language:** English | [Deutsch](CR-20261225-event-log-choice.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261225-event-log-choice |
| Date (UTC) | 2026-12-25 |
| Base revision | 6e59c96982bc70762449f26f5a32d9731c0d2843 |

## Motivation and problem statement

The next connector revision lets the operator choose the log for matches and decisions:
an own file, the general log of the host, or no log. The NGINX adoption check compares the
two event writers with a reviewed text and rejected the additional branch. The generated
configuration reference described only a file path.

The example rule files use `IncludeOptional`, which libModSecurity 3 does not know. The
reference generator accepted only this form, so the examples could not be corrected.

## Affected components and security boundaries

The change affects one source check, the generator of the configuration reference, their
tests, and the generated test archive. Product code, permissions, and trust boundaries do
not change.

## Acceptance criteria

- The NGINX check accepts the current writers and exactly one additional form.
- It rejects an inverted condition, another writer in the general branch, and a missing
  copy or use of the event with the timestamp, for both writers.
- The generated reference of the current connector does not change.
- The reference names the three values as soon as the connector defines both reserved words.
- Example rules may use `Include`, `IncludeOptional`, or both, but no other form.

## Alternatives considered

A looser comparison of the writers would weaken the check. Changing the reference text
without a condition would make the generated files of the current connector outdated.

## Implementation decision

- `c_event_jsonl_pipeline` requires the additional declarations and the additional branch
  if the source contains `STDERR_FILENO`, and otherwise the previous text.
- The generator reads `common/include/msconnector/event_jsonl.h`. If the header defines
  `MSCONNECTOR_EVENT_LOG_GENERAL` and `MSCONNECTOR_EVENT_LOG_OFF`, the three log settings
  get the new description. One word without the other is an error.
- The engine directive table contains `Include`. At least one of the two include forms must
  occur in the examples.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`
- Generated: `test-selection-archive.generated.json`

## Commands and results

"Both revisions" means the current connector revision
`5136ac3` and the prepared next revision.

| Command | Exit | Result |
| --- | --- | --- |
| `test_nginx_common_adoption` (136 tests) on both revisions | 0 | Pass, one test skipped |
| `test_connector_config_reference` (21 tests) on both revisions | 0 | Pass |
| Groups `inventory`, `nginx`, and `common` on both revisions | 0 | Pass |
| Suites `ci_security` (459 tests), `contract_api` (35), and `makefile_contract` (3) | 0 | Pass |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The check stays exact: it knows two complete texts, and every other change still fails.

## Documentation and runtime evidence

The connector change documents the setting. The checks read source code only and are not
runtime evidence.

## Checks not run

No host was started, because this change contains no product code. RTK and the local Sonar
scan are not available in this environment.

## Limitations and residual risk

The previous form of the writers and `IncludeOptional` remain accepted until the connector
change is merged. They can then be removed.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
