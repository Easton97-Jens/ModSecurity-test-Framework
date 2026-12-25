# Change record

**Language:** English | [Deutsch](20261225-03-current-nginx-fixtures.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-03-current-nginx-fixtures |
| UTC date | 2026-12-25 |
| Framework base revision | `dfb33f43815ffb22cdd609bf10a7c8d66f62f40a` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

Twenty on-demand test modules compile real Connector functions into small C
programs or compare the Connector source with fixed text. The Connector has
changed since they were written. They no longer compiled, or they compared
against text that no longer exists, so they checked nothing.

## Affected components and security boundaries

Connector tests and their C fixtures: 16 modules for NGINX and four for the
shared runtime. No runner, workflow, or product code changes.

## Acceptance criteria

- All 20 modules pass with the current Connector `master` and with a Connector
  that has no response companion.
- No check is removed without a replacement that is at least as strict.
- `quick-check` passes.

## Alternatives considered

Deleting the modules would remove the only compiled tests of several NGINX
error paths.

## Implementation decision

- The fixtures define the current fields and host functions. They still
  compile the actual Connector functions.
- Where the Connector behaviour changed on purpose, the expectation follows
  the documented behaviour:
  - Byte counters of the response saturate instead of failing.
  - A log event that cannot be written does not stop the response.
  - An invalid redirect URL is an engine failure with status 500, not a client
    error with status 400.
  - `off` blocks a held response with 403, but records no decision event.
- `nginx_source_fixtures.py` contains the helper functions that several
  fixtures need.

## Changed files and tests

The modules contained 177 test methods and now contain 209.
New or stricter checks:

| Module | Added check |
| --- | --- |
| `test_nginx_native_logging` | Audit of a response that ended early: inspected once, never applied, time budget, engine and clock failures |
| `test_nginx_phase4_mode_budget` | Response body from a file: bounded reads, short and failed reads, missing file, no memory. Replaces a text comparison |
| `test_nginx_phase4_native_body_source` | Known backend length ends the response; a held response is decided before headers are sent |
| `test_nginx_late_error_results` | Held, started, and encoded responses in all three modes |
| `test_nginx_error_page_intervention` | Engine rule error text, inheritance of two settings, no transaction for subrequests |
| `test_nginx_request_error_events` | `satisfy any`, header limits, failed location setup |
| `test_nginx_p3_technical_source` | Hold of responses up to 64 KiB |
| `test_i09_body_phase` | All four profiles; a request body counter overflow is an error, a response body counter saturates |

`test_nginx_p1_completion_source`, `test_nginx_native_technical_events`,
`test_nginx_redirect_location`, `test_nginx_replaced_body`,
`test_nginx_request_mapper_status`, and `test_nginx_request_phase_completion`
gained one test each. The other changed modules kept their number of tests.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| The 20 modules with Connector `master` `377ce5c7` | 0 | Passed | local |
| The 20 modules with a Connector without the companion | 0 | Passed | local |
| `make quick-check` | 0 | Passed | local |

## Security impact

None on the product. Several fail-closed paths of the NGINX connector are
tested again.

## Documentation and runtime evidence

This record exists in English and German. The fixtures replace the NGINX host
with small functions, so they are not runtime evidence.

## Checks not run

- No live NGINX run. The Connector pull request #607 lists its live results.

## Limitations and residual risk

- Other on-demand modules still fail. They test removed products, need a
  special test environment, or are outdated too. Separate pull requests follow.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
