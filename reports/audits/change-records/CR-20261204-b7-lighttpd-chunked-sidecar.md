# Test chunked transfer coding in the Stock lighttpd sidecar

**Language** | [Deutsch](CR-20261204-b7-lighttpd-chunked-sidecar.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261204-b7-lighttpd-chunked-sidecar |
| UTC date | 2026-12-04 |
| Framework base revision | `add6253a79ec90424642e0bee040a6cc7803809d` |

## Motivation and problem statement

Review item B7: the Parent's Stock lighttpd sidecar rejects `Transfer-Encoding: chunked` in both directions (requests with 400, upstream responses with 502). The operator chose to implement chunked transfer coding with size limits. The Parent change adds `sidecar_chunked_*` helpers that the extracted sidecar functions call.

`native-cfamily-recipes.py` extracts a closed list of sidecar functions for the i10 caller fixture and the SonarQube Cloud native capture. Without this change, those builds fail on the new Parent because the extracted callers reference helpers that are not extracted. The on-demand contract suite also asserts the old rejection, so it would fail on the new Parent.

## Affected components and security boundaries

The change touches the lighttpd sidecar recipe, the on-demand sidecar contract suite, and the i10 adapter test. It changes no product code, workflow, or runtime evidence. The tests check the boundary on which chunked framing must not reach the upstream or the client unchecked: smuggling signals, trailers, oversized lines, and the spool budget.

## Acceptance criteria

- The recipe extracts every `sidecar_chunked_*` helper that the sidecar defines, in source order before its callers. A referenced helper without a definition still fails closed.
- Against a Parent that rejects chunked coding, all tests pass and check the old rejection; the white-box tests for the decoder are skipped.
- Against a Parent with the decoder, the tests check:
  - decoding, spooling, and replay with `Content-Length`;
  - P2 on the decoded body;
  - fail-closed framing errors;
  - the spool budget;
  - re-framing towards the client with the last chunk only after P4;
  - no last chunk on a Strict abort or a broken upstream body;
  - HEAD responses.

## Alternatives considered

Updating the fixture with stubs would leave the real helpers unverified and would break the build on the old Parent through unused functions. A fixed helper list in the recipe would tie the Framework to the exact Parent helper names. The prefix rule keeps the existing fail-closed rule for each helper.

## Implementation decision

- `LIGHTTPD_SIDECAR_CHUNKED_PREFIX = "sidecar_chunked_"`. `lighttpd_parts` collects all referenced names with this prefix and inserts their definitions in source order before `sidecar_receive_response_chunk`, or before `sidecar_read_response_body` if that helper is missing.
- The contract suite detects decoder support from the Parent source (`sidecar_chunked_decode`) and checks the matching contract.
- In the unsafe-framing test, the chunked case now carries an additional `Content-Length`. Both Parent states reject it with 400.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`:
  - new white-box tests:
    - `test_chunked_decoder_framing_bounds_and_split_input`
    - `test_chunked_spool_growth_extends_one_reservation`
  - seven loopback tests; six check the contract of the Parent at hand, and the malformed-request test expects 400 from both Parent states;
  - removed `test_chunked_backend_response_remains_rejected`, which is replaced by the version-aware response tests.
- `connector_suite/modsecurity_connector_tests/test_lighttpd_i10_adapter_errors.py`: `test_selected_sidecar_extraction_includes_chunked_helpers`.
- `connector_suite/config/testing/active-cases.json`: source digests refreshed with `update-inventory-bindings.py --apply`; activation unchanged.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 test_stock_sidecar_contract.py -k chunked -k unsafe_framing`, Parent with decoder | 0 | 10 tests OK | `b7chunk` |
| Same, Parent `master` without decoder | 0 | 10 tests OK, 2 white-box tests skipped | `b7chunk` |
| `test_stock_sidecar_contract.py` complete, Parent with decoder | 1 | 75 tests; only `test_supplied_argv_profiles_start_as_unprivileged_service_uid` fails (4 subtests). It fails on `master` with the same message (`unsafe sticky directory child` from the local temporary path); unrelated to this change. | `b7chunk` |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_lighttpd_i10_adapter_errors`, Parent with decoder and Parent `master` | 0 | 14 tests OK for both | `b7chunk` |
| Same with Framework `master` (old recipe) against the Parent with decoder | 1 | the fixture build fails: `sidecar_chunked_*` are implicitly declared. This proves the dependency. | `b7chunk` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` after regeneration | 0 | verified, archive matches | n/a |

## Security impact

None at runtime. The tests require fail-closed behavior for:

- a coding next to a length;
- other codings;
- duplicate fields;
- whitespace, bare LF, or missing CRLF;
- oversized size lines and size overflow;
- trailers;
- the spool budget.

A client message is complete only after P4.

## Documentation and runtime evidence

The Parent pull request documents chunked support in the sidecar README. No host runtime run took place.

## Checks not run

- Host runtime runs with a Stock lighttpd backend.
- The SonarQube Cloud native capture runs in Parent CI after the submodule update.

## Limitations and residual risk

`connector_suite/adapters/lighttpd/tests/test_i09_api_returns.py::test_checked_commit_stops_append_eos_and_reentry` already fails on Parent `master`: the native module calls `mod_msconnector_abort_committed_response`, which the test does not extract. This is unrelated to this change and remains open.

## Final diff and review status

Review the recipe rule, the contract tests for both Parent states, and the archive digest together.
