# Change record

**Language:** English | [Deutsch](20261202-01-connector-parser-fuzzers.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-01-connector-parser-fuzzers |
| UTC date | 2026-12-02 |
| Framework base revision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue or pull request | Framework pull request for branch `claude/b10-parser-fuzzers-20261202` |

## Motivation and problem statement

Review item B10 asked for fuzzers for three Parent protocol parsers that only
had example-based tests: the Common HTTP authorization request parser, the
Traefik native engine protocol and the HAProxy SPOP payload decoders. Only the
Common header helpers had a libFuzzer target.

## Affected components and security boundaries

- `connector_suite/fuzz/` (three targets and a seed generator)
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`
- `connector_suite/connector.mk` (on-demand target `check-connector-parser-fuzz`)
- Generator-owned `active-cases.json` binding and test-selection archive

The targets read the Parent sources of the selected connector checkout and do
not change them. Parent gitlink unchanged; MRTS read-only.

## Acceptance criteria

- Each target includes its Parent translation unit and drives the static
  parser exactly as the product calls it:
  - `find_header_end`, `parse_request_line`, `parse_header_lines`,
    `prepare_request_body`, `request_uri`, the duplicate check and
    `request_hostname`;
  - `traefik_engine_parse_begin` and `traefik_engine_parse_response_headers`;
  - `parse_hello_payload` and `parse_notify_payload` / `free_notify_request`.
- Builds use `-fsanitize=fuzzer,address,undefined` and `-Werror` and link the
  pinned libModSecurity named by `MODSECURITY_INCLUDE_DIR` and
  `MODSECURITY_LIB_DIR`.
- `make check-connector-parser-fuzz` runs only with `ON_DEMAND_TESTS=1`. It
  seeds each target with valid inputs and runs each for `FUZZ_SECONDS`
  (default 30). Any crash, sanitizer report or timeout fails the run.

## Alternatives considered

Extracting the parsers into separate modules first was rejected for this
step. It would touch Parent product code, the native extraction manifests and
the Sonar build recipes. Including the translation unit tests the shipped code
unchanged, as `runtime_parallel_transactions_probe.c` already does.

## Implementation decision

The Traefik and SPOP sources contain `main()`; their builds rename it with
`-Dmain=…`. Seeds come from `parser_fuzz_seeds.py` at run time; it only prints seed names or seed bytes to stdout, and the runner writes the corpus files after checking each name (SonarCloud `pythonsecurity:S8707` follow-up) (big-endian
u16 framing for Traefik, SPOP varints and typed values), so the repository
holds no binary corpus. The RSS limit is 2048 MiB because the targets link
libModSecurity under ASan.

## Changed files and tests

- `connector_suite/fuzz/http_authorization_request_fuzz.c` (new)
- `connector_suite/fuzz/traefik_engine_protocol_fuzz.c` (new)
- `connector_suite/fuzz/haproxy_spop_payload_fuzz.c` (new)
- `connector_suite/fuzz/parser_fuzz_seeds.py` (new)
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh` (new)
- `connector_suite/connector.mk`
- `ci/checks/analysis/native-cfamily-recipes.py` and `ci/checks/analysis/prepare-sonar-cfamily.py`:
  the three targets join the closed native Sonar inventory with their
  `*_SOURCE` and `-Dmain=` defines (follow-up after the first pull request run)
- `connector_suite/config/testing/active-cases.json`, `connector_suite/reports/testing/test-selection-archive.generated.json` (tool-generated)
- `reports/audits/change-records/20261202-01-connector-parser-fuzzers.md` and `.de.md`

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Each target, 60 s, against Parent `master` `d056959c`, libModSecurity v3.0.17 | 0 | authorization 1 846 390 runs; Traefik 2 224 005 runs (cov 340); SPOP 1 186 611 runs (cov 620 with seeds, 163 without); no crash or sanitizer report | `b10-fuzzers-20261202` |
| `make check-connector-parser-fuzz ON_DEMAND_TESTS=1 FUZZ_SECONDS=20` from a Parent worktree with `TEST_ROOT` set to this branch | 0 | all three targets passed | `b10-fuzzers-20261202` |
| `shellcheck` on the runner | 0 | clean | `b10-fuzzers-20261202` |
| Sonar native compile flags (`-std=c17 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fPIC`) for the three targets; `native_inventory()` against `NATIVE_UNITS` | 0 | all three compile; inventory matches (88 units) | `b10-fuzzers-20261202` |
| `update-inventory-bindings.py --check`, `sync-maintenance-test-views.py --check` (after `--apply`/`--write`) | 0 | verified | `b10-fuzzers-20261202` |
| `make check-documentation check-github-actions-workflows test-makefile-contract` | 0 | passed | `b10-fuzzers-20261202` |
| `make lint` (includes the CI security suite) | 2 | two failures under host load average 24–32: the CRS contract view test and the writerless-FIFO bootstrap test. Both pass when rerun alone, on this branch and on unchanged `master` `8d5e702` | `b10-fuzzers-20261202` |
| `make test-ci-security-contract` | 2 | 432 tests, 1 failure: the 1.0 s timing bound of `test_pathological_platform_is_rejected_in_linear_time`, which passes when rerun alone | `b10-fuzzers-20261202` |

## Security impact

No product change. The targets add sanitizer-backed coverage of untrusted
input parsing in three network-facing protocols.

## Documentation and runtime evidence

No reader-facing documentation changes. The fuzz runs are local evidence of
parser robustness for the stated durations, not proof of absence of defects.

## Checks not run

- No long campaign beyond 60 s per target.
- The Parent workflow that runs this target daily is a separate Parent change.

## Limitations and residual risk

- libModSecurity itself is not instrumented.
- The targets cover payload decoders, not socket framing, timeouts or the
  runtime calls that follow a successful parse.

## Final diff and review status

Reviewed staged diff and whitespace before commit; only Framework files.
Parent gitlink disposition: `update_required` after merge.
