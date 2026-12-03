# Read the HAProxy SPOP runtime as one translation unit

**Language** | [Deutsch](CR-20261203-b11-spop-runtime-reader.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-b11-spop-runtime-reader |
| UTC date | 2026-12-03 |
| Framework base revision | `3d7ac0666e924a1cb36118b3efa6a1e93e48c3be` |

## Motivation and problem statement

Review item B11 splits the 6153-line Parent file `connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c` into thirteen private parts `haproxy_spop_runtime_<area>.h`. The main file includes them in a fixed order, so the agent stays one translation unit with unchanged linkage.

Framework source contracts, the HAProxy Common adoption check, the configuration reference and the H2 observer read or patch the runtime as one file. After the split they would no longer see the code that moved into the parts.

## Affected components and security boundaries

The change touches Framework readers of Parent source text: 18 contract test modules, `check-haproxy-common-adoption.py`, `connector_config_reference.py`, the H2 test-build observer and its acceptance check, and the HAProxy I12 current capture. It changes no product code, compiler flag or runtime harness.

## Acceptance criteria

Each reader gives the same result for the current single file and for the split layout. A part must be a regular, readable, non-empty file. It is included at most once and includes no other part. Mutation tests and the H2 observer edit the one file that holds the fragment exactly once.

## Alternatives considered

Separate translation units would need exported versions of the static functions that white-box tests call, and every assertion on `static` would change. Reading all `haproxy_spop_*` files in name order would lose the include order that slice-based contracts depend on.

## Implementation decision

`modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py` provides `read_runtime_source`, `expand_runtime_text`, `runtime_part_paths` and `runtime_file_containing`. The reader inlines each part at its include line. For a single file it returns the text unchanged.

The configuration reference records the file that holds `config_set`. After the split, the Parent's configuration inventory names the configuration part. The H2 observer patches and records the file that holds the owner end-of-stream anchor. The I12 current capture checks every part like the main file, ports historical runtime deltas onto the inlined text and writes it back as one file into its disposable copy.

## Changed files and tests

- New: the reader and `test_haproxy_spop_runtime_source.py` (8 cases, on demand like other new modules).
- Updated readers: 18 contract test modules, the adoption check, the configuration reference, `prepare-haproxy-spop-h2-test-build.py`, `haproxy_spop_h2_acceptance.py`, and `i12_current_capture.py` with one new case in `test_haproxy_i12_current_capture.py`.
- `active-cases.json`: the source digests of `test_haproxy_i12_spop_wire.py` and `i12_current_capture.py`; `test-selection-archive.generated.json` regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P -m unittest` of `test_haproxy_spop_runtime_source` and `test_haproxy_i12_current_capture`, against the split and the unsplit Parent | 0 | 25 tests OK for each layout | `b11split`, `b11unsplit` |
| HAProxy contract selection (all `test_haproxy_*` modules, native host fallback, request body limit adapter, Sonar reliability, configuration reference) with `ON_DEMAND_TESTS=1`: Framework `master` against the unsplit Parent | 1 | 526 tests: 31 failures, 14 errors, 1 skipped. Existing baseline; two of the errors are modules that need `pytest` | `b11-spop-split-20261203` |
| Same selection, this branch against the unsplit Parent | 1 | 534 tests: 31 failures, 27 errors, 1 skipped | `b11-spop-split-20261203-new-fw-unsplit` |
| Same selection, this branch against the split Parent | 1 | 534 tests: the same 51 failing tests as the unsplit run | `b11-spop-split-20261203-new-fw-split` |
| `test_haproxy_spop_h2_acceptance` and `test_haproxy_evidence_projection` with a short run ID, against the split Parent | 0 | 37 tests OK | `b11s` |
| `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED` | n/a |
| `update-test-archive.py --check` after regeneration | 0 | archive matches | n/a |
| Active runner `--check` against the split and the unsplit Parent | 0 | PASS | `b11split`, `b11unsplit` |
| Parent `generate-connector-config-reference.py --check` and `check-connector-config-reference.py` against the split Parent | 0 | PASS | `b11-spop-split-20261203` |
| Parent `make check-connector-parser-fuzz` with `ON_DEMAND_TESTS=1` against the split Parent | 0 | PASS; 420055 SPOP payload inputs | `b11-spop-split-20261203` |
| `make check-bilingual-docs`, `check-doc-links`, `check-change-records` | 0 | PASS | n/a |

This branch adds 13 errors compared with `master`, and the split Parent adds none. Eleven are workflow contracts that require the Parent's pinned Framework revision; the local run uses this branch instead. Two exceed the Unix socket path limit under the longer run directory and pass with the short run ID.

## Security impact

Product behaviour is unchanged. The reader rejects missing, symlinked, unreadable, empty, repeated and nested parts, so a contract cannot pass silently on code that it did not read.

## Documentation and runtime evidence

This record covers source contracts and build observers. Host runtime evidence keeps its own runner binding.

## Checks not run

- Live host runs and the H2 test build: the compiled runtime object is unchanged.
- The HAProxy I12 current capture `prepare` end to end: on `master` with the unsplit Parent it already stops before porting, because registry object `5b7d8fa7…` resolves from neither exported tree. This failure exists before this change; the new case covers the port of a split runtime.
- `test_haproxy_i12_batch` and `test_haproxy_i12_native_sequences` need `pytest`, which the local environment lacks; neither reads the runtime.

## Limitations and residual risk

The reader expects the Parent to keep the include pattern `#include "haproxy_spop_runtime_<area>.h"` with parts in the same directory. A different layout fails loudly instead of being read partially.

## Final diff and review status

Review the reader, its unit test, the switched readers and the inventory digest together.
