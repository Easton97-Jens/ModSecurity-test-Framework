# Read the Common runtime as separately compiled modules

**Language** | [Deutsch](CR-20261212-b9-runtime-modules.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-b9-runtime-modules |
| UTC date | 2026-12-12 |
| Framework base revision | `275c016859c9b154d2a889d7db0ac8aa0a544fa9` |

## Motivation and problem statement

Review item B9, second part: the Parent's Common runtime (`common/runtime/msconnector_runtime.c`, 5,218 lines) compiles as one translation unit. The Parent change splits it into a main file and eight modules (`msconnector_runtime_<area>.c`) with a shared private header (`msconnector_runtime_internal.h`); 37 functions that several modules call lose `static` and get hidden-visibility prototypes.

Framework source contracts, harnesses and recipes read or compile only the main file, or look for definitions as `static <type> <name>(`. Against the module layout they would see an incomplete runtime, link failures, or missed shared functions. So the Framework must learn the module layout before the Parent changes.

## Affected components and security boundaries

The change adds a Common runtime reader beside the SPOP runtime reader and moves every Common-runtime consumer onto it: the SonarQube Cloud native capture and build target, the parser fuzz recipe, the lighttpd stock/diagnostic/qualification tooling, the HAProxy and Apache i12 capture and acceptance records, the configuration reference extraction, and the Common contract tests. It changes no product code, workflow, or runtime evidence. The contracts keep checking the same Common boundaries: native decision fail-closed paths, event integrity, response-companion capability lifetime, body-limit rejection, trusted provenance, and transaction contract sequencing.

## Acceptance criteria

- `common_runtime_source.py` reads both layouts:
  - In the single-file layout, nothing changes.
  - In the module layout, the main file's leading comment must list exactly the modules on disk, in source order. A single-file copy of the expanded text (list kept, private include absent) stays a valid single-file layout; a main file that lists modules but includes the private header while the modules are absent fails closed.
  - The expanded text inlines the private header at the main file's include and follows with the modules in source order, so both layouts give the same function order.
- Definition lookups match with or without `static` and skip prototypes (`definition_index`, `runtime_file_defining`, `runtime_file_containing`).
- Harnesses that need the whole runtime include a generated unity header (`msconnector_runtime_unity.h`) with the main file and every module; the parallel-transactions probe and the SonarQube Cloud projection use it.
- Mutation tools edit the one translation unit that holds a fragment (`runtime_file_containing`).
- Receipt digests cover every runtime part in part order (`runtime_receipt_bytes`); in the single-file layout that is exactly the one file.
- Against Parent `master` (single file) and against the Parent with modules, every Framework test gives the same result.

## Alternatives considered

- Keep compiling the Common runtime as one translation unit in the Parent: this would not resolve B9.
- A fixed module list in the Framework: this would tie the Framework to Parent file names. The main file's documented list is the single source of the module order, and the Framework checks it against the directory.
- Making mutation tools patch the expanded text and write it back as one file: this would rewrite the module boundaries and lose per-file compilation in the diagnostic builds.

## Implementation decision

- `connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py` (new): layout-agnostic reader with `runtime_module_paths`, `runtime_translation_units`, `runtime_source_names`, `runtime_unity_includes`, `runtime_unity_header`, `write_runtime_unity_header`, `definition_index`, `runtime_file_defining`, `runtime_file_containing`, `runtime_receipt_bytes`, and `expand_runtime_text`; run as a script it prints the unity header under `CONNECTOR_ROOT` and takes no paths (SonarQube Cloud `pythonsecurity:S8707` pattern of the SPOP reader).
- Text contracts (`test_connector_config_reference`, `test_event_runtime_security_contract`, `test_haproxy_modsecurity_resolver`, `test_i09_*`, `test_modsecurity_request_body_limit_status_contract`, `test_native_*`, `test_remote_rules_disabled`, `test_request_body_none_phase2`, `test_runtime_*`, `test_traefik_*`, `test_reported_security_regressions`, `test_lighttpd_*`, `test_phase4_all_connector_budget`, `test_stock_sidecar_contract`, `check-common-sdk-contract.py`, `check-remaining-connectors-*.py`, `connector_config_reference.py`) read the expanded text.
- Types slices end at the shared enum (`RUNTIME_EVENT_DROPPED = 2`) instead of `static void set_text_error`; the legacy event-lock probes match with or without `static`.
- Compile sites (`check-connector-parser-fuzz.sh`, `test_haproxy_i10_binding_callers`, `test_engine_response_limits`, `sonar-native-security/build-target.py` lighttpd lists, `build_runtime_begin_smoke.py`, `stock_capture.py`, `stock_link_variant.py`, `test_i12_metadata_recipe_boundaries`) compile every translation unit via a glob or `runtime_source_names`.
- `prepare-sonar-cfamily.py` and `native-cfamily-recipes.py`: the parallel-transactions probe includes the projected `msconnector_runtime_unity.h`; a `common_runtime_unity_includes` recipe mirrors the SPOP one.
- Lighttpd diagnostic machinery: `diagnostic_fault_capture.py` edits fragments in their holding units, gives each edited unit exactly the observer headers its injected calls use, and strips per unit; `diagnostic_native.py` writes the feature macros at the first preprocessor line of every unit (behind the module-list comment) and the boundary-fault header into the needle-holding units; `patched_faults.h` hooks are `static inline` so several units can include them; `diagnostic_configuration.py` reads the expanded text and names the holding unit as evidence.
- Synthetic fixtures and disposable copies carry every runtime part (`test_lighttpd_i12_offline_preparation`, `test_lighttpd_i12_diagnostic_fault_capture`).
- `i12_current_capture.py` (HAProxy) and the Apache i12 acceptance record enumerate the runtime units as product sources.
- `stock_failed_constructor.py` names the unit that holds the compiled begin symbols.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`, `ci/checks/analysis/prepare-sonar-cfamily.py`
- `connector_suite/adapters/haproxy/harness/i12_current_capture.py`
- `connector_suite/adapters/lighttpd/build/build_runtime_begin_smoke.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- `connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/build-target.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`, `check-common-sdk-contract.py`
- `connector_suite/modsecurity_connector_ci/checks/connectors/all/check-remaining-connectors-common-adoption.py`, `check-remaining-connectors-host-integration.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py` (new)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/`: `diagnostic_configuration.py`, `diagnostic_fault_capture.py`, `diagnostic_native.py`, `patched_faults.h`, `stock_capture.py`, `stock_failed_constructor.py`, `stock_link_variant.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/cases.py`
- `connector_suite/modsecurity_connector_tests/`: `test_common_runtime_source.py` (new, 8 tests) and 26 contract/harness test files moved to the reader or the unit lists
- `tests/security_regression/test_sonar_analysis_contract.py`

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P -m unittest test_common_runtime_source` | 0 | 8 tests OK, both layouts and the unity CLI | `b9rt` |
| 87 Framework test files with `ON_DEMAND_TESTS=1`, Parent `master` (single file) | 1 | 44 files OK; 43 fail with the known environmental set | `b9rt` (`fwtest/verify-old`) |
| Same, Parent with modules | 1 | 44 files OK; the same 43 fail with the same cases | `b9rt` (`fwtest/verify-new`) |
| Failure-set comparison old vs new | 0 | identical failure sets, no layout-induced delta | `b9rt` |
| All 16 files that failed only on the module layout before the adaptation | 0 | OK against the module-layout Parent | `b9rt` (`verify/`) |
| Parent-side builds and unit/concurrency tests on the module layout | 0 | see the Parent change record | `b9rt` |

## Security impact

None at runtime. A broken module layout (module listed but absent, module present but unlisted, private header missing, empty file, symlinked part) fails closed instead of letting a contract or harness compile or read part of the runtime. Hidden visibility keeps the 37 shared functions out of connector dynamic symbol tables; the exported surface is byte-identical to the single-file build.

## Documentation and runtime evidence

The Parent pull request documents the module layout in the Common README and the source map. No host runtime run took place in this Framework change.

## Checks not run

- The SonarQube Cloud native capture with the module layout runs in Parent CI after the submodule update.
- The sealed Traefik i12 capture contract pins content digests of the current runtime file; it must be regenerated by the capture pipeline after the Parent flip. The same applies to the Envoy i12 inventory's current-source identity pin.
- Host runtime runs with lighttpd or HAProxy.

## Limitations and residual risk

Forty-three Framework test files fail on Parent `master` with this Framework, identically in both layouts with the same test cases. They are the known environmental set of this machine and pipeline (network downloads, Sonar-boundary fixtures, timing-sensitive loads, and the two SPOP-related files that wait for their Parent change). `test_phase4_all_connector_budget` keeps its pre-existing stale assertion (`SIZE_MAX - transaction->response_body.bytes_seen`), unchanged on `master`.

## Final diff and review status

- One contract expectation changed wording only where the runtime path moves into the projected unity header (`test_sonar_analysis_contract`).
- The `.i12-disposable-source-copy` semantics are unchanged; the copies now carry the complete runtime part set.
