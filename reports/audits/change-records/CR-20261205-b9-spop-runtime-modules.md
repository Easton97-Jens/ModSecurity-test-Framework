# Read the SPOP runtime as separately compiled modules

**Language** | [Deutsch](CR-20261205-b9-spop-runtime-modules.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261205-b9-spop-runtime-modules |
| UTC date | 2026-12-05 |
| Framework base revision | `cdb7c6bfc321d4f7cd2ae2cb350c696f10e2e6d2` |

## Motivation and problem statement

Review item B9: the Parent's HAProxy SPOP runtime (`haproxy_spop_diagnostic_runtime.c`) is split into 13 private parts (`haproxy_spop_runtime_<area>.h`), but it still compiles as one translation unit. The Parent change turns the parts into separately compiled modules (`haproxy_spop_runtime_<area>.c`) with a shared private header (`haproxy_spop_runtime_internal.h`). Functions that several modules use lose `static`. The connector Makefile names the build order in one line, `SPOP_RUNTIME_SOURCES`.

Framework source contracts, harnesses and recipes read or include only the main file, or look for definitions as `static <type> <name>(`. Against the module layout, they would see an incomplete runtime, match prototypes in the private header, or miss shared functions. So the Framework must learn the module layout before the Parent changes.

## Affected components and security boundaries

The change touches the SPOP runtime reader, the SPOP source contracts and harnesses, the native self-test runner, the parser fuzz recipe, the SonarQube Cloud native capture and its build target, the i12 capture port, the HAProxy Common adoption check and the configuration reference. It changes no product code, workflow, or runtime evidence. The contracts keep checking the same SPOP boundaries: frame and payload parsing, peer isolation, resource limits, the decision log, and configuration security.

## Acceptance criteria

- `haproxy_spop_runtime_source.py` reads both layouts:
  - In the part layout, nothing changes.
  - In the module layout, the Makefile list must name the main file first and exactly the modules on disk, each once. Every other mismatch fails closed.
  - The expanded text puts the modules where the parts stood, so both layouts give the same text order. Each private header counts once. The text is one valid translation unit.
- Definition lookups match with or without `static` and skip prototypes (`definition_index`, `definition_span`, `runtime_file_defining`).
- Harnesses that need private functions include a generated unity header (`haproxy_spop_runtime_unity.h`) with the main file and every module.
- Against Parent `master` (part layout) and against the Parent with modules, every SPOP test gives the same result.

## Alternatives considered

- Keep compiling the runtime as one translation unit in the Parent: this would not resolve B9.
- A fixed module list in the Framework: this would tie the Framework to the Parent file names. The Makefile list is the single source of the build order, and the Framework checks it against the directory.
- Make the shared functions `static` again through a unity build in the Parent: this would hide the module interface from the compiler and from SonarQube Cloud.

## Implementation decision

- `connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py`:
  - `runtime_module_paths`, `runtime_translation_units`, `runtime_unity_includes`, `runtime_unity_header`, `write_runtime_unity_header`;
  - `definition_index`, `definition_span`, `runtime_file_defining`;
  - run as a script, it takes no paths: it reads the runtime under `CONNECTOR_ROOT` and prints the unity header. The shell recipe writes the file, so no command-line argument reaches a file read or write (SonarQube Cloud `pythonsecurity:S8707`).
- `connector_native_tests/run.py`: the `haproxy-spop-runtime` target includes the modules after the main file and binds them as inputs.
- `check-connector-parser-fuzz.sh` and `prepare-sonar-cfamily.py`: the SPOP fuzzer includes the generated unity header. The SonarQube Cloud projection writes it next to `PRODUCT_RUNTIME`. The fuzzer defines moved from `compile_unit` into `parser_fuzz_defines` (`python:S3776`).
- `sonar-native-security/build-target.py`: the HAProxy source list follows `SPOP_RUNTIME_SOURCES` when the Makefile declares it. `spop_runtime_sources` reads that list and also rejects an empty one; `haproxy_sources` keeps its complexity (`python:S3776`).
- `check-haproxy-common-adoption.py` and `connector_config_reference.py`: look up definitions with or without `static`.
- `i12_current_capture.py` and `prepare-haproxy-spop-h2-test-build.py`: wording for the module layout. The H2 bundle test now names the runtime file that holds the observer anchor. Before, it named the main file and failed on Parent `master`.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`, `ci/checks/analysis/prepare-sonar-cfamily.py`, `ci/provisioning/prepare-haproxy-spop-h2-test-build.py`
- `connector_native_tests/run.py`
- `connector_suite/adapters/haproxy/harness/i12_current_capture.py`
- `connector_suite/fuzz/haproxy_spop_payload_fuzz.c` (comment only)
- `connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/build-target.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`
- `connector_suite/modsecurity_connector_ci/checks/connectors/haproxy/check-haproxy-common-adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py`
- `connector_suite/modsecurity_connector_tests/`:
  - `haproxy_spop_request_target_test.c`, `haproxy_spop_response_companion_lifetime_test.c`: include the unity header;
  - `test_haproxy_spop_runtime_source.py`: new tests for the module layout, the Makefile list, broken layouts, and definition lookups;
  - 13 further SPOP contract tests: definition lookups and unity includes;
  - `test_haproxy_htx_filter_security_contract` (new on `master` with #247): finds the native bridge helpers through `runtime_file_defining` instead of the part file `haproxy_spop_runtime_native_bridge.h`.
- `connector_suite/config/testing/active-cases.json`: source digests refreshed with `update-inventory-bindings.py --apply`; activation unchanged.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: regenerated.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P -m unittest test_haproxy_spop_runtime_source` | 0 | 13 tests OK, including the script without paths | `b9spop` (`fwtest/sfnew`, `fwtest/sfold`) |
| `test_sonar_native_ci`, `test_sonar_native_security_mapping`, `test_haproxy_spop_request_target`, `test_haproxy_transaction_contract_binding`, both Parent states | 0 | OK | `b9spop` (`fwtest/sfnew`, `fwtest/sfold`) |
| `test_sonar_analysis_contract` | 0 | 21 tests OK | `b9spop` |
| 24 SPOP test files with `ON_DEMAND_TESTS=1`, Parent with modules, after merging `master` | 1 | 16 files OK; 8 fail | `b9spop` (`fwtest/new7`) |
| Same, Parent `master` (part layout) | 1 | the same 16 files OK; the same 8 fail with the same 26 test cases | `b9spop` (`fwtest/old7`) |
| `connector_native_tests/run.py --target haproxy-spop-runtime`, both Parent states | 0 | native self-test `passed` | `b9spop` (`native/`) |
| `check-connector-parser-fuzz.sh`, `FUZZ_SECONDS=5`, both Parent states, recipe writes the unity header | 0 | three targets passed, `PASS` | `b9spop` (`fuzz-sfnew`, `fuzz-sfold`) |
| `sonar-native-security/build-target.py`, HAProxy source list | 0 | 60 sources with modules, 48 in the part layout | `b9spop` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` after regeneration | 0 | verified, archive matches | n/a |

## Security impact

None at runtime. A broken module layout (missing or duplicate list, extra or missing module, main file not first, link, empty file) fails closed instead of letting a contract read part of the runtime.

## Documentation and runtime evidence

The Parent pull request documents the module layout in the HAProxy source README and the source map. No host runtime run took place.

## Checks not run

- The SonarQube Cloud native capture with the module layout runs in Parent CI after the submodule update.
- Host runtime runs with HAProxy.

## Limitations and residual risk

Eight SPOP test files already fail on Parent `master` with this Framework, in both layouts with the same test cases. They check extracted self-tests or source strings that the Parent no longer contains:

- `test_haproxy_header_validation_contract`
- `test_haproxy_i10_binding_callers`
- `test_haproxy_i12_spop_samples`
- `test_haproxy_i12_spop_wire`
- `test_haproxy_spop_response_timeout_contract`
- `test_native_host_fallback_contract`
- `test_native_request_body_limit_adapter_contract`
- `test_sonar_reliability_contract`

They are unrelated to the module layout and remain open.

## Final diff and review status

Review the reader's layout rules, the definition lookups, and the unity includes together.
