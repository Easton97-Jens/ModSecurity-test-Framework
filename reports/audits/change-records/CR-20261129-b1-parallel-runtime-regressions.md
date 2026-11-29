# Change Record: CR-20261129-b1-parallel-runtime-regressions

**Language:** English | [Deutsch](CR-20261129-b1-parallel-runtime-regressions.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261129-b1-parallel-runtime-regressions |
| UTC date | 2026-11-29 |
| Framework base revision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue or pull request | Separate Framework companion to the Parent B1 parallel-runtime PR; PR references are recorded at delivery. |

## Motivation and problem statement

The external Parent B1 change allows independent Common Runtime transactions to evaluate concurrently. Framework extraction fixtures assumed a global native operation lock, and Envoy specialist tests waited on that retired gate. Durable regression coverage must demonstrate independent progress while preserving transaction ownership, event integrity and response-companion leases. The Framework companion must also run against the current Parent baseline while the two PRs remain separate.

## Affected components and security boundaries

Framework owns the C/Python regression fixtures, Envoy Go tests and generated test-selection views. The selected Parent checkout supplies the product runtime through an explicit `CONNECTOR_ROOT`; its B1 implementation is an external dependency of these tests. This Framework change does not alter Parent product sources or its Framework gitlink. MRTS remains read-only.

## Acceptance criteria

The on-demand native test proves that a second transaction completes while the first native callback is paused. It checks allow/block lifecycles, unique concurrent fallback IDs, contiguous JSONL integrity links, and retention of a usable native transaction after an expired duplicate CLAIM. Existing extraction fixtures select the lock contract in the actual Parent source so they pass against the baseline and B1 candidate. Envoy tests exercise transaction-gate cancellation and independent stream progress on B1, retaining legacy engine-mutex coverage on the baseline. Checks must report their observed layer without promoting connector host support.

## Alternatives considered

Keeping the probe only in external task evidence would leave no maintained regression. Placing reusable tests in Parent would violate test ownership. The Framework test compiles actual selected product sources and uses a bounded callback rendezvous, avoiding throughput thresholds that depend on host scheduling.

## Implementation decision

Add an on-demand Python test with a C fixture that includes the selected Common runtime and links real libModSecurity. The fixture pauses one native callback, then requires an independent transaction to finish before release. It also runs 96 concurrent blocked transactions and exercises live-pointer response-companion lease ownership. Python checks event link continuity after the threads finish. Existing extraction helpers select the event mutex or legacy operation lock from actual source and preserve assertions and negative controls. Envoy tests use a test-local gate interface when available and the legacy engine mutex otherwise; the new overlap test skips only the older bridge.

The closed native compile inventory also includes the new C probe. Its capture command defines `RUNTIME_SOURCE` from the admitted Parent checkout, retaining exact source-set equality, a real object for each source and the existing warning contract. An offline command-routing test verifies this selected include and the Framework source operand.

The probe checks each native phase result and its updated disruptive decision in a separate guarded step. A dedicated helper compares each generated ID with every earlier ID, retaining the same uniqueness coverage with bounded nesting. Shared state and thread handles use individual declarations.

The new B1 overlap and lease expectations require the Parent B1 runtime and must be reviewed with its companion PR. Existing Framework tests remain compatible with the current Parent baseline. The Parent Framework pin remains unchanged; merging either PR does not imply integration of the other.

## Changed files and tests

- New `connector_suite/modsecurity_connector_tests/test_runtime_parallel_transactions.py` and `runtime_parallel_transactions_probe.c`.
- Updated `test_runtime_event_sink_failures.py`, `test_runtime_response_observation_policy.py`, `test_runtime_rule_delivery_failure.py`, `test_runtime_trusted_provenance.py` and `test_i09_common_routes.py` in the same directory.
- Updated `connector_suite/adapters/envoy/ext_proc/internal/processor/common_runtime_engine_test.go`.
- Generated `connector_suite/config/testing/active-cases.json` bindings and `connector_suite/reports/testing/test-selection-archive.generated.json` through the native generators.
- Updated `ci/checks/analysis/native-cfamily-recipes.py`, `prepare-sonar-cfamily.py` and `tests/security_regression/test_sonar_analysis_contract.py` for the new native unit.
- This English/German Change Record pair.

## Commands and results

Focused tests used explicit `TEST_ROOT`, `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `PYTHONPATH`, `ON_DEMAND_TESTS=1` and external output/cache directories. The task used a standard-library-only Python virtual environment under the writable external task root because the configured Framework environment was absent and its usual root was outside the writable sandbox.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P -m unittest -v modsecurity_connector_tests.test_runtime_parallel_transactions` with the explicit context above | 0 | 1 test passed in 18.599 seconds; actual native sources compiled with warnings treated as errors | External B1 task output root |
| Five updated C fixture modules, clean Parent baseline `252991a5` | 0 | 43 tests passed in 76.394 seconds | External B1 task output root |
| Five updated C fixture modules, B1 candidate | 0 | 43 tests passed in 59.720 seconds; final native-only helper correction passed 5 tests in 5.408 seconds | External B1 task output root |
| Envoy `TestCommonRuntime` specialist tests, baseline and candidate | 0 | Both passed; the new independent-gate test skipped only on the baseline | External B1 build/cache root |
| Focused candidate Envoy `-race` slice | 0 | Passed; C/libModSecurity is outside Go race instrumentation | External B1 build/cache root |
| Selected `common` inventory group against clean Parent baseline and B1 candidate | 0 | 7/7 executions passed on each | External B1 task output root |
| Inventory binding and archive generator `--check` after regeneration | 0 | Both passed; default selection retained 100 cases / 80 executions | Framework task worktree |
| `make check-documentation` | 0 | Links, bilingual variable docs, repository paths and Change Records passed | Framework task worktree |
| `git diff --check` on the test slices | 0 | No whitespace errors | Framework task worktree |

Follow-up native-capture validation passed all 10 `NativeAnalysisBoundaryTests` and compiled the actual probe against the selected Parent B1 source with C17 and `-Wall -Wextra -Werror`. The complete offline contract module ran 21 tests: 14 passed and seven YAML tests could not execute because the task environment lacks PyYAML. No local Sonar scanner or preparation workflow was run. The remote CI capture and Cloud gate must be observed at the follow-up head.

After the probe control-flow cleanup, the on-demand native test passed again in 6.554 seconds against the selected Parent B1 candidate. Its real C17 build used `-Wall -Wextra -Werror`; overlap, all concurrent IDs, event links and active-lease retention followed by expiry remained checked. A fresh remote analysis is required to confirm the Cloud findings are resolved.

The test-slice owners observed these results and reported them during the coordinated task. Six inventory maintenance tests also passed after regeneration.

## Security impact

This PR adds regression coverage for transaction isolation, event serialization and live lease ownership. Product remediation belongs to the external Parent B1 PR. The live-pointer duplicate-CLAIM test checks that a leased transaction remains usable after an expired duplicate claim, then verifies legitimate unleased expiry. No authentication, isolation, validation or failure policy is weakened.

## Documentation and runtime evidence

This paired Change Record documents the Framework contract and external dependency. The native probe exercises actual Common Runtime and libModSecurity inside the test process; it does not start Envoy or Traefik hosts. Event previous-hash continuity is checked, but hashes are not independently recomputed. No CRS capacity, host latency or production timeout evidence is claimed.

## Checks not run

Local Sonar work is suspended by the user's instruction. Host qualification and CRS load testing are outside this Framework test change. The unrelated migration-map checker could not find a historical Parent base blob (`ec18f9e9` at `connectors/envoy/ext_proc/internal/composite/cleanup_bounds_test.go`); its generator and outputs were not changed by B1. Current-head PR CI remains to be observed after publication.

## Limitations and residual risk

The native test requires C/C++ compilers and libModSecurity, so it is on demand. It validates one process and selected product sources. Go race detection does not establish absence of native-library races. The B1-specific overlap test does not claim older-runtime compatibility merely because legacy tests compile and pass.

## Final diff and review status

The two documentation files follow the Framework template and contain reciprocal language links. The implementation slices remain independently owned and reviewed during delivery. This record does not claim a commit, PR, current-head CI or local Sonar result before those results exist. Parent gitlink disposition: `unchanged`. MRTS impact: `default_read_only`.
