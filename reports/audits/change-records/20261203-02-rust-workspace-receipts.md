# Change record

**Language:** English | [Deutsch](20261203-02-rust-workspace-receipts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-02-rust-workspace-receipts |
| UTC date | 2026-12-03 |
| Framework base revision | `6cdc21b25e06a3850e65b970afb3a2330d952e59` |
| Issue or pull request | None exists for this work |

## Motivation and problem statement

The Framework's Rust test target previously delegated directly to Cargo without a structured result contract. Rust needs a separate, revision-bound test lane that reports Cargo outcomes without expanding or weakening the existing 100-case standard inventory.

## Affected components and security boundaries

The change affects the Rust invocation adapter, its Make target, adapter tests, migration-map generator, and paired English/German test-suite documentation. The runner requires an exact Connector checkout revision and external output/build roots. No authentication or authorization behavior changes, and no security remediation is claimed.

## Acceptance criteria

- Cargo JSON events are validated; started tests are distinguished from terminal outcomes, and incomplete/malformed results fail explicitly.
- The receipt binds exact Connector and Framework revisions, manifest/lock digests, dirty-worktree state, output location, and observed outcomes.
- Cargo build products remain outside the Framework checkout; Rust stays in a dedicated lane rather than the standard inventory.
- Focused adapter and execution-receipt tests pass.

## Alternatives considered

Adding Rust to the standard catalog was rejected because it is a separate workspace invocation and the existing catalog is already at its established 100-case limit. Keeping the raw Cargo call was rejected because it does not produce a structured, revision-bound receipt.

## Implementation decision

The adapter consumes Cargo JSON output, validates test lifecycle events and writes `summary.json` plus `cargo.log` in a unique external output directory. The Make target assigns Cargo's target directory under the external `BUILD_ROOT`. The migration-map generator registers the Rust adapter and records verified Framework-only provenance for source paths introduced after the immutable Parent baselines. Generated map artifacts could not be refreshed because the current master inventory disagrees with its preserved migration baseline; that guard remains unchanged.

## Changed files and tests

- `connector_native_tests/rust_invoke.py`: structured Cargo result validation and receipt metadata.
- `tests/connector_adapter/test_rust_invocation_adapter.py`: four focused adapter tests.
- `Makefile`: external Cargo target root for `rust-test`.
- `connector_suite/modsecurity_connector_ci/tools/build-migration-map.py`: Rust adapter registration and verified post-migration source provenance.
- `docs/connector-test-suite.md` and `.de.md`: separate Rust lane contract.
- `reports/audits/change-records/README.md` and `.de.md`: paired index entries.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `rtk bypass /usr/local/bin/sonar-with-env analyze secrets .` | 0 | Required Framework Secrets scan passed; raw scanner output was suppressed. | Framework worktree |
| `PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P -m unittest discover -s tests/connector_adapter -p test_rust_invocation_adapter.py` | 0 | Four Rust adapter tests passed. | Framework worktree |
| `PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P -m unittest discover -s tests/connector_adapter -p test_active_execution_results.py` | 0 | Six existing execution-receipt tests passed. | Framework worktree |
| `/root/.local/bin/rtk make -f Makefile BUILD_ROOT=/var/tmp/codex/ModSecurity-test-Framework/build PYTHON=/var/tmp/codex/ModSecurity-test-Framework/venv/bin/python test-change-record-contract` | 0 | Four change-record contract tests passed. | Framework worktree |
| `/root/.local/bin/rtk git diff --check` | 0 | No whitespace errors. | Framework worktree |
| `CARGO_TARGET_DIR=/var/tmp/codex/ModSecurity-test-Framework/build/rust /root/.local/bin/rtk cargo test -p msconnector-core --locked --manifest-path rust/Cargo.toml` | 0 | Eleven `msconnector-core` tests passed. | Parent revision `7e4907cb87bcdc9103bbc28b0005f7a3689f7c48` |
| `TEST_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory CONNECTOR_ROOT=/var/tmp/codex/git/ModSecurity-conector CONNECTOR_REVISION=7e4907cb87bcdc9103bbc28b0005f7a3689f7c48 FRAMEWORK_REVISION=6cdc21b25e06a3850e65b970afb3a2330d952e59 CONNECTOR_TEST_PROFILE=rust-workspace CONNECTOR_TEST_OUTPUT_ROOT=/var/tmp/codex/ModSecurity-test-Framework/rust-evidence make -f Makefile BUILD_ROOT=/var/tmp/codex/ModSecurity-test-Framework/build FRAMEWORK_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory PYTHON=/var/tmp/codex/ModSecurity-test-Framework/venv/bin/python rust-test` | 2 (`cargo` 101) | Cargo stopped before tests because `/usr/lib/libmodsecurity.so` is unavailable; receipt recorded `setup_failed`, and no workspace test passed. | `.../rust-evidence/rust-test-dy6aotpt/summary.json` |
| `TEST_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory CONNECTOR_ROOT=/var/tmp/codex/git/ModSecurity-conector CONNECTOR_REVISION=7e4907cb87bcdc9103bbc28b0005f7a3689f7c48 FRAMEWORK_REVISION=6cdc21b25e06a3850e65b970afb3a2330d952e59 PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P connector_suite/modsecurity_connector_ci/tools/build-migration-map.py` | 1 | Generator refused the current master inventory change: `offline.inventory.offline-exception-counts-are-reported-separately.case` is `standard` in the preserved baseline but `offline_unit_exceptions` on current master. No generated map artifacts were written. | Framework worktree |

## Security impact

No security remediation was performed. The required Secrets scan passed. Input validation, exact revision binding, and external output-root checks remain enforced; no control was weakened.

## Documentation and runtime evidence

The Rust lane contract is documented in English and German. No host-runtime or lifecycle evidence was collected. The full Cargo workspace attempt did not reach test execution; only the isolated `msconnector-core` unit suite passed.

## Checks not run

- A successful full `make rust-test` run: blocked by the missing ModSecurity shared library.
- Full Framework suite, documentation/link checks, and bilingual validation: not run.
- Successful migration-map generation: blocked by the preserved-baseline selection mismatch described above.

## Limitations and residual risk

The Parent worktree was dirty at the tested revision; the receipt records this. The full workspace result is not a pass and does not establish integration or runtime behavior. The migration-map generated files remain unchanged until the Framework's current-master inventory/baseline discrepancy is resolved without weakening its preservation contract.

## Final diff and review status

Implementation commit: `9191dd61017e973e9b822dfbb7a9fc0700601d9f` on `easton97-jens-framework-rust-inventory`. Four Rust adapter tests, six execution-receipt tests, eleven isolated core tests, and four change-record contract tests passed. The full Cargo lane and map generator were blocked as recorded; `git diff --check` and the required Secrets scan passed after the records were added. No PR exists.
