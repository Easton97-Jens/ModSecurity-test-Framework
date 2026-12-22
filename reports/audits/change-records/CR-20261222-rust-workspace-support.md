# Recognize the Connector root Rust workspace

**Language** | [Deutsch](CR-20261222-rust-workspace-support.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261222-rust-workspace-support |
| UTC date | 2026-12-22 |
| Framework base revision | `1fdfcf412bb6bbedf88e423876d75ff4a1e1e5a3` |

## Motivation and problem statement

The Rust Connector checkout places its workspace at the repository root and no
longer has the Common C headers required by Framework's product marker. The Rust
runner also assumes the old `rust/` subdirectory. This interim package recognizes
both layouts while retaining exact Git root and revision checks.

## Affected components and security boundaries

Framework-owned checkout recognition, workspace discovery and the Rust invocation
adapter. Parent implementations, gitlinks, revision pins and MRTS are unchanged.
Output isolation and child-process supervision remain in the existing runner.

## Acceptance criteria

Recognize explicit root/legacy layouts, reject malformed or linked markers and
retain exact checkout/revision validation. Record actual verification and the
unfinished structured-receipt work without claiming host support.

## Alternatives considered

Creating fake Common headers would disguise the checkout layout. Automatically
falling back from a present invalid root manifest could select a different
workspace. The shared discovery helper instead defines one bounded contract for
both checkout recognition and invocation.

## Implementation decision

Prefer the root pair; use `rust/Cargo.toml` and `rust/Cargo.lock` only when both
root markers are absent. Require physical workspace directories and regular
files. Parse a `[workspace]` table within a 1 MiB manifest bound. Product markers
also require Core, FFI and connector directories. Keep exact Git identity checks.

## Changed files and tests

`modsecurity_test_framework/rust_workspace.py`,
`modsecurity_test_framework/connector_context.py`,
`connector_native_tests/rust_invoke.py`,
`tests/connector_adapter/test_rust_workspace.py`,
`docs/connector-test-suite.md` and `docs/connector-test-suite.de.md`, plus this pair.
Eight new cases cover layout precedence, malformed inputs, links, input bounds,
product markers and unchanged Git guards. Four existing adapter cases remain.

## Commands and results

`python -m unittest tests.connector_adapter.test_rust_workspace tests.connector_adapter.test_rust_invocation_adapter -v`
passed 12 tests, exit 0, under isolated Python 3.15.2 (run 145). All shell commands
used RTK. Real Cargo output on Stable and Rust 1.90 has build events but no
`reason=test` records (141/142). Nextest 0.9.154 produced structured format 0.1
events for one Core test under each toolchain (146/147); it is not integrated yet.
Framework `make check-change-records` passed (149). `make check-doc-links` failed
on the Parent report-directory link (151); `make check-bilingual-docs` failed
on the missing central variable entry for CONNECTOR_TEST_PROFILE (155). Both
are recorded as failures, not waived or reported as passes. Scoped diff checks
passed in both repositories.

## Security impact

No new command execution during discovery. Existing checkout/revision and output
guards remain active. Invalid root input does not silently select a legacy pair.
These are Framework checks, not a review of native engine thread safety.

## Documentation and runtime evidence

Both connector-test-suite language files describe the current layout and receipt
limitations. No host-runtime evidence was collected or claimed by this package.

## Checks not run

Full Framework QA and a passing real Framework Rust invocation remain open. The
current receipt parser expects synthetic test events absent from actual Cargo
output. Nextest integration must also preserve doctest accounting.

## Limitations and residual risk

Layout support is implemented; end-to-end Rust receipts are incomplete. Existing
synthetic parser tests do not establish supported Stable/MSRV receipts. The
Framework branch starts at the Parent-pinned base and still needs reconciliation
with the current `rust` target. No source or evidence result promotes a connector.

## Final diff and review status

Prepared as a user-requested interim Draft PR targeting `rust` in the Framework
repository. Parent delivery is separate, with its Framework gitlink unchanged.
No merge or production acceptance is authorized. Continue the receipt adapter
and required QA after securing this checkpoint.
