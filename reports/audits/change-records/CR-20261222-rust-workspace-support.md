# Root Rust workspace, real receipts and current engine SDK

**Language** | [Deutsch](CR-20261222-rust-workspace-support.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261222-rust-workspace-support |
| UTC date | 2026-12-22 |
| Framework base revision | `1fdfcf412bb6bbedf88e423876d75ff4a1e1e5a3` |

## Motivation and problem statement

Support the Connector root Rust workspace and replace the old receipt parser's
synthetic Cargo test events with actual test results. The user also requested
the current official GitHub libModSecurity release, so Framework provisioning
must use the same verified release identity as the Rust SDK.

## Affected components and security boundaries

Framework checkout discovery, the Rust runner, pure receipt parsing and the
existing child-process supervisor. Static upstream pins and their test fixtures
are updated together. Parent connector implementation, its Framework gitlink/
revision pins and MRTS are separate boundaries and remain unchanged by this
Framework package.

## Acceptance criteria

Recognize root/legacy layouts, reject invalid markers and preserve exact Git
root/revision checks. Bind unique test results to a complete actual inventory,
retain doctests, reject missing/duplicated results, record ignored/filtered
cases as blocked, preserve output isolation and supervised timeout cleanup.
Pin the official SDK commit and recursive dependency topology without weakening
provenance checks. Keep default inventory selection unchanged.

## Alternatives considered

Fake Common headers would disguise the checkout. Cargo's JSON describes builds,
not Stable test events; nightly flags would not preserve the supported toolchain
contract. Nextest compatibility-suite counters can repeat across output chunks.
A separate complete test inventory plus unique test terminals avoids false
case totals. Rustdoc is inventoried and run per package to retain identities.

## Implementation decision

Root Cargo files take precedence; the legacy pair is used only when both root
markers are absent. Require regular sources and bounded TOML input. The runner
pins cargo-nextest 0.9.154 and experimental libtest-json-plus format 0.1, with no
retries or fail-fast. It separately inventories and runs each doctest package.

Receipt schema version 2 records stages, separate stdout/stderr logs, revisions,
dirty-worktree flags and source digests. Source bindings are checked before and
after each child. Reuse Framework's process-group supervisor with optional
separate stderr and one shared 600-second budget. Existing callers retain merged
output. Test payloads stay out of summary JSON.

Pin libModSecurity v3.0.19 to official commit
`3e7c72a5da28805b9b39b1f08da86eebe4b48aa1`. Its libinjection Gitlink is
`40946c5c6a0800a6d6c77d829635e66a6353a934`; other root Gitlinks are unchanged.
Both static root and child identity checks and matching fixtures use that value.
The nextest QA tool needs a build toolchain of at least Rust 1.91; the project
still builds and runs with MSRV 1.90.

## Changed files and tests

Workspace/checkout helpers; connector_native_tests/rust_invoke.py and new
rust_receipts.py; the optional stderr argument in active_test_inventory.py;
layout, parser, runner and real-child process regression tests; ci/lib/common.sh
and the matching Git provenance fixture. Updated the paired connector test-suite
and central variables reference. Existing generators refresh active-cases.json
digest slots and test-selection-archive.generated.json.

## Commands and results

All commands use RTK and isolated Python 3.15.2. Focused layout/receipt/process
tests passed 31 cases, exit 0 (161). Real Framework make rust-test passed 585
tests, 0 failed/ignored/filtered, and inventoried/executed all nine currently empty
doctest packages on Rust 1.90 and Stable with SDK 3.0.19 (165/168). The earlier
Stable run 159 used SDK 3.0.18.

The 166/167 provenance attempts each failed five positive controls while SDK
topology/fixtures were only partly updated; those failures are retained.
The corrected positive guard passed (171). All 21 provenance regressions and
canonical-pin validation then passed, exit 0 (172).

Inventory bindings and archive were refreshed by their existing generators
(174/175, exit 0). A structural comparison proves selectors, case identities,
source membership and the default 100-case selection are unchanged; only three
existing source digest slots changed. These generator results are not test PASS.

The full Framework make check-documentation passed after the portable-path
repair, exit 0 (183); this includes links, bilingual documentation, path
references, Change Records and coverage-summary freshness.

## Security impact

No new command execution during discovery. Existing checkout/revision, output,
upstream identity and process cleanup controls remain active. Invalid root input
cannot silently select the legacy workspace. Missing test results and ignored/
filtered cases do not become PASS. C findings remain exclusively local.

## Documentation and runtime evidence

Both test-suite and variables references describe actual formats, tool versions,
constraints and failure states. Native SDK tests are Parent-owned evidence;
this Framework package makes no host-runtime or connector-promotion claim.

## Checks not run

Full Framework QA is not yet qualified. At commit
`dea620e7fa3963332a2ada62262b227f41af9a56`, push test-common and the
five-connectors-with-crs-no-mrts contract passed. Push lint reached documentation
validation after successful inventory/archive checks and failed because the
inherited 20261203-02 change-record pair contained local developer paths.
Those historical command paths now use portable variables in both languages;
the recorded revisions and outcomes are preserved.

Inventory check mode passed (178). Archive check initially detected a stale
inventory digest (179); serialized regeneration and check passed (180/181).
Framework Change Record, bilingual variable references and link checks passed
(182). The earlier first-checkpoint lint failure was inventory binding drift.
A passing prior stage is not qualification of the complete lint job or a later
commit. Current-head CI remains a separate qualification.

## Limitations and residual risk

The libtest JSON protocol is experimental and pinned. Doctests use stable pretty
harness output reconciled with an inventory. SDK 3.0.19 can change engine behavior;
full host/profile acceptance remains connector-owned and incomplete. The
Framework branch still requires target-branch reconciliation before integration.

## Final diff and review status

The first checkpoint is secured in Framework Draft PR #307 targeting rust.
The SDK/receipt follow-up is committed as
`dea620e7fa3963332a2ada62262b227f41af9a56` on the same task branch.
The documentation repair is a further normal, non-forcing checkpoint. Parent Draft PR #580 is separate; its Framework gitlink is unchanged.
No merge or production acceptance is authorized.
