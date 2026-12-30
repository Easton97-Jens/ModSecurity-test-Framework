# Parent Rust updater route contracts

**Language:** English | [Deutsch](20261228-01-rust-updater-route-contracts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261228-01-rust-updater-route-contracts |
| UTC date | 2026-12-28 |
| Framework base revision | `42f34b33aeec5751ebc6829edf23996f11f3d23f` |
| Issue or pull request | Root draft branch `codex/rust-updater-contract-20261228`, target `rust`; external dependency Parent #628 |

## Motivation and problem statement

The Parent updater needs an explicit official Rust/Rust route alongside its
existing Master route. Its reusable tests belong to the Framework. The old
resolver selects Master even when a caller requests Rust, and the old static
workflow contract requires Master-only admission and default-branch checkouts.

## Affected components and security boundaries

The independent Framework draft changes one existing updater test module,
its generator-owned specialist archive, this paired record and the development
guide. The separate static updater module stays unchanged. Parent workflow
changes are an external dependency, owned and delivered
separately. Parent gitlink/pins, the active migration worktree and real MRTS
sources remain unchanged by this Framework work.

## Acceptance criteria

Execute the actual selected workflow shell against local Git: select the correct
official Master/Rust ref, retain protected validation-only and repair admission,
bind both followers to the same actual Parent baseline, reject drift, and allow
Rust only through a fresh normal branch push. Preserve the existing Master
identity/ancestry regressions and the independent static workflow contract.

## Alternatives considered

Parent-owned copies of Framework tests would cross the ownership boundary.
String-only route checks would not demonstrate Git selection or push behavior.
The implementation therefore extends the existing real local Git fixtures.

## Implementation decision

Six functional tests execute the route, capture, follower verification and final
push blocks from the explicitly selected Parent workflow. Distinct local refs
and actual fixture commits expose wrong selection. The final Rust-A push writes
only a private bare fixture; the auth-setup stub cannot publish to GitHub. Rust
B/C states must fail before any push. The existing Master state-C fixture reads
the actual `master:0:true` branch of the selected workflow.

## Changed files and tests

`test_update_submodules_local_git.py` adds the six executing contracts and
retains all existing tests. The EN/DE development guides document explicit
on-demand execution. The specialist archive is refreshed only by its existing
generator. The existing `test_ci_security_workflows.py` is still unchanged:
automatic approval review rejected both proposed contract adaptations. The
unapplied proposal is retained privately for explicit review.

## Commands and results

The existing Framework Python 3.15.3 environment runs with explicit `TEST_ROOT`,
`CONNECTOR_ROOT`, `CONNECTOR_REVISION`, adapter import path and private temporary
storage. The selected Parent base is
`4348834dbeb4deaf400981abe203be2010ee5fdd`; its corrected workflow bytes have
SHA-256 `5fa603148162d38d5718a19d470b32071dcec9ec977ac1dd9c91abc6d95ee393`.
These are working-tree tests, not a claim about a new immutable Parent commit.
Evidence is under approved `RootRUN/rust-dependency-updater-20261228/framework-contracts`.

Root later verified those same workflow bytes in published Parent code commit
`d305b3c7870a49f07ae1d3a123999d382f05cd58` and reader-only follow-up
`c157a61dcdf7e9d1ba565aeed60d22c082ae56ec`,
[Draft PR #628](https://github.com/Easton97-Jens/ModSecurity-conector/pull/628).
That source match does not relabel the original runs as new executions. The
20-test result precedes formatting; the complete AST bridge and the final six
passing tests bind the final test-module bytes separately.

| Command | Exit code | Concise result | Evidence |
| --- | --- | --- | --- |
| `storage-budget preflight --estimate-gib 2 --json` | 0 | Existing resource contract passed | `01-budget.*` |
| `python red_original_resolver.py` | 1 | Original Rust selection failed; Master control passed; aggregate 5 tests, 4 PASS/1 FAIL | `02-original-red.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` | 1 | 6 tests: 5 PASS/1 ERROR; accepted multiline run attempt produced malformed output | `03-route-green.*` |
| `python -m unittest modsecurity_connector_tests.test_ci_security_workflows.CiSecurityWorkflowTest.test_update_submodules_separates_validation_from_publishing -v` | 1 | Existing Master-only contract rejects the new route/checkouts | `04-existing-contract-red.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` | 0 | 6 PASS/4.118s after the Parent owner's actual single-value correction | `05-route-corrected-green.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git -v` | 1 | Missing explicit on-demand context; admission ERROR, no product result | `06-local-git-regressions.*` |
| `ON_DEMAND_TESTS=1 python -m unittest modsecurity_connector_tests.test_update_submodules_local_git -v` | 0 | All 20 local Git tests PASS/31.482s | `07-local-git-green.*` |
| `ruff format --range 282:1-481:1 …/test_update_submodules_local_git.py` | 0 | New class formatted; complete module AST unchanged | `08-scoped-format.json` |
| `ruff check --no-cache --select F821,F823,F401 …/test_update_submodules_local_git.py` | 0 | Focused diagnostics passed | `09-ruff.*` |
| `python connector_suite/modsecurity_connector_ci/tools/update-test-archive.py` and `--check` | 0 | Generated archive matches; 9785→9791 definitions, one changed source row, inventory unchanged | `10-archive.*`, `11-archive-check.*` |
| `python ci/checks/documentation/check-change-records.py` | 0 | Framework Change Record contract passed | `12-change-records.*` |
| `python ci/checks/documentation/check-doc-links.py` with explicit Parent context | 1 | Uninitialized Parent submodule links and existing historical references missing; no repair attempted | `13-doc-links.*` |
| `python ci/checks/documentation/check-variable-documentation.py` | 0 | Framework variable/ENDE check passed, 548 pairs | `14-bilingual.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` after formatting | 0 | Same 6 contracts PASS/3.996s on final formatted source | `15-formatted-route-green.*` |
| `env -u CONNECTOR_ROOT python ci/checks/documentation/check-doc-links.py` | 0 | Native Framework-self link check passed | `16-framework-doc-links.*` |
| `ruff format --check --range … …/test_update_submodules_local_git.py` | 0 | New class already formatted | `17-scoped-format.*` |
| Existing Parent-schema pair helper on Framework records | 1 | Inapplicable Parent heading/identity schema; correct Framework-native checks passed, no validator changed | `18-scoped-docs.*` |

## Security impact

This is ordinary functional contract work. No scanner, security campaign,
credentials change or security remediation was performed. The observed
multiline attempt error was reported to the Parent owner; the original failed
output and the corrected functional result are both retained.

## Documentation and runtime evidence

Both development-guide languages describe the same invocation and evidence
boundary. Local fixture execution is not a real GitHub updater run, connector
host qualification or complete migration acceptance. Full profiles remain 0/10.

## Checks not run

Local validation ran no workflow dispatch, GitHub publisher, native build, host
run, download, installation or additional scanner. Root's independent draft
delivery is separate from those fixture results. The blocked static contract
adaptation remains pending. In this official Framework base, `test-common` has
no Parent checkout, route-contract execution or existing Parent-fixture SHA;
adding a SHA-bound bootstrap would be a separate CI change and is not included.
The existing on-demand workflows still select the floating official default
branch. No invented revision or complete hosted contract result is substituted.

## Limitations and residual risk

The complete contract delivery remains blocked by the unchanged static
Master-only assertion. Both proposed patches were rejected by automatic approval
review as persistent CI-control changes outside its interpreted preserve-controls
scope; neither was applied or bypassed. Root owns the concrete approval request
and independent draft delivery; the full contract remains blocked.

## Final diff and review status

A separate functional review found no findings in the frozen six-file snapshot.
All six sources and 47 read files stayed unchanged through its source/reader
cutoff 2026-12-28T17:06:02.907716Z, with zero reviewer processes. It confirmed the
six/20 test binding, unchanged 741 archive sources/inventory and the separate
static FAIL. Root's later four-reader clarification preserves the reviewed test
module and generated archive; native documentation checks are recorded for that
new reader snapshot before its normal draft delivery.

The protected helper remains byte-identical to the base. No raw credentials or
runtime bodies are recorded. Scoped Ruff/format and official archive checks
passed; original Framework-native EN/DE/record/link passes and separate
Parent-context/Parent-schema failures remain bound to their actual snapshots.
No complete contract, hosted acceptance or connector/profile acceptance is
claimed by this independent draft.

**Source-binding follow-up after the first draft push**

At Framework `272f70568bf9e1700f66009f2769dbd8a3d149e5`,
[Lint 52344632638](https://github.com/Easton97-Jens/ModSecurity-test-Framework/actions/runs/52344632638)
failed at `Verify Connector inventory bindings` with
`SOURCE_DIGEST_DRIFT tests/test_update_submodules_local_git.py` and
`INVENTORY_BINDINGS_DRIFT`; Common 52344632669 passed. The first six-file
snapshot had refreshed the archive without the existing default-inventory
source fingerprint. That failed snapshot remains unchanged in history.

The official `update-inventory-bindings.py --check` reproduced the single drift.
Its explicit `--apply`, followed by `--check`, refreshes only that existing
`source_bindings` digest in `connector_suite/config/testing/active-cases.json`.
JSON normalization confirms every other field, execution, selector, case,
exception, quota and connector path unchanged. The official archive generator
and its `--check` update only `inventory_sha256` relative to the first archive;
9791 definitions and 741 sources remain. The test module, protected helper and
actual absence of `active-cases.rust-v1.json` in this base remain unchanged.
No functional test is rerun for this provenance-only follow-up. The final draft
therefore has seven changed files; later head CI is separate evidence, and full
contract acceptance still requires the pending static-helper decision.
