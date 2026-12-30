# Change record

**Language:** English | [Deutsch](20261230-03-rust-candidate-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-03-rust-candidate-contract |
| UTC date | 2026-12-30 |
| Framework base revision | `78b315011089482e9e2f1d2b6062bb5989876d4d` |
| Issue or pull request | Rust candidate-contract test integration; delivery is owned by the integrator. |

## Motivation and problem statement

Updater run `52697203689` applied retired C-NGINX requirements to the Rust
product. The separate Parent fix adds explicit product selection while
preserving the legacy default. Framework tests and their canonical source
metadata now cover that distinction against the actual Parent source.

## Affected components and security boundaries

The frozen inputs are
`connector_suite/modsecurity_connector_tests/test_verify_framework_candidate_contract.py`
and `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`.
Their SHA-256 values are respectively
`80483330ccde278d6fef861e60010a6f12b9b35f2bec662fa426c8f784b426cb` and
`17cb9150f9303630785a6458822eff12b562133c5f33aec03e1092a29664d85b`.

The explicit read-only product context is Parent
`adf2e28fcb74a407b0476d755607bcc68802e50f` with its reviewed working validator
and workflow. Parent implementation/docs and Framework tests/metadata use
separate commits and delivery. MRTS and all gitlinks/pins remain unchanged.

## Acceptance criteria

The six scoped Rust tests, ten legacy Git-context tests and three static
updater tests must report their actual results. Canonical metadata checks must
pass while preserving 70 Legacy executions/92 default cases, 2,364 offline
cases, Rust 13 core cases plus one specialist and all source indices 0–435.
Preserve every existing archived definition and all 742 source memberships;
measure additions from the frozen source rather than fixing the old count.

## Alternatives considered

Restoring obsolete C-workflow expectations would misdescribe the Rust route.
Relaxing source admission or editing generated metadata by hand would hide
intentional source changes. The selected tests retain the old assertions and
use the existing canonical authors for metadata.

## Implementation decision

Six new Rust methods cover positive selection before/after pin synchronization,
NGINX tuple rejection, active Cargo/official `ngx-rust` lock identity, committed
baseline/missing common data, passive candidate/CLI selection, and existing
Framework/MRTS pin guards. The baseline authority is the immutable common blob
selected by the committed Parent `HEAD` gitlink, never candidate data or the
updated lock. No NGINX release is changed.

The test receipt preserves all 53 old function ASTs and 39 old test methods in
the verifier test source. The workflow source retains 72 of 74 old function
ASTs unchanged and all previous AST portions inside the two edited functions.
Existing negative tables and all old methods remain; no skips or mocks were
introduced. The three updater checks also verify explicit resolver output,
validation/publication product routing and the unchanged six production paths.

Official authors refreshed two Legacy source digests, the derived Rust
inventory binding and the archive inventory/source digests. The generated
archive now contains 9,838 definitions: all previous 9,832 plus exactly six
new Rust methods. Source membership remains 742; no automatic case was added.

## Changed files and tests

The test owner changed only the two frozen test files above. This metadata/docs
package updates `connector_suite/config/testing/active-cases.json`,
`connector_suite/config/testing/active-cases.rust-v1.json`,
`connector_suite/reports/testing/test-selection-archive.generated.json`
and this companion record pair. No requirements, CI locks, source-map or
other test/product source is changed by the metadata task.

## Commands and results

Test-owner evidence is frozen in receipt SHA-256
`eedaebd2abfd71eca6b34d675dc75394981790eabc1d3950643a7410b03ccb4b`.
The real RED exposed the missing product API on the unchanged Parent baseline;
the same positive test/fixture ASTs were used for GREEN. An initial static
approval-digest failure remains retained separately from the successful replay.

| Command or check | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Test-owner scoped Git-context run | 0 | 16 PASS: ten legacy plus six Rust. | `GREEN-1.log` |
| Test-owner final three static updater tests | 0 | Three PASS after exact-source approval update. | `GREEN-static-v2.log` |
| Test-owner Ruff and AST checks on both files | 0 | Both files PASS each check. | Frozen test receipt |
| Legacy `update-inventory-bindings.py --check`, before authoring | 1 | Exactly the two reviewed test digests drift. | `01-red-legacy-check.log` |
| Legacy and Rust `update-inventory-bindings.py --apply` | 0 | Two source digests and one derived inventory binding updated. | `02-apply-legacy.log`, `03-apply-rust.log` |
| `update-test-archive.py` | 0 | Actual 9,838 definitions and 742 source records. | `04-generate-archive.log` |
| Legacy and Rust `update-inventory-bindings.py --check` | 0 | Both `INVENTORY_BINDINGS_VERIFIED`. | `05-check-legacy.log`, `06-check-rust.log` |
| `update-test-archive.py --check` | 0 | Archive matches current inventory and definitions. | `07-check-archive.log` |
| Full JSON/source/mode preservation comparison | 0 | Only reviewed digest fields and six archived definitions differ. | `metadata-preservation.json` |

The six author/check invocations use the existing Framework-owned CPython
3.15.3, explicit `TEST_ROOT`/`FRAMEWORK_ROOT`, the actual Parent context above,
and the respective canonical `--inventory` paths. Scripts are under
`connector_suite/modsecurity_connector_ci/tools/`. Private run:
`merge-rust-prs-20261230/candidate-contract/metadata-docs`.
Final standalone `make check-documentation` runs its five components without
`CONNECTOR_ROOT` or `PROJECT_ROOT`; results and final hashes belong to the
delivery receipt. This worker did not rerun the supplied unit tests.

## Security impact

This is scoped product-contract regression coverage and source-metadata
maintenance. Existing rejection checks remain active; no connector assessment
or remediation is claimed.

## Documentation and runtime evidence

This English/German record and the separately owned Parent record describe
their respective layers. The supplied real Parent CLI probe returned
`status=verified` for the unchanged `release-1.31.11` tuple. Neither that probe,
static tests nor generated metadata provide host/native/runtime qualification.

## Checks not run

The 29 retained captured-parent-copy test methods were not executed in this
scoped run. This metadata worker runs no additional unit, host/native/C++
suites, installation, network operation or scanner. No coverage percentage,
hosted CI result or merge status is claimed.

## Limitations and residual risk

The separate full Parent validator Ruff run remains FAIL with seven identical
pre-existing diagnostics and zero new diagnostics; the two-file Framework
Ruff PASS is a different check. Source and local contract consistency do not
prove hosted updater publication or connector behavior. Each repository needs
its own final review and delivery.

## Final diff and review status

Complete comparison preserves all selection/budget fields, existing definition
IDs/order and all 742 frozen source files byte for byte. Existing metadata
modes remain 0644; both new records use 0644. Exact digests, compact diffs,
documentation and whitespace results are frozen in the delivery receipt.
Git diff review, commit, push and merge belong to the integrator; this record
claims none of those actions and no Parent gitlink update.
