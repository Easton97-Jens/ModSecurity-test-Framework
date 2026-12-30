# Change record

**Language:** English | [Deutsch](20261230-02-current-rust-updater-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-02-current-rust-updater-contract |
| UTC date | 2026-12-30 |
| Framework base revision | `0a5bc7175515bc6478253b55bbec225be2fd878c`, with normal integration of `rust` revision `45151e8ebc4def2b8d97bd021e246569ef2cddbc` prepared by the integrator. |
| Issue or pull request | Current Rust updater-contract integration; delivery is owned by the integrator. |

## Motivation and problem statement

The Framework's static updater assertions must describe the current Rust
publisher contract. The retired C-document production/staging path remains
excluded. The ordinary CI setup also selects the current Parent Rust baseline.
Their intentional source changes require refreshed canonical metadata.

## Affected components and security boundaries

Reviewed Framework inputs are
`connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`,
`.github/workflows/test-common.yml` and
`tests/ci_security/test_native_guard_setup.py`. This metadata task changes only
the two inventories, their generated archive and this paired record. Parent
and MRTS remain read-only; there is no Parent gitlink update.

The explicit external source context is Parent
`9ce07cd22107e67b3240ac061dc7605ea49f813c`. Its updater workflow SHA-256 is
`11d554bc2a30dd13f6cec8aacca7d7afc252379eb83b6937f9841816a05a6bac`.
The reviewed static test source SHA-256 is
`5f1cbe77b71b1056f7c91f47adcf6110e18c9536b7cc32ac294b4d6d779d6d16`.

## Acceptance criteria

The six official author/check operations and five standalone documentation
checks must pass. Preserve Legacy 70 executions/92 default cases, Rust 13 core
cases plus one specialist, every Rust source index 0–435, all selection/budget
fields, 9,832 archive definitions and 742 source memberships. Only the reviewed
source-digest chain may change.

## Alternatives considered

Restoring obsolete C-document expectations would misdescribe the current
publisher. Editing generated hashes manually would bypass their owners.
The selected approach retains the current assertions and canonical authors.

## Implementation decision

The external publisher contract admits exactly these six production companions
in addition to the Framework gitlink:

- `connectors/envoy/config/envoy-ext-proc-versions.env`
- `connectors/lighttpd/lighttpd-version.contract`
- `connectors/lighttpd/SOURCE_MAP.json`
- `connectors/haproxy/htx-overlay/version-contract.json`
- `ci/tooling/project-versions.lock.json`
- `.github/workflows/lint.yml`

The frozen tests retain all existing rejection vectors, including the 36-entry
validate-only mutation table and publisher path/mode rejection cases. The
metadata refresh does not edit or execute those functions.

The Legacy author updates one static-test digest. The Rust author updates
its derived Legacy-inventory binding. The archive author updates
`inventory_sha256` and exactly two source digests: the static contract test and
CI setup test. All remaining JSON fields and definition lists are identical.

## Changed files and tests

The integrator owns the three reviewed Framework input changes listed above.
This package changes `connector_suite/config/testing/active-cases.json`,
`connector_suite/config/testing/active-cases.rust-v1.json`,
`connector_suite/reports/testing/test-selection-archive.generated.json`
and this English/German pair.

The integrator supplied a three-test green TDD result against the actual
Parent revision and workflow hash above. It is separate from this worker's
metadata/doc checks; no unit tests were rerun here. The five CI setup unit
checks and final delivery remain with the integrator.

## Commands and results

The existing Framework-owned CPython 3.15.3 ran the scripts below from
`connector_suite/modsecurity_connector_ci/tools/`, with this checkout as
`TEST_ROOT`/`FRAMEWORK_ROOT` and the explicit Parent context above. Evidence
belongs to private run `merge-rust-prs-20261230/frame-final-contract`.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Legacy `update-inventory-bindings.py --check`, before authoring | 1 | Only static-test digest drift. | `01-red-legacy-check.log` |
| Legacy `update-inventory-bindings.py --apply` | 0 | One reviewed source binding updated. | `02-apply-legacy.log` |
| Rust `update-inventory-bindings.py --apply` | 0 | One derived inventory binding updated. | `03-apply-rust.log` |
| `update-test-archive.py` | 0 | Official archive generation. | `04-generate-archive.log` |
| Legacy `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `05-check-legacy.log` |
| Rust `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `06-check-rust.log` |
| `update-test-archive.py --check` | 0 | Archive matches current inventory/source inputs. | `07-check-archive.log` |
| Source-only JSON, source-hash and mode comparison | 0 | Only expected digests changed; selection and definitions preserved. | `metadata-preservation.json` |

Legacy and Rust invocations explicitly select the corresponding canonical
`--inventory` path. Final `make check-documentation` executes its five existing
components with `CONNECTOR_ROOT` and `PROJECT_ROOT` absent. Their observed
result and the frozen file hashes are retained in the delivery receipt.

## Security impact

No security remediation was performed. Existing rejection assertions and
validation remain in place.

## Documentation and runtime evidence

This companion pair documents the same Framework contract and metadata scope.
No connector runtime or lifecycle evidence was collected.

## Checks not run

This metadata task runs no unit, host, native or C++ suites, installation,
network operation or scanner. Hosted CI and integration checks are separate
integrator responsibilities.

## Limitations and residual risk

Source identity and static contract checks do not qualify connector behavior.
The integrated PR #341 development declarations and its Change Record remain
unchanged; no requirement or CI-lock version is modified here.

## Final diff and review status

Complete JSON comparison preserves every non-digest field, 2,364 Legacy offline
cases, all 436 Rust source indices and all 742 current source files byte for
byte. Existing metadata modes remain unchanged; both new records use mode 0644.
Final documentation/whitespace results and exact hashes are frozen in the
delivery receipt. Commit, push, merge and Git diff review belong to the
integrator; none is claimed by this metadata task.
