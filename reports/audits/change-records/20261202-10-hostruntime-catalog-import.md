# Limit hostruntime import to receipt admission

**Language:** English | [Deutsch](20261202-10-hostruntime-catalog-import.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-10-hostruntime-catalog-import |
| UTC date | 2026-12-02 |
| Framework base revision | `53498a1` |
| Issue or pull request | Framework PR #220 |

## Motivation and problem statement

The HAProxy receipt addition made the general No-CRS catalog import connector-suite runtime helpers immediately. Standalone CRS validation and portable CRS maintenance fixtures intentionally expose only the Framework root and omit connector_suite. Their import failed with ModuleNotFoundError before their own contract checks could run; PR #220 lint exposed this integration regression.

## Affected components and security boundaries

Framework catalog finalizer and isolated import-context regression. Real hostruntime receipt admission, path guards and validation remain Framework-owned. Parent product source and gitlink are unchanged; MRTS remains read-only.

## Acceptance criteria

Standalone and portable CRS consumers must import the catalog without connector-suite runtime dependencies. Actual two-receipt admission must still run the complete original validator and reject malformed, foreign or mismatched evidence. Existing CI contract tests and focused receipt/collector checks must pass.

## Alternatives considered

Adding connector_suite to every caller would not fix portable fixtures that deliberately omit it and would broaden the dependency contract. Suppressing import errors during receipt admission could conceal required validation. Importing the optional runtime helper at the point where real receipts are present preserves the boundary.

## Implementation decision

The catalog imports hostruntime_receipt only after it has found exactly two supplied receipt records. The existing receipt validation, case/status binding, identity projection and digest calculation execute unchanged. Catalog planning and CRS-only imports do not load the helper.

## Changed files and tests

no_crs_baseline.py and test_catalog_import_context.py, plus generator-owned bindings/archive when affected and this English/German record pair. The regression runs a fresh isolated Python process with only the Framework root, loads the real catalog and verifies that neither the runtime receipt module nor connector runtime package was imported.

## Commands and results

The original two CI contract paths reproduced the import failure before the correction. After correction, both original CI paths plus the isolated import regression passed 3/3 tests; the two complete CI modules passed 39/39 tests. Generator checks, documentation and lint results are retained under external run ID chat05-hostruntime-ci-import-20261202. The focused hostruntime/collector/exact-reuse/import set passed 95 tests, with 92 passed and 3 existing context skips.

## Security impact

No validation exception is caught or converted into PASS. When actual receipt admission is requested, runtime import and validation failures still propagate. Identity, artifact, process and cleanup checks are unchanged.

## Documentation and runtime evidence

This record has a complete German companion. The change concerns Python dependency loading and validation tooling; it makes no new connector runtime or capability claim.

## Checks not run

No host/build execution, full active suite, local Sonar scan/hooks, remote push or merge was performed by this worker. Local Sonar scan/hooks are waived by the user for this implementation; CI and Cloud gates remain coordinator-owned.

## Limitations and residual risk

Receipt-bearing finalization still requires the installed connector-suite runtime helpers. The change removes an unnecessary dependency from catalog-only consumers; it does not package or replace those runtime helpers.

## Final diff and review status

The isolated task branch contains only the owned Framework correction, regression, generated artifacts and paired records. Exact final checks and local commit are recorded in the external report; aggregate integration and delivery remain coordinator-owned.
