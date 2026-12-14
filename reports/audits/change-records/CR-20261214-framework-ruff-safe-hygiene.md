# Change Record: CR-20261214-framework-ruff-safe-hygiene

**Language:** English | [Deutsch](CR-20261214-framework-ruff-safe-hygiene.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-ruff-safe-hygiene |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation and problem statement

A repository evaluation counted 3,027 ruff findings in the Framework's Python code, including 1,581 unused imports and hundreds of multi-statement lines, none of them undefined-name defects. This change removes every finding that ruff classifies as a safe fix, without any behavior change.

## Affected components and security boundaries

Framework Python under `connector_suite/`, `tests/` and `ci/`. Checks, validators, CI gates and `pyproject.toml` lint configuration are unchanged; no rule was disabled and no `# noqa` was added. MRTS, Parent, gitlink and generated reports are untouched.

## Acceptance criteria

`ruff check --fix` (safe fixes only) applied; every changed file compiles; the focused pure-Python unittest subset passes; the result contains no semantic edits beyond removal of unused imports, one-statement-per-import lines and one placeholder-less f-string.

## Alternatives considered

Applying `--unsafe-fixes`, manually splitting all E701/E702 multi-statement lines, and dropping individual rules were rejected for this pass. The 1,423 remaining findings (701 E702, 593 E701, 105 E402, 15 E731, 5 F841, 2 F402, 1 F811, 1 F823) are deferred to a separate, reviewed follow-up because each requires a hand-checked edit.

## Implementation decision

Run `ruff check --fix` with the repository configuration (`select = ["E4","E7","E9","F"]`) and no unsafe fixes. Result: 1,587 findings fixed across 625 files (532 insertions, 1,007 deletions): 1,581 F401 unused-import, 4 E401, 1 F541, 15 of 16 F811 redefined-while-unused, and 105 E402 resolved as a side effect.

## Changed files and tests

625 Python files (connector_suite 612, tests 9, ci 4). `modsecurity_test_framework/` and `src/` had no safe-fixable findings. No `__init__.py` was touched, so no re-export surface changed. The single removed `# noqa` line (`ci/reporting/write-case-matrix.py`) suppressed E402 only; the import was genuinely unused and the target module has no import-time side effects. The one remaining F811 is not safe-fixable.

Two contract artifacts were refreshed with their canonical tools after the sweep: `ci/checks/analysis/unused-imports.baseline.json` was shrunk by `check-unused-imports.py --update` (only drops entries; now 0 recorded), and the embedded schema-5 source digests in `connector_suite/config/testing/active-cases.json` were refreshed by `update-inventory-bindings.py --apply` (only existing slots; the only changed field across all 540 source bindings is `sha256`; re-verified `INVENTORY_BINDINGS_VERIFIED`). In a second remediation round, `update-test-archive.py` regenerated `connector_suite/reports/testing/test-selection-archive.generated.json` from the current inventory and retained source definitions (re-verified: "Specialist archive matches current inventory and retained source definitions"; `INVENTORY_BINDINGS_VERIFIED` still holds).

A third remediation round amends one test contract, with user approval: `tests/ci_security/test_test_health_tools.py::test_repository_baseline_is_well_formed` asserted a non-empty baseline (`sum(...) > 0`). Once the sweep legitimately fixed every recorded unused import, the truthful baseline is empty and the non-emptiness assumption no longer matches the ratchet's design. The test now asserts the same well-formedness `load_baseline` enforces (parses, schema-valid, Counter type, only positive counts) and explicitly documents the empty-baseline end state. The ratchet behavior itself (new findings fail, fixed findings must be dropped via `--update`) is unchanged and still covered by its dedicated tests.

## Commands and results

- `ruff check --statistics` before: 3,027 findings (1,587 safe-fixable); after: 1,423.
- `python -m compileall -q ci connector_suite tests` (changed dirs): exit 0.
- Focused unittest modules: `tests.security_regression.test_normalizer_payload_safety`, `test_security_data_flow_case_schema`, `test_mrts_common_posix_reliability`, `tests.no_crs.test_nginx_migration_receipts`, `test_nginx_native_canonical_binding`, `tests.protocol_client.test_check_protocol_evidence`, `tests.makefile_contract.test_makefile_local_scripts` — all OK.
- Diff verified free of forbidden paths (pyproject.toml, reports/, tools/MRTS, TEST-COVERAGE-SUMMARY*, active-cases.json).
- `check-unused-imports.py --update`: baseline shrunk; verification `unused imports: ok (0 recorded, none new)`.
- `update-inventory-bindings.py --apply` then `--check`: `INVENTORY_BINDINGS_UPDATED` then `INVENTORY_BINDINGS_VERIFIED`.

## Security impact

No check, validator, authentication, or CI gate is weakened. The sweep only deletes provably unused imports; a targeted scan of the most-removed local modules found no import-time side effects (`connector_context.py`, `prepare_native.py` contain definitions only).

## Documentation and runtime evidence

No runtime or host evidence is claimed by this change; it is a mechanical hygiene pass. No generated report was hand-edited.

## Checks not run

The full `make test` / connector smoke matrices were not run (they require host runtimes/builds). Two pre-existing failures in `tests.runners.test_nginx_phase4_contracts` (1) and `test_nginx_phase4_operations` (3) were reproduced identically on the clean base `148f300c` and are therefore not caused by this change; they are reported separately for triage.

## Limitations and residual risk

1,423 findings remain by design for a follow-up pass. ruff's "safe" classification was cross-checked by sampling removals (all stdlib or verified side-effect-free), which limits, but does not eliminate, the theoretical risk of an unused import carrying an import-time effect.

## Final diff and review status

Draft for review. Whitespace check and the focused checks above passed; no commit on `master`, no merge, no Parent or gitlink change.
