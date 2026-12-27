# Change Record: CR-20261214-framework-active-host-cases

**Language:** English | [Deutsch](CR-20261214-framework-active-host-cases.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-active-host-cases |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |
| Branch | `claude/fw-active-host-cases-20261214` (task worktree off that base) |

## Motivation and problem statement

The default active inventory was capped at 100 cases while a reviewed real-host selector sat unused in the on-demand pool. The Traefik native informational host lane (`SEC-TRAEFIK-NATIVE-001`, four real Traefik/libmodsecurity request cases) was admitted by the validator but never part of the automatic default selection, so its real-host evidence only ran on explicit specialist invocation. At the same time the default suite still carried synthetic, non-host structural rows that duplicate coverage already exercised by their own modules and sibling host lanes.

## Affected components and security boundaries

Framework test selection only: `connector_suite/config/testing/active-cases.json`, the regenerated selection archive and two specialist doc paragraphs. Selectors, source bindings, case identities, validators, CI gates and security checks are unchanged. Parent source, Gitlink, MRTS, `.github` and `pyproject.toml` are untouched.

## Acceptance criteria

The default selection stays at exactly 100 expanded cases (hard limit 100). The promoted row is the real-host `specialist.sec-traefik-native-001.host` execution with its four reviewed cases; every demoted row remains executable on demand with an explicit selector. The selection archive stays byte-identical to its canonical derivation, and all focused inventory contract tests pass.

## Alternatives considered

Adding new NGINX or lighttpd host lanes would require new native scripts plus new `NATIVE_ARGUMENTS` admission in the closed-list validator, a Framework code change with a new admission surface that this inventory-only change deliberately avoids. Reusing `run-connector-stage.sh` config-only smokes was rejected because they issue no request traffic and the host-first precedent (#282) removed config-only rows from the default target. Keeping the structural offline rows and exceeding the cap is impossible: the limit is enforced before any child starts.

## Implementation decision

Promote `specialist.sec-traefik-native-001.host` (native script `connectors/traefik/scripts/runtime-native-informational.sh`, groups `security-regression`/`traefik-native-informational`, four cases: 103-deny, control-deny, 103-allow, legitimate-followup) from `offline_unit_exceptions` into `executions`. Demote three lower-value non-host structural rows to the on-demand pool with groups `["offline-unit"]` and explicit `expected_subtests` per the #282 precedent: `offline.nginx-publish-allowlist` (2 launcher publish-allowlist cases), `offline.nginx-retained-descriptors` (1 launcher descriptor case) and `offline.envoy-complete-predicate` (1 synthetic ext_proc packet case). No source bindings, selectors or case identities changed; both demoted zero-subtest rows verified to contain no subTests.

## Changed files and tests

`connector_suite/config/testing/active-cases.json` (swap), `connector_suite/reports/testing/test-selection-archive.generated.json` (canonical regeneration), `docs/testing/traefik-native-informational.md` and `.de.md` (the `host` specialist is now part of the default selection; the remaining specialists stay on-demand) and this bilingual record.

## Commands and results

| Check | Result |
| --- | --- |
| `ci/tools/sync-maintenance-test-views.py --check` (bindings + archive canonical derivation) | `MAINTENANCE_TEST_VIEWS_VERIFIED`, exit 0 |
| `load_inventory` on the real checkout with `CONNECTOR_ROOT`/`CONNECTOR_REVISION` | admitted; summary: `active_case_count` 100, `hard_limit` 100, `core_case_count` 100 |
| `unittest connector_suite.modsecurity_connector_tests.test_active_test_inventory` | 75 tests OK (2 env-skips) |
| `unittest` inventory suites: `test_active_inventory_updates`, `test_inventory_source_domains`, `test_inventory_bindings_maintenance`, `test_inventory_shared_source_copy`, `test_nginx_exact_head_gate_contract`, `test_nginx_exact_head_root_launcher` | 99 tests, 97 passed; 2 environment-gated items unrelated to this change (see below) |
| Demoted rows on demand: `test_complete_control`, `test_publish_evidence_contains_only_root_derived_allowlist`, `test_wait_mode_uses_nested_retained_fd_paths` | 3 tests OK |
| Engine admission check `--on-demand --execution specialist.sec-traefik-native-001.host --check` | admitted; all four host cases in the selection |
| `make check-no-crs-catalog` | `no-crs-catalog: PASS (170 cases)` |
| `make check-framework-contract-catalog` | exit 0 |
| `git diff --check` | clean |

## Security impact

No security remediation and no check weakened. The default suite gains a real request-bearing Traefik host regression lane and loses only synthetic structural rows that remain executable on demand. Source digests, identity/isolation prerequisites and the 100-case admission guard are unchanged.

## Documentation and runtime evidence

Both language versions of the Traefik native informational specialist doc now state that the `host` execution belongs to the default suite while the remaining specialists stay on-demand. No host run was executed in this session: the promoted execution requires the pinned Traefik/plugin/libmodsecurity runtime prerequisites and must produce its first default-suite receipt in CI.

## Checks not run

No real Traefik host execution, no full default suite run, no six-host campaign, no SonarCloud analysis and no framework-wide lint on the protected runner. The Parent must adopt a reviewed Framework pin before its default changes.

## Limitations and residual risk

The `test-selection-archive.generated.json` digest may drift again once the pending ruff-hygiene PR merges; regenerate the archive on that branch before merge so both inventory and archive land in one consistent revision. The `I12_TEST_ROOT` shared-source-copy test and the pre-existing `test_launcher_does_not_catch_process_control_exceptions_broadly` failure (launcher source contains the `BaseException` string at base `148f300c`, reproduced on the clean checkout) are environment/pre-existing items outside this change. Host-lane scheduling load grows by one native execution in the default suite.

## Final diff and review status

Draft for review; nothing committed. Working tree contains the two generated/selected JSON files, the two doc paragraphs and this bilingual record. Focused checks passed as listed above.
