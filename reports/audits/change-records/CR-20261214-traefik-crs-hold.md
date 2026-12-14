# Change Record: CR-20261214-traefik-crs-hold

**Language:** English | [Deutsch](CR-20261214-traefik-crs-hold.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-traefik-crs-hold |
| UTC | 2026-12-14 |
| Framework base | `5cb133c` (master after #297) |

## Motivation and problem statement

The with-CRS/no-MRTS Traefik cell runs the native middleware route as a blocking profile but staged no `requestHoldDirectory`, so the cell still exercised streamed request-body forwarding and never exercised the request-body hold policy's hold path.

## Affected components and security boundaries

`modsecurity_test_framework/traefik_native_config_snapshot.py` (optional `requestHoldDirectory` in the rendered dynamic configuration and the context contract) and `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py` (CRS-only hold-directory provisioning). Security boundary: the Phase 2 hold exercised by the recurring CRS cell; no-CRS diagnostic runs stay unchanged and the middleware keeps failing closed on hold-capacity or spool errors.

## Acceptance criteria

When `MSCONNECTOR_CRS_RUNTIME=1`, the native runtime harness provisions a private `request-hold` directory (0700) below the run-scoped runtime root, renders `requestHoldDirectory` into the generated dynamic configuration, and the native config snapshot validates and records it. Without the CRS flag nothing changes: no hold directory is created and no option is rendered.

## Alternatives considered

Rendering the hold unconditionally was rejected: the no-CRS diagnostic runs must remain able to exercise the streaming path, and the hold requires the operator-visible private directory provisioning that only the CRS cell performs.

## Implementation decision

CRS-only provisioning in the harness plus an optional snapshot field with strict validation (absolute path, fixed leaf name `request-hold`), so the snapshot contract keeps proving the generated configuration byte-for-byte.

## Changed files and tests

- `modsecurity_test_framework/traefik_native_config_snapshot.py`
- `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py`
- `connector_suite/config/testing/active-cases.json` (digest refresh)
- this EN/DE Change Record pair

## Commands and results

- `python3 -m py_compile` on both changed sources: clean.
- `test_stage_traefik_runtime_artifacts` (unittest, ON_DEMAND_TESTS=1): OK, 19 tests.
- `test_logical_connector_all_examples`: 12 of 13 pass; the single failure is the pre-existing offline Parent-README phrase mismatch reproduced unchanged against pristine Parent master.
- `update-inventory-bindings.py --apply`: `INVENTORY_BINDINGS_UPDATED`.
- Change Record contract: PASS.

## Security impact

The recurring CRS path now exercises the hold: a CRS Phase 2 deny completes inspection before the middleware calls the application handler, so no request-body bytes reach the upstream. Hold capacity and spool errors keep failing closed instead of falling back to streaming.

## Documentation and runtime evidence

The real buffered Traefik CRS cell run happens in CI after this merges and the Parent pin advances. No Parent source change belongs to this record; no host run was executed locally (the pinned Traefik binary is required for it).

## Checks not run

No local Traefik host run and no framework matrix; the Parent CI CRS cell validates the change after the pin chain.

## Limitations and residual risk

The hold directory is created with quota-unbounded disk space below the run-scoped root; the CRS smoke bodies are small. The middleware rejects protocol upgrades and CONNECT in hold mode, which the CRS cases do not use. A dedicated upstream-receipt assertion for the Traefik CRS cell (like the Envoy receipt probe) remains follow-up work.

## Final diff and review status

Draft for review. Framework-only change.
