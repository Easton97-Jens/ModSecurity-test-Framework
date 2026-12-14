# Change Record: CR-20261214-envoy-crs-buffered-cell

**Language:** English | [Deutsch](CR-20261214-envoy-crs-buffered-cell.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-envoy-crs-buffered-cell |
| UTC | 2026-12-14 |
| Framework base | `d50668c` (master after #294) |

## Motivation and problem statement

The with-CRS/no-MRTS Envoy cell runs the ext_proc route as a blocking profile, but still exercised streamed request-body forwarding, so the request-body hold policy's receipt probe was never exercised by the recurring CI path.

## Affected components and security boundaries

The with-CRS/no-MRTS Envoy runtime path in the lifecycle runner is affected. Security boundary: the Phase 2 hold guarantee exercised by the recurring CRS cell; STREAMED behavior stays reachable via the explicit override.

## Acceptance criteria

The with-CRS/no-MRTS Envoy runtime defaults `ENVOY_EXT_PROC_REQUEST_BODY_MODE=BUFFERED` unless a caller sets it explicitly, so the cell renders Envoy's buffered request-body mode, tells the Common runtime `request_body_mode=buffered`, and runs the Phase 2 deny receipt probe whose upstream marker must stay absent. Traefik and lighttpd behavior is unchanged.

## Alternatives considered

Switching the Traefik CRS cell to the hold in the same change was rejected: the native staging needs its own `requestHoldDirectory` provisioning knob in the harness first; it follows as its own change. Switching the NGINX CI lane to the existing `h1-h2` profile was also rejected for this change because the profile switch changes the case selection and must be validated by a real local run first.

## Implementation decision

One conditional export in `run-with-crs-no-mrts.sh` at the single point every Envoy with-CRS/no-MRTS run passes through; the harness and runtime-config script already understand the mode (Framework #289/#295, Parent #559).

## Commands and results

- `bash -n connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-with-crs-no-mrts.sh`: clean.
- `update-inventory-bindings.py --apply`: `INVENTORY_BINDINGS_UPDATED`.
- Change Record contract: PASS after template alignment.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-with-crs-no-mrts.sh`
- `connector_suite/config/testing/active-cases.json` (digest refresh)
- this EN/DE Change Record pair

Checks: `bash -n` clean; `update-inventory-bindings.py --apply` verified. The real buffered CRS cell run happens in CI after this merges.

## Security impact

The recurring CRS path now proves that a CRS Phase 2 deny leaves the upstream with zero request-body bytes. STREAMED behavior stays reachable through the explicit env override.

## Documentation and runtime evidence

No host run belongs to this framework-only change; the buffered CRS cell run is exercised by CI after the pin chain. No Parent source changes in this record.

## Checks not run

No local Envoy host run and no framework matrix; the Parent CI CRS cell validates the change after the pin advances.

## Limitations and residual risk

An oversized CRS body could hit Envoy buffer limits; the CRS smoke body is small and the run asserts fail-closed behavior either way. The streamed diagnostic path remains available via the explicit env override.

## Final diff and review status

Draft for review. Framework-only change.
