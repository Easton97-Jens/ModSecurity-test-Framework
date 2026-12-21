# Native connector Framework scope

**Language:** English | [Deutsch](CR-20261220-native-framework-scope.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261220-native-framework-scope |
| Date (UTC) | 2026-12-20 |
| Base revision | 42f34b33aeec5751ebc6829edf23996f11f3d23f |

## Motivation and problem statement

The active Framework suite selected six host families while the product scope
contains four directly integrated C/C++ hosts. Older action paths also used
external HAProxy and lighttpd modes.

## Affected components and security boundaries

The active inventory, CI actions, profile resolvers, runtime dispatch, and
lighttpd wiring checks now select Apache, NGINX, HAProxy HTX, and patched
lighttpd. The immutable Connector action lock and its historical baseline
digests remain unchanged. Current action-source amendments bind exact bytes.

## Acceptance criteria

Default No-CRS selection contains four native hosts. With-CRS/no-MRTS accepts
only Apache and patched-lighttpd receipts and records NGINX and HAProxy HTX as
blocked without native CRS evidence. Active inventory and archive must agree.

## Alternatives considered

Deleting the specialist archive would discard historical test definitions.
The archive remains available for explicitly selected on-demand work while the
default suite selects only the native hosts.

## Implementation decision

Prune active selectors and runners, use the native HAProxy and patched-lighttpd
routes, and adjust CI action matrices and checks. Bind the seven modified
integration actions through reviewed current-source digests against their
immutable migration baselines. Pass the reviewed Python path explicitly to the
CRS runtime-root initialization step.

PR #306 follow-up (2026-12-21): The native self-test linker passes the
runtime library path as separate arguments to preserve path boundaries.
The active inventory binding was refreshed for the changed runner.
The generated specialist archive was refreshed from that inventory.

## Changed files and tests

Framework connector.mk, active-cases.json, runtime runners, CI actions,
capability and documentation checks, lighttpd wiring checks, the source
authority validator, and its contract tests. The test archive was regenerated
from the updated inventory. Paired English and German records describe scope.

## Commands and results

The active inventory and full specialist archive check passed. Six
lighttpd wiring/claim checks, Common plus lighttpd C17 compilation,
four-host capability and No-CRS documentation checks, CRS matrix semantics,
Python/YAML/Shell syntax, git diff --check, and 12 source-authority mutation
tests passed. The canonical common pin validator passed directly. The four-host configuration reference, Parent Sonar scope, native HAProxy contract, and targeted CFamily inventory/include checks passed locally.
The PR #306 follow-up passed syntax/import checks, exact linker-argument
assertions for two valid path variants, a compiler dry-run, and two
local link invocations.
The inventory maintenance check returned VERIFIED after the one-slot refresh.
The specialist archive generator's check matched the regenerated archive.

## Security impact

No new host runtime or CRS qualification is claimed. Exact source digests
preserve reviewed action pins and execution boundaries; the immutable
migration lock is not changed. The follow-up preserves the intended linker
path as one value and does not change connector runtime evidence.

## Documentation and runtime evidence

The selected CRS gate requires two independently verified native receipts.
The local matrix check validates disposition logic only: two selected pass
rows, four blocked rows, and ten not-run rows. It is not a host run.

## Checks not run

The full host campaign behind ON_DEMAND_TESTS=1 was not executed because the
repository requires separate authorization for that mode.

## Limitations and residual risk

Historical specialist fixtures remain in the Framework archive. NGINX and
HAProxy HTX need their own native CRS runtime evidence before qualification.
GitHub Actions is still the authoritative cross-platform integration gate.

## Final diff and review status

The local diff, source bindings, and exact action digests were reviewed.
The follow-up remains in PR #306 for CI and Sonar review.
