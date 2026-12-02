# Dispatch a named on-demand SPOP/HTX H1 observer run

**Language:** English | [Deutsch](20261202-15-named-spop-htx-h1-observer-dispatch.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-15-named-spop-htx-h1-observer-dispatch |
| UTC date | 2026-12-02 |
| Framework base revision | `3989c36b` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The retained original H1 observer proof had no named repository entry that selected its own host route and completed the collector/finalizer/readback chain. Generic HAProxy full-lifecycle dispatch selects native HTX and must preserve that identity.

## Affected components and security boundaries

Framework Make, two shell routers, selected capability resolver, closed NoCRS profile/schema contract and dedicated observer runner. Parent source/gitlink and MRTS remain unchanged; native build/cache ownership remains outside this change.

## Acceptance criteria

Only explicit ON_DEMAND_TESTS=1 and haproxy_spop_h1_observer_v1 over generic/http1 with spop-htx-h1-test-observer are admitted. Exact prepared manifests are required before host execution. Original observer output passes through real collection, retention and validate --check all, yielding zero canonical PASS and overall NOT_EXECUTED.

## Alternatives considered

A native-HTX alias would misidentify SPOP request ownership. A full_lifecycle artifact alias would imply an artifact contract this bounded observer does not produce. Silent native provisioning or request-only fallback would conceal missing preparation or response proof.

## Implementation decision

Add on-demand-haproxy-spop-htx-h1 and a closed early route in both shell dispatchers. The dedicated runner validates prepared native identity, initializes its own generic NoCRS selection, invokes the original owned observer in-process, then collects, retains and revalidates original receipts. A separate conservative availability overlay never sets verified. Eight existing H1 obligations remain unfulfilled; Off stays an explicit pending receipt obligation because no generic Off case exists.

## Changed files and tests

New runner and focused dispatch/selection/negative/round-trip tests; observer production factored into produce_run without changing its CLI; collector main accepts explicit argv for the same admission path. Profile enums, source bindings/archive and paired reader documentation/record are updated. The older gate-wiring test read the thin Parent Makefile even though its macros moved to Framework connector.mk; it now verifies the actual macro owner and Parent delegation with all identity-gate assertions preserved. The old failure was reproduced on unchanged Framework74b.

## Commands and results

The final targeted dispatch/profile/gate-wiring selection passed14 tests. An earlier220-test run had one failure reproduced on unchanged74b due to the stale gate-test owner path, with three existing context skips. After correcting that test and adding the exact capability-mode guard, the complete220-test regression passed (217 passed, three existing context skips), exit0 in251.440s. Inventory/archive generation and checks, full documentation with the Framework interpreter and shell/diff checks passed.

## Security impact

Unknown or conflicting selections and foreign/missing native manifests cannot fall through to a compatibility host. The named profile cannot accept caller-supplied canonical case results or claim PASS. Native owner/cleanup and retained-original validators remain authoritative.

## Documentation and runtime evidence

The EN/DE reader guide documents explicit manifests, fresh raw/canonical/log/socket roots and the NOT_EXECUTED result. Tests mock compiled/native host execution while validating real-shaped original proof bytes. They create no new host acceptance.

## Checks not run

No native builder, actual host, shared cache, full active suite or Cloud analysis was invoked for this milestone. Local manual Sonar/hook remains waived; eventual CI and Cloud gates remain required.

## Limitations and residual risk

This remains test_only_observer with unmapped canonical obligations. Separate P1/P2-denial controls, Strict/Off/Reject and FirstByte remain NOT_EXECUTED. Exact-source native observer builds and a fresh named host/retained round trip are required before runtime qualification. Active selection remains 80 executions/100 cases.

## Final diff and review status

Independent early source review found no material weakening and confirmed the dedicated profile, missing build fallback and zero-PASS boundary. Final immutable diff, regressions and generator/documentation gates remain required.
