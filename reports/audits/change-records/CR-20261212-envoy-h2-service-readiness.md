# Wait for Envoy H2 ext_proc service readiness

**Language** | [Deutsch](CR-20261212-envoy-h2-service-readiness.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-envoy-h2-service-readiness |
| UTC date | 2026-12-12 |
| Framework base revision | `b24dbe7981f9e067e9f1445f165ff5819668b7da` |

## Motivation and problem statement

The real Envoy ext_proc H2 adapter started the service and Envoy together, then
waited only for Envoy's downstream listener. An exact-source host attempt
negotiated TLS 1.3 and ALPN h2 but received HTTP 500 for its first peer request:
Envoy could not connect to the service. The generated cluster and service
configuration selected the same loopback port. Cleanup succeeded.

## Affected components and security boundaries

The Framework-owned H2 host adapter and its focused tests change. Parent
connector code, the pinned Envoy binary, the service build, wire oracles,
timeouts, and cleanup rules remain separate. Parent revision `ef831c055074de9d2806ad9cafc8eeecd1b54777`
is an external test input, not a Framework-owned change.

## Acceptance criteria

Wait for the service listener with the existing bounded process and TCP check
before starting Envoy. A delayed listener must not cause an early Envoy start;
a stopped service must prevent that start. Real H2 cases must retain their
TLS/ALPN, native correlation, stream, and cleanup checks.

## Alternatives considered

A fixed sleep would hide a race without proving that the service listens.
Relaxing the H2 deadline or accepting Envoy's HTTP 500 would weaken evidence.

## Implementation decision

Call `wait_host_listener(service_port, processes)` immediately after service
startup. The helper already has a finite retry bound and rejects early child
exit. The composite H2 adapter uses the same service-before-host sequence.

## Changed files and tests

`envoy_h2_acceptance.py` waits for the service. Two tests in
`test_envoy_h2_acceptance.py` cover delayed readiness and service exit. The
Framework-owned specialist archive was regenerated from the test definitions.

## Commands and results

Focused regression: 2/2 passed. The full Envoy H2 contract module: 19/19
passed. A diagnostic host run on the changed worktree produced 10/10 case
PASS results across Safe, additional P2 Allow, Off, and Strict modes; all four
runs reported cleanup PASS. Those diagnostic receipts record the Framework
worktree as dirty and do not qualify a final revision pair. A subsequent clean
commit candidate also passed the same 10 cases with cleanup PASS; final PR-head
verification remains separate after the archive update.

## Security impact

The service must actually listen before Envoy can receive test traffic.
Existing timeouts, failure behavior, native/Client evidence joins, and cleanup
checks remain enforced.

## Documentation and runtime evidence

Run-private receipts stay outside the repository. The final exact-head host
qualification is tracked separately against the delivered Framework commit.

## Checks not run

The full H1/H2/H3 connector and overall acceptance inventories are separate
work. This change record does not qualify them.

## Limitations and residual risk

The diagnostic host receipts are not final-revision evidence. Product and
operator requirements for other profiles remain open.

## Final diff and review status

The focused change preserves the existing bounded readiness helper and H2
oracles. Framework PR review and exact-head verification are separate gates.
