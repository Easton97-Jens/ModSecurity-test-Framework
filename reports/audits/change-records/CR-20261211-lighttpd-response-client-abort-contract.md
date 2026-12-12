# Stock lighttpd response-stage client-abort contract

**Language:** English | [Deutsch](CR-20261211-lighttpd-response-client-abort-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-lighttpd-response-client-abort-contract |
| UTC date | 2026-12-11 |
| Framework base revision | `8ad86a0fab8890de02e3b8811035834fe8314143` |
| Product candidate base | Parent `d77b6d3abfb7c36e5467f210f5c0339af02bad2b` |

## Motivation and problem statement

The Stock sidecar did not observe a client reset while stalled on an upstream
response, leaving the backend connection open until the exchange deadline.
This Framework change adds on-demand loopback regression methods for reset
after request replay, reset after a response prefix, and a client that only
half-closes its request direction. It changes no product runtime code and does
not qualify a real Stock lighttpd host.

## Affected components and security boundaries

The Framework owns the test, its source binding, and the generated selection
archive. The Parent owns the sidecar product fix. The component test does not
cross the independent Stock host attestation boundary.

## Acceptance criteria

- Backend EOF occurs within two seconds of a real client reset in both idle
  response stages; a healthy following request still succeeds.
- The terminal event matches the backend request ID, reports client cancel
  with `eos_seen=false`, and contains no timeout or P4 rule decision for that
  transaction.
- A request-direction half-close receives the complete backend response and
  does not produce a client-cancel event.
- Existing C source harnesses compile with the expanded deadline struct; the
  active inventory source digest and generated on-demand archive match.

## Alternatives considered

A run-private probe found the behavior but would not protect later revisions.
A canonical host run requires independent artifact attestation and would test
a different boundary. The loopback method exercises the actual sidecar binary.

## Implementation decision

The test uses a real loopback backend and `SO_LINGER` reset, records the EOF
timestamp in the backend thread, then matches the terminal event to an
explicit `X-Request-ID`. The elapsed bound uses the observed EOF timestamp,
avoiding a second main-thread scheduling delay. Two existing C harnesses use
explicit zero initialization for the enlarged deadline struct.

## Changed files and tests

- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- `connector_suite/config/testing/active-cases.json`: refreshed source digest;
  no new active selection.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  regenerated digest and both on-demand definitions.
- This English/German record and its index entries.

## Commands and results

- Against an earlier unmodified Stock binary from Parent `5e9d8589`, the new
  reset case failed in both response stages because the backend stayed open
  beyond two seconds. Against the changed Parent candidate, the targeted reset
  and half-close methods passed (2/2).
- The full Stock module under a private external test root passed 77/77 in
  83.815 seconds without skips. The service-UID method passed separately (1/1)
  under a short-lived root-owned, non-sticky runtime fixture. Thus all 78
  methods passed. The fixture was removed.
- A prior broad attempt found one C harness initializer that failed with
  `-Werror=missing-field-initializers`; both affected C harness methods passed
  after correction, and the complete 77-method run then passed.
- The inventory updater and selection-archive generator completed. Both
  generator `--check` modes passed.

## Security impact

The regression checks prompt upstream cleanup and technical cancel
classification without inventing response EOS or a P4 block. The methods
remain on-demand.

## Documentation and runtime evidence

This paired record documents the test and its generator bindings. The observed
backend EOF and sidecar events are loopback component evidence, not a
qualified Stock host run.

## Checks not run

The canonical Stock host run still requires independent operator attestation
of its exact artifacts. Patched host qualification has a separate protected
runtime prerequisite. Current-head PR CI and SonarQube Cloud follow after push.

## Limitations and residual risk

The test covers a reset while waiting for headers or body and a half-close.
It does not prove every socket race or every real Stock host deployment.

## Final diff and review status

A read-only test review improved timestamp ownership and transaction
correlation. Current-head PR CI and SonarQube Cloud are checked before merge.
