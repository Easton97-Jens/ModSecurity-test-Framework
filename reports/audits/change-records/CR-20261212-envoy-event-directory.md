# Run the canonical Envoy event-directory rejection

**Language** | [Deutsch](CR-20261212-envoy-event-directory.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-envoy-event-directory |
| UTC date | 2026-12-12 |
| Framework base revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation and problem statement

The selected `unsafe_event_path` case previously declared only a NGINX configuration invocation. Envoy ext_proc rejects a directory used as the event log with a distinct native exit and diagnostic.

## Affected components and security boundaries

A loopback service start, closed per-host configuration contracts, and independently reopened native configuration artifacts.

## Acceptance criteria

Require a successful same-config control, the specific native event-log diagnostic and exit 2, no successful listener, an unchanged private fixture and a released port. Keep the existing NGINX exit 1.

## Alternatives considered

Projecting a configuration refusal from transport events would not establish the observed process outcome.

## Implementation decision

The Envoy lifecycle dispatcher executes the selected phase-0 configuration operation and retains the measured arguments, captures, executable, source identities and fixture observations. The finalizer reopens the bytes and dispatches to a host-specific schema and validator.

## Changed files and tests

Catalog, native Envoy dispatcher and evidence module, case normalization and reopening, configuration receipt schema, and regression coverage for malformed observations.

## Commands and results

The catalog verified 169 entries. All 52 focused configuration, status and protocol tests passed. A native service probe retained the canonical phase-0 row with exit 2 and rejected four altered captures or process observations.

## Security impact

The case cannot establish a PASS from a generic nonzero exit, a transport event, a missing safe control, or an occupied port.

## Documentation and runtime evidence

The Envoy receipt binds exact source revisions and artifact hashes. It carries no HTTP or transaction claim.

## Checks not run

The exact integrated 80-case acceptance remains a separate release verification.

## Limitations and residual risk

This change supplies the path for one of the selected configuration cases.

## Final diff and review status

The historical ID retains distinct native contracts for NGINX and Envoy.
