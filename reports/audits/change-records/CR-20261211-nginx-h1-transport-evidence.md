# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-transport-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-transport-evidence |
| UTC | 2026-12-11 |
| Framework base | `8ecfbf2a` |


## Motivation and problem statement

Fifteen NGINX H1 transport cases needed reproducible native invocations and evidence for the transport cause, affected phase, client response and transaction completion.

## Affected components and security boundaries

The no-CRS catalog, native invocation registry, transport driver, evidence reader, schemas and generated inventory bind local host evidence to the selected source revisions.

## Acceptance criteria

Each invocation must retain its original request and response, origin observations, native events, access log, worker roles and cleanup. The reader must correlate the target and successful control and verify exactly one native release for each.

## Alternatives considered

HTTP status alone cannot establish response completeness, phase completion or resource release. The reader therefore uses the wire capture together with native and host evidence.

## Implementation decision

Fifteen NGINX H1 transport cases now have individual invocations in the native registry. The split request-body marker and three bounded local P4 deny cases add four further native invocations. Each invocation seals the original request, response, origin observations, event stream, host access log and worker and cleanup witnesses. The reader binds the target and successful control to the same run and verifies one native release for each.

The evidence records the host status, the HTTP status received by the client when available, response completeness and the interrupted phase. A complete error response can have normal cleanup. A 200 response with incomplete framing remains observable as an interruption. Partial request-body cases require a real ModSecurity append and a phase-specific cancellation before cleanup.

## Changed files and tests

The transport driver and reader extend the existing native dispatch, catalog and schemas to 70 closed invocations. Focused tests cover receipt binding, ingestion barriers, original event mappings and invalid evidence.

## Commands and results

The original baseline host runs exercised all 15 cases. Twelve satisfied the native reader. The three body interruptions lacked an append before cancellation. The Parent development build with libModSecurity 3.0.17 supplied the missing body evidence and distinguished the internal 400/408 from the empty client wire capture.

The no-CRS catalog, native reader and generated inventory are checked independently. The Parent gitlink and official full-lifecycle acceptance have separate validation.

## Security impact

Receipt validation retains case and revision bindings, original artifact digests, bounded capture and native worker checks. Partial request-body interruption requires actual engine ingestion before the client action.

## Documentation and runtime evidence

The paired Change Record describes the development evidence. Original transport receipts remain associated with their case IDs and measured build revisions.

## Checks not run

The complete pinned H1/H2 lifecycle acceptance and transport hardening report remain pending.

## Limitations and residual risk

The Parent product changes, Framework gitlink and official full-lifecycle acceptance require their own integration and validation. Development receipts do not establish the final pinned result.

## Final diff and review status

Framework PR #250 is open for current-head CI and review. The paired record follows the repository heading contract.
