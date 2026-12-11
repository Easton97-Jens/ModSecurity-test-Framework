# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-transport-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-transport-evidence |
| UTC | 2026-12-11 |
| Framework base | `8ecfbf2a` |

## Change

Fifteen NGINX H1 transport cases now have individual invocations in the native registry. Each invocation seals the original request, response, origin observations, event stream, host access log and worker and cleanup witnesses. The reader binds the target and successful control to the same run and verifies one native release for each.

The evidence records the host status, the HTTP status received by the client when available, response completeness and the interrupted phase. A complete error response can have normal cleanup. A 200 response with incomplete framing remains observable as an interruption. Partial request-body cases require a real ModSecurity append and a phase-specific cancellation before cleanup.

## Validation

The original baseline host runs exercised all 15 cases. Twelve satisfied the native reader. The three body interruptions lacked an append before cancellation. The Parent development build with libModSecurity 3.0.17 supplied the missing body evidence and distinguished the internal 400/408 from the empty client wire capture.

The no-CRS catalog, native reader and generated inventory are checked independently. The Parent gitlink and official full-lifecycle acceptance have separate validation.
