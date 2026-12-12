# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-native-cleanup-bridge.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-native-cleanup-bridge |
| UTC | 2026-12-11 |
| Framework base | `c6f4ad2e` |

## Motivation and problem statement

The compiled cleanup bridge fixture failed against current Parent NGINX because its context omitted the retained request state and audit callback.

## Affected components and security boundaries

The C17 test fixture for native NGINX cleanup and its source binding.

## Acceptance criteria

The fixture compiles against the current cleanup hook and verifies native release, cleanup evidence and retained request metadata. An eligible audit attempt happens exactly once before release.

## Alternatives considered

The separate native logging suite already checks engine audit behavior. The cleanup fixture tests the call boundary with a scoped seam.

## Implementation decision

Model the retained lifetime fields and supply the audit seam for the current hook. Keep the legacy source layout supported by the fixture when it is selected.

## Changed files and tests

`test_nginx_native_cleanup_bridge.py` and any generated source binding affected by the new fixture bytes.

## Commands and results

The native cleanup bridge and logging suites passed all 24 focused tests on Parent `981db339` with C17 and warnings treated as errors.

## Security impact

Assertions for cleanup exactly once, metadata ownership, redaction and persistent error classification remain enforced. The connector implementation stays outside the fixture correction.

## Documentation and runtime evidence

This is a Framework regression-fixture correction. Native H1 transport qualification uses its own runner and original evidence.

## Checks not run

The full pinned cross-repository host lifecycle suite remains a separate qualification.

## Limitations and residual risk

The audit seam exercises call order. Logging behavior has its own native logging tests.

## Final diff and review status

The focused diff and whitespace were reviewed.
