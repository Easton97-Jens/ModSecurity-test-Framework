# Accept the next response hold text and higher connection limits

**Language:** English | [Deutsch](CR-20261225-hold-and-limits.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261225-hold-and-limits |
| Date (UTC) | 2026-12-25 |
| Base revision | a91e1bcb4744e4f5f9f289d21a73c4a3e1c1780a |

## Motivation and problem statement

The Apache adoption check compares the response hold of the connector with a reviewed
function text. The next connector revision removes a cast from that text: the response
counter already has the type `uint64_t`, so the cast did nothing and SonarCloud reported
it. The check therefore rejected a source that behaves the same.

The same revision raises two connection limits. The Traefik engine service moves from 64
workers (256 at most) to 128 (1024 at most), and the HTTP authorization service from 8
connections (64 at most) to 128 (1024 at most). Several tests contained the old values.

`check-http-authorization-service-timeout.sh` also no longer compiled. Two of its programs
used callback signatures that the connector replaced earlier.

## Affected components and security boundaries

The change affects one expected function body, its mutation test, the pinned digest of the
check, the expected connection limits, three smoke programs, and the generated test
inventory. Product code, permissions, and trust boundaries do not change.

## Acceptance criteria

- The check accepts the connector revision without the cast.
- It still accepts the current connector, which has no response hold.
- All eight mutations of the hold are still rejected.
- The limit tests accept exactly the old and the new values, and nothing else.
- The authorization service check compiles and passes on both connector revisions.

## Alternatives considered

Keeping the cast would leave a SonarCloud finding. Accepting both texts would allow a form
that no connector revision needs. A looser comparison would weaken the review of the hold.

## Implementation decision

- `PHASE4_HOLD_BODIES` contains the comparison without the cast.
- The `strict end` mutation uses the same text.
- The pinned digest of the check changes, and the comment names the reason.
- The limit tests name both allowed values. The programs that expect a rejected value use
  1025, which exceeds the old and the new maximum.
- The check reads the default limit from the service source and passes it to the smoke
  program, which fills exactly that many connections and expects the next one to be refused.
- The two outdated programs get a short adapter for the current callback structures. Their
  callbacks and assertions are unchanged. The adapter is only compiled for connectors that
  have these structures, because the SonarCloud job compiles against an older fixed revision.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_common_adoption_base.py`
- `connector_suite/modsecurity_connector_tests/test_apache_common_adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-http-authorization-service-timeout.sh`
- `connector_suite/modsecurity_connector_ci/checks/common/http_authorization_service_timeout_smoke.c`
- `connector_suite/modsecurity_connector_tests/http_authorization_service_response_companion_lifecycle_smoke.c`
- `connector_suite/modsecurity_connector_tests/http_authorization_service_trusted_binding_smoke.c`
- `connector_suite/modsecurity_connector_tests/test_http_authorization_service_worker_contract.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_engine_service_shutdown_contract.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_native_local_plugin.py`
- `connector_suite/modsecurity_connector_tests/traefik_engine_worker_lifecycle_test.c`
- Generated: `active-cases.json` and `test-selection-archive.generated.json`

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| Apache adoption check and `test_apache_common_adoption` (28 tests) with the next connector revision | 0 | Pass, including the eight mutations |
| The same with the current connector | 0 | Pass; the mutation test is skipped, because the connector has no hold |
| `check-http-authorization-service-timeout.sh` on both connector revisions | 0 | Passes; on the base revision it did not compile |
| Native analysis capture (89 programs) against the fixed connector revision of the SonarCloud job | 0 | All programs compile |
| Three limit test modules on both connector revisions | 0 | Pass |
| `test_traefik_native_local_plugin` (68 tests) on both connector revisions | 1 | The limit test passes. The same two tests fail as on the base revision |
| Active inventory check and the groups `apache`, `common`, `envoy`, and `traefik` on both connector revisions | 0 | Pass |
| Suites `ci_security`, `contract_api`, and `makefile_contract` | 0 | Pass |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The check stays exact. Any other change to the hold still fails.

## Documentation and runtime evidence

No reader documentation describes this text. The checks read source code only and are not
runtime evidence.

## Checks not run

No host was started, because no runtime behavior changes. `gitleaks` checked the commit in
place of the local Sonar secrets scan. `build-migration-map.py` needs a historical
connector revision that is no longer available, as in earlier changes.

## Limitations and residual risk

A connector revision that has the hold and still contains the cast is rejected. No merged
revision has this form. The limit tests keep the old values until the connector change is
merged and can then be reduced to the new ones.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
