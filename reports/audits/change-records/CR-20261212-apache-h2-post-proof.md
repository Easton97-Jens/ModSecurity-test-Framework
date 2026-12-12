# Change record: CR-20261212-apache-h2-post-proof

**Language:** English | [Deutsch](CR-20261212-apache-h2-post-proof.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-apache-h2-post-proof |
| UTC date | 2026-12-12 |
| Initial Framework base revision | `0ff3e5009a37325411abf36de3a971588c437e60` |

## Motivation and problem statement

The complete original Apache H2 run on Parent PR #543's source and the integrated Framework master passed 14 of 15 cases. The `phase2_allow` case correctly failed its unchanged upstream POST oracle: the client sent a POST and the upstream recorded its correct body hash, but the proof row claimed GET with zero bytes. The base HTTP handler had already copied and consumed the measured POST entity; the Apache response writer then overwrote its method and byte count with a GET fallback.

## Affected components and security boundaries

The change is limited to the Framework-owned Apache H2 acceptance adapter, its unit test and this English/German record pair. The host request path, original bundle validator, POST oracle, Parent connector source and MRTS are unchanged.

## Acceptance criteria

The response writer must preserve the measured upstream POST method, byte count, hash and end of stream after the base handler consumes the temporary entity state. A later GET must retain its independent GET proof. All 15 original H2 cases and their independent bundle validations must pass with clean exact source revisions. CI and a completed SonarQube Cloud PR analysis must show zero new issues and a green Quality Gate before merge.

## Alternatives considered

Changing the POST oracle would accept a contradictory proof. Repeating the request measurement in the response writer would duplicate state after the base handler deliberately consumes it. Preserving the base handler's already measured row keeps the original validation intact.

## Implementation decision

Remove the redundant Apache writer update. The base handler already copies the measured entity into the proof row and clears the temporary handler attribute before writing the response, protecting a later request on the same connection. No expected value or validator is changed.

## Changed files and tests

The existing Apache H2 unit module adds a regression that passes measured POST and GET rows through the actual response-writer method after the base handler has consumed temporary state. It asserts the rows remain unchanged and delegates the response to the original base writer.

## Commands and results

| Command | Exit code | Concise result |
| --- | --- | --- |
| `python -m unittest modsecurity_connector_tests.test_apache_h2_acceptance -v` with exact selected source context and approved external storage | 0 | All 19 tests passed |

The first two local invocations selected an incomplete test environment: one lacked exact source revisions; the next lacked the approved storage root for one existing integrity test. The complete invocation above passed without changing that test.

## Security impact

The correction preserves actual upstream request evidence instead of replacing it with a synthetic GET. It does not relax admission, cleanup, source binding or acceptance criteria.

## Documentation and runtime evidence

The failed 15-case host run and its original `phase2_allow` proof identify the defect. A new complete host run on committed exact heads is required to establish the fix. This record has a German companion.

## Checks not run

The complete host run, Framework CI and exact-head Cloud review require the committed PR head and remain pending at this record's creation.

## Limitations and residual risk

The focused unit regression covers the proof writer. The full live H2 selection and Parent master integration remain separate required checks.

## Final diff and review status

The focused source and test changes were reviewed. PR checks and final integration are pending.
