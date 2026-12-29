# Change Record: CR-20261229-lighttpd-held-host-contract

**Language:** English | [Deutsch](CR-20261229-lighttpd-held-host-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261229-lighttpd-held-host-contract |
| Date (UTC) | 2026-12-29 |
| Base revision | `2c688223a4d5b39235a8c9cc4754e48b2ed29f8f` |

## Motivation and problem statement

The newly available non-root namespace exposed stale lifecycle assumptions: implicit Off instead of Safe, compulsory downstream chunking after complete buffering, a postcommit prefix below the hold threshold, and late-only event expectations for fully held entities.

## Affected components and security boundaries

Framework-owned lighttpd fixture, descriptor-I/O, lifecycle configuration, event writer and regressions. Product/core correction remains Native-owned. Parent pins and MRTS are unchanged.

## Acceptance criteria

Explicit Safe; exact unambiguous output framing; independently proven chunked upstream and inspected bytes; actual client-prefix acknowledgement for the postcommit Strict case; complete held Safe actions with unsent headers/body and exact counters. Keep late-action validation separate.

## Alternatives considered

Do not remove failing controls, synthesize host events or treat root namespace setup as an unprivileged host pass. Distinguish complete held responses from genuinely committed responses.

## Implementation decision

Set Safe in the full-lifecycle profile. Permit only chunked output without Content-Length or the exact fixed entity length without Transfer-Encoding. Enlarge the acknowledged postcommit prefix beyond 64 KiB. Require a unique native complete-held log-only action and exact byte counters; preserve the separate late-action predicate.

## Changed files and tests

Six focused source/test files plus paired harness documentation, canonical digest companions and this record pair. New negative cases reject late, missing, duplicated, incomplete and contradictory observations and framing.

## Commands and results

44 targeted regression methods passed against the actual private Native core patch. Full admitted H1 lifecycle passed after the fixture corrections. Separate real P2 and H2 witnesses also passed. Canonical metadata generators, paired documentation/record checks and the full delivery Quick Check passed with unchanged 66 executions / 100 cases. The new core-state regression also passed against the previously pinned unmodified Native parent. Final private host qualification passed six 600-second profiles and both 128-transfer performance gates; these remain separately bound Native runtime claims. Scoped secret scans and Python lint passed.

## Security impact

Private first. The maintainer explicitly approved the exact framing alternative and the additional complete-held event selection. This is not permission to publish a new security fix or to publish the advisory.

## Documentation and runtime evidence

Paired harness documentation explains explicit mode selection, independent framing evidence and the difference between complete-held and postcommit controls. Original failed runs remain retained.

## Checks not run

Public PR CI, official Parent pin adoption and final release are subsequent steps; no result is relabelled for an untested commit.

## Limitations and residual risk

This Framework result is bounded H1 evidence. Physical H2 connection behavior is a separate wire claim; no lighttpd HTTP/3 or 10000 observed concurrency is asserted.

## Final diff and review status

Default selection remains 66 executions / 100 cases. The specialist regressions and host qualification remain explicitly selected. Publication awaits the final exact maintainer-reviewed packet.
