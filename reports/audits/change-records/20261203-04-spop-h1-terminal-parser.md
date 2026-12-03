# Bound incomplete original H1 response parsing

**Language:** English | [Deutsch](20261203-04-spop-h1-terminal-parser.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-04-spop-h1-terminal-parser |
| UTC date | 2026-12-03 |
| Framework base revision | `b2646469cbadd0b228d7b5a446c548a8f6e9df02` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The existing complete-response client rejects the incomplete entities expected after a Strict or Reject postcommit action. A bounded parser is a prerequisite for collecting those cases.

## Affected components and security boundaries

Framework original H1 parser, focused corruption tests and paired guide. Parent product and gitlink unchanged; MRTS read-only.

## Acceptance criteria

Parse a nonempty incomplete HTTP200 Content-Length entity with an explicit observed peer EOF or reset. Reject ambiguous framing, malformed headers, oversized entities, complete bodies and timeout/local cancellation. Never infer engine or host intervention from truncation.

## Alternatives considered

Treating any client error as intervention could accept a timeout or malformed response. Existing complete-message parsing remains strict.

## Implementation decision

Add an explicit parse_incomplete_response prerequisite that preserves terminal classification and byte counts with intervention_verified=false. Existing case dispatch and complete-response client remain unchanged.

## Changed files and tests

Original parser, positive EOF/reset test and corruption test for framing, headers, entity limits and unobserved terminal conditions; paired guide, generated archive and Change Record.

## Commands and results

Final four-module H1 regression40/40 PASS19.484s, exit0. Archive generation and check exit0; active inventory byte-identical80/100. Initial invocation named a nonexistent dispatch module and failed its loader before that module ran; corrected complete rerun passed. Full documentation and diff checks are recorded in the external validation report.

## Security impact

Partial bytes do not establish intervention. Duplicate Content-Length, Transfer-Encoding, invalid fields, complete entities and local timeout/cancellation are rejected.

## Documentation and runtime evidence

The paired guide states that the parser is a prerequisite only. No native runtime evidence is produced.

## Checks not run

Native builds/hosts, active suite, push, merge and local Sonar analysis/hook not run.

## Limitations and residual risk

Strict/Reject collection still needs socket terminal capture, exact native same-transaction postcommit action and legitimate follow-up controls. Both canonical obligations remain pending with NOT_EXECUTED and zero PASS.

## Final diff and review status

Independent source review and future native qualification remain coordinator steps.
