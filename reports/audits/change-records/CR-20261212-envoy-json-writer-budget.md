# Verify the native Envoy JSONL writer limit

**Language:** English | [Deutsch](CR-20261212-envoy-json-writer-budget.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-envoy-json-writer-budget |
| UTC date | 2026-12-12 |
| Framework base revision | `39910a65f76b23368918394e27cac6f9e79ac17c` |
| Issue or pull request | [Framework PR #275](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/275) |

## Motivation and problem statement

`event_metadata_truncation` requires a real shortened URI with the native truncation flag and ModSecurity rule 1100402. `event_json_limit` requires normal HTTP 200 on the accepted branch and evidence of the configured byte boundary in the actual JSONL writer. A URI boundary and a generously sized event sink leave the JSONL limit untested.

## Affected components and security boundaries

The change affects the Framework's Envoy audit host probes, native evidence normalization and focused regression tests. Audit probes use the Parent ext_proc service's launch-bound provenance support. The normalizer retains the original Common event and connects it to the independent rule audit.

## Acceptance criteria

The accepted and equal-limit runs must produce identical bytes to the control, independently show ModSecurity rule 1100402, complete HTTP/1.1 with status 200 and release the fixture resources. The over-limit run must retain exactly the preceding lines, report the native size error in the service log and the resulting gRPC failure in Envoy, return HTTP 500 and release its resources after the service's expected fatal exit. The request URI stays below the metadata limit and the native event must show query redaction.

The metadata-truncation probe must separately demonstrate the shortened URI, native truncation flag and rule 1100402. Evidence using the old 4096-byte budget for every replay must fail validation.

## Alternatives considered

A URI boundary probe with a generously sized JSONL budget does not exercise the writer limit. Measuring an original native event and replaying adjacent byte limits provides a direct boundary check.

## Implementation decision

The test starts the pinned Envoy host and the native ext_proc service for four isolated exchanges. The private fixture fixes only the service's wall-clock input for deterministic native event hashes. The control measures the maximum original line including LF. Replay sets the configured limit one byte higher, equal to the measured line, and one byte lower.

## Changed files and tests

The Envoy audit probe, evidence validator and focused Python regressions cover the metadata-truncation path and the actual JSONL writer boundary. The five focused checks include rejection of the old unexercised 4096-byte budget on each replay. This English/German record documents the change and its limits.

## Commands and results

The focused Python regression suite passes five checks, including rejection of evidence with the old 4096-byte budget on each replay. A native run measured a 1300-byte response-header event. Configured limits of 1301 and 1300 bytes preserved the full events, and 1299 bytes rejected the event. The separate metadata-truncation probe also passed.

The exact command lines and run paths are maintained in the task's external evidence; this record does not claim an additional execution.

## Security impact

The change closes an evidence-validation gap. It requires independent native writer-limit and rule observations before accepting the audit case. No connector security remediation is claimed.

## Documentation and runtime evidence

This English record and its German companion document the audit correction. The native boundary observations and separate metadata-truncation probe are described above. Their results demonstrate the exercised audit paths and do not establish the full canonical acceptance.

## Checks not run

The final integrated canonical acceptance and its integration checks remain pending. They require the approved Parent and Framework revisions and all original 80 IDs.

## Limitations and residual risk

The audit probes need the Parent ext_proc launch-bound provenance support. Final acceptance requires the approved revisions, the canonical 80 IDs and the integration checks. Focused regression and audit results do not complete that acceptance.

## Final diff and review status

The documentation correction aligns this report pair with the checked-in Framework templates. Main-agent diff, whitespace and Secrets review, commit, CI and pull-request review remain part of delivery.
