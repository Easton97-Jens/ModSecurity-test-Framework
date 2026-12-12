# Verify the native Envoy JSONL writer limit

**Language** | [Deutsch](CR-20261212-envoy-json-writer-budget.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-envoy-json-writer-budget |
| UTC date | 2026-12-12 |
| Framework base revision | `39910a65f76b23368918394e27cac6f9e79ac17c` |

## Problem and acceptance criteria

`event_metadata_truncation` requires a real shortened URI with the native truncation flag and ModSecurity rule 1100402. `event_json_limit` requires normal HTTP 200 on the accepted branch and evidence of the configured byte boundary in the actual JSONL writer. A URI boundary and a generously sized event sink leave the JSONL limit untested.

## Implementation and evidence

The test starts the pinned Envoy host and the native ext_proc service for four isolated exchanges. The private fixture fixes only the service's wall-clock input for deterministic native event hashes. The control measures the maximum original line including LF. Replay sets the configured limit one byte higher, equal to the measured line, and one byte lower.

The accepted and equal-limit runs must produce identical bytes to the control, independently show ModSecurity rule 1100402, complete HTTP/1.1 with status 200 and release the fixture resources. The over-limit run must retain exactly the preceding lines, report the native size error in the service log and the resulting gRPC failure in Envoy, return HTTP 500 and release its resources after the service's expected fatal exit. The request URI stays below the metadata limit and the native event must show query redaction.

## Commands and results

The focused Python regression suite passes five checks, including rejection of evidence with the old 4096-byte budget on each replay. A native run measured a 1300-byte response-header event. Configured limits of 1301 and 1300 bytes preserved the full events, and 1299 bytes rejected the event. The separate metadata-truncation probe also passed.

## Integration and remaining checks

The audit probes need the Parent ext_proc launch-bound provenance support. The normalizer retains the original Common event and connects it to the independent rule audit. Final acceptance requires the approved revisions, the canonical 80 IDs and the integration checks.
