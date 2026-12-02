# Observed HAProxy No-CRS host lifecycle receipts

**Language:** English | [Deutsch](20261202-01-haproxy-no-crs-hostruntime-receipt.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-01-haproxy-no-crs-hostruntime-receipt |
| UTC date | 2026-12-02 |
| Framework base revision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue or pull request | Local follow-up; no PR created |

## Motivation and problem statement

The canonical No-CRS finalizer supplied no six-dimensional Hostruntime evidence object. The separate writer therefore correctly reported `BLOCKED/missing_evidence_object` even when the minimal allow/deny case result passed. Existing capabilities, a client status or the fixed CRS workflow receipt cannot establish all six required observations.

## Affected components and security boundaries

Framework-owned HAProxy SPOE/SPOP minimal-smoke and native HTX harnesses, the shared No-CRS collector/finalizer and closed result schema. The new helper owns the boundary between actual process/config/listener observations and retained metadata. Parent product sources and MRTS are external and unchanged.

## Acceptance criteria

The producer must observe a live selected host executable loading the selected configuration, a successful native configuration check and ownership/readiness of its listener. Successful case evaluation and cleanup of the same process identities complete the receipt. Collector admission binds private raw artifacts, run, source revisions, mode and core case. Finalization requires exactly the allow and deny receipts with matching normalized PASS cases. Missing, foreign, modified or ambiguous receipts cannot supply the evidence object; canonical readback detects a changed projection.

## Alternatives considered

Copying `evidence_stages` or capability declarations would certify unobserved lifecycle stages. Aliasing the CRS-only receipt would cross its fixed workflow/case boundary. The separate No-CRS receipt is produced at the actual host operations and retains only bounded metadata and digests.

## Implementation decision

The helper captures PID/start-time/executable digests, verifies the host command's config argument, runs the native `-c -f` check, identifies the host-owned listening socket and connects over loopback. Completion requires the real successful case artifact and absence of the captured process identities after harness cleanup. The canonical runner supplies the exact private raw root. The collector reads contained receipt/config/result artifacts, verifies digests and case identity, then carries the checked metadata through its source artifact. The finalizer validates identity and core case outcomes, exposes the optional closed `hostruntime_evidence` object and rechecks its digest projection against retained source receipts. Existing writer gates and aggregate result status are unchanged. The authoritative active inventory adds the new shared module as an explicit source dependency; ordinal migration preserves every prior source reference and the same 80 executions/100 cases.

## Changed files and tests

`modsecurity_test_framework/hostruntime_receipt.py`; the two HAProxy harnesses; `run-no-crs-baseline.sh`; `collect-no-crs-source.py`; `ci/checks/catalog/no_crs_baseline.py`; `result.schema.json`; eight focused receipt tests; paired records and native generated bindings/archive. Tests cover live process/socket observation, config/listener rejection, complete cleanup, failed client result, artifact digest and symlink rejection, foreign/missing/duplicate evidence and actual canonical finalizer-to-writer projection/readback. Synthetic fixtures make no host runtime qualification claim.

## Commands and results

The Framework-owned interpreter and explicit source roots were used. Focused receipt/writer/HTX-helper/collector selection: 109 registered tests, 106 passed, 3 existing Gitlink-context skips, exit 0 in 14.696 seconds. Three modified shell scripts pass `sh -n`; `git diff --check` passes. Exact commands/results are retained under external run ID `chat05-hostruntime-20261202`; four affected canonical regressions also passed. Native inventory binding apply/check, archive generation/check and complete Framework documentation checks passed; inventory-source migration preserved all old references and the 80/100 selection.

## Security impact

Receipt admission preserves containment, no-follow artifact reads, bounded closed metadata, source/run/profile identity and existing writer validation. It does not record config contents, command lines, client bodies or native diagnostics. No runtime gate or promotion control is weakened. This is evidence transport work; no product vulnerability remediation is claimed.

## Documentation and runtime evidence

This record has a complete German companion. No fresh host build or runtime run was collected on this receipt branch. Unit/process/socket and synthetic finalizer tests prove their specific contracts only. Actual canonical minimal SPOE/SPOP and native HTX runs remain required before claiming that this implementation closes the live Hostruntime gap.

## Checks not run

Heavy host builds/runtime, full `test-active` and CRS were not run by this worker because the coordinating task runs the existing current-pair P3 host separately. Local Sonar scan/hooks were omitted under the user's explicit instruction. No GitHub push, CI or Cloud analysis has evaluated this local branch.

## Limitations and residual risk

The new receipt currently covers HAProxy No-CRS core allow/deny only. Other connectors, CRS workflow evidence and broader full-lifecycle case acceptance keep their own contracts. A native full-lifecycle aggregate can still be `NOT_EXECUTED` while its two core lifecycle receipts are valid; the writer must preserve the source result status. Host validation and independent final diff review remain required for delivery.

## Final diff and review status

The source/test/schema diff is task-owned and scoped to Framework. No Parent gitlink, MRTS file or delivery history was changed. The local worktree is retained for coordinating review and real host validation; no push, PR or merge is claimed.
