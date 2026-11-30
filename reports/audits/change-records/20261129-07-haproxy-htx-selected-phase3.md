# Native HTX selected Phase-3 producer

**Language:** English | [Deutsch](20261129-07-haproxy-htx-selected-phase3.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-07-haproxy-htx-selected-phase3 |
| UTC date | 2026-11-29 |
| Framework base revision | `b8c1f7d68818d6ec539de239950f332688deb9ca` |
| Issue or pull request | Local follow-up to Framework PR #208 |

## Motivation and problem statement

The native HTX runner supplied the compact P3 observation but never executed the selected full-lifecycle P3 case by its own catalog path or published its source row. Its original/visible-status reuse consequently remained unavailable.

## Affected components and security boundaries

Framework-owned HTX runner, helper, source collector and focused tests. The native host keeps ownership of the transaction ID. Parent product source and MRTS are external boundaries.

## Acceptance criteria

Selecting either P3 catalog claim dispatches exactly one real catalog P3 request. The helper checks the closed phase/rule/status/action contract and publishes the native decision identity. Collection requires the explicit HTX identity and binds the selected row to that event. Missing, mismatched or ambiguous evidence cannot supply the narrower status reuse.

## Alternatives considered

Relabeling the old compact summary would supply no new catalog execution. Running both probes in separately restarted hosts could repeat the process-local stream ID. The runner instead chooses the actual catalog probe when selected and preserves the existing compact probe otherwise.

## Implementation decision

The selected request uses `/no-crs/full-lifecycle/response-header-deny`, checks client403, one upstream200 response and native P3 rule1100201 denial, and records its own case directory. The event writer returns the native decision ID only after writing its checked event. The selected summary carries that identity. The compact P3 status still describes this observed P3 outcome. Existing exact-event catalog reuse supplies the original/visible-status claim; aggregation and promotion controls are unchanged.

## Changed files and tests

`run_haproxy_htx_runtime.sh` gains conditional selected dispatch and summary identity. `haproxy_htx_smoke_helper.py` admits the closed selected case and catalog upstream path. `collect-no-crs-source.py` requires the bound selected summary. Tests exercise shell dispatch, host-log identity, missing/wrong identity, precommit semantics and exact reuse, including duplicate-event rejection. Native generators refresh source bindings and the specialist archive.

## Commands and results

Validation uses the Framework-owned interpreter, explicit source roots and external temporary paths. Exact commands, exits and logs are retained under the external run ID `chat05-htx-p3-after-merge-20261129`. Final check results are recorded there in `results.json` and `report.md` before local delivery.

## Security impact

The new source row requires a bounded native transaction identity and keeps phase/rule/action/status checks. No caller-supplied request header replaces the host identity. No gate, finalizer or validator is weakened.

## Documentation and runtime evidence

This paired record describes producer wiring and unit contracts. No fresh host runtime acceptance is claimed from synthetic unit events. Only an observed canonical host run can establish that the two selected claims now pass.

## Checks not run

No heavy host build or runtime was started in this follow-up. No GitHub push or workflow was started. Local Sonar was omitted under the user's explicit instruction.

## Limitations and residual risk

The work targets two of the previously missing selected claims. Other missing native HTX cases and all separately routed H2 claims retain their prior status. Header cases need additional audit-backed rule observations and a bounded duplicate-preserving sender; they are outside this focused local slice.

## Final diff and review status

This follow-up is based on merged Framework master after PR #208; its branch is retained for separate Draft delivery. Fresh host evidence and normal delivery gates remain required before a runtime completion claim. No Parent gitlink update is included.
