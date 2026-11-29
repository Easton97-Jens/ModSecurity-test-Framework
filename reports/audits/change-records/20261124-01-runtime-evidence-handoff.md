# Change record for Framework runtime evidence handoff

[Deutsch](20261124-01-runtime-evidence-handoff.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261124-01-runtime-evidence-handoff |
| UTC date | 2026-11-24 |
| Framework base | b4d619127a3fbd2a4074998e874c592d693413b9 |

## Motivation and problem statement

The HAProxy parent process regenerated child results and dropped the request and transaction identities needed by the collector. The native lifecycle also exposed mismatches between case names, path authority and fixture lookup. The public Apache P3 YAML ID retains its HTTP 403 contract. The native inventory and archive tools refreshed six source digests and indexed the new tests as on-demand definitions.

## Affected components and security boundaries

Changes affect the Framework runtime bridge, HAProxy and NGINX harnesses, and Apache First-Byte fixtures. Child results remain contained inside the case output directory. Apache passes the existing approved root to both synchronized upstream operations.

## Acceptance criteria

Retain a complete selected child result and distinct identities for every retry. Reject mismatched identities and duplicate request or transaction IDs. Use canonical YAML names in summaries and the explicit Parent root for the HTX version contract.

## Alternatives considered

Generating a replacement record in the parent process loses the child request window. Reusing a case directory across attempts allows stale artifacts to be indistinguishable from the current attempt.

## Implementation decision

Validate the child result before appending it and allocate a fresh directory for repeated cases. Preserve failed setup outcomes and verify child exit codes against result status. Bind NGINX summary expectations to the loaded case name. Align the Apache P3 fixture name with the catalog and forward the approved First-Byte root. A detached H2 completion can use the original OPENED witness for the same stream and request lifetime. The server-reset direction check still requires its own evidence.

## Changed files and tests

Shell entrypoints and the shared case CLI cover result handoff, report selection and path propagation. Regressions use synthetic JSON, shell argument observation and the existing protocol evidence contract.

## Commands and results

The Framework Makefile contract, public contract API and No-CRS catalog passed during development. The original HAProxy multi-case harness produced two live correlated results after the fix. A repeated selection retained three attempts across two case IDs. The public contract API passed all 30 tests after catalog regeneration. Inventory metadata still selects 100 cases across 80 executions.

## Security impact

Result aggregation validates the case, connector, run, source revision and observed status. The existing bounded artifact reader and native event containment apply.

## Documentation and runtime evidence

The run handoff records the exact local revisions, artifacts, and terminal checks for each validation lane. Contract validation does not attest host runtime behavior.

## Checks not run

Profile-wide H2 acceptance belongs to its own host qualification. This change record captures the implementation and development checks before final local candidate validation.

## Limitations and residual risk

A reset alone does not establish response truncation. The NGINX libcurl path still needs independent byte and end-of-stream observations for a complete wire claim.

## Final diff and review status

Local candidate work in the isolated Framework checkout.
