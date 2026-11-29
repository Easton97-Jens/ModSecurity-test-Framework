# Change record

**Language:** English | [Deutsch](20261129-02-traefik-regression-contracts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-02-traefik-regression-contracts |
| UTC date | 2026-11-29 |
| Framework base revision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue or pull request | Local Chat 07 integration |


Delivery preparation uses Framework master `e69e60b36fd754f64388b8c631f6492853a19dbe`. The host receipts cited here were produced from the earlier development base `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` with the recorded local changes. Their original source/revision binding is preserved; they are historical diagnostic evidence and do not qualify a new clean delivery commit. The current delivery checkout repeats focused local contract, inventory and documentation checks.


## Motivation and problem statement

External Parent changes add native P4 Off configuration, technical MSC2 response termination, and unsupported MRC1 Strict admission. Their regression tests belong to the Framework.

## Affected components and security boundaries

Framework native and composite Go overlays, a compiled MRC1 admission test, and native runner source-contract assertions. Parent production code is an external dependency. Parent gitlink is unchanged; MRTS remains read-only.

## Acceptance criteria

Native Off continues inspection and historical intervention. Technical MSC2 completion failures do not produce a successful HTTP entity terminator. Classic MRC1 Strict fails before listeners. Existing native runner tests resolve current production seams.

## Alternatives considered

Task-local tests would lose reproducibility. Product-side test files would violate Framework ownership. Source assertions retain their original cleanup invariant and use current function boundaries.

## Implementation decision

Add native mode/default tests and real HTTP/private UDS failure controls to the existing overlays. Compile actual MRC1 production functions against controlled seams. Select a short private external temporary directory for AF_UNIX tests. Extend the RequestTerminal path with real HTTP/private MSC2 UDS controls for successful, lost, denied and wrong-opcode Finish acknowledgements. The error controls reproduced a complete entity before the Parent fix and require an incomplete entity afterward. Additional real HTTP/UDS controls cover handlers that produce no output: Claim, response-header and commit failures must enter the closed error path before implicit 200/header output.

## Changed files and tests

- connector_suite/adapters/traefik/native_middleware/middleware_test.go
- connector_suite/adapters/traefik/composite_middleware/middleware_test.go
- connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
- connector_suite/modsecurity_connector_tests/test_traefik_native_local_plugin.py
- Reviewed inventory source digests and generated specialist archive.

## Commands and results

| Command | Exit code | Result |
| --- | --- | --- |
| Native Go overlay after external Off change | 0 | Full package passes, coordinator receipt |
| Composite Go overlay after final completion fixes | 0 | Full overlay: 49 passing test nodes, no skip; coordinator receipt |
| RequestTerminal Finish acknowledgement regression before Parent fix | 1 | Success control passes; lost, denied and wrong-opcode acknowledgements expose the defect |
| RequestTerminal Finish acknowledgement regression after Parent fix | 0 | Four scenarios pass (five passing test nodes including the parent test); coordinator receipt |
| No-write completion regression before Parent fix | 1 | Three disconnect cases expose implicit 200/header output; allow control passes |
| No-write completion regression after Parent fix | 0 | All four scenarios pass; full Composite overlay 49 passing nodes without skip |
| Compiled MRC1 admission regression | 0 | Twelve mode/startup combinations pass, coordinator receipt |
| unittest modsecurity_connector_tests.test_traefik_native_local_plugin | 0 | 52 tests pass with short private TMPDIR |

## Security impact

Tests preserve cleanup ownership and fail-closed error contracts. No validation gate is weakened. Source-contract fixes track current listener macros and isolate the current serve function.

## Documentation and runtime evidence

This paired Change Record documents Framework validation. Go HTTP/UDS and compiled seam tests do not establish a Traefik host capability. Separate host evidence belongs to the Parent task. The current Parent MSC2 run after the no-write correction passed eight actual TLS-H2 host cases with 182 stable source hashes, Strict target reset code 2, healthy peer/followup and cleanup; its receipt is `msc2-h2-no-write-final/final-verification.json`. Failed-ACK and no-write injections are evidenced by the Go regressions, not these eight host cases.

## Checks not run

Current-head CI and local Sonar checks were not run. The user explicitly suspended local Sonar for the active task. The attempted canonical Native launcher reached its 600-second timeout before host start with exit 124 and manifest NOT_EXECUTED; both source worktrees contain uncommitted changes.

## Limitations and residual risk

The unchanged native body-policy integration was separately executed against real Common/libmodsecurity private UDS fixtures for Reject and ProcessPartial: both focused runs passed with ten test nodes and no skip. These are engine integration results. Canonical Traefik host qualification is outside these tests. The Parent must select a delivered Framework revision before its gitlink includes these tests.

## Final diff and review status

Uncommitted changes in an isolated Framework checkout; no publication, merge, or gitlink change. Documentation checks are recorded by the task coordinator.
