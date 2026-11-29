# Change Record

**Language:** English | [Deutsch](20261129-01-envoy-phase4-host-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-01-envoy-phase4-host-evidence |
| UTC date | 2026-11-29 |
| Framework base revision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue or pull request | Local worktree |

## Motivation and problem statement

Envoy H1 lifecycle probes selected vector markers while the canonical invocation loaded the baseline rules. Envoy H2 additionally needed a legitimate P2 POST and passive P4 off case, together with independently measured response entity digests.

## Affected components and security boundaries

The Framework owns Envoy H1/H2 fixtures, wire observations, the opt-in registry and source inventory bindings. The shared wire client hashes received DATA without retaining payload.

## Acceptance criteria

Both Envoy H2 adapters expose the two additional opt-in cases. TLS, stream identity, target cleanup, healthy peer and follow-up, native rule correlation and entity digests remain enforced. The default inventory stays within 100 expanded cases. Canonical H1 qualification additionally requires its terminal native host and collector results.

## Alternatives considered

The canonical baseline remains the selected ruleset. Explicit fixture selection keeps the existing vector probe available. A separate passive ruleset selects the off sentinel.

## Implementation decision

The H1 runner selects matching baseline or vector expectations. The H2 fixture reads bounded chunked request entities and verifies the control body. P4 off matches passive rule 1100399. Strict verifies the expected received body digest as well as the stream reset.

For B4, `connector_suite/adapters/envoy/config/envoy-ext-authz-smoke.yaml.in` preserves the HTTP authorization target. The Envoy transport contract test requires the classic service to use the target and covers both path-changing configuration fields.

The follow-up replaces nested H2 case selections with direct mappings and gives the Companion preflight, reset and request-body validation dedicated functions. The native assertions cover the same events and transport outcomes.

## Changed files and tests

Envoy runner/helper and contract tests, direct and companion H2 runners, native_h2_probe.py, non_nginx_h2_acceptance.py, its registry tests, the off ruleset, bilingual protocol documentation and native generated inventory/archive outputs.

## Commands and results

The focused unittest invocation for `test_envoy_h2_acceptance` and `test_non_nginx_h2_registry` passed 19 tests. Six retained native reports for both Envoy routes and phase2_allow, phase4_off and phase4_strict report PASS with cleanup PASS. The retained run identifier is `e06-h2-register`. Native inventory bindings and archive generation completed, followed by passing `make check-active-inventory` with 100 automatic expanded cases. The focused H1 suite passed 31 tests. Change Record, bilingual variable documentation and diff checks passed. The native H1 child and first-byte receipt passed. The complete Parent finalizer retains its separate acceptance requirements.

The H1 source collector passed ten native cases. The complete Parent finalizer still requires its own terminal result. The B4 Envoy and HTTP authorization contract suites passed 39 tests. The standard TLS Safe smoke and a separate path-and-query control passed. The regenerated specialist archive and the 100-case default inventory both passed their checks.

## Security impact

The evidence validators retain native source/artifact admission and reject altered correlation, body accounting and digests. Fixture input and output sizes remain bounded.

## Documentation and runtime evidence

Updated `docs/protocol-acceptance-preparation.md` and its German companion. Real Envoy runs produced the six revision-bound reports above. H1 native lifecycle evidence is a separate completion requirement.

## Checks not run

Hosted CI and remote Sonar analysis were outside this local change. Local Sonar checks are suspended by the current user instruction.

## Limitations and residual risk

The Framework result describes the selected host profile and source combination. The coordinator must reconcile canonical H1 completion and final generated bindings after all H1 source edits.

## Final diff and review status

The scoped changes were ported to current Framework master. The focused H1/H2, HTTP authorization and registry suite passed 58 tests against the selected patched Parent checkout. Native inventory bindings and the specialist archive were regenerated from the current sources. The default inventory retains 100 expanded cases. Documentation and diff checks passed. Parent runtime finalization has its own result and provenance requirements. Parent and MRTS delivery are independent.
