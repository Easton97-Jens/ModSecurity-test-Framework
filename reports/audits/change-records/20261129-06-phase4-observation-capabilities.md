# Change record for Phase-4 rule observation capabilities

[Deutsch](20261129-06-phase4-observation-capabilities.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-06-phase4-observation-capabilities |
| UTC date | 2026-11-29 |
| Framework base | a5060c1a40f6aa53dda57784afb1c557c40c49a3 |

## Motivation and problem statement

The Apache host reported rule `1100301` in Phase 4 on a bound request. The standalone evidence check rejected the observation because its catalog row required full-response buffering. Apache processes that response with incremental ingestion.

## Affected components and security boundaries

The catalog and catalog validator define the requirements for the single `phase4_rule_observed` case. Existing event identity and capability checks remain in effect.

## Acceptance criteria

Select and validate an observed Phase-4 rule on a host with Phase-4 evaluation and structured events, including Apache. Require the declared action and buffering capabilities for cases that test those behaviors.

## Alternatives considered

Declaring Apache a fully buffering host would contradict its observed behavior and product capability contract.

## Implementation decision

Require Phase 4, rule evaluation and structured event evidence for this observation. Keep the event identity and rule requirements.

## Changed files and tests

The source catalog, its validation contract and the applicable regression cover an incrementally processed response.

## Commands and results

The original Apache evidence check rejected the previous buffering prerequisite. Four focused selection and evidence tests passed after the correction.

## Security impact

Evidence validation continues to enforce the case’s declared capabilities and to reject foreign or missing host evidence.

## Documentation and runtime evidence

The original host event records a Phase-4 rule match and the connector action for the bound transaction.

## Checks not run

Native runtime qualification uses its own revision-bound original entrypoint.

## Limitations and residual risk

Rule observation alone gives evidence of code execution in Phase 4. The enforcement and client outcomes have their own case contracts.

## Final diff and review status

Focused follow-up in Framework PR #207.
