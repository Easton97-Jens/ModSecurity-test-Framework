# Bind native NGINX protocol transactions to their case

**Language:** English | [Deutsch](CR-20261212-nginx-protocol-transaction-identity.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-nginx-protocol-transaction-identity |
| Date (UTC) | 2026-12-12 |
| Base revision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |

## Motivation and problem statement

Each selected native protocol case starts a separate NGINX process. Connection and request counters start again in each process. The observed TLS-H2 run had fourteen case transactions with only two distinct transaction IDs.

## Affected components and security boundaries

The native NGINX H2/H3 driver, access-log and event correlation, and the retained protocol bundle reader.

## Acceptance criteria

- Access and ModSecurity events use the same transaction ID containing run and case identity.
- The reader rejects an ID issued for a different case or missing its case identifier.
- Existing protocol, cleanup, provenance and integrity assertions continue to apply.

## Alternatives considered

A run-global sequence would require lifecycle coordination across isolated NGINX processes and a separate mapping to the original case inventory.

## Implementation decision

Use the catalogue case ID in the configured transaction identifier and bind the access observation to the exact run, case, connection counter and request counter.

## Changed files and tests

The driver generates the case-qualified ID. The protocol reader checks the full ID. The executor test reseals modified fixtures with foreign and missing case IDs and verifies rejection.

The integration refresh merges Framework master `a6528e5adf0edba2809fba91601a121ff59c96d7` and regenerates the conflicted specialist archive from the combined sources. The transport checker now separates transaction ownership, terminal cleanup, canonical event matching, sequence measurements, and H2 lifecycle/counter validation into focused helpers. It preserves their conditions, error messages, ordering, and short-circuit behavior. The two redundant `ContractError` exception entries are removed because `ValueError` already catches that subclass. The protocol reader shares one constant for its existing allow-request path.

## Commands and results

The focused suites passed 63 tests. The H2 allow proof independently checks the original P4 completion and one terminal normal cleanup for each request. The transport checker binds those same two transactions to canonical lifecycle events and the run counter inventory. The preparation driver preserves the case ID when generating its configuration.

For the integration refresh, the expanded executor and transport-checker suites pass 64 tests both with the original checker and with the refactored checker. The added regression verifies that a missing counter inventory preserves earlier action and cleanup failures in their original order. Authority-failure regressions exercise both `ValueError` and its `ContractError` subclass. These checks use the Framework-owned Python 3.12.16 environment with explicit source bindings to unchanged Parent `2f74f9b1294aeb66b375c9b68b4b041a8ded4704`; they are offline fixture checks, not native host evidence.

## Security impact

Case-local identity prevents cross-case reuse of a transaction witness, even when test hosts have identical connection and request counters.

## Documentation and runtime evidence

The original native bundles remain tied to their generating revision. New bundles from a profile run contain case-qualified IDs.

## Checks not run

The final canonical H2/H3 profiles require the integrated Framework revision and its official Parent pin.

The integration refresh does not rerun native hosts. The pinned Python 3.15.1 CI checks and current-head SonarQube Cloud analysis remain delivery gates; local refactoring does not assert that hosted findings are already closed.

## Limitations and residual risk

The separate Hardening contract still requires the correct action and lifecycle accounting for each canonical transport result.

## Final diff and review status

The diff covers the identifier producer, the reader and focused regression tests.
