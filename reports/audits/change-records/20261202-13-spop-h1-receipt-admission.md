# Admit original SPOP H1 observer receipts with explicit lifecycle gaps

**Language:** English | [Deutsch](20261202-13-spop-h1-receipt-admission.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-13-spop-h1-receipt-admission |
| UTC date | 2026-12-02 |
| Framework base revision | `74b440e2` |
| Issue or pull request | Framework PR #220 followup |

## Motivation and problem statement

The H1 observer has original P3 and P4 Safe companion joins, but no closed admission interface for a future canonical importer. A plain PASS summary cannot establish the remaining lifecycle obligations.

## Affected components and security boundaries

The Framework package adds an intermediate admission API and CLI. Parent source, gitlink and MRTS are unchanged. Observer identity remains `test_only_observer`.

## Acceptance criteria

Only explicit profile `haproxy_spop_h1_observer_v1` and a pinned original SHA256 are accepted. Original proof must validate again. Missing P1/P2-denial controls, Strict, Off, Reject and First Byte remain NOT_EXECUTED; canonical_import remains NOT_EXECUTED.

## Alternatives considered

Reusing a generic native HTX case or promoting the Combined host summary would erase the original observer boundary. A complete canonical route requires a later schema/collector/finalizer integration.

## Implementation decision

Call the existing retained-original observer validator, preserve its measured joins, and expose every missing obligation explicitly. The overall status is always NOT_EXECUTED for this intermediate contract.

## Changed files and tests

`modsecurity_test_framework/haproxy_spop_h1_admission.py` and focused tests with complete original files, resealed transaction/handle/lease/rule/cleanup/source corruption and valid controls; generated archive and this EN/DE record.

## Commands and results

Four focused admission tests passed. Observer regression, generator checks and documentation are checked separately in the task execution plan.

## Security impact

A caller cannot provide derived PASS facts to this API. The original validator remains the authority, and incomplete lifecycle claims cannot become PASS.

## Documentation and runtime evidence

This record has a complete companion translation. No fresh native host evidence is created by the admission tests or CLI.

## Checks not run

No native build, host, full active suite, CI or Cloud analysis was executed for this milestone. Local manual Sonar and hooks remain waived by user instruction.

## Limitations and residual risk

The canonical NoCRS schemas, named selection, shell dispatch, retained-copy collector and finalizer/validate --check all integration remain unfinished. This module is a tested first boundary, not a canonical lifecycle result.

## Final diff and review status

Focused diff review is required before integration. Active inventory stays at 80 executions/100 cases; this admission remains opt-in.
