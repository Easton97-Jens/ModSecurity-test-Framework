# Bind H2 Reject evidence to the native HTX action

**Language:** English | [Deutsch](20261203-01-haproxy-h2-reject-native-action.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-01-haproxy-h2-reject-native-action |
| UTC date | 2026-12-03 |
| Framework base revision | `7964529b90820120ec9a289e8c96545e0b9de98b` |
| Issue or pull request | Local follow-up; no delivery in this record |

## Motivation and problem statement

The optional HTX H2 Reject reader expected a postcommit action named `response body`. The native producer uses `native response body failure`. The synthetic fixture repeated the reader's incorrect wording, so it did not catch the mismatch. A real four-case HTX attempt retained three PASS results and one Reject FAIL. This change corrects the reader without reclassifying that original attempt.

## Affected components and security boundaries

The Framework HTX H2 reader, independent synthetic fixture, corruption controls and generated test-definition archive. Parent product source and its gitlink remain external dependencies; MRTS remains read-only. The active 80-execution/100-case selection and existing eight default H2 cases are unchanged.

## Acceptance criteria

HTX Reject requires exactly one original `native response body failure` action for the target transaction. The SPOP companion retains its `response-companion body` action. Missing or duplicate actions, a foreign transaction, transaction suffixes and incorrect action names must fail. All existing body-limit, wire, peer/followup, chronology, provenance and cleanup gates remain in force.

## Alternatives considered

Accepting both action phrases would retain an unsupported witness. Rewriting the old host evidence would lose its original identity. The reader instead follows the actual native producer's exact action and retains the old failure as observed.

## Implementation decision

Only the non-companion expected action changes. Negative tests run through the full case validator for both routes and retain the transaction boundary and unique-witness requirement. Synthetic PASS does not establish native support.

## Changed files and tests

The HTX reader, extra-mode fixture/tests, generated definition archive and this English/German record pair. The new test exercises missing, duplicate, foreign-transaction, suffixed-transaction and incorrect-stage witnesses in both routes.

## Commands and results

Focused extra-mode tests passed9/9; all four H2 test modules passed47/47 in46.942s. Inventory/archive/contract-catalog generation and checks succeeded. The active selection remained byte-identical at80 executions/100 cases. The first four-module attempt failed only on excessive synthetic UDS path lengths under the external temporary directory; its failure evidence was retained. The unchanged tests passed with a short private external temporary root. Documentation and whitespace check results are recorded in the execution plan.

## Security impact

This corrects an evidence false failure. It does not weaken the engine limit or client-effect checks, change product behavior, or promote canonical lifecycle coverage. Local Sonar scanning and hooks remain waived by the current user instruction; CI quality gates still apply to delivery.

## Documentation and runtime evidence

This record has a German companion. The previous native host attempt remains FAIL. A fresh native run with manifests from the corrected Framework revision is required before claiming acceptance; the coordinator owns that execution.

## Checks not run

Native hosts/builds, complete active suite, CI and current-head Cloud analysis are outside this source-correction slice.

## Limitations and residual risk

The correction alone supplies no new runtime receipt. It depends on the native producer retaining its explicit action wording; future wording changes must update producer/reader contracts together.

## Final diff and review status

Local isolated follow-up from the stated base, retained for independent review. No push, merge, Parent change or MRTS change.
