# Refresh the Framework contract catalog for HAProxy header evidence

**Language:** English | [Deutsch](20261202-12-framework-contract-catalog-sync.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-12-framework-contract-catalog-sync |
| UTC date | 2026-12-02 |
| Framework base revision | `c990791a` |
| Issue or pull request | Framework PR #220 |

## Motivation and problem statement

The current PR lint reached `check-framework-contract-catalog` and reported a stale generated resource. The HAProxy `case_insensitive_header_name` source fixture already requires both the blocking intervention and a matching event, but the committed package-safe catalog still described only the intervention.

## Affected components and security boundaries

Only the generated, payload-free Framework contract catalog is refreshed. The source fixture, parser, runtime connector, Parent gitlink, and MRTS are unchanged by this catalog sync. No host result is inferred from this generated description.

## Acceptance criteria

The generator's `--check` accepts the committed resource, the catalog represents the source fixture's compound expectation, and the ordinary Framework lint route accepts the result.

## Alternatives considered

Leaving the old resource fails the checked generator contract. Weakening or bypassing the CI check would hide a real source-to-resource mismatch.

## Implementation decision

Run `ci/tools/generate-framework-contract-catalog.py` from the current Framework tree. The generator updates `modsecurity_test_framework/data/framework-contract-catalog.json` deterministically; it adds an event condition beside the existing intervention for the named HAProxy case.

## Changed files and tests

The generated catalog changes. No fixture, source generator, or test assertion changes are required for this repair.

## Commands and results

Generation and a separate `--check` passed locally. The focused H1/P4 integration selection passed 71 tests. A full lint rerun and fresh CI on the later PR head are still required.

## Security impact

The event requirement is represented accurately in the packaged contract. No validation, authorization, isolation, redaction, or Quality Gate is relaxed.

## Documentation and runtime evidence

This record has a German companion. The catalog sync does not create native host evidence; H1 and H2 results remain bound to their actual Framework revisions.

## Checks not run

No current-head CI or SonarQubeCloud result is claimed for the local integration branch. The complete `test-active` suite has not run on this branch.

## Limitations and residual risk

A generated-resource check proves catalog consistency, not a canonical HAProxy lifecycle or Cloud Quality Gate. Those checks must finish on the eventual PR head.

## Final diff and review status

The generated diff and related source fixture were inspected. Final branch diff review and CI remain pending.
