# Change Record

**Language:** English | [Deutsch](CR-20261211-nginx-h1-limits-and-parallel.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-nginx-h1-limits-and-parallel |
| UTC | 2026-12-11 |
| Framework base | `c6f4ad2e` |

## Motivation and problem statement

Thirteen NGINX H1 cases lacked full-lifecycle runner and collector bindings. The cases cover four header boundaries, three request body limits and six concurrent request scenarios.

## Affected components and security boundaries

The no-CRS catalog, closed native invocation registry, NGINX fixtures and authenticated evidence reader.

## Acceptance criteria

Every new entry resolves to an owned native runner. The reader binds the case, revisions, source digests, captured wire and native events to the same run and verifies cleanup.

## Alternatives considered

Native HTTP observations, connector events and the backend receipt provide independent evidence for the boundaries these cases measure.

## Implementation decision

Reuse the native lifecycle sequence for concurrent requests and use dedicated bounded runners for header and request body limits. Use the same sealed receipt path for live collection and offline validation.

## Changed files and tests

The NGINX lifecycle runners, dispatch, catalog, schemas and evidence contracts now cover 55 closed native operations. Regression tests exercise the expanded registry, capture limits and CLI routing.

## Commands and results

The catalog check passed for 169 cases. The native development run passed all 13 cases on NGINX 1.31.8 and libModSecurity 3.0.14. The limit evidence reader accepted all seven originals and rejected 46 malformed or modified inputs.

## Security impact

Each receipt is bound to the measured transaction and separate legitimate control where applicable. Parallel cases verify overlap and exactly one cleanup per transaction. Validation keeps native events and derived observations distinct.

## Documentation and runtime evidence

The development H1 plan with the three required capabilities enabled for selection contains 110 selected and 21 unexecuted cases. The native evidence was collected with the external Parent development build.

## Checks not run

The complete canonical H1/H2 run on an integrated Parent Gitlink remains pending.

## Limitations and residual risk

The Parent capability manifest and Framework Gitlink require separate integration. The remaining cases concern transport aborts and timeouts, Phase 4 before response commit, a distinct Phase 1 drop, and incremental request body ingestion.

## Final diff and review status

The change is prepared for independent review in the Framework repository.
