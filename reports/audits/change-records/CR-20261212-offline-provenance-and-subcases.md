# Verify offline Framework identity and enumerate observed subcases

**Language** | [Deutsch](CR-20261212-offline-provenance-and-subcases.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-offline-provenance-and-subcases |
| UTC date | 2026-12-12 |
| Framework base revision | `b24dbe7981f9e067e9f1445f165ff5819668b7da` |

## Motivation and problem statement

Eleven registered offline workflow selectors could not read a Framework
workflow after the process guard was installed: `framework_revision()` launched
Git on every call. Two other selectors declared fewer subcases than their tests
actually ran: the Lighttpd diagnostic test ran four instead of two, and the
native Sonar workflow mutation test ran 27 instead of 20.

## Affected components and security boundaries

The Framework context, offline child bootstrap, two tests, the active inventory,
and the generated specialist archive change. The Parent connector and its
publisher remain separate. The offline process and network guard is unchanged.

## Acceptance criteria

Each offline child freshly verifies the requested Framework checkout before
the guard; later reads of the same identity need no process start. A different
root or requested revision cannot reuse a cached result. Every observed
Lighttpd and native Sonar mutation subcase has a stable, checked inventory ID.

## Alternatives considered

Allowing Git under the offline guard would weaken isolation. Increasing only
`expected_subtests` would conceal missing case identities.

## Implementation decision

Cache only successful Framework Git checks by resolved root and requested
revision, and clear the cache for the bootstrap validation. Attach explicit
`inventory_case_id` values to all observed variants. Keep the existing
Lighttpd anchor IDs, add two delegation IDs and seven native Sonar IDs, then
regenerate the indexed source digests and specialist archive.

## Changed files and tests

`connector_context.py`, `active_test_inventory.py`, focused cache/bootstrap
tests, the Lighttpd and native Sonar tests, `active-cases.json`, and
`test-selection-archive.generated.json` change together.

## Commands and results

Seven focused cache/bootstrap regressions passed. The official selected
dispatcher completed 12/12 selectors and 79/79 expanded cases with no
unrecorded ID. `make check-active-inventory` passed: 80 standard selectors/100
cases and 1151 on-demand selectors/2639 cases; the specialist archive matched.
These are diagnostic results on a changed Framework worktree, not a clean PR
revision.

## Security impact

The offline guard still blocks unreviewed process and network effects.
Framework identity is verified before it takes effect. Subcase IDs are checked
against the exact ordered inventory instead of being inferred from a count.

## Documentation and runtime evidence

Run-private dispatcher logs and the selected summary remain outside Git. This
change provides test and catalog evidence; it does not qualify a host runtime.

## Checks not run

The full 987-selector offline partition and the H1/H2/H3 host inventories have
not been rerun on a final delivered revision.

## Limitations and residual risk

A HEAD change inside one process with unchanged root and requested revision is
noticed at the next explicit fresh validation. The offline child validates
freshly before installing its process guard. Parent integration and final
exact-head verification remain open.

## Final diff and review status

The focused diff and source-bound catalog were reviewed; a separate read-only
security review found no concrete flaw. PR checks and clean-head validation
remain required before delivery.
