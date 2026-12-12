# Change Record

**Language:** English | [Deutsch](CR-20261212-nginx-h1-p4-canonical-fixture.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261212-nginx-h1-p4-canonical-fixture |
| UTC | 2026-12-12 |
| Framework base | `617a4330` |

## Motivation and problem statement

The canonical-binding regression fed a generic Safe post-commit response into the three local P4 pre-commit cases. The validator rejected the input because the retained local response fixture was missing.

## Affected components and security boundaries

The change affects the controlled unit inputs for the NGINX Framework canonical-binding regression.

## Acceptance criteria

The three cases use local response bytes, their original causal event order, and a complete 403 response. The canonical binding, action, original-event and schema assertions remain active.

## Alternatives considered

The existing native-operation bundle tests already share a local pre-commit fixture. Reusing it keeps both regression paths aligned with the same closed input contract.

## Implementation decision

Select the existing `local_precommit_fixture()` for `LOCAL_PRECOMMIT_CASES` in the canonical-binding regression.

## Changed files and tests

`tests/no_crs/test_nginx_native_canonical_binding.py` selects the local fixture for each of the three pre-commit identifiers. The bundle suite still checks rejection of mismatched response bytes, committed headers, and incorrect event order.

## Commands and results

Run `python -m unittest discover -s tests/no_crs -p 'test_nginx_native_*.py'` to exercise the focused Framework suite. All 123 tests passed.

## Security impact

Original hashes, response framing, event causality, and the canonical schema continue to govern evidence acceptance.

## Documentation and runtime evidence

The results from this unit suite establish controlled fixture behavior. Connector runtime evidence is produced by the separately pinned Parent H1 acceptance run.

## Checks not run

Product regression and runtime checks belong to the separate Parent pin and acceptance.

## Limitations and residual risk

The fixtures exercise the canonical reader with controlled inputs. Native host acceptance uses retained runtime originals for each case.

## Final diff and review status

The P4 regression change is accompanied by this Framework Change Record.
