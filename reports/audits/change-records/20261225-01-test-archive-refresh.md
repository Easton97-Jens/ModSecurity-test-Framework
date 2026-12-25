# Change record

**Language:** English | [Deutsch](20261225-01-test-archive-refresh.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-01-test-archive-refresh |
| UTC date | 2026-12-25 |
| Framework base revision | `8f7c8b1c4fc62d6b2ec66fbb94baf84e95f9ed05` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

#318 and #320 changed test sources but did not regenerate
`test-selection-archive.generated.json`. The Connector runs
`check-active-inventory`, which compares this file with the test sources. The
submodule update to `8f7c8b1c` therefore failed. The Framework checks did not
notice it, because they only print this target with `make -n`.

## Affected components and security boundaries

One generated file and the lint workflow change. No test, runner or product
code is affected.

## Acceptance criteria

- `check-active-inventory` passes with the current Connector `master` and with
  the Connector pull request #607.
- The Framework lint workflow fails when the archive is out of date.

## Alternatives considered

Only regenerating the file would repair the update, but the next forgotten
regeneration would again be found only in the Connector.

## Implementation decision

- The archive is regenerated with `update-test-archive.py`.
- The lint workflow step that checks the inventory bindings also runs
  `update-test-archive.py --check`.

## Changed files and tests

- `connector_suite/reports/testing/test-selection-archive.generated.json`
- `.github/workflows/lint.yml`

No test was added, removed or weakened.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `update-test-archive.py --check` on the base revision | 1 | Archive differs from the test sources | GitHub Actions run 51761598453 |
| `update-test-archive.py --check` after the change | 0 | Archive matches | local |
| `make check-active-inventory` with both Connector revisions | 0 | Passed twice | local |

## Security impact

None.

## Documentation and runtime evidence

This record exists in English and German. No runtime evidence was collected.

## Checks not run

- The changed workflow step runs for the first time in the pull request.

## Limitations and residual risk

None known.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
