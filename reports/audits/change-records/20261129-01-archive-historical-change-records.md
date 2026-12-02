# Archive historical Change Records

**Language:** English | [Deutsch](20261129-01-archive-historical-change-records.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-01-archive-historical-change-records |
| UTC date | 2026-11-29 |
| Framework base revision | `853ee5486f8dfde6252499510426f8dd3d0b0020` |
| Issue or pull request | Branch `codex/framework-reports-cleanup-20261129` |

## Motivation and problem statement

Older bilingual Change Records accounted for 1,636,624 bytes and 176 files in the current Framework checkout. The archive keeps those records discoverable while reducing the number of files in the working tree.

## Affected components and security boundaries

The change concerns Framework Change Records and their navigation. The active inventory and report generators use separate inputs.

## Acceptance criteria

Archive all 88 English/German pairs dated July through September 2026, verify their Git blob IDs and sizes, preserve a navigable index in both languages, and pass the Framework documentation checks and Change Record regression tests.

## Alternatives considered

Keeping the historical pairs in the working tree preserves their old local paths. Archiving them at the published base revision reduces checkout size and retains the original paths within that revision.

## Implementation decision

Use the immutable base revision for the historical archive. Both indexes link to the archived directory and each previously selected historical record. The active archive contains October and later records alongside the existing record templates.

## Changed files and tests

Update `docs/change-traceability.md`, its German companion, and both record indexes. Archive 176 files and add this record pair. Existing documentation and Change Record checks cover the change.

## Commands and results

The commands use the Framework-owned Python 3.15.2 environment and external run directory.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `git ls-tree -rlz HEAD -- reports/audits/change-records` and `gh api` GitHub tree read | 0 | All 176 archive paths returned the same blob IDs and sizes in local Git and GitHub. | Base revision above |
| `rtk make -j2 FRAMEWORK_ROOT="$PWD" CONNECTOR_ROOT="$PWD" BUILD_ROOT="$run_root/build" PYTHON="$python" check-documentation test-change-record-contract` | 0 | Documentation checks and four Change Record regression tests passed. | `20261129-framework-reports-cleanup` |
| `git diff --check` | 0 | Whitespace check passed. | Task worktree |

## Security impact

The existing record bytes stay in the published Git history. Navigation points to that exact revision.

## Documentation and runtime evidence

The English and German [record indexes](README.md#historical-records) explain archive access. The local checks validate documentation and record structure. This change makes no new host-runtime claim.

## Checks not run

Connector runtime suites and report generation fall outside this archival change.

## Limitations and residual risk

Shallow clones need the pinned revision before they can retrieve an archived file locally. Local tooling using pre-October record paths can read those files from the archived revision.

## Final diff and review status

The archive scope was reviewed in the dedicated Framework worktree. The resulting PR records publication and CI status.
