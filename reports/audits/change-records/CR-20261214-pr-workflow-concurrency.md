# Change Record: CR-20261214-pr-workflow-concurrency

**Language:** English | [Deutsch](CR-20261214-pr-workflow-concurrency.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-pr-workflow-concurrency |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation and problem statement

A push to an open PR could start both push and pull-request runs for three Framework workflows.

## Affected components and security boundaries

Framework PR workflow triggers and concurrency only. Workflow permissions, steps, protected reusable workflows, Parent, submodule pins and MRTS are unchanged.

## Acceptance criteria

One automated trigger per applicable PR update; newer runs replace older runs of the same workflow and PR. Other PRs, pushes to master, schedules and manual dispatches remain independent.

## Alternatives considered

Manual-only testing would leave new commits without required checks. A repository-wide cancellation key could cancel other workflows or PRs.

## Implementation decision

Keep pull_request, restrict duplicate push triggers to master, and key each workflow by PR number or by run ID and attempt for non-PR events. The literal cancellation boolean preserves the Framework contract.

## Changed files and tests

13 PR workflow YAML files and this EN/DE Change Record. Duplicate-trigger fixes apply to lint, test-common and five-connectors-with-crs-no-mrts-contract.

## Commands and results

Actionlint 1.7.12 passed on all 13 files (workflow validation; shellcheck and pyflakes not invoked). Parsed YAML comparison proved all other trigger fields, jobs and permissions unchanged. Framework CI security contract passed.

## Security impact

No security remediation. CodeQL, Scorecard, secrets, dependency and other existing PR checks remain enabled and privileged reusable workflows are untouched.

## Documentation and runtime evidence

No hosted cancellation observed and no runtime promotion claimed.

## Checks not run

No live consecutive-push test, full Framework CI or deployment performed for this draft.

## Limitations and residual risk

GitHub can cancel only runs in the same group. Older runs started on legacy configuration may have a different key until the new configuration is active.

## Final diff and review status

Draft for review. Whitespace, structure and policy checks passed. No merge or Parent change.
