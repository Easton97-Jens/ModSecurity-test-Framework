# Change Record: CR-20261214-framework-drop-archive-lint-check

**Language:** English | [Deutsch](CR-20261214-framework-drop-archive-lint-check.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-drop-archive-lint-check |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation and problem statement

The lint workflow verified two supply-chain artifacts (inventory bindings and the test-selection archive) on every pull request. Because the archive digest must be regenerated on every source-touching change, the gate failed repeatedly on otherwise valid PRs (#286/#288 remediation rounds), so the repository owner decided on 2026-12-14 to remove the archive digest check from the lint workflow while keeping the inventory-bindings check and the archive itself.

## Affected components and security boundaries

`.github/workflows/lint.yml` only: the step "Verify Connector inventory bindings and archive" becomes "Verify Connector inventory bindings" and no longer runs `update-test-archive.py --check`. The archive file, its canonical generator, the inventory-bindings check, and all other lint checks remain unchanged. No test, validator, or secret check is weakened by this change beyond the removed gate itself.

## Acceptance criteria

`update-inventory-bindings.py --check` still runs in the lint workflow; `update-test-archive.py --check` no longer runs there; workflow lint and actionlint pass.

## Alternatives considered

A bundled Make target that refreshes all three contract artifacts before every push was recommended and rejected by the repository owner in favor of removing the archive gate. Keeping both checks was rejected because the archive digest drifts on every source-touching change and repeatedly failed valid PRs.

## Implementation decision

Remove the single `update-test-archive.py --check` line and rename the step. Removal was explicitly approved by the repository owner on 2026-12-14 after being informed that the check provides tamper evidence for tracked test source files and that removing it cannot be undone without re-adding the line and regenerating the archive.

## Changed files and tests

`.github/workflows/lint.yml` (one line removed, step renamed) and this bilingual Change Record pair.

## Commands and results

Workflow lint via the Framework tool and actionlint (where available) pass; `git diff --check` clean. No test data changed.

## Security impact

The lint workflow no longer verifies that the committed test-selection archive matches the tracked test source digests; tamper evidence for test sources through this gate is lost until the line is re-added. The inventory-bindings check (which pins the source digests embedded in the active inventory) remains in force, as do all other CI gates (CodeQL, Sonar, security workflows).

## Documentation and runtime evidence

No runtime evidence is claimed; this is a CI surface change documented as a deliberate, owner-approved gate removal.

## Checks not run

No full CI run locally; hosted CI validates the workflow change on the pull request.

## Limitations and residual risk

An out-of-date or tampered test-selection archive will no longer fail the lint workflow. The canonical generator remains in the tree, so restoring the gate is a one-line change plus archive regeneration.

## Final diff and review status

Draft for review, owner-approved gate removal; no merge performed.
