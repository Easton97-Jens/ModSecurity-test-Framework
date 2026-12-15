# Change Record: CR-20261215-maintenance-validator-repair

**Language:** English | [Deutsch](CR-20261215-maintenance-validator-repair.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-maintenance-validator-repair |
| UTC date | 2026-12-15 |
| Framework base revision | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |
| Issue or pull request | [Framework #302](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/302) |

## Motivation and problem statement

Parent Python updater [49430967127](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49430967127) reported a stale reviewed SHA-256 for the protected Lighttpd workflow and unsupported shell quoting in the No-CRS provisioning step. The initial PR CI also found a stale No-CRS current-source amendment and noncanonical Change Record headings.

## Affected components and security boundaries

The Python version validator, the No-CRS provisioning action, the closed Connector source migration authority, their tests and derived evidence. Existing runner, permission, action SHA, path and immutable migration boundaries remain in force.

## Acceptance criteria

The hardened Lighttpd source and exact amended No-CRS source must pass their independent contracts. CR and LF must still be rejected. All 24 registered sources must validate, with altered bytes rejected. Test selection must remain unchanged, and the bilingual Change Record must match its template.

## Alternatives considered

Exempting the action from the source contract or rewriting the immutable migration lock would weaken the reviewed boundary. Extending the parser solely for this shell spelling would add complexity. Neither is used.

## Implementation decision

Bind the exact workflow already hardened in Framework #276; retain the complete independent source contract. Express CR/LF rejection using parser-compatible shell syntax. Update the stale mutation to the current -P interpreter command and test the actual provisioning step. Record the exact new No-CRS SHA-256 as a current-source amendment with its original immutable baseline. Regenerate only affected inventory and archive digests.

## Changed files and tests

The No-CRS action, Python contract checker and its regression test, `ci/checks/security/connector_action_pins.py`, `tests/ci_security/test_connector_action_pins.py`, active-case inventory, test-selection archive and this bilingual record.

## Commands and results

Initial isolated source probe: reproduced original shell failure, validated three composed No-CRS jobs, matched the hardened workflow SHA-256, passed its independent source contract, rejected two digest mutations, passed six Bash path cases, and compiled Python sources. Follow-up isolated probes check the intact immutable lock, all 24 registered source digests, the replacement amendment and the actual Change Record checker. Archive digest regeneration preserves the retained definitions and test selection. GitHub CI is the final integration check.

## Security impact

No permissions, validation or Quality Gate relaxed. The reviewed current-source amendment preserves the immutable migration anchor; it does not exempt any action or job from inspection. No MRTS or gitlink update.

## Documentation and runtime evidence

This paired record documents the two maintenance failures and their corrections. The source and shell probes provide targeted evidence, not a full native runtime acceptance result.

## Checks not run

The operator's RTK/project environment and complete native CI checks were unavailable in the isolated scratch tree. GitHub Actions must verify the whole change.

## Limitations and residual risk

After reviewed Framework integration, the separate Parent submodule updater must carry the pin before the original Python maintenance workflow can be rerun on master.

## Final diff and review status

The follow-up addresses the initial PR's lint failures without changing its test selection or merging. The PR remains open for CI and review.
