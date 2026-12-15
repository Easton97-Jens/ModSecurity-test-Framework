# Change Record: CR-20261215-maintenance-validator-repair

**Language:** English | [Deutsch](CR-20261215-maintenance-validator-repair.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-maintenance-validator-repair |
| Base revision | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |
| Date (UTC) | 2026-12-15 |

## Problem, decision and acceptance

Parent Python updater run [49430967127](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49430967127) reported a stale reviewed SHA-256 for the protected Lighttpd workflow and an unsupported shell quote in the No-CRS provisioning step. Bind the exact workflow already hardened in Framework #276; retain the complete independent source contract. Express the CR/LF rejection using shell syntax supported by the existing static parser, without relaxing the path guard. Update the stale mutation to the current -P interpreter command, and test the actual provisioning step. Derive two existing inventory digest fields and the corresponding archive digests from the changed sources; selection is unchanged.

## Commands and results

Isolated source probe: reproduced original shell failure, then validated all three composed No-CRS jobs with no Python contract violations. SHA-256 matches the hardened workflow; dedicated Lighttpd source checker reports no violations. Two mutations rejected by the digest. Six Bash CR/LF/valid-path cases passed. Generator helpers confirmed the two digest slots and unchanged retained definitions. Python syntax compilation passed.

## Security impact and limits

No permissions, validation or Quality Gate relaxed. No MRTS or gitlink update. The operator's RTK/project environment and complete native CI checks were unavailable here; evidence is from an isolated scratch source tree. Draft PR only; no merge. After checked Framework integration, the separate Parent submodule updater must carry the pin.
