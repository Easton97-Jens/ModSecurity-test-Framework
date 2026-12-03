# Change Record

**Language:** English | [Deutsch](CR-20261203-nginx-startup-hostruntime-projection.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261203-nginx-startup-hostruntime-projection |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation and problem statement

A canonical NGINX run retains a complete startup receipt. The hostruntime projection previously required a separate evidence object and remained blocked.

## Affected components and security boundaries

The projection reads retained canonical artifacts from the NGINX startup case. The archived NGINX fixtures exercise Engine MIME filtering and late safe-mode handling.

## Acceptance criteria

Only one matching native and fully validated `valid_rules_file` receipt can satisfy all six dimensions. Missing, changed or foreign evidence stays blocked.

## Alternatives considered

The existing canonical receipt validator supplies the required checks. A fresh host execution belongs to separate run acceptance.

## Implementation decision

The writer checks the manifest and artifact hashes, binds run and source identities, and uses the existing canonical validators. The record and summary identify the single startup case as their scope. The MIME exclusion fixture selects its inspected MIME types in libModSecurity. The safe fixture requires the committed-response action and retains status, rule and response assertions.

## Changed files and tests

`write-hostruntime-record.py`, `test_hostruntime_record.py`, the generated specialist selection archive, `nginx_phase4_content_type_out_of_scope.yaml`, `nginx_phase4_safe_log_only.yaml` and this English/German change record.

## Commands and results

| Check | Result |
| --- | --- |
| `python -m unittest modsecurity_connector_tests.test_hostruntime_record -v` | 35 methods passed. |
| Archived MIME and content-type contracts | 10 methods passed. |
| `update-inventory-bindings.py --check` | Passed. |
| `update-test-archive.py`, then `--check` | Specialist archive regenerated natively and verified. |
| `check-change-records.py` | Passed. |
| Retained real H1 bundle readback | PASS for its single startup case. Source artifacts unchanged. |

Commands use the Framework interpreter and explicit Framework/Parent sources through RTK. The private verification log retains the output.

### Integration against the current master

The PR228 head was confirmed read-only as `0acb35d5d7352b1ca01b19eddd7c4e70be0a027b`. The integrated branch now incorporates master `129978ea1d4ad8a44d2fe939a7ee283f935210bb`; only the generated specialist archive conflicted and was regenerated from the combined sources. The writer and existing test/fixture sources remain byte-identical to the original PR head. Inventory bindings passed their maintenance check without regeneration.

On the preceding candidate with identical writer/fixture sources, the six NGINX projection methods stopped under Framework Python 3.15.2 during fixture setup with 19 failures because their valid-rules artifacts require UID 0 while this environment uses UID 1000. The representative test failed identically with the original PR's canonical validator loaded; the ownership-validator function is unchanged. The ten MIME/content-type tests yielded nine passes and one missing-directory error at the hardcoded external analysis directory. That one method passed when a local harness relocated only its temporary fixture directory to the authorized `TMP_ROOT`, without changing assertions or security checks. This is not a full unmodified-suite PASS, and no ownership check was changed or simulated.

The current integrated tree passes canonical inventory/archive, Framework contract-catalog, documentation and diff checks. No new native host qualification is claimed. RTK and local Sonar are omitted under the explicit task waiver. Fresh SonarQube Cloud zero-issue analysis remains required on the published head; visible failed checks and repository-enforced gates remain blockers. Parent product code, its Framework gitlink and MRTS remain unchanged.

## Security impact

Missing native process observations, foreign revisions and corrupted or inconsistent artifacts prevent projection.

## Documentation and runtime evidence

The existing host run is inspected read-only. Its Parent/Framework revisions retain their original binding.

## Checks not run

A fresh native host run and hosted CI for this local change remain pending.

## Limitations and residual risk

The witness applies to the single native startup case. Full matrix, P4 and production qualification require their own evidence.

## Final diff and review status

The original replay used the historical host revision pair. This port uses the active Sonar Secrets workflow.
