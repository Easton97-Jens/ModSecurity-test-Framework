# Change record: closed native C/C++ source profile

**Language:** English | [Deutsch](CR-20261227-native-cpp-source-profile.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261227-native-cpp-source-profile |
| UTC date | 2026-12-27 |
| Framework base revision | 8b72efec544bbef788b11a3077645596af59466a |

The locally validated native Product baseline was
`361d99ae92ff0447a30449c60d6dc0e390128bcf`. Framework publication, Product pin
handoff and hosted CI success are not asserted by this record.

## Motivation and problem statement

The native Product removed three obsolete Parent files, while the Framework's
schema-5 inventory still required their snapshots before any test could start.
This was inventory admission failure, not observed Connector runtime failure.
The new Sonar workflow and project properties were already bound inputs.

An explicit source contract preserves the full catalog and the original Parent
default without introducing a generic exception for missing sources.

## Affected components and security boundaries

The facade chooses a closed source profile in a validated checkout context.
The inventory engine derives and admits an exact private external projection,
then rechecks its canonical basis and source identities.
The core Sonar selector uses an equally closed native workflow/property
contract when that profile is selected; the legacy contract remains unchanged.

The independent static review covered the five changed Python files and found
no concrete introduced contract/security gap. The maintainer checked inventory
deltas separately.

## Acceptance criteria

- `default` retains the existing canonical Parent behavior.
- `native-cpp` removes only the three registered retired Product paths and
  their references; both ordinal arrays remain correct.
- All 60 current core cases, all on-demand selectors/cases/groups and the
  100-case ceiling remain intact.
- Other missing, linked or changed sources still reject admission/execution.
- SHA, ownership, revision, source-map, no-follow and exact-projection proofs
  remain binding.
- Native Sonar keeps exact project, authentication, master-only, source-scope
  and waiting Quality Gate boundaries.
- Focused validation, broader compatibility, hosted CI and runtime results
  remain distinct.

## Alternatives considered

- Ignoring all missing Product sources: rejected because unrelated missing
  inputs would become invisible.
- Removing cases or selectors from the canonical catalog: rejected because
  compatibility must not shrink selection.
- Executing arbitrary alternate inventories: rejected because native execution
  requires exact canonical derivation.

## Implementation decision

The seven admitted source/generated paths have explicit LF checkout attributes.
This keeps inventory hashes identical to committed Git blobs on Windows and POSIX.
The first published candidate `5a4dd5a5778c30dbe72ca41511c97b9616de91b2`
retained CRLF worktree hashes and failed the additional committed-blob check.
That failed attempt remains recorded. The follow-up regenerates the bindings
from LF inputs and requires the committed-blob check before delivery.

The explicit `native-cpp` projection removes only:

~~~text
.github/workflows/sonar-native-security.yml
.go-version
scripts/update-go-version.py
~~~

Schema 5 concatenates fixed bindings and Product paths. The implementation
preserves fixed SHA records, remaps surviving ordinals in both arrays and
deep-copies non-source selection fields. It rejects a core dependency on a
retired input.

After ordinary admission it writes private JSON beneath an existing external
authority. Reuse through `--inventory` needs exact equality to the current
canonical projection. Later execution rechecks canonical digest, projection,
source-map/checkout identity and source hashes. Children inherit the admitted
profile and verified projection path.

The native Sonar variant closes workflow content except exact canonical Action
maintenance and checks exact project properties independently.
Independent security gates and the default Parent contract remain in force.

## Changed files and tests

Implementation and regression paths:

~~~text
modsecurity_test_framework/connector.py
connector_suite/modsecurity_connector_ci/lib/active_test_inventory.py
connector_suite/modsecurity_connector_tests/test_active_test_inventory.py
connector_suite/modsecurity_connector_tests/test_inventory_source_domains.py
connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py
connector_suite/config/testing/active-cases.json
~~~

Documentation paths:

~~~text
docs/testing/native-cpp-source-profile.md
docs/testing/native-cpp-source-profile.de.md
docs/README.md
docs/README.de.md
docs/reference/variables.md
docs/reference/variables.de.md
reports/audits/change-records/README.md
reports/audits/change-records/README.de.md
reports/audits/change-records/CR-20261227-native-cpp-source-profile.md
reports/audits/change-records/CR-20261227-native-cpp-source-profile.de.md
~~~

The maintainer's structural inventory comparison found exactly five existing
`source_bindings/*/sha256` changes and no other structural, case or selector
changes. New negative regressions cover remapping, catalog preservation,
forgery, missing/symlinked sources, changed canonical input, child profile
selection and native Sonar boundaries.

## Commands and results

These are maintainer-reported local outcomes. Context paths are omitted.
The exact broader four-module command was not retained in the earlier record;
its failed result is retained without reconstructing the invocation.

| Check | Result | Scope |
| --- | --- | --- |
| Focused three-class invocation below | PASS, 18/18 tests | Projection/admission and native Sonar negative regressions |
| Connector facade with `--source-profile native-cpp --check` | PASS | Complete admission against the Product baseline above; no case execution |
| Inventory structural comparison | Verified | Exactly five existing SHA-slot changes |
| Independent static review | No concrete introduced gap found | Five Python files only |
| Broader four-module on-demand run | FAIL: 155 tests, 8 failures, 15 errors, 2 skips | No complete native compatibility PASS |

Focused invocation in the already bound Linux context:

~~~sh
ON_DEMAND_TESTS=1 python3 -P -m unittest \
  modsecurity_connector_tests.test_active_test_inventory.NativeSourceProjectionTests \
  modsecurity_connector_tests.test_inventory_source_domains.NativeSourceProfileAdmissionTests \
  modsecurity_connector_tests.test_ci_security_workflows.NativeCppSonarContractTests
~~~

The schema-repair author ran no Git, Sonar or test command in this step.

## Security impact

This is compatibility work, not claimed security remediation.
The explicit profile adds no general missing-source fallback, case skipping or
substitute PASS. External projection admission grants no arbitrary inventory
execution. Exact source and privilege checks remain independent requirements.

## Documentation and runtime evidence

The [profile guide](../../../docs/testing/native-cpp-source-profile.md), its
German companion, indexes and variable references describe the interface.
This pair follows the Framework's own Change Record checker, not the native
Product's different heading schema.

The focused tests and admission result are local checks only.
They establish no fresh C/C++, host/protocol/CRS, Sonar or load PASS for the
native GitHub source state `40db68ea` and no published Product pin integration.

## Checks not run

- The rewritten record pair has not yet been rescanned or checked with the
  Framework schema/bilingual/link validators; main-agent verification follows
  the required scan.
- No new native host, protocol, CRS or load campaign was executed for this
  documentation repair.
- No hosted CI or production qualification was run by this author.

The broader 155-test run did execute and failed; it is not classified as unrun.

## Limitations and residual risk

The broader run remains FAIL with 8 failures, 15 errors and 2 skips.
It includes legacy Go/Envoy/workflow expectations and a selected Framework
checkout mismatch. Focused success does not waive or resolve those failures.

The native Sonar YAML uses workflow-level `contents: read`, whereas the old
Parent contract expects `permissions: {}` plus job-level read permission.
Effective read-only rights do not make those source contracts identical.
That policy/contract decision remains separate; no test is removed or weakened.

Legacy specialists remain selectable and may fail on unavailable Product
prerequisites. Extra workflows are not automatically added to the explicit
source snapshot. Retirement-set changes require review.
Published pin integration, hosted CI and complete runtime acceptance remain open.

## Final diff and review status

The pair now uses all 13 exact Framework headings and matching identity values.
Existing results, inventory-delta scope and the failed broader run are retained.
The main agent must scan and verify the four schema-repaired records before
further use. This step claims no new publication, merge or overall CI PASS.
