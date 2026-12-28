# Closed native C/C++ source profile

**Language:** English | [Deutsch](native-cpp-source-profile.de.md)

The explicit `native-cpp` source profile admits the existing Connector test
catalog against the native C/C++ product without three retired Parent inputs.
It preserves the catalog's cases and selectors and continues normal source,
hash, revision, ownership and symlink validation.

This is a Framework compatibility interface. Local validation does not establish
that a published product pin consumes it, that hosted CI passes, or that a
connector's runtime or production acceptance is complete.

## Select the contract explicitly

| Selection | Source contract |
| --- | --- |
| Unset, or `--source-profile default` | The existing canonical Parent inventory and its original source requirements |
| `--source-profile native-cpp` | An exact, externally materialized projection of that canonical inventory |

`CONNECTOR_TEST_SOURCE_PROFILE` accepts the same two values. An explicit CLI
value takes precedence over the environment. Unknown values are rejected.
The profile is not inferred from missing files, the repository name or a
successful build.

`--source-profile` is separate from `--profile`/`CONNECTOR_TEST_PROFILE`,
which identifies the logical Connector test context.
It does not select a host, Phase-4 mode, protocol or CRS policy, or enable
on-demand execution.

The exact-head NGINX composite carries the selected source profile through its
clean runtime environment and supplies it explicitly to the inventory CLI.
An unset value retains `default`. Its `nginx-hosted` selector still admits the
same two Phase-4 callback cases; this handoff does not change the inventory.

Its inventory output uses the existing runner-owned private native-fixture
directory. The descriptor reader requires read access to every ancestor;
the root-owned `0711` provisioning ancestor deliberately cannot be listed by
the runner. Provisioning temp files and host evidence retain their separate
protected roots. Directory permissions and inventory admission stay unchanged.

## Exactly three retired Product inputs

The projection removes only these registered Product source paths:

~~~text
.github/workflows/sonar-native-security.yml
.go-version
scripts/update-go-version.py
~~~

All three must belong to the canonical inventory's reviewed Product list.
If a core execution depends on one, the projection rejects that inventory
instead of weakening the core source closure.
No other absent source becomes optional.

The default profile is unchanged. It retains its original requirements and
does not silently waive a missing path.
Existing on-demand selectors and cases also remain in the native projection.
Selecting an inapplicable legacy specialist can still fail on the native
product; this profile neither skips it automatically nor reports a synthetic
PASS.

## Indexed sources and preserved selection

Schema 5 uses one zero-based source sequence:

1. The ordered fixed `source_bindings` records.
2. The ordered `connector_source_paths` entries.

An execution's integer `sources` array indexes that concatenated sequence.
Removing a Product entry therefore requires remapping later ordinals.
The projection validates the original graph, removes the three retired entries
and their references, and remaps both `executions` and
`offline_unit_exceptions` by logical path.

It preserves every remaining source, fixed SHA record, execution identity,
selector, case, group, profile and subtest field.
The 100-case core ceiling and the separate on-demand accounting are unchanged.
An empty or invalid source closure, duplicate/invalid ordinal, malformed
selector or changed selection remains an error.

The canonical inventory is not rewritten. Updating existing Framework source
SHA slots uses the normal reviewed inventory-maintenance mechanism.
The profile itself is not a digest updater.

## Private projection and admission

The projection is written only after ordinary admission has validated the
remaining sources and test definitions.
It uses a fresh private directory and a mode-`0600` JSON file beneath an
existing trusted external output authority.
Both Product and Framework checkouts remain excluded as output locations.

Declare the authority through the validated Connector facade context or
`RUNNER_TEMP`, `TMP_ROOT` or `CONNECTOR_TEST_OUTPUT_ROOT`.
For the engine directly, `--output-root` alone does not grant authority to
read an arbitrary alternate inventory.
The existing ancestry, ownership, bounded-file and no-follow checks still apply.

The existing `--inventory` input can reuse an external native projection only
when its complete decoded content matches the exact current canonical
projection. Arbitrary case, selector, source or SHA changes are rejected.
Default-profile alternate inventories remain admission-only fixtures.

Native summaries identify `source_profile` and `canonical_inventory_sha256`
alongside the projected `inventory_sha256`.
Before and after execution, the engine rechecks the canonical digest, the
projection, the selected checkout/source-map identity and bound source hashes.
A changed Product file is not rescued by the three-path retirement rule.

The engine forwards the admitted profile and projection path to children.
`CONNECTOR_TEST_SOURCE_INVENTORY` is the internal reuse path; ordinary callers
leave it unset. An inherited file still needs the same exact canonical proof.

## Invocation

Use the reviewed Framework checkout and its compatible pinned Python.
Prepare the authenticated source-checkout context first:

| Existing input | Required meaning |
| --- | --- |
| `CONNECTOR_ROOT` / `CONNECTOR_REVISION` | Explicit Product checkout and its exact selected Git revision |
| `TEST_ROOT` | The selected Framework checkout, matching the executing package |
| `CONNECTOR_TEST_PROFILE` | The existing logical test context |
| `CONNECTOR_TEST_OUTPUT_ROOT` | Existing invocation-owned output directory outside both checkouts |
| `PYTHONPATH` | Only that Framework root and its `connector_suite/` directory |

From that context, admission without test execution is:

~~~sh
python3 -P -m modsecurity_test_framework.connector \
  --connector-root "$CONNECTOR_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" \
  --test-root "$TEST_ROOT" \
  --profile "$CONNECTOR_TEST_PROFILE" \
  --output-root "$CONNECTOR_TEST_OUTPUT_ROOT" \
  --source-profile native-cpp --check
~~~

With the same context already exported, the environment form is:

~~~sh
CONNECTOR_TEST_SOURCE_PROFILE=native-cpp \
  python3 -P -m modsecurity_test_framework.connector --check
~~~

`--check` admits the full catalog but starts no selected test.
Execution uses the same validated profile with the ordinary group/case/execution
selectors and their existing opt-in rules.
These examples describe the Framework interface, not a claim that the current
published Product pin has already integrated it.

## Native Sonar contract and workflow scope

The existing core Sonar case keeps its identity. With this profile it validates
two closed manual-dispatch, master-only native Product workflows: the existing
CI scanner, or a read-only check of the public project's Automatic Analysis.
Both retain exact checkout, clean-source, project and permission boundaries.
The scanner retains its authentication and argument contract. The automatic-Gate
flow uses fixed public HTTPS API endpoints without tokens, requires an analysis
of the exact selected revision, and queries its Quality Gate by analysis ID.
Missing analysis, empty or failed Gate conditions, API errors and timeouts fail
the check. The complete reviewed workflow structure remains digest-bound;
arbitrary API scripts are not admitted.

Both `.github/workflows/sonarqube.yml` and `sonar-project.properties` remain
bound Product sources. The properties must retain the exact native project,
source/test scope and waiting Quality Gate, including its reviewed timeout.
The legacy Parent Sonar contract remains unchanged under the default profile.

Inventory snapshots cover explicitly registered files. Unknown additional
workflows do not automatically enter the source/hash closure.
Workflow-lint discovery has its own input domain; it does not imply that every
discovered YAML file is inventoried by this profile.


The native CI publisher contract admits exactly the existing native body and
its reviewed body-file correction, so the official pin handoff can precede
the dependent workflow change. The default profile retains its original Parent
publisher contract. This bounded admission does not authorize either merge.

## Local validation and remaining work

The [Change Record](../../reports/audits/change-records/CR-20261227-native-cpp-source-profile.md)
records 18 passing focused regressions and successful complete native-profile
admission against the stated published Product baseline.
The maintainer's inventory comparison found exactly five existing SHA-slot
changes and no structural, case or selector changes.

Published pin integration, hosted CI results and connector runtime qualification
remain separate work. See the [variables reference](../reference/variables.md),
[Connector integration](../connector-integration.md) and
[lifecycle matrix](lifecycle-matrix.md).
