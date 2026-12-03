# Traefik hostruntime and closure contract

**Language:** English | [Deutsch](20261203-01-traefik-hostruntime-closure-contract.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261203-01-traefik-hostruntime-closure-contract |
| UTC date | 2026-12-03 |
| Framework base revision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Issue or pull request | This record captures local preparation before PR delivery; current PR/CI status is recorded in GitHub and the completion handoff |
| Delivery state | Local preparation validation before PR delivery; current PR/CI status is recorded in GitHub and the completion handoff |

## Motivation and problem statement

The canonical No-CRS hostruntime writer requires explicit process, configuration,
readiness, interaction, result, and cleanup evidence. The Traefik producers and
collector previously did not preserve a complete bound object through the
finalizer. Passing selected case rows could therefore coexist with a blocked
hostruntime record.

The complete Chat07 closure also needs a closed expected set across host
variants, modes, protocols, and fixtures. The user's `NOT_EXECUTED=0` criterion
applies to that complete closure bundle. Partial profile runs retain their
existing truthful selection statuses.

## Affected components and security boundaries

This Framework change covers the Native and classic MRC1 Traefik smoke runners,
`collect-no-crs-source.py`, `no_crs_baseline.py`, the shared
`lifecycle/traefik_hostruntime.py` validator, the canonical result schema,
`run-no-crs-baseline.sh`, active source bindings, and their focused tests. The new
`chat07_closure.py` and `chat07-traefik-obligations.json` define a separate full
closure contract.

The trust boundary is promotion from raw host observations to canonical bounded
metadata. Parent connector implementation, Parent gitlink delivery, and MRTS are
separate boundaries. This Framework diff does not modify them. The Parent
Framework gitlink is unchanged; MRTS remains read-only.

## Acceptance criteria

- Publish the six hostruntime dimensions only from actual lifecycle observation
  points, with canonical run, Parent/Framework revision, host profile, selection,
  mode, and protocol binding.
- Native success follows process shutdown, upstream thread join, private socket
  cleanup, and temporary workspace cleanup. Classic MRC1 evidence follows its
  teardown and sentinel/first-byte checks.
- Reject missing, duplicate, unsafe, or conflicting collector metadata. A
  positive evidence flag cannot contradict its required detail observations.
- Preserve the bound evidence through the finalizer and its closed result
  schema; missing evidence continues to prevent a hostruntime PASS.
- Validate the complete closure against its explicit expected identity set and
  independently supplied Parent/Framework/MRTS pins. Unresolved producer
  mappings, missing proofs, stale pins, and required `NOT_EXECUTED` prevent
  completion.

These are contract and instrumentation acceptance criteria. The real host
retakes and final full closure acceptance remain open.

## Alternatives considered

Renaming missing execution statuses would hide evidence gaps. Treating one
`full_catalog` invocation as every variant/mode/protocol would merge distinct
host identities. Reusing historical receipts under new revisions would break
provenance. The selected approach preserves the partial runs and adds a bound
lifecycle projection plus a separate closed full-closure validator.

## Implementation decision

Native retains its upstream thread and defers canonical success until cleanup
has completed. Native and classic MRC1 attempt each owned teardown step
independently when an exception occurs; a cleanup error prevents PASS. MRC1
thread startup, configuration staging, and configuration hash reads are protected
by teardown handling. Native partial-setup cleanup and MRC1 marker failure after
cleanup fail closed with a FAIL receipt. MRC1 preserves all eight diagnostic
cases while projecting exactly six canonical case IDs, six matching transaction
IDs, and count 6. The shared validator accepts the actual producer output and
rejects malformed or missing cases. Both producers emit six explicit booleans
beside bounded `hostruntime_observations`. The collector admits exactly one matching Traefik
producer with known fields, variant-specific detail sets, and consistent
positive flags. Collector and Finalizer use the same exact variant-specific validation in
`lifecycle/traefik_hostruntime.py`. The Finalizer checks canonical identity and
rejects direct Native/MRC1 submissions with contradictory positive flags before
projecting the six dimensions into `hostruntime_evidence`; the result schema
allows only those known boolean properties.

The shell orchestration exports the same explicit identity to the producer and
collector. The shared `traefik_hostruntime.py` module is registered in
`connector_suite/source-map.json` with its matching active inventory digest.
Active source digests are updated without expanding the automatic 100-case
selection budget; the repository-native `update-inventory-bindings.py --check`
passes.

The initial closure registry contains 456 explicit obligation identities with
`mapping_state=unresolved`. The validator checks the complete expected set,
revision and ruleset binding, receipt hashes, and required evidence dimensions.
It checks structural dispositions against explicit conditions and receipts.
The unresolved mappings deliberately prevent a real closure PASS. A row labeled
`reviewed` cannot gain PASS or structural N/A from self-certified receipts:
without a real proof adapter, both dispositions remain BLOCKED. C-API
null-pointer/count obligations use the `contract-c-api` evidence layer. The
validator keeps `production_ready` and `full_matrix_ready` false.

## Changed files and tests

The implementation changes the two Traefik runners, collector, shell
orchestrator, canonical finalizer, canonical result schema, and active inventory
source bindings. Focused runner, collector, finalizer, and shell tests cover
cleanup order, wrong or missing identity, absent dimensions, conflicting
observations, and malformed metadata. The closure contract tests use synthetic
contract fixtures and cover closed-set completeness, duplicate rows, stale
pins, missing/false proofs, artifact tampering, and structural dispositions.
Those fixtures are unit-test data and provide no host runtime attestation.
Direct Finalizer tests cover contradictory Native and MRC1 lifecycle details.

The repository-owned `update-test-archive.py` generator refreshes
`connector_suite/reports/testing/test-selection-archive.generated.json` after
the inventory/source-map edits. Its `--check` passes. This English/German
record pair and the paired indexes document the milestone.

## Commands and results

The main agent observed the following local checks during preparation in the
changing Framework worktree. The 80-test producer result includes the final
MRC1 diagnostic/canonical case projection and setup/postcleanup failure fixes.
These checks are not validation receipts for a committed follow-up SHA.

| Command or procedure | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused Native/classic MRC1 producer cleanup tests with a short external `TMPDIR` | 0 | 80/80 tests passed after the final producer integration fixes | `t07-full-closure-20261203` local worktree |
| Focused collector helpers and direct Finalizer counterexamples | 0 | 24/24 tests passed: 22 collector tests and two Finalizer tests | Same local worktree |
| `python -m unittest discover -s tests/no_crs -p test_no_crs_baseline.py -q` | 0 | 96/96 tests passed in 208.429 seconds | Same local worktree |
| Explicit No-CRS shell-environment tests with on-demand selection | 0 | 6 tests passed | Same local worktree |
| `python -m unittest discover -s tests/no_crs -p test_chat07_closure.py -q` | 0 | 10/10 tests passed | Same local worktree |
| `python -m modsecurity_connector_ci.lib.active_test_inventory --check` | 0 | Final inventory admission passed with 100 active and 2630 on-demand cases after the producer cleanup fixes | Same local worktree |
| `make check-documentation` | 0 | Framework documentation gate passed before this record update | Same local worktree |
| `update-inventory-bindings.py --check` | 0 | Repository-native source-map/inventory binding check passed | Same local worktree |
| `update-test-archive.py --check` | 0 | Generated test-selection archive matches its repository-owned generator | Same local worktree |
| `gitleaks dir --redact=100` on the shared module | 0 | No leaks reported in the local shared-module scan | Same local worktree |
| `sh -n connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh` | 0 | Shell syntax passed | Same local worktree |

All commands use the configured Framework interpreter, explicit checkout
context, RTK wrapper, and external temporary/output roots. The final implementation diffcheck passed. Documentation and Secrets review
must be repeated after this record update.

### Local PR232/PR220 integration candidate

This local candidate combines published PR232 `05a6e1a2de249d18e3fb05f356f8226772ebd84f` with published PR220 `414d5b34d543606544535e25e797c5f24c1b6cd2`. It preserves both collector/finalizer branches, builds the canonical result once, and retains the two closed hostruntime schema forms under one `anyOf`. Traefik status readback reuses the same observation validator as finalization; HAProxy receipt validation and SPOP observer restrictions remain enforced. The inventory union contains 537 bindings, both additional sources on the same 73 offline entries, and the receipt source on the existing twelve active entries. Selection remains 80 executions/100 cases.

With Framework Python 3.15.2, 16 focused tests passed: six Traefik collector checks, two HAProxy collector checks, two existing Traefik projections, one new canonical Traefik schema/status roundtrip with tamper rejection, two HAProxy finalizer/writer checks, and three SPOP retention checks. The roundtrip uses synthetic fixtures and does not qualify a live host. This is a local integration candidate, not a merge into current master or a publication. Fresh master integration, hosted CI and SonarQube Cloud checks remain required before delivery; the separate Chat07 security follow-up is outside this candidate's edits.

## Security impact

This change strengthens evidence promotion and resource cleanup. It does not
certify connector security or remediate a Parent product vulnerability. Negative
tests exercise absent identity, missing cleanup, contradictory positive flags,
unsafe metadata, stale pins, and altered artifacts. The main agent performs the
required Secrets scans; subagents make no Sonar requests. A Gitleaks false
positive on the source mapping line was resolved by changing its layout without
rule suppression. The local redacted shared-module scan reported no leaks; this
result does not establish a hosted PR gate outcome.

## Documentation and runtime evidence

This paired Change Record is the reader-facing documentation for the contract
milestone. No new real-host retake is claimed for this follow-up worktree.
Historical receipts bound to Parent `b1128971` / Framework `b9d8d8b6` remain
historical and retain their original revisions. They are not renamed to the
current Parent or Framework master revisions.

## Checks not run

Fresh Native/classic MRC1 host retakes, a complete same-revision Chat07 bundle
with `NOT_EXECUTED=0`, direct terminal observer ACK reception, and CRS P3/P4
coverage are not yet verified. Hosted follow-up PR workflows, exact-current-head
SonarCloud Quality Gates, documentation checks after this record update, and
final delivery review were still open at the recorded local preparation
milestone. Current delivery status is recorded in GitHub and the completion
handoff.

## Limitations and residual risk

The additional Native/MRC1 cleanup gaps and MRC1 diagnostic/canonical case-count
inconsistency found during producer review are fixed and covered by the final
80 focused local tests. The actual MRC1 producer output is accepted by the
shared validator; malformed and missing cases are rejected. Real-host validation
of these paths remains open.

All 456 full-closure producer mappings are unresolved. The registry and validator
make those gaps explicit; they do not supply the missing producers or real host
receipts. Existing profile capability limits, mode/protocol coverage, ACK
observation, CRS phase coverage, and final collector/host acceptance still need
implementation or execution evidence. No production readiness or complete
matrix readiness is claimed.

## Final diff and review status

This record captures local preparation validation before PR delivery. Current
PR/CI status is recorded in GitHub and the completion handoff. Parent PR #501 is
a separate Parent-owned change and does not deliver this Framework work. The
local checks listed above passed at their recorded milestone. Subsequent edits
require reconciliation, final Secrets/diff/documentation checks, final commit
binding, and current-head CI/SonarCloud and host acceptance.

### PR #232 CI and Sonar follow-up

The CRS synchronization fixture now copies `connector_suite/` with the other
Framework sources, so the shared hostruntime validator is available in its
isolated checkout. Existing registry, identity, setup cleanup, result
finalization, and diagnostic rule preparation blocks are separated to address
the reported cognitive-complexity findings. The reported dictionary construction
and assertion forms are corrected without changing their decisions.

Chat07 root traversal now explicitly admits each POSIX directory component before
opening it. Slash, NUL, and traversal components are rejected; spaces, Unicode,
and literal backslashes remain supported. Descriptor cleanup also covers
`ValueError`: the preceding code leaked its current directory descriptor when a
NUL-containing root reached `os.open`. Three focused regressions cover valid
names, traversal/symlink rejection, and closure of every opened descriptor after
malformed input. Existing no-follow descriptor traversal remains in place.

Under Python 3.15.2, all 13 Chat07 tests, the corrected CRS fixture tests, and
both direct Native/MRC1 hostruntime projection tests passed. The first focused
123-test run had three failures and one error in three unchanged Native tests;
the same results reproduced against the original runner source. They depend on
local Unix-socket permission, directory identity, and shared-temporary-directory
permission behavior. A subsequent 43-test run had two Unix-socket permission
errors; its remaining tests passed. These runs are not full-suite PASS claims.

The user waived local RTK and local Sonar for this remediation. Fresh hosted CI
and SonarCloud checks remain required for the resulting PR head. No new host
runtime evidence or completed Chat07 closure is claimed.

### Master integration verification

Framework master `4113b27f` is integrated into this follow-up. The canonical
generators reconcile the inventory and archive while preserving all 80 active
executions and 100 selected cases. Master's Apache off-proof validation and
first-byte diagnostic capture remain intact alongside the PR's Native/MRC1
hostruntime projection. Eight existing source bindings receive refreshed hashes.

The merged tree passed 41 focused tests under Python 3.15.2, covering Chat07 root
validation and descriptor cleanup, Native/MRC1 cleanup and projection, Apache
off-proof identity, inventory maintenance, first-byte diagnostic capture and
exit precedence, and the CRS synchronization fixture. Both canonical generated
file checks, the 169-case no-CRS catalog check, the Framework contract catalog
check, shell syntax validation, and all four documentation checks passed. These
local checks do not replace the required current-head hosted CI and SonarCloud
gates or establish new hostruntime evidence.

### Independent Chat07 artifact authority

The current Framework master integration reference is
`41550612021f2141d1c7b7a400299dd12a5a9e23`, including the reviewed PR #220
HAProxy receipt changes. The prepared candidate retains the combined
HAProxy/Traefik collector, schema, and finalizer behavior.

SonarCloud marked nine findings fixed on PR head
`05a6e1a2de249d18e3fb05f356f8226772ebd84f`; S8707 remained open at the
Chat07 root-opening sink. Chat07 now requires an independently configured
`BUILD_ROOT` as its artifact authority. Both that authority and the selected
`--artifact-root` use the existing read-only `approved_runtime_root` validation.
The selected directory must equal the authority or be below it; similarly
prefixed sibling directories are rejected. The existing external-root,
ownership, permission, and configured runtime-anchor policy applies.

This tightens the CLI contract: callers must configure `BUILD_ROOT` separately
and place the selected artifact directory within that authorized area. Spaces,
Unicode, and literal backslashes remain valid within it. The checked path feeds
the existing no-follow descriptor walk; relative artifact-path validation,
regular-file checks, size limits, and SHA-256 binding continue to apply. NUL
input is rejected before opening a directory, and opening failures still close
all acquired descriptors.

All 17 Chat07 tests passed under Python 3.15.2, including missing authority,
outside and sibling-prefix roots, symlink rejection, supported POSIX names,
NUL rejection, and cleanup after both `OSError` and `ValueError`. The canonical
inventory and archive checks and all four documentation checks passed. Chat07
tests remain retained/on-demand; active selections are unchanged. The new
published head still requires its own hosted CI and SonarCloud result, including
zero open new findings. No additional hostruntime evidence is claimed.
