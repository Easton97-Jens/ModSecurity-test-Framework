# Change record

**Language:** English | [Deutsch](20261230-04-readonly-product-sources.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-04-readonly-product-sources |
| UTC date | 2026-12-30 |
| Framework base revision | `421221daff5987e164bb1a748e7fd9ff01e68c10` |
| Issue or pull request | Functional follow-up to updater run `52703584694`; delivery is owned by the integrator. |
| Apache/MTP1 checkpoint Framework base revision | `d9ece1676ca8766dd72dc4cec9593259ff8a6095` |
| Apache continuation scope | Apache functional migration continuation; separate Parent response change. |
| MTP1 qualified Parent revision | `02034754fe3927d92836903bed8fa230c722e186` |
| MTP1 qualified Framework revision | `09af377d815a7fa4bce955a19997c822cd91ed71` |
| Consolidated draft pull request | #345, base `rust`; delivery is owned by the integrator. |
| Isolated CI Parent test basis | `5c513addd5d6b3616d7f2bb5c0d740fbd295fdee`; replaces old `9ce07cd2` after 146-test CI failed with 4 assertions/8 setup errors on missing new sources and stale Sonar configuration. Only 3 SHA literals change; existing 5 setup tests and Ruff PASS. Product pins and all guards stay unchanged. Follow-up hosted c56:146tests/8setup errors because5c513 lacks the five new NGINX paths. Exactly three further CI/test SHA literals now select published Parent1064c09d57a9bff3aadb779c19247e619bf56c72; all five existing setup tests and Ruff PASS, every other workflow/test byte preserved. The separate Python-quality TLS handshake timeout is retained without installer/timeout/dependency changes. |
| Common fixture package alignment | Subsequent CI: 159 tests, 1 failure/1 error from stale libc/rustix records. Only their versions/checksums are aligned with the unchanged selected Parent lock (4 lines); all 16 fixture packages/14 registry packages/15 Parent identities and resolved dependencies verified. Both affected existing tests PASS; guards and test source unchanged. |
| Original event/JSON qualification | Parent `9ef44f6b`, tested merge `6898583b`: actual CI Rust 1.90.0/1.101.0 each passes all 569 Core tests and four new methods retaining 36 original conditions; all four tested source files byte-identical to frozen port. Matching C fixture/one recipe retired; original at Framework `dad7b7c9`. Real staged Git-index equality PASS81; all other inventory assertions retained. |
| Shared original-test dispatch | Exact eight-name whitelist replaces the previous four-name selection. Same frozen nine tests: RED10 assertions/0errors/skips, then GREEN9/0failures/errors/skips; shell syntax, AST and Ruff PASS. Actual new Cargo dispatch, full legacy Common lane and manual Python JSON decoding remain NOT_RUN. Authors retain 316+124 inputs/13 Core+1 offline; archive9895 definitions/744 sources/85 native sources, no runtime claim. |

This single record covers the Framework development series: readonly product- source admission, Apache empty-response and original P2/P4 callers, the Rust
MTP1 peer, source-membership authoring and qualified Common-test retirement. Parent implementations and qualifications are external dependencies; Parent
gitlinks, pins and MRTS remain outside this Framework change.

Status: `IN_PROGRESS`; full profile acceptance `0/9`. This existing record also tracks the MTP1 increment and qualified resource-smoke retirement.

Checkpoint sections retain their original source pairs, counts, errors and
evidence boundaries. Words such as "now", "pending" and `NOT_RUN` describe
that checkpoint; later qualifications are recorded separately. They do not
turn an earlier failure into PASS or prove a runtime result for the consolidated HEAD.

## Motivation and problem statement

The updater reached isolated product-source admission but could not read the borrowed Git checkout under the validator UID. Sanitized Git environments
removed the inherited repository exception; source-file ownership also assumed root or the current UID. The selected kernel-readonly checkout needs explicit
compatibility without changing source identity or writable-checkout behavior.

The Apache specialist adds an empty-response GET reaching response-body EOS before final commit; HEAD has different semantics. Bound actual Prefork/H1
results now exist for its separate Parent response change and Framework caller.

The MTP1 component/service lane previously required a Go test peer and Parent Go observer sources. The increment replaces that test execution path with Rust
using existing MTP1/MRC1 codecs. It is not productive middleware replacement or an actual Traefik host observation.

## Affected components and security boundaries

Framework owns `modsecurity_test_framework/connector_integration.py`,
`modsecurity_test_framework/product_contracts.py` and
`tests/connector_adapter/test_readonly_product_sources.py`.
Parent sources, gitlinks, pins and MRTS are outside this Framework change.

Framework owns the Apache caller/tests and five MTP1 files below. Parent owns separate Apache output-filter behavior and productive connector implementations.
No Parent source/gitlink, production pin or MRTS source is changed here. Root locally removed only the now-qualified Go test fixture; its historical
reference is preserved below. Productive Go middleware remains outside that retirement.
The separate resource-limit smoke retirement below changes only Framework fixture/catalogue sources; it adds no host qualification.

## Acceptance criteria

The two positive borrowed-readonly cases must pass, while writable foreign checkouts and a mismatched file owner remain rejected. Preserve existing file
mode, single-link, no-follow, size, before/after identity and complete snapshot checks. Keep default cases and selectors unchanged; the four new tests are
explicit specialists.

Preserve all 47 default Apache checks. `--empty-p4-precommit` adds exactly one
GET requiring HTTP 403, zero original response bytes seen/inspected, real EOS, three false commit flags at the native decision, one original transaction and
a confirmed handled denial. Preserve client/access/worker/cleanup and event integrity checks. Original entity and generated denial-page bytes are distinct.

For MTP1 retain typed framing, original native decisions/owner/events/P5, closed source projection, resolved-package lock checks and cleanup. Observe
current-checkout RED3 then the same three tests among GREEN13, preserving ten old methods and existing guards. Actual Rust units/builds/Clippy and component/
service runs must qualify replacement before Go-peer retirement.

## Alternatives considered

Restoring inherited global Git settings would not cover the separately sanitized native-tree path. Accepting any foreign owner would misdescribe the
selected checkout. The implementation uses the existing exact-root and kernel-readonly context instead.

HEAD cannot substitute for precommit GET, nor a rule match for a confirmed host effect. A hidden Go fallback would not replace the test dependency. A Rust
PASS line or preparation checkpoint is not compiler/service/native/Traefik proof. The required peer equivalence is now observed; Root removed only that fixture
locally and retains its exact historical Git reference.

## Implementation decision

### lighttpd Parent native test-link source metadata, 2027-01-01

This increment adds exactly two Parent paths to `source_policy.paths`:

- `modsecurity-connectors/lighttpd/build-support/host-test-link.rs`
- `modsecurity-connectors/lighttpd/tests/host_test_link.rs`

Parent owns the opt-in `native-rust-host-test-link` implementation and permanent
std-only eleven-case Cargo harness. Framework owns their declared source
membership, the two infrastructure count literals and generated Rust inventory/
availability archive. Existing admission fixtures copy registry paths and derive
membership sizes automatically; no new fixture, guard, selector or case is added.
Membership becomes 358 Parent+127 Framework=485 complete references across the same
13 Core executions and 1 offline definition. Default selection remains 70 selectors/
92 cases; `lighttpd-patched` remains one of nine public profiles.

The external Parent source projection actually passed the normal 15-library-test
run:9unchanged targets,4view methods and 2 stock/patched methods. Bounded independent
readback `9158cc36` confirms test names and genuine link inputs. Separate Parent
result `1c1c09a3` records library/test-link all-target Clippy `-D warnings` PASS;
the readback did not rerun Clippy. The original Parent aggregate FAIL from its
postprocessing count error remains retained. The same eleven parser cases
previously passed on physical Rust 1.100.1 and 1.90.0 (`9a73d87b`); execution of the
newly integrated automatic Cargo harness is a separate Parent check.

These are explicitly external Parent dependencies, not Framework native or host
qualification. Parent also reports real host/two-DSO linking (`0f23fb0d`) and a
normal native Rust-module build without the test-link feature (`9fcdb7f5`);
independent review of those outputs remains pending and no host was executed.
Runtime/native-MSRV, Rust-host consumer integration, committed-pair admission
and current-head CI remain separate. The canonical Rust membership author
`--refresh-rust-membership --apply` and `--check`, default binding `--check`,
and availability archive regeneration/`--check` all exited zero. Default
inventory bytes remain unchanged; the archive changes only the infrastructure
test's source hash. Focused Framework tests and documentation checks remain
Root work. Canonical authoring does not authenticate a published source pair. Historical 356/483 and 479-input checkpoints retain their original scope;
this metadata increment grants no product promotion. Full migration remains
`IN_PROGRESS`, 0/9. Parent gitlink/pins and MRTS are unchanged.

### lighttpd Parent owner-source metadata checkpoint, 2027-01-01

This Framework increment declares four additional existing Parent paths in the
Rust product registry:

- `modsecurity-connectors/lighttpd/src/native_patched/owner.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_slot.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_slot_tests.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_tests.rs`

Framework owns this source metadata and its derived default/Rust bindings and
availability archive; Parent owns the implementation dependency. The seven Parent files were
integrated after actual SDK/bindgen and all-target Clippy type-checking. The explicit `native-rust-host-abi2` feature
selects the modular owner attachment; the existing `native-patched` route keeps
its previous path. The nine Parent assertion methods have been type-checked
under test configuration. They have not been executed as Native9, and this is
not a Framework native test, final-link or host PASS.

Declared membership changes from 352 to 356 Parent paths; Framework bindings
remain 127. The complete source union changes from 479 to 483 across the same
13 Core executions and one separate offline definition. The infrastructure
test already contains the corresponding two count literals, 356 and 483; its
source equality/completeness checks remain. No guard, selector or test set is
changed. Default selection remains 70 selectors and 92 cases. The public
`lighttpd-patched` profile remains one of nine.

Execution and evidence for the existing default/Rust-binding/archive authors,
documentation checks, source-pair admission, Git delivery and CI remain separate
from this source metadata checkpoint.
No current committed-pair admission or hosted CI PASS is known at this
checkpoint. Earlier published-pair and 479-input evidence retains its original
historical scope. This metadata increment grants no product promotion or
Native9/host acceptance; full migration remains `IN_PROGRESS`, `0/9`.


### lighttpd host-ABI source closure, 2027-01-01

The existing Rust product registry adds all29 real files of the separately
owned Parent `modsecurity-connectors/lighttpd/host-abi/` package. This includes
its Cargo-generated lock, actual SDK generator,33provider inventory, EN/DE
guides and attribution. The Root workspace-member contract remains unchanged;
this package has its own standalone workspace. No admission schema, scope,
source guard, native-host gate, default case or selector is changed.

The closure is350Parent paths plus127Framework bindings (477total) across
the existing13Core executions and one separate offline definition. Normal
inventory/archive authors apply/check passed. The existing catalogue count
method first failed with350!=321; only its Parent-count and complete-ordinal
literals are refreshed to350and477. Its equality/completeness checks and the
70selector/92case default assertions remain. All17 catalogue/controller tests
and all22 explicitly selected membership methods pass without skips; Ruff
passes. Committed-source-pair admission remains separate delivery evidence.

The central availability archive still inventories Framework sources only.
The external Parent package's36unique unit definitions are not added as
Framework archive definitions or automatic default executions. Actual Parent
Stable evidence passes33pure/36native tests,21SDKlayouts,33exports and strict
Clippy; that library evidence does not establish a Framework Rust-host consumer,
Parent9 owner tests, final host/module link or host/profile acceptance. Full
migration remains IN_PROGRESS,0/9; Parent gitlink/pins and MRTS are unchanged.


### Public declaration-source projector

The next source increment adds the public offline projector and the unchanged
four-header declaration patch to the Parent registry:352Parent paths plus127
Framework bindings,479complete indices across the same13Core+1offline rows.
The Root workspace contract, guards and70selector/92case defaults are unchanged.
The isolated CI product basis now selects published Parent
`bf863f723340c7c13fd8c4c66d96a846596da2a1` through the same three SHA literals;
it must contain both newly registered tool/patch paths.
The new11-method module is explicitly on-demand; its frozen source first has
11errors solely for the absent API, then passes11/11without skips. Normal
catalogue/membership/projector/setup verification passes all55 methods. Ruff
passes both changed Framework tests and the Parent tool. Actual official-
archive CLI projection independently matches all340configured SDK file hashes.
A separate stdlib measurement observes217/268 executable tool lines (80.9701%
line coverage, not branch coverage); an earlier all-module trace exceeded its
time budget and proves no percentage. No dependency is installed.

The availability archive is refreshed through its existing author after the
new test is staged; these11 definitions are available, not added default cases.
The separate Parent CMake result produces59actual objects with unchanged
external sources/configuration. It proves neither Rust rebinding nor final
host/runtime/Parent9 acceptance; all such gates remain open.

### Published lighttpd CI test basis

Framework run53130842462/job164526771565 first passed248 component and84
maintenance methods, then failed the146-test isolated product step with8setup
errors: its old Parent1064c09d lacks the newly registered host-abi/Cargo.lock.
Exactly three workflow/test SHA literals now select published Parent
`a061a8507aa17145334d7faf6334228bb1a59834`. Existing five setup tests and Ruff
pass; all other workflow/test bytes remain unchanged. No product gitlink/pin,
checkout identity, validation or default-test gate changes. New hosted CI is
separate evidence; earlier failed logs remain failures.

### Readonly-source implementation

A borrowed checkout requires the actual `ST_RDONLY` filesystem flag. Its exact
root receives a command-local `safe.directory` option in both ordinary Git
calls and native tree authentication. Same-owner operation and the native object/byte-identity checks remain unchanged.

The file reader additionally accepts a foreign UID only when the file is on a kernel-readonly filesystem and its UID equals the selected readonly checkout
owner. Existing root/current-UID allowances, mode checks and source snapshots remain intact.

The ownership query consumes the already admitted directory descriptor. Git and source readers validate and open their selected roots before that query;
the helper performs no additional path selection or opening.

The fixture follows the existing `ON_DEMAND_TESTS`/`load_tests` selection
convention. Explicit execution requires root in a private mount namespace;
missing prerequisites raise `PermissionError` with `BLOCKED`. An unselected
suite or blocked context is not execution evidence. The current fixture
SHA-256 is `6d886ecf5a2094f5d83c6433ade40dd580956d0810f103d5fe488a8f592baf59`.

### Apache empty-response and MTP1 peer

The Apache native parser exposes the flag; materialization adds empty fixture
and rule `992006`; execution adds one GET. Finalization joins the actual
response-body decision, applied action and client transaction. Existing native/ catalogue assertions remain active.

MTP1 projects the original Rust host and new client in both component and service modes, replacing Go compilation/invocation. Existing MTP1/MRC1 codecs, closed
four-member Parent Rust projection plus build support, source/artifact bindings and resolved registry-package lock-subset checks remain in use. The fixture
adds explicit bin `mtp1-rust-client`; its original host remains auto-discovered
through projected `src/main.rs`. No Parent lock changes. Actual Stable/MSRV compilation and both component/service peer modes now pass
on the exact recorded pair.

The client checks real nonzero `os::monotonic_ms()` in deadline/wait instead of
an ineffective zero check on a helper falling back to one; 1s/2s bounds remain. P4 retains the original native decision and explicit Safe outcome, with original
cleanup assertions. Neither this test peer nor the service mode qualifies a real Traefik host or productive Go-middleware replacement.

### Rust membership authoring and orphan retirement: GREEN

The intentionally local RED checkpoint is `4ee1fee7`. The same frozen22
tests now pass with0 failures/errors/skips; test bytes remain05d5d0b2. Root's independent restricted stdlib measurement passes22 and covers220/235 executable
author lines (93.617%, line coverage, not branch coverage). The first coverage harness completed22GREEN but its denominator failed on a Python3.15 artificial
None line; it supplies no coverage result. The corrected separate run retains its counts and passes. No coverage dependency was installed.

New `--refresh-rust-membership` is restricted to the canonical Rust inventory.
It validates the original schema/partition, requires every old row's complete source union, validates the closed canonical registry, derives paths/ordinals
mechanically and revalidates the output. Normal/default maintenance stays
digest-only; the existing atomic replacement and eight existing function ASTs
remain unchanged. Independent functional review of author4db758a0 finds no
additional concrete defect; no source-admission guard was relaxed.

Framework removes only `tests/cargo-test.rs` from declarative product paths in
coordination with its separately owned Parent removal. The infrastructure
catalogue retains its equality/completeness assertions and updates only312→311
Parent paths and436→435 full-row indices;124 Framework bindings and14rows
remain. The CLI's ordinary digest list keeps its previous meaning; pure
membership drift has a separate SOURCE_MEMBERSHIP_DRIFT report. The tool and
this authoring workflow are documented in the existing EN/DE test-suite pair.
Official default/Rust author apply/check and archive apply/check now pass.
The derived closure is311+124 across13core+1specialist rows; Default stays
70selectors/92cases. The archive has9874available definitions/744sources and
87native sources;11new maintenance methods add availability, not automatic
execution. After actual removal39maintenance/infrastructure tests pass with
0skips, and Ruff passes for all3changed Pythonfiles. Documentation checks and
actual committed source-pair admission are next; no new native host result is
claimed. The declarative registry retains its original formatting and loses
only the obsolete final path plus its required comma separator.

### Empty Root scope: GREEN and unchanged source guards

Local RED checkpoint bf45a07a is followed by the minimal closed-policy
correction: remove only Root `tests` from PRODUCT_SCOPES and the matching
registry scopes. All35guard function ASTs remain unchanged. No directory,
source discovery, authenticated-membership, ownership or extra-source check
is relaxed; new tests/*.rs remains unregistered in both physical and committed
trees. Independent functional review finds no concrete defect. The same
new snapshot regression now passes and confirms extra-source rejection.

New authoring fixtures model obsolete product tests under the retained
`modsecurity-rs/tests/` scope. Their membership/selection assertions remain;
the size vector still exceeds the expanded budget, and its ownership-collision
vector still uses an approved-scope Framework binding. The thirteen original
methods/helpers remain AST-identical. Author4db758a0 is unchanged; its
previous220/235line measurement retains its exact earlier test identity.
Current full selection passes47tests with0errors/failures/skips, including
22maintenance,17infrastructure,7admission and1canonical unit. Ruff passes all
five changed Pythonfiles; official default/Rust and archive apply/check pass.
Availability is now9875definitions/744sources, nativeSources87. Default stays
70selectors/92cases; Rust stays13+1rows with311+124source membership. The
actual committed new-pair CLI check follows after this source checkpoint.

### Sonar configuration after Root test retirement

Actual Parent109 CI run52767016253/job163321867376 verified the bound source
then failed before analysis: sonar.tests referred to the removed Root tests
directory. Remove only that obsolete property and the unused test-inclusions
property, with matching strict workflow expectations. The same three source
roots still contain all217tracked retained Rust files, including crate-local
tests, with the same **/*.rs inclusion. The inline verifier now rejects a
missing configured source directory and a new Root test outside those scopes.
No coverage exclusion, source exclusion or scanner option is added; exact SHA,
clean checkout, official signed scanner and terminal Quality Gate stay intact.

Framework executes the real inline Python with a bounded read-only Git index
fixture. Eight methods show RED(5previousPASS/3newassertions/0errors/skips)
then GREEN8/0errors/skips; all eight method ASTs are preserved. Only the old
helper's exact property-key set changes7→5. Ruff and diff checks pass. No local
scanner runs; the ordinary next-head workflow remains the actual analysis and
Quality Gate proof. Other failing current gates are not overridden.

### Original intervention vectors and Rust Common dispatch

The Framework replaces only the old single normalization C compilation/run
block and its unused binary variable in `check-common-helpers.sh`. The two
general Make callers and all other Common checks remain. Inline Python selects
the explicit Parent manifest, `modsecurity-core`, `--lib`, `--locked`,
`--offline` and the exact `intervention::tests::framework_original_` prefix.
A listing must contain the four exact unique names; execution requires all
four distinct PASS terminals, zero failed/ignored/measured tests and a zero
process exit. Empty, missing, additional or duplicated results are rejected.
External Cargo directories are retained; automatic toolchain installation is
disabled, each stage has bounded output and a timeout. No new helper is added.

## Changed files and tests

### Readonly-source files and tests

The three Framework source/test files above and this companion record pair
form the functional change. The four regressions cover native Git/tree
identity, readonly file ownership and the two retained rejection conditions.
Cleanup unmounts the fixture before removing its temporary directory.

The official source-binding authors update the Legacy integration digest,
the two Rust Framework-source digests and the derived Legacy-inventory digest.
The archive author adds four definitions and one source:
9,842 definitions / 743 sources, preserving all previous entries. Default
case membership, selectors, source indices and product-source paths are unchanged.

### Apache/MTP1 files and qualified retirements

Apache retains `connector_native_tests/apache_native.py` and
`tests/connector_adapter/test_apache_native_lane.py`, including seven specialist
regressions for selection/materialization/parser/phase/commit/action and
transaction/client/access rejection. Original catalogue unchanged.

Exactly five MTP1 source/test files are integrated; `client.rs` is new:

- `connector_native_tests/traefik_mtp1.py`
- `connector_native_tests/fixtures/traefik_mtp1/Cargo.toml`
- `connector_native_tests/fixtures/traefik_mtp1/host.rs`
- `connector_native_tests/fixtures/traefik_mtp1/client.rs`
- `tests/connector_adapter/test_traefik_mtp1_lane.py`

Three new preparation tests stop before any external process and check
Rust-first invocation, service client projection and binding/change detection.
Their bytes remain identical between RED/GREEN; ten old test methods, eight
key guard ASTs and native rules remain unchanged. The four Rust unit methods
now execute successfully on both physical compilers, alongside strict Clippy
and actual component/service peer qualification. After both independent reviews,
Root locally removed `connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`;
its exact historical Git reference/hash is below. This task updates records only;
Root/AP-agent own archive recognition, official authors and final counts.

Qualified resource-smoke retirement changes exactly three further source files:

- Remove `connector_suite/modsecurity_connector_tests/test_resource_limits_hard_caps.c`;
  the original remains at Framework `fbe3aa8f47b50ca909d87f927c51192cbd16a28b`.
- Remove only its entry from `ci/checks/analysis/native-cfamily-recipes.py`.
- Update only the explicit native-unit count `84 → 83` in
  `tests/security_regression/test_native_analysis_boundaries.py`; retain the
  real inventory equality and every other assertion.

### Original Apache P2/P4 and shared Rust phase-release dependency

The original-case materializer is now integrated in `apache_catalog.py` and
`catalog_cases.py`, with its existing `test_apache_catalog_lane.py` suite.
The unchanged original P4 case retains rule `1100301`, its 27-byte entity and
`text/plain`; `--buffered-p4` opts into that lane. P2 was observed RED/GREEN
with 32 tests; the same final P4 suite was observed RED/GREEN with 36 tests.
After exact integration, all 36 tests pass again with zero failures, errors or
skips, together with scoped Ruff and AST checks. The old 28 methods and four
P2 methods retain their bytes. Four additional private CLI/origin/audit checks
passed during preparation. These are preparation/finalizer tests: no new
Apache process or original full-body P4 host run was executed.

The caller retains original rules and case identities. Finalization checks the
original response decision, before-commit outcome, original owner/transaction,
origin, client/access association, replay and normal P5 cleanup. The optional
content-type requirement defaults to false for other callers. Existing native
guards and the earlier exact Apache host evidence remain unchanged.

The separate Parent increment ports the optional ordered P1/P2/P3 release gate
to `modsecurity-core/src/phase_release.rs` and its `tests.rs`. Its three exact
Rust source files passed a full physical Rust 1.100.1 Core all-target build,
all 561 unfiltered library tests (including all 14 new phase-release methods),
and all-target Clippy with `-D warnings`. No tests failed, were ignored or
filtered. The separate unchanged real-Phase/module qualification passed 16
tests on each of Rust 1.100.1 and 1.90.0. Whole-Core MSRV and host acceptance
for this increment remain unexecuted. After the whole-Core Stable result,
Parent removed only its two replaced C phase-release files; this Framework
change neither removes Parent files nor supplies a host-runtime result.

The registry now declares exactly the two new Parent Rust paths. The official
author derives 316 Parent sources + 124 Framework bindings, with all 14 full
rows containing 440 indices. All 25 focused source/catalogue checks pass;
default bindings, explicit Rust membership and archive checks pass. Default
selection stays 70 selectors/92 cases, with 13 Core executions and one separate
offline definition. Availability is 9886 definitions from 744 sources, with
87 native sources and 16 preserved functions; availability is not an executed
test count. Current committed-pair source admission and delivery follow Root's
separate commit step. Production gitlink/pins/MRTS remain unchanged; full
migration acceptance remains IN_PROGRESS, 0/9.

Retained integration receipts relative to the task run:

| Receipt | SHA256 |
| --- | --- |
| `apache-originals-main-integration-v1/SOURCE_READY.json` | `7bf47f8da83e53088dc42496a2a7f0ec2a6ab3d1c83096d0b131de9005c0889e` |
| `common-phase-release-cargo-v1/result.json` (external Parent dependency) | `e00168763cfd5c61f52717127f8c76f8e8746acc7c11fc8e593002b52044a881` |

### Qualified intervention C-fixture retirement

After that qualification, the single C fixture and exactly its native recipe
entry are retired. The historical reference remains at Framework `9819285c`.
The explicit inventory count changes from 83 to 82; the existing real Git-index
equality assertion and all other assertions remain intact. That assertion passes
after staging the removal. The nine new caller-test methods remain byte-identical;
only the separate inventory-count assertion changes in their containing file.
Official authors retain 316 Parent paths and 124 Framework bindings, with
13 Core rows plus one offline exception. The generated archive lists 9,895
available definitions in 744 sources and 86 native sources. Availability and
source registration do not establish execution or full-profile acceptance.

## Commands and results

### Readonly-source checks

Evidence belongs to the current `finish-nine-profiles-20261230` task.

| Command or procedure | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Private kernel-mount namespace regression, RED | 1 | Two positive errors; both negative cases PASS. | Root regression receipt |
| Same four-case namespace regression, GREEN | 0 | All four PASS with actual readonly mounts. | Root regression receipt |
| Existing focused unit selection | 0 | 22 existing tests PASS. | Root unit receipt |
| Complete integration/admission module selection | 1 | 54 PASS; recorded-pair test errors before execution because CONNECTOR_REVISION was not supplied. | Current task test output |
| Ruff over the three changed source/test files | 0 | Three files PASS. | Root lint receipt |
| Final descriptor-bound mount and context guards | 0 | 20 PASS: four kernel-mount regressions and 16 existing guards. | Current task execution |
| Canonical Rust binding and archive checks | 0 | Both match their current source inputs. | Current task author checks |
| make check-documentation | 0 | All five documentation components PASS. | Current task documentation check |

### Apache/MTP1 and resource-smoke checks

Retained observations; this documentation update reruns no tests.

| Command or check | Exit code | Result | Evidence |
| --- | --- | --- | --- |
| Earlier Apache regression against old caller | 1 | Assertion `47 != 48`; no setup/import failure. | `finish-nine-profiles-20261230/apache-current-red.log` |
| Earlier Apache native/catalogue units and scoped Ruff | 0 | 51 PASS: 23 native, 28 catalogue; lint PASS. | Earlier Framework checkpoint |
| Bound `apache_native --mpm prefork --empty-p4-precommit` | 0 | 48 checks, 45 original native transactions, 209 original events, 45 normal P5 cleanups PASS. | v2 result/native summary below |
| Bound `apache_catalog` original `deny_response_header_marker_403.yaml` | 0 | P3 PASS; 1 original + 1 readiness transaction, 10 events, 2 normal P5 cleanups; client/access body `239 == 239`. | v2 result/catalogue summary below |
| Bound Parent Apache component tests and all-target Clippy `-- -D warnings` | 0 | 10 Rust tests and Clippy PASS, same emitted ABI target. | External Parent dependency evidence, not MTP1 validation |
| Current `python -B -P -m unittest -v tests.connector_adapter.test_traefik_mtp1_lane.RustPeerPreparation` | 1 | Genuine RED: 3 assertions, 0 errors against unchanged old wiring. | `inventory/mtp1-rust-peer/main-integration/logs/RED.log` |
| Current same module, all classes | 0 | GREEN13; 0 skips; same new test bytes. | `inventory/mtp1-rust-peer/main-integration/logs/GREEN-13.log` |
| Existing Ruff `0.17.4`, actual Framework `pyproject.toml`, `--no-cache`, two owned Python files | 0 | PASS. | Integration receipt below |
| Framework Python `3.15.3` AST/TOML and preservation checks | 0 | PASS; old methods/guards/rules retained. | Integration receipt below |
| Physical Rust `1.90.0` rustfmt, `--check --edition 2021`, host/client | 0 | PASS; parser/formatting only, no typecheck. | Integration receipt below |
| Recorded Stable/MSRV Rust-peer tests and all-target Clippy `-- -D warnings` | Exit 0 on each compiler; 4 Rust tests each, 0 failed/ignored; scoped Clippy PASS. | Peer source pair and receipts below. |
| Recorded Stable/MSRV component and product-service peer runs | Four runs PASS; 16 normal transactions / 64 original events / 16 normal P5 in total. | Signal controls counted separately; no Traefik-host qualification. |
| Independent Stable/MSRV stored-data reviews | PASS for both retained result sets; no new native execution. | Exact independent review hashes below. |
| Resource-smoke AST/scoped Ruff and exact catalogue-delta checks | 0 | Both Python ASTs/Ruff PASS; exactly 83 unique remaining sources exist; other catalogue entries/assertions unchanged. | `inventory/retirement-candidates/resource-smoke/SOURCE_READY.json` |
| Root: staged-source `NativeAnalysisBoundaryTests.test_native_inventory_matches_reviewed_recipes` | 0 | 1 PASS, 0.075 s; actual Git-index equality, no scanner/compiler. | Root execution after staging the three source changes |
| Official `build-migration-map.py --check` | Aborted | Missing historical Git blob; stopped before checking current state, no PASS. | Exact missing historical source below |

Initial `python -m ruff` lacked its module; Root supplied existing standalone
Ruff, with no installation. A private checker initially expected two explicit
bins; its assumption was corrected to existing Cargo autodiscovery without
changing product source to fit the checker.

### Rust membership authoring: RED checkpoint

The next Framework increment makes reviewed Parent source-list changes
derivable through the existing official author. Normal maintenance must stay
digest-only. This checkpoint adds eleven meaningful regressions, retaining all
eleven existing tests and their helper ASTs. Production author bytes remain
`fddea545e3ce21017557e2d9fc1099548dc1e8fae812c6351bd336e7865037a8`.

With explicit `ON_DEMAND_TESTS=1`, Framework Python3.15.3 ran
`python -B -P -m unittest -v modsecurity_connector_tests.test_inventory_bindings_maintenance`:
22 tests,24 assertion failures across subtests,0 errors,0 skips,exit1. The
existing tests and the added ordinary-digest-only control pass. A pure
membership change incorrectly returns VERIFIED and preserves the old list.
Test SHA256 is `05d5d0b2af2641203c9b723ecea395f6f05e0d7c7c4df38eb039bdf5cc50b3f3`;
Root independently observed the same RED with unchanged author/test bytes.
The first Root attempt lacked the specialist variable and skipped all22; it
is retained as NOT_RUN and provides no behavioral proof. Ruff and diff checks
pass. Implementation, GREEN, current-source admission and delivery of this
feature remain pending at this intentionally local test-first checkpoint.
No generated metadata, product source, gitlink, pin or MRTS file changes here.

### Empty retired Root test scope: RED

Actual post-removal source admission found a further contract dependency:
`tests/` was a closed required Root scope containing only the retired driver,
so no authenticated Git directory remains. On Parent7c0970a1/Frame583f5bfb,
the real selected-source CLI returns2 with `product scope is not an authenticated directory`.
The added focused test calls the real snapshot function on a complete
no-root-tests fixture and reproduces `source scope requires physical nofollow directories: tests`
in the test body (1test/1error/0skips). The intended fix retires this now-empty
Root scope from both closed policy and registry; directory, complete-membership
and extra-source guards remain unchanged, and the same test must reject a new
unregistered Rust source there. No placeholder directory/file is introduced.

Initial CLI attempts stopped on an absent output directory and on eight
preexisting private Codex plans ignored only by user-global Git settings.
Their logs remain setup failures. Exact local info/exclude entries for those
eight Markdown plans make canonical status clean; no product guard changes
or source exclusions were introduced. This is a local RED checkpoint; the
scope correction and subsequent committed-pair GREEN remain pending.

### Retired Parent test directory: Sonar-consumer RED

The delivered retirement revealed a remaining Parent CI consumer: Sonar run
52767016253/job163321867376 passed its exact-source verifier, then stopped
before analysis because `sonar.tests=tests` named the removed Root directory.
This next Framework increment adds three executable workflow-consumer
regressions. On unchanged Parent109 properties/workflow, eight tests run:
five previous tests pass, three new assertion failures,0errors/0skips. The
actual embedded workflow Python executes on bounded filesystem fixtures; only
its read-only Git index result is projected. Existing ten definitions are
AST-identical. Test SHA256
`e582afd2f9dee57d5aec0adf9b0be62c158294a1d3eb288c24fad3d8860d710f`.
No scanner or native job ran. Parent production changes and GREEN follow this
local test-first checkpoint; terminal Quality Gate and every retained Rust
source remain required.

### Original intervention dispatcher: frozen RED/GREEN

Nine tests execute the actual isolated Shell block with inert CC/Cargo stubs.
The frozen test bytes are
`7b3ac4b85e42fe57000272768f535f062bf9b94c597d137b66652ee1491adc40`.
The old block produces nine tests/ten assertion failures, zero errors/skips,
while its C stub path exits successfully; this is behavioral RED, not an
import, marker or missing-input failure. The same nine tests then pass with
zero failures/errors/skips. Shell syntax, inline AST and scoped Ruff pass.
Independent functional review
`61e0a5a4393f9c195ede762ceace59570837cea90a7f93c729e9d0e4af76b9b2`
finds no concrete blocker. These stubs are not an actual new Cargo dispatch or
a successful full legacy Common-lane run; those remain NOT_RUN here.

## Security impact

This is functional compatibility work for borrowed readonly sources. Existing
owner, mode, native identity and snapshot checks remain active. No connector
security assessment or broader remediation is claimed.

Functional migration/evidence work. Existing limits, phase/action checks,
isolation and cleanup remain active. No deeper connector assessment or C finding
is included.

## Documentation and runtime evidence

### H2 actual host qualification, 2026-12-31

Parentdd3f2899/Framework6a373347 passes two normal H2 CLI runs on both compilers:
36 HTTP,34 native transactions,162 events and34 normal P5. Real TLS1.3/h2 wire,
Strict/default-Off RSTs, HEAD, parallel/follow-up traffic and original owners pass.
Result03f8e073 and independent stored-data reviewc95b5d01 pass; kernel65534/reload,
module/SDK mappings and complete unforced cleanup are verified. All prior H3
raw evidence is unchanged. No H2 Buffered-Allow/full-profile claim;0/9 remains.

### Standalone CI producer-fixture correction, 2026-12-31

The6a GitHub247-test cohort exposes10 failures: FRAMEWORK.parent.parent includes
RUNNER_TEMP in a standalone checkout. Only synthetic caller/helper contexts are
corrected. A new real external-guard RED/GREEN regression reproduces that layout;
intentionally broad connector=work still fails the unchanged production guard.
All24 previous methods remain; all25 H2 units and248 CI component guards now pass
locally with the existing base Python and bounded short TMP; Ruff passes.

### H2 explicit qualified-build consumer, 2026-12-31

The new mutually exclusive BuildReview mode shares the complete H1 producer,
ABI, actual fresh=false Cargo receipt and SDK-loader checks. The old matrix mode
and all18 cases/20 original methods remain. Three genuine RED admission guards
plus the real077/022 projection regression are GREEN; all105 NGINX lane tests,
Ruff pass; the full CI module cohort is checked separately. Both projection units also pass as real
UID/GID65533. Actual H2 runtime and full-profile acceptance remain NOT_RUN/0/9.

### Unprivileged projection unit correction, 2026-12-31

GitHub common-structure on a24fa31a exposes two PermissionErrors: the new source
unit assumed chown privileges. A real65533:65533 source-only run reproduces this
and passes after modeling only chown plus its returned owner metadata. Real
filesystem mode/byte assertions remain, with exact requested ownership calls
added; every pre-existing test class is retained. The host/preflight code is
unchanged. Actual H3 worker ownership remains covered by the separate native run.

### Actual H3 Buffered-Allow qualification, 2026-12-31

The new normal H3 CLI passes on physical Rust1.100.1 and1.90.0, Parent2b82f642 /
Frameworka24fa31a:42 HTTP cases,40 native transactions,192 events and40 normal P5.
Buffered-Allow returns exactly18 body bytes/digest c09c17ba with its original
worker/transaction owner through precommit P4/EOS and P5. Result53551cd9 and
independent stored-data review920d67dc pass. Worker reload/mappings and unforced
cleanup are verified; all host PIDs/projections and private TLS keys are gone.
Old BLOCKED77 result26a3602e remains unchanged. H2/full profile stay open;0/9.

### H3 worker projection correction, 2026-12-31

The first new H3 Buffered-Allow invocation on Parent2b82f642/Framework978a9da0
is BLOCKED77 by worker-read preflight before host start; MSRV remains NOT_RUN.
Files already use0444, but mkdir0755 becomes0700 under umask0077. One explicit
www chmod0755 corrects this. A real execute-to-preflight filesystem test first
fails on0700, then passes both0077/0022; all101 NGINX lane tests and Ruff pass.
Private files0600, state/spool0700, worker identity and preflight stay unchanged.
Fresh H3 host qualification remains pending; full acceptance stays0/9.

### Buffered H3 Allow source checkpoint, 2026-12-31

The existing H3 lane adds one /buffered-allow location and one21st case, preserving all20 previous case-call ASTs and Streaming/Strict checks. The0700spool is owned by the configured worker; capture limit is65536. The validator requires exact complete client bytes/digest, same original native owner, precommit P4/EOS/seen/inspected bytes and one later normal P5.
The same four new methods gave real RED9 assertion failures/0errors, then private27GREEN/Ruff. Main integration passes all40 relevant tests using the existing locked Framework H3 client Python and unchanged Ruff contract. Initial base-Python40 tests had8missing-aioquic setup errors; that failed receipt is retained, no package installed. Private RED191.43s and GREEN219.63s exceed their180s timeboxes and remain recorded; no timebox PASS is claimed.
The new test module stays byte-identical; the existing H3 fixture file uses11 dictionary-only line joins to remain799lines, with its complete AST unchanged. Canonical bindings/archive are refreshed without source-file/default-selector additions. Actual21-case H3/Buffered replay remains NOT_RUN pending separate current-source/funding/Root GO. Original H1 evidence above retains its source pair; whole migration stays IN_PROGRESS0/9.


### NGINX Stable/MSRV original H1, 2026-12-31

Stable full normal FFI/36 libtests/all-target Clippy `-D warnings` PASS retains build Parent `1064c09d` / Framework `9e7ff479`, module `682bcb69` and 53 independent checks; it is not relabelled as a newer build.
MSRV `1.90.0` full normal FFI/36 unfiltered libtests/Clippy PASS: result `c1f82228`, module `ab99bb9c`, ordinary-consumer PASS BuildReview `16defc2c`; review `d54902f5` has 15 independent groups plus seven Root-completed groups in `root-completed-qualified-review-v1.json`, without an independent overall PASS.
Actual H1 on Parent `e6f4249c` / Framework `95b29e19`: eight normal CLI runs; each compiler covers five unchanged denial originals, the P1 pair plus P2/P3/P4; total 10TX/42events/10normalP5.
HTTP readiness0/native readiness0, four Origin requests, all cleanup groups0PIDs; no additional readiness transaction is included.
Result `f810d043`, Stable `0382161d`, MSRV `d60d1fe9` and independent stored host review `f0c430fe` PASS qualify this H1 run only.
All old raw data/STOPs/58keepers/partial reviews remain; the secured retired Stable Target must never again be a compiler target.
New buffered allow/replay checks, new H2/H3 runtime evidence and profile remainders stay open; full acceptance `IN_PROGRESS`, `0/9`.
Source `321+127/full448` and archive `9929/746/85` remain unchanged.

### NGINX initial-worker correction, 2026-12-31

The initial worker loop now waits for fully observed, known root/nonroot credential transitions within its unchanged eight-second and outer deadlines. It still requires exactly two workers with all UID/GID values65534. Malformed or unknown credentials, duplicate/master/extra workers and observer/PGID/master failures fail immediately. A timeout retains the latest actual mismatch; readiness, protocol and cleanup conditions stay unchanged.
The same five new regressions produced RED with eight assertion failures and no errors, then GREEN across55 tests. All35 older catalogue methods and15 original-phase tests remain byte-identical. The integrated55 tests and Ruff pass. Official bindings/archive checks pass with9929 available definitions; membership stays321Parent+127Framework/full448, with no new source file, selector or default case. External build evidence retains original Parent1064c09d/Framework9e7ff479: physical Rust1.100.1, stock NGINX1.31.11/H3, SDK3.0.19, full normal FFI build, all36 library tests and strict all-target Clippy pass. The independent53-check review and unchanged real artifact consumer with26 inputs pass. Historical DRAFT, STOP and receipt stay intact. The later Framework caller has a separate identity; MSRV, new host tests and full acceptance0/9 remain open.


### NGINX original-case materialization, 2026-12-30

The adapter preserves the original P1 pair and explicitly admits unchanged P2, P3 and buffered P4 singletons. It sends the original request body with one actual
Content-Length, records the client endpoint and materializes original response headers/body/type, rules and audit assertions. Source/artifact/lifecycle guards
remain unchanged. The new test module is explicitly bound in the Rust source contract; five separately owned Parent Rust paths extend it to321+127/full448.

Independent review found that real later-phase chains contain preceding phase_complete events. The corrected validator requires their exact ordered
phase/status/action/request prefix, then the original decision/intervention and one normal P5. It still rejects missing/extra/reordered phases and checks P4
bytes/EOS/precommit fields on the actual decision and host action.

The same15 regressions produce genuine RED7semantic failures/0errors, then GREEN15. The combined123tests and Ruff pass. Earlier wrong-module setup and
monitor private-TMP lstat failures remain retained; the corrected complete run keeps every assertion/deadline. These are source/test results, not native host
execution. Full NGINX FFI/package/host and complete-profile acceptance remain open; original YAMLs, default70selectors/92cases, pins/gitlink and MRTS are unchanged.


### Readonly-source evidence

This English/German record pair describes the same change and limitations. Kernel mount/file/Git observations are source-admission evidence; no connector
host, native transaction, protocol or lifecycle acceptance was collected.

### Bound Apache/MTP1 and retirement evidence

Apache evidence is bound to the external Parent implementation
`ab813205e5a9b6d361314d9cb2c43e510dc28cd4` and Framework
`df38935ade8ef9a1d0eea22f0e26b0abbc40519c`, physical Rust `1.100.1`,
libModSecurity `3.0.19`, Apache `2.4.72`, profile
`apache-rust-native-prefork-h1`. Both runs use DSO
`a67a6964fda00f31b63b02e2cdb14b7564d90ca342ac3d90d392836c54dff140`
and ABI identity
`e66a15ee315b183471d477271120baf6e9f7f6241db151585207f338d1f2848d`.
Summaries bind exact source digests and record Parent dirty/Framework clean; later documentation or MTP1 changes are not latest-HEAD runtime executions.

GET/rule `992006` records original response bytes seen/inspected `0`,
`eos_seen=true`, `headers_sent=false`, `body_started=false`,
`response_committed=false` at native deny, followed by HTTP 403. This does not
assert an empty generated denial page. Original P3 client/access body lengths are 239/239. Both runs complete cleanup: master exit 0, process group gone,
worker projection removed, echo backend stopped. The preserved first supervisor
attempt was setup STOP (`TypeError`) before any child, not a product FAIL/RED.

Private receipts relative to `finish-nine-profiles-20261230/`:

| Receipt | SHA256 |
| --- | --- |
| `apache-native-stable-prefork-v2/result.json` | `903a2d6524ccfe06d8c2415adaa1a70b03400613b1794ba295dc8a79f3bf38de` |
| `apache-native-stable-prefork-v2/output/native/apache-native-h9zt5lgf/summary.json` | `61dc97bbaffca1daac65f5c09748fe67786148911c7797680c2d346e9896c663` |
| `apache-native-stable-prefork-v2/output/catalogue/apache-native-4sag37f3/summary.json` | `17d07c1f74737b4bdd6523eb9f82b9bac4bc4306cacaed4392c1374da3a7ed25` |
| `inventory/mtp1-rust-peer/main-integration/SOURCE_READY.json` | `c9313bba7849b72893774a731648d55c5aa89cb95b699784d8f7ee1caf271c80` |

These earlier Apache runs do not validate MTP1. Its Python preparation checks
remain a separate layer; its later actual peer qualification follows below.

The Rust MTP1 component/service peer is qualified on the separate recorded Parent `02034754fe3927d92836903bed8fa230c722e186` / Framework
`09af377d815a7fa4bce955a19997c822cd91ed71` source pair, with SDK `3.0.19`.
Stable physically uses Rust `1.100.1` / LLVM `23.1.5`; MSRV uses Rust `1.90.0`
/ LLVM `20.1.8`. Each compiler passes the four `mtp1-rust-client` Rust tests
(0 failed/ignored) and warnings-denied `mtp1-peer-fixture` all-target Clippy.
Each compiler also passes both component and actual product-service peer mode: each run has 4 original native transactions, 16 original events and 4 normal
P5 cleanups. Across these four runs: 16 normal transactions, 64 original events,
16 normal P5 cleanups.

Each normal service run records 13 observer frames and 2 expected EOF observations. Its separate admission/signal controls are not normal-run counts:
each compiler has one signal-control transaction with 4 events on its error/cleanup path and native P5 cleanup. These two controls remain separate from the
16/64/16 total. All recorded owned processes, sockets and worker projections
are gone at completion. Independent stored-data reviews pass for both compiler runs; these readbacks are not additional native executions.

The summaries bind Parent Rust source digest
`554b3b13fc0dbfb246318f93d6537f39791849a600b766425129c4fd1d5ec621`
and Framework source digest
`946a49fa07e44a7e41e1e422ede3bb251d9ccb5949f29fe64f9e89f7d2714b73`,
recording Parent dirty/Framework clean. This is peer-contract qualification of those snapshots, not a clean/latest-HEAD or actual Traefik-host result.

After both qualifications and independent reviews, Root locally removed only
`connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`.
Its original bytes remain at historical Framework Git reference
`09af377d815a7fa4bce955a19997c822cd91ed71:connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`,
SHA256 `ae31180b603b802ed4fb9bed047c91103ea6ea77d25b906dd799fe622bea4a7a`. This closes that test-peer replacement gate; productive Go middleware, actual
Traefik host acceptance and all nine-profile completion remain open. No current source-delivery or later-HEAD runtime result is inferred.

| Peer receipt | SHA256 |
| --- | --- |
| `traefik-rust-peer-stable-v1/result.json` | `6139692ac01fa8f4558ca3945f27b412f24d86f886af87b308413364e62777a6` |
| `resources/mtp1-stable-independent-data-review.json` | `a78223aa279e95f2d09c68bbec2d3837eb5490268c11aaaf2eaa07851be69551` |
| `traefik-rust-peer-msrv-v1/result.json` | `491395b59d90bba1dfa2df300017431a0a2270965632dd2fdacc98015715b5ac` |
| `resources/mtp1-msrv-independent-data-review.json` | `4419720b958f03858fea34dc93588f9bf0cf783353ddbc7dcfbada657c57e4d8` |

### Qualified resource-limit smoke retirement

The removed manual C smoke had no active functional caller; filename tracing included workflow YAML. Its default-valid/five-cap-plus-one and default-config
assertions are covered by existing Rust tests:
`resource_limits::tests::defaults_are_the_limits_ceilings`,
`resource_limits::tests::validate_requires_every_field_in_one_to_ceiling` and
`config::tests::default_is_c_init_and_defaults_fill_it`.
Existing push CI [52730684124](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/52730684124) on Parent `02034754fe3927d92836903bed8fa230c722e186` records these three tests
PASS on Stable and MSRV (jobs `163199162473` / `163199163031`). Current replacement blobs match that commit; this is reused observed proof, not another Rust run.
The catalogue reduction follows that replacement evidence. The preserved real catalogue/index test subsequently passed after Root staged the exact retirement.
The source receipt is `a1fdf48d9a2937e1812dd508ed1cac882ec37965bc4a26637dbc13faa62d8c39`.

### Authenticated retirement checkpoint

Actual CLI source admission passes on Parent
`7c0970a1a5ab6d5af1fa551aa693575ac6034866` and selected Framework
`c74759603dc4d93bc947d464e2ee3a04fe8a59c5`, using explicit exact development
revision, `rust-product-v1` and `--check`. It admits13core cases and1separate offline definition, selecting13cases/13executions; admission SHA256
`bf456257c98e87abd400366cb92616a6e9945d1eba1bd65f0349a92070446c5e`.
This validates sources/catalogue, not native execution or a profile. The production gitlink remains42f34b33 and still requires its separate workflow.

The strict check first found24public source files in the task-owned Parent checkout with private-umask permissions. All311contents were blob-identical.
Root restored only their exact Git-recorded644/755modes, with per-file identity/hash rechecks; no original-user checkout or source bytes changed.
Mode validation remains strict. All47focused units, Ruff, canonical authors/ archive and five Framework documentation checks pass; Parent bilingual and
record checks also passed. Full migration remainsIN_PROGRESS,0/9accepted. Further documentation heads preserve this exact source-proof identity.

### Parent buffered-response dependency and source-closure preparation

The separately owned Parent increment integrates eleven Apache Rust files, including new `modsecurity-connectors/apache/src/buffered.rs`,
`modsecurity-connectors/apache/src/buffered/tests.rs` and
`modsecurity-connectors/apache/src/ffi/buffered.rs`, plus the paired Apache
README update. The new response mode is opt-in buffered with an explicit bounded capture limit; default streaming and native engine limits remain unchanged.
This Framework increment declares the three real new Parent paths; it does not
supply an Apache host caller or a new runtime qualification.

As an explicitly external dependency, Parent's actual isolated v4 qualification
uses Parent `473098e2863d36e2c58f1f38990d8fc375884478` / Framework
`2a906c39591068317d5b058005f9d89caa744634` plus full patch SHA256
`6c498b96fa7e8062e23bc872037d3353da391227a10961b68ae86a2f05114811`.
The eleven integrated Parent Rust files are byte-identical to that snapshot;
the README change is documentation follow-up. The previous v3 candidate had
build and all 30 library tests PASS but a real Clippy STOP with two immutable-loop
conditions. V4 replaces only those two APR-mutated ring traversal conditions
with fresh head reads and explicit sentinel breaks, without suppression or
changed loop bodies. All 30 test definitions remain byte-identical.

Physical Rust/Cargo/rustdoc `1.100.1`, Apache SDK `2.4.72` and external
libModSecurity `3.0.19` ran these commands with exit 0:

```sh
cargo build --locked --offline -p modsecurity-connector-apache --all-targets --message-format=json-render-diagnostics
cargo test --locked --offline -p modsecurity-connector-apache --lib --message-format=json-render-diagnostics
cargo clippy --locked --offline -p modsecurity-connector-apache --all-targets --message-format=json-render-diagnostics -- -D warnings
```

Parent's all-target build, 30 library tests and all-target Clippy with warnings
denied pass; tests have 0 failures, 0 ignored and 0 filtered. The four concrete
transport-status regression methods are actually included:

- `buffered::transport_rejection_tests::done_routes_each_real_transport_decision_to_abort`
- `buffered::transport_rejection_tests::done_does_not_make_another_terminal_action_a_success`
- `buffered::transport_rejection_tests::other_negative_and_nonterminal_statuses_stay_errors`
- `buffered::transport_rejection_tests::http_replacements_keep_the_existing_status`

The bounded run took `49.103774 s` and all task-owned children exited.
Result SHA256: `0eea5b216d63fb3cb6e58289774564703f9851ba03067c0105aeb688ef14db6f`.
Parent module SHA256: `334bb974af50d2b085f6983bfe0664cd33f64eacf52c2caa6aa693307ffa034f`.
Parent test ELF SHA256: `8e8480a22130b056a75c3c86321ad77f3c013fe8db4699d94463ff1645a2d953`.
These are Parent build/unit/Clippy artifacts, not Framework host evidence.

Canonical Parent membership changes311→314. The intended derived closure is
314 Parent + 124 Framework bindings, with 14 complete rows of 438 indices. Official
inventory/archive refresh and actual admission of the new committed source
pair are separate pending checks; this subsection claims neither as PASS.
Default 70 selectors/92 cases and 13 core + 1 offline remain unchanged. No production
gitlink/pin or MRTS update is inferred from this declaration.

No new Apache host/original full-body P4, Worker/Event, full new-change MSRV,
protocol or load result is claimed. Existing host evidence keeps its earlier
exact source pair; the complete profile remains open and migration acceptance
stays IN_PROGRESS, 0/9. Source integration and a passed Parent build do not close
that runtime or combination-admission gap.

### External Parent qualification: original intervention vectors

Parent `5c513addd5d6b3616d7f2bb5c0d740fbd295fdee` adds four test-only Core
methods preserving all 41 original intervention-normalization vectors. Its
production code and ten previous normalization tests remain byte-identical.
The observed physical Stable all-target build, all 565 unfiltered Core tests
and Clippy with `-D warnings` pass; no tests failed, were ignored or filtered.
The original supervisor result retains overall STOP at a subsequent Cargo
dep-info timestamp check. Independent review
`b56bc70c70286408363ecd353ab02521504f427c9ea125b69039d077bcbd949a`
confirms source, artifacts, stage logs and cleanup; the additional sidecar has
unchanged bytes/hash/mode/inode/link count. This is code-test qualification,
not an altered supervisor outcome or a host-profile result.

Parent Rust CI run `52811779793` passes both compiler jobs. The actual Rust
`1.90.0` job passes all 565 Core tests with zero failed, ignored or filtered
tests; each of the four original-vector methods occurs once. CI tests merge
`cc421f38caa0b1b27b1dcc7046aa24e4ae00982c`; its intervention source is byte-identical
to Parent `5c513add`. This qualifies the test source without claiming a host run.

### Bounded Apache startup observation

On Parent `9ef44f6b` / Framework `5de8b419`, the new Rust module build, loader and configuration controls passed. The original P2/P4 host attempt stopped before its five cases: the single post-readiness observation sampled one worker before its initialization completed. All four native cleanup observations passed; the original FAIL/STOP receipts remain unchanged.

`apache_startup.py` now retains the existing shared eight-second deadline and one successful readiness HTTP transaction. It waits only for valid startup worker-count/credential transitions; the unchanged strict verifier accepts the final workers. Unrelated errors, invalid observations and dead masters fail; timeout retains the last actual worker failure. All other 30 function ASTs, including existing worker/reload guards, are unchanged.

The same final 14 new behavioural tests produced genuine RED against the extracted old behaviour, then GREEN in the 73-test suite, with no failures, errors or skips; Ruff passed. Earlier fixture failures and one existing asynchronous P4-origin fixture failure are retained separately. The final suite passed that existing test too. The subsequent actual host run on Parent9ef44f6b/Framework7b048479 passes all five originals through three normal CLI lanes in94.133s:8TX/36events/8normalP5/8owner-access joins including three readiness transactions. P2 offers26B/EOS with inspected0 and403; P4-Deny27B→403 and Allow24B exact replay both finish before commit. All three lanes share ABIe66a15ee/modulec3441547 and complete cleanup. All23 retained executable/project products keep their hashes/modes. Resultc2a3fb91 and independent stored-data review0bb1b25c pass. This qualifies Prefork/H1 on physicalRust1.100.1/Apache2.4.72/SDK3.0.19; further MPM/MSRV/protocol/load and full profiles remain0/9. Root owns canonical source membership, delivery and the separately supervised host continuation. The two new Framework inputs extend the explicit contract to 126 Framework plus 316 Parent sources, with complete 442-input unions. CI ran 159 admission tests: 158 passed and the old fixed 124-input expectation failed. The existing test now requires exactly 126/442 and both real startup-file digests; its actual focused rerun and Ruff pass. Default selectors and cases remain unchanged.

## Checks not run

### Readonly-source checkpoint: checks not run

Hosted CI and updater replay remain `NOT_RUN` at this snapshot. The recorded-pair
test has no behavioral result from the unconfigured invocation above. No
connector-host acceptance, coverage percentage or full-migration completion
is claimed.

### Apache/MTP1 checkpoint: remaining checks

MTP1 four-unit/Stable/MSRV/strict-Clippy/component/service peer gates now pass
for the recorded pair. They are no longer NOT_RUN. Actual Traefik host, productive
middleware, full native-UDS/external-API and complete profile acceptance remain
open; no buffered downgrade was selected. Apache Worker/Event and MSRV at its
response-source checkpoint, further original P2/P4 and broader profile checks
remain NOT_RUN.

The earlier archive-recognition checkpoint includes direct Rust fixture tests
without automatic selection: genuine RED then the same eight Python tests GREEN,
Ruff/AST PASS. The 13 peer Python tests passed after Go removal, as did the five
standalone Framework documentation checks and Parent bilingual/link/record-schema
checks. The first Parent bilingual invocation lacked CONNECTOR_REVISION and
stopped before checking; its explicit0203/09af invocation passed. These remain
earlier observations, not reruns for the resource-smoke change.

For this retirement, official Legacy bindings change only the two source-SHA
slots for recipes/test; derived Rust bindings change only the Legacy-inventory
digest. The current generated archive records 9863 definitions in744 sources,
including four MTP1 Rust tests, and native-C count87 instead of88. Default70
selectors/92 cases and Rust13 selectors/13 cases remain unchanged. Historical
SourceMap/migration-baseline inputs are unchanged. Final current source/archive/
schema checks, documentation and delivery/current-head CI remain Root-owned and
pending; no future PASS is claimed.

The official migration-map check stopped before its current-state check because
historical Git blob
`ec18f9e92286379a2410e917f76e6a5502675804:connectors/traefik/native_middleware/strict_h1_test.go`
is unavailable. This is an open historical-evidence gap, not PASS or a current
source verdict. No new native execution, coverage, full migration, merge or
later-HEAD runtime result is inferred.

## Limitations and residual risk

### Readonly-source limits

The first hosted lint run detected the additional Legacy integration binding;
its official author and the derived Rust binding were then refreshed. The
focused results cover the selected borrowed-readonly path. A hosted
updater replay must still confirm the complete integration. Prerequisite
failure remains `BLOCKED`, and a disabled specialist selection is not PASS.

### Migration checkpoint limits

The bounded Rust peer replacement is qualified and its Go test fixture is
locally retired, with original bytes retained by Git reference. That success
is not actual Traefik hosting, productive middleware or complete-profile
parity. Apache P3/empty-GET results retain their original pair and do not close
other MPM/compiler/protocol/profile gates. Later source/archive/record changes
need their own delivery/checkpoint evidence. The counted C-family/Go/include
remainder after qualified Go-peer/C-smoke retirement is271 paths: Parent123 +
Framework148. Active productive Go/Lighttpd host work and full acceptance0/9
remain open; the missing historical migration-map blob is not resolved here.

## Final diff and review status

### Readonly-source review

A bounded static review checked the two Git paths, file/snapshot preservation,
direct callers and unittest cleanup. The earlier discovery concern is addressed
by the current specialist gate. The source and generated-field comparison
retains all existing selection contracts. No hosted CI or merge result is
claimed here.

### Migration-series review

The existing bilingual record identity is preserved. The bounded MTP1 peer
compiler/component/service gates are closed on their exact recorded source
pair; the qualified local Go-fixture removal is recorded separately from
unproved actual Traefik/productive middleware/full-profile acceptance.
Apache evidence retains its original source pair and scope. Root owns current
authors, documentation, Git/delivery and CI. Status IN_PROGRESS, full acceptance 0/9.

The isolated CI test setup now selects published Parent commit
`ca0066d4b82eb744bf0627804ec4c88a78876eec`, which contains both new source paths. This changes
only the Framework test basis; Parent production gitlink and version pins remain
unchanged.

### Rust-host review consumer and import adapter, 2027-01-01

The public Framework now has a separate build-only Rust ABI-2 reader, its
SHA-pinned JSON contract and a focused dispatcher in the existing patched lane.
All 47 original reader methods and 11 existing lane methods are preserved.
The complete 69-method run passes without failures or skips. Eight new reader
methods cover ordinary-archive retention, exact 33 undefined export roots,
unique actual text-symbol evidence and relative object argument ordering; three
new lane methods exercise explicit dispatch. The legacy branch and shared
compiler/SDK/preflight/configuration gates remain unchanged. Scoped original-
source line coverage is 724/726 (99.72%) across the two new modules, not branch
or native coverage. Ruff and format checks pass.

Parent tools/build-rust-host-abi2.py imports only an explicitly digest-selected
existing complete review. It uses the actual Framework context/source binding
and complete reader twice, preserves the exact review bytes and historical
producer references, and publishes atomically without overwriting. It never
mints stage receipts, compiles or starts a host. Its 23 synthetic tests pass
after genuine RED; scoped line coverage is 146/147 (99.32%), with Ruff and
format checks passing. This is source/test qualification, not an actual import
of the product evidence graph.

Source membership now explicitly includes the Parent adapter and all three
consumed Framework reader/contract files: 359 Parent + 130 Framework = 489
inputs in every existing Rust core/offline row. The 13 core cases, separate
offline case and default 70-selector/92-case selection remain unchanged.
Official inventory and archive authors refresh the corresponding metadata.
Production gitlink, dependency pins and MRTS are unchanged.

The actual separate host-ABI library passes normal offline Rust1.90.0 runs
33/33 pure and 36/36 native, plus all-target Clippy with -D warnings. Result
4a4591df and independent review9c020be6 bind the tests; Clippy result345440c6,
raw log682c468f and independent review2dcea037 bind the successful follow-up.
Earlier resource failures remain retained. These results do not qualify MSRV
Parent15, an MSRV archive/host or a full profile.

A genuine new host/two-DSO link records actual cwd and controller-call-envelope
wall times: three GNU links and three NM processes exit0 and are reaped.
Resultfb2ebc56 and independent actual review61c7a33c confirm exact56/1/1 object
groups,33Rust exports,20genuine C aliases, originalmain and two DSO loader
entries. Original inputs and prior artifacts remain unchanged. The separate
Rust module was copied byte-identically to the common module directory
(staging118fe57f); no host was executed.

Actual typed evidence import remains open. The old module619c4a1d has the same
105 production Rust/build sources, but the new public integration test changes
the complete current Rust source set. Revieweda75f53 confirms that distinction:
the strict consumer requires a fresh normal --lib producer receipt rather than
restamping the old whole-source identity. A fresh-target forecast already
contains238.93MiB of actual production dependency closure, before compiler
transients. No underfunded build is started and no storage/quality guard is
weakened. Independent live no-CRS provenance and real host/original-case/profile
acceptance remain separate prerequisites. Full acceptance is still0/9.

The isolated Framework CI guard fixture now uses the published Parent e6f4591c. This is a test basis; production gitlink and pins remain unchanged.
