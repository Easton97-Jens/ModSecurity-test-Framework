# Change record

**Language:** English | [Deutsch](20261230-05-apache-empty-p4.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261230-05-apache-empty-p4 |
| UTC date | 2026-12-30 |
| Framework base revision | `d9ece1676ca8766dd72dc4cec9593259ff8a6095` |
| Issue or pull request | Apache functional migration continuation; separate Parent response change. |

Status: `IN_PROGRESS`; full profile acceptance `0/9`. This existing record also tracks the MTP1 increment.

## Motivation and problem statement

The Apache specialist adds an empty-response GET reaching response-body EOS
before final commit; HEAD has different semantics. Bound actual Prefork/H1
results now exist for its separate Parent response change and Framework caller.

The MTP1 component/service lane previously required a Go test peer and Parent
Go observer sources. The increment replaces that test execution path with Rust
using existing MTP1/MRC1 codecs. It is not productive middleware replacement or
an actual Traefik host observation.

## Affected components and security boundaries

Framework owns the Apache caller/tests and five MTP1 files below. Parent owns
separate Apache output-filter behavior and productive connector implementations.
No Parent source/gitlink, production pin or MRTS source is changed here. The Go
test fixture is retained pending equivalence; no Go source is deleted.

## Acceptance criteria

Preserve all 47 default Apache checks. `--empty-p4-precommit` adds exactly one
GET requiring HTTP 403, zero original response bytes seen/inspected, real EOS,
three false commit flags at the native decision, one original transaction and
a confirmed handled denial. Preserve client/access/worker/cleanup and event
integrity checks. Original entity and generated denial-page bytes are distinct.

For MTP1 retain typed framing, original native decisions/owner/events/P5,
closed source projection, resolved-package lock checks and cleanup. Observe
current-checkout RED3 then the same three tests among GREEN13, preserving ten
old methods and existing guards. Actual Rust units/builds/Clippy and component/
service runs must qualify replacement before Go-peer retirement.

## Alternatives considered

HEAD cannot substitute for precommit GET, nor a rule match for a confirmed
host effect. A hidden Go fallback would not replace the test dependency. A Rust
PASS line or preparation checkpoint is not compiler/service/native/Traefik
proof. Keep the original Go fixture until equivalence is observed.

## Implementation decision

The Apache native parser exposes the flag; materialization adds empty fixture
and rule `992006`; execution adds one GET. Finalization joins the actual
response-body decision, applied action and client transaction. Existing native/
catalogue assertions remain active.

MTP1 projects the original Rust host and new client in both component and service
modes, replacing Go compilation/invocation. Existing MTP1/MRC1 codecs, closed
four-member Parent Rust projection plus build support, source/artifact bindings
and resolved registry-package lock-subset checks remain in use. The fixture
adds explicit bin `mtp1-rust-client`; its original host remains auto-discovered
through projected `src/main.rs`. No Parent lock changes. Actual Cargo acceptance
is still unobserved.

The client checks real nonzero `os::monotonic_ms()` in deadline/wait instead of
an ineffective zero check on a helper falling back to one; 1s/2s bounds remain.
P4 retains the original native decision and explicit Safe outcome, with original
cleanup assertions. Neither this test peer nor the service mode qualifies a
real Traefik host or productive Go-middleware replacement.

## Changed files and tests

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
key guard ASTs and native rules remain unchanged. Four Rust unit methods are
defined but **NOT_RUN**. `rust_peer_test.go` remains unchanged until actual
qualification. Root owns official metadata/archive authors after freeze;
this task edits neither generated outputs nor selectors.

## Commands and results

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

Initial `python -m ruff` lacked its module; Root supplied existing standalone
Ruff, with no installation. A private checker initially expected two explicit
bins; its assumption was corrected to existing Cargo autodiscovery without
changing product source to fit the checker.

## Security impact

Functional migration/evidence work. Existing limits, phase/action checks,
isolation and cleanup remain active. No deeper connector assessment or C finding
is included.

## Documentation and runtime evidence

Apache evidence is bound to the external Parent implementation
`ab813205e5a9b6d361314d9cb2c43e510dc28cd4` and Framework
`df38935ade8ef9a1d0eea22f0e26b0abbc40519c`, physical Rust `1.100.1`,
libModSecurity `3.0.19`, Apache `2.4.72`, profile
`apache-rust-native-prefork-h1`. Both runs use DSO
`a67a6964fda00f31b63b02e2cdb14b7564d90ca342ac3d90d392836c54dff140`
and ABI identity
`e66a15ee315b183471d477271120baf6e9f7f6241db151585207f338d1f2848d`.
Summaries bind exact source digests and record Parent dirty/Framework clean;
later documentation or MTP1 changes are not latest-HEAD runtime executions.

GET/rule `992006` records original response bytes seen/inspected `0`,
`eos_seen=true`, `headers_sent=false`, `body_started=false`,
`response_committed=false` at native deny, followed by HTTP 403. This does not
assert an empty generated denial page. Original P3 client/access body lengths
are 239/239. Both runs complete cleanup: master exit 0, process group gone,
worker projection removed, echo backend stopped. The preserved first supervisor
attempt was setup STOP (`TypeError`) before any child, not a product FAIL/RED.

Private receipts relative to `finish-nine-profiles-20261230/`:

| Receipt | SHA256 |
| --- | --- |
| `apache-native-stable-prefork-v2/result.json` | `903a2d6524ccfe06d8c2415adaa1a70b03400613b1794ba295dc8a79f3bf38de` |
| `apache-native-stable-prefork-v2/output/native/apache-native-h9zt5lgf/summary.json` | `61dc97bbaffca1daac65f5c09748fe67786148911c7797680c2d346e9896c663` |
| `apache-native-stable-prefork-v2/output/catalogue/apache-native-4sag37f3/summary.json` | `17d07c1f74737b4bdd6523eb9f82b9bac4bc4306cacaed4392c1374da3a7ed25` |
| `inventory/mtp1-rust-peer/main-integration/SOURCE_READY.json` | `c9313bba7849b72893774a731648d55c5aa89cb95b699784d8f7ee1caf271c80` |

The new MTP1 files were not validated by these earlier Apache runs. MTP1 Python
units prove preparation/receipt handling only, not compilation of its four Rust
tests or actual component/service/native/Traefik traffic.

## Checks not run

Four MTP1 Rust tests, Stable `1.100.1`/MSRV `1.90.0` compilation and Clippy,
actual component and `--service` runs remain **NOT_RUN**. Original frame counts,
native owner/phase/P5 events, deadlines/drain/TTL and process/socket cleanup need
exact-source Rust-peer receipts. Actual Traefik host/productive middleware
acceptance remains open. Full native-UDS functionality is preserved; no buffered
downgrade is selected.

Apache Worker/Event and MSRV at this response-source checkpoint, further
original P2/P4 catalogue cases and broader profile acceptance remain NOT_RUN.
Root verified the unchanged default source bindings and refreshed only the
MTP1 caller digest through the official Rust-inventory author. The official
archive now records 9852 available definitions/743 sources, not executed tests.
All five standalone documentation checks pass. Hosted CI and actual Rust-peer
execution remain pending. No new build/native run was performed for this
documentation update. No coverage, Go retirement or full-profile completion is claimed.

## Limitations and residual risk

Rust syntax, preparation wiring and codec reuse do not establish executable
peer equivalence. Retain Go until actual Rust compiler/component/service and
original-event/cleanup obligations pass. Apache's bounded P3/empty-GET results
do not close other MPM/compiler/protocol/profile criteria. Historical results
retain their actual sources and evidence layers.

## Final diff and review status

One existing EN/DE record is extended; identity and original catalogue remain.
Five MTP1 sources remain frozen after observed RED/GREEN and source checks.
Root owns official authors, documentation checks, source checkpoint, funded
Rust/native validation and delivery. Status `IN_PROGRESS`, full acceptance `0/9`.
