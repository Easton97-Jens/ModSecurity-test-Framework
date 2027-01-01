# Test ownership and the Framework interface

**Language:** English | [Deutsch](connector-test-suite.de.md)

Current scope, 2026-12-29: nine canonical profiles, HAProxy HTX retained,
full-profile acceptance **0/9**. Current selection/source counts are recorded in
the HTX-only retirement checkpoint below; dated counts remain historical.

## Incoming rust-base integration checkpoint, 2026-12-27

The incoming legacy C inventory selected77 execution selectors expanding to100 cases, under
the unchanged cap of80 selectors/100 cases. That rust base adds real host
controls and explicitly documents five offline exceptions. Older80/100 snapshots
below describe their recorded checkpoints.
Python is pinned to3.15.3. After integration,245 focused native/direct-execution/
source-projection/isolation guards pass on that actual interpreter. This does
not repeat the historical host runs or qualify the then ten unfinished full profiles.

At the subsequent Sonar workflow cleanup checkpoint, the Legacy selection was
75 selectors/98 cases under the same cap; it is now 70 selectors/92 cases. The separate Rust contract below has
thirteen core cases and one on-demand specialist; it does not select the Legacy
C catalogue.

The Framework owns Common and connector tests, fixtures, fault modules, test
adapters, selection and inventories, provisioning, orchestration, collection,
correlation, validation and report generators. This includes checks of Connector
Makefiles, workflows and repository contracts.

The Connector owns productive Common and connector code, modules, services,
response companions, configuration, build dependencies, installation, packaging
and deployment. Root/component Make targets and CI entrypoints call the pinned
Framework. Productive Envoy launchers live in `connectors/envoy/scripts/`;
productive rule selection requires an explicit rules file.

The dependency is Connector → Framework. The Framework has no Connector
submodule. `tools/MRTS` has its own pinned source and integration boundary.

## Source and selection contracts

`TEST_ROOT` selects the Framework checkout. `CONNECTOR_ROOT` selects the
product checkout, and `CONNECTOR_REVISION` must match its exact Git HEAD.
`CONNECTOR_TEST_PROFILE` selects the profile. `CONNECTOR_TEST_OUTPUT_ROOT`
must already exist outside both checkouts with trusted non-symlink ancestry.
Connector tests reject missing or invalid product inputs. Framework-only
self-tests use their own source context.

The default legacy selection authority is
`connector_suite/config/testing/active-cases.json`. Inventory admission rejects
more than 100 standard cases. Read the selected inventory for its current
standard and on-demand counts. Definitions, selected cases, executions and
observed runs are different quantities. A retry is another attempt at the same
case. Archived entries require explicit on-demand selection.

The separately selected `--product-contract rust-product-v1` uses the canonical
`active-cases.rust-v1.json` and `product-contracts/rust-product-v1.json` in
`connector_suite/config/testing/`. The host profile remains an independent
explicit input. Authenticated commit blobs bind the registry, inventory, source
map, complete selected product membership and all core/on-demand definitions.
Admission happens globally before selecting or starting a case. Current Rust
core membership is thirteen cases: two Common cases, three installer supply
controls, four workflow fixtures and four runtime-path policy cases. One
overflow case is an explicit specialist. Infrastructure groups retain their
original case IDs and assertions; their execution does not qualify a host or
native WAF transaction.

Direct Rust invocations also require
`--expected-product-contract rust-product-v1`. The generic Framework Make
adapter defaults both product inputs to `legacy-c`; select Rust by passing both
`CONNECTOR_TEST_PRODUCT_CONTRACT=rust-product-v1` and
`CONNECTOR_TEST_EXPECTED_PRODUCT_CONTRACT=rust-product-v1` as Make arguments.
An explicitly reviewed development combination additionally passes
`CONNECTOR_TEST_DEVELOPMENT_FRAMEWORK_REVISION=<full-framework-revision>`.
The revision must be the exact selected forty-character lowercase Git SHA.
These three inputs cannot select a product through inherited environment
variables. Parent Make passes both Rust identifiers literally. The fixed Common
probe retains its own captured development revision. See the
[source-checkout variable reference](reference/variables.md#connector-source-checkout-interface).

For `--profile rust-common`, the clean-combination controller reaches Parent
Make and the Framework's fixed three-case Rust probe. The two original active
Common IDs retain their vectors and assertions; overflow has its own specialist
ID. Receipts capture recorded and selected Framework commits, the explicit
development mode, physical tools, fixture/lock projection, actual parser output
and cleanup. See the [Common Rust probe](../connector_native_tests/README.md#common-rust-probe-using-original-header-cases)
for the command and evidence contract. These parser calls record zero native
WAF transactions/events. Host, protocol, fault and load acceptance for connector
profiles remains a separate required layer.

After reviewing intentional Framework source changes, maintain the corresponding
existing digest slots with `update-inventory-bindings.py --check` or an explicit
`--apply`. Its authoring-only `--inventory` accepts exactly
`connector_suite/config/testing/active-cases.json` (default Legacy) or
`connector_suite/config/testing/active-cases.rust-v1.json`. Invoke the checked-in
tool under `connector_suite/modsecurity_connector_ci/tools/` with the explicit
Framework context. It preserves selectors, case membership and budgets, checks
the Rust partition, and atomically replaces only the selected canonical file.
This option neither selects an execution inventory nor bypasses committed-source
admission; the maintained metadata must still be committed and authenticated.

For a reviewed Rust product-file addition or retirement within retained product
scopes, first edit only
`source_policy.paths` in the canonical
`connector_suite/config/testing/product-contracts/rust-product-v1.json`.
Then explicitly request `--refresh-rust-membership` together with the Rust
`--inventory` and `--check` or `--apply`. The author requires each existing
core/specialist row to bind the complete old source union, copies the closed
registry paths and derives the new schema-5 ordinals mechanically. It preserves
Framework bindings, selectors, cases and partitions; partial old rows or an
invalid registry are rejected. Check mode reports `SOURCE_MEMBERSHIP_DRIFT`
without writing. Apply uses the same captured-original atomic replacement and
is idempotent. Ordinary maintenance does not consult the membership registry.
This Framework-only author neither reads nor authenticates a product tree;
commit both repositories separately and verify the actual selected source pair
through normal admission before treating the new combination as admitted.
The obsolete empty Root `tests/` scope is retired from the closed policy.
Crate-local Rust tests remain included. A new unregistered source under the
old Root test directory is still rejected; no placeholder is required.



### Prefer observed host behavior

The retained No-CRS smoke selections use two-case allow/deny observations.
The legacy HAProxy compatibility cell is unavailable after retirement; the
separate direct-HTX original-case caller does not replace it automatically. NGINX uses the native H1 module and the normal isolated
host runner; it is separate from the protected NGINX exact-head callback
suite. From the Parent checkout, use `make test-no-crs` for the No-CRS
selection, `make test-host-smoke` for the configured request-bearing smoke
executions, or `make runtime-smoke-nginx` for just those two NGINX cases.
The host-only target records remaining hosts even after an individual failure;
it keeps the existing failure and skip policy.
Neither command implies P2–P4 or production readiness.

The No-CRS selection also contains existing config-only checks. They do
not start request traffic and are not host observations. Earlier HAProxy
compatibility results remain historical. Envoy, Traefik and lighttpd quick smoke
results remain scoped to their existing compatibility profiles; they do not prove native HTX, ext_proc, native UDS
or patched lighttpd. Use the existing explicit Parent
`make ON_DEMAND_TESTS=1 full-lifecycle-all-connectors` for the separate
native lifecycle lane, with the run-bound inputs required by that target.
A blocked host or a missing receipt is not a pass and must not be replaced
by another profile.

The native aggregate is an acceptance gate, not a smoke report. It requires a
fresh run ID and all six distinct connectors. A missing, unexecuted, skipped,
blocked, canceled or stale **required** observation cannot pass. It runs the
canonical evidence validator and the six-connector core check after the
hosts. Out-of-scope catalog entries and historical records remain distinct
and are not counted as coverage for this run.

The synthetic HAProxy/SPOP offline observation and its selector are retired.
The historical configuration ledger remains an explicit offline check outside
the default budget. With the Connector context above, select it using
`--on-demand --execution offline.configuration-ledger` on the inventory runner. The canonical discovery, limit, provenance, isolation, and security
gates remain in place.

Schema 4 introduced separate fixed Framework source hashes and
`connector_source_paths`. Schema 5 retains those ordered pools and stores each
execution's `sources` as integer indexes into the fixed-Framework-then-Product
pool. Schemas 1–4 remain compatible. Boolean, unknown, duplicate and unused
references reject. Raw JSON and expanded UTF-8 source paths are each bounded at
2097152 bytes, with the expansion checked before materialization or source reads.
Maintenance preserves index order and updates atomically.

Product inputs are snapshotted from the selected revision, included in receipts
and rechecked before and after execution. Collector changes require a reviewed
fixed digest. Product updaters retain the independent Framework inventory.

`connector_suite/source-map.json`, `migration-baseline.json` and `test-map.tsv`
record source IDs, purposes, selectors, callers and Framework paths.
Python namespaces are `modsecurity_connector_tests`,
`modsecurity_connector_ci` and `connector_suite.adapters`. Go tests use external
overlays for package-private access. Native test translation units live in
`connector_native_tests/`.

The migration-map generator emits schema 3 with a per-Test-ID `prerequisites`
reference to an execution catalog. Its TSV retains the original seven columns
and appends machine prerequisites and readable tool, SDK, host, profile,
privilege, dependency, checkout and external-output columns. Make, CI/action,
Python, native C/C++, Go, Rust and Framework-selftest source routes retain their
locations and conditional or unresolved status. Discovery and source binding
establish selection inputs. Availability and execution require their own checks.
Case-profile metadata is separate from the runtime `--profile` input.

The map also records `migration.test-ownership`,
`migration.shared-test-mechanics`, `migration.mrts-separate-packet`,
`migration.connector-thin-integration` and `migration.clean-pair-integration`.
MRTS definitions, validation sources and package integration have their own
guards and review boundary.

### Input and executable authority

The canonical inventory is selected by the validated Framework root,
independently of `RUNNER_TEMP`, `TMP_ROOT` and `CONNECTOR_TEST_OUTPUT_ROOT`.
Canonical reads may admit the trusted checkout owner's UID alongside root and
the effective user. Alternate inventories remain restricted to the effective
user and must be admission fixtures under an independently declared application
root outside the Product and Framework checkouts. `TMPDIR` and a CLI
`--output-root` grant no input-read authority.

Admission walks trusted directories through held nofollow descriptors and
reads a bounded regular non-shared-writable leaf before strict JSON parsing.
POSIX `//` paths normalize to the descriptor walk's `/` anchor. Canonical
root-owned sources remain readable by an admitted unprivileged reader.
Deliberate same-UID namespace replacement and replacement of the trusted
application environment remain outside this boundary.

The authenticated Parent bridge exposes `connector-context` through
`ci/run-trusted-framework.py --tool connector-context`. It retains source
authentication and privilege guards. Raw Git object identity uses fixed,
unprivileged `git hash-object --no-filters`; immutable byte checks use SHA-256.
A sealed, owned JSON memfd carries the source filename and exact argv. Collector
metadata binds exact source pairs separately from payload arguments.

Lighttpd native preparation admits its output-root string before runtime policy,
directory creation or subprocesses. Names support Unicode alphanumeric and
combining characters and `/._-+@`. Whitespace, control characters, parser
punctuation and leading `//` reject. These paths also reach configure,
config.status and Make, so admission covers their downstream interpretation.

`--shellcheck` selects an existing executable pathname, fully resolved before
actionlint and rechecked immediately before use. Paths containing spaces or
command-shaped text remain literal executable paths. Unresolved command strings
reject. The selected tool and its parent policy remain trusted inputs.

## Invocation

This interface runs from a source checkout. Python starts with `-P` and
`PYTHONSAFEPATH=1`. Only the Framework root and `connector_suite/` belong in
`PYTHONPATH`; product sources load through scoped interfaces.

From the Connector checkout, explicitly select its pinned Framework when the
environment exports paths from another worktree:

```sh
FRAMEWORK_ROOT="$PWD/modules/ModSecurity-test-Framework" \
CONNECTOR_TEST_OUTPUT_ROOT="$EXTERNAL_OUTPUT" \
PYTHON="$FRAMEWORK_PYTHON" make check-active-inventory
```

The public source-checkout adapter also supports independent checkouts:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector \
  --connector-root "$CONNECTOR_ROOT" --connector-revision "$CONNECTOR_REVISION" \
  --test-root "$FRAMEWORK_ROOT" --profile h1 \
  --output-root "$EXTERNAL_OUTPUT" --group inventory --check
```

Remove `--check` to execute the selected standard group. Additional inventory
cases require `--on-demand` and an explicit group/case/execution selector.
Named specialist interfaces also require `ON_DEMAND_TESTS=1`. Broad campaigns
require their own current scope and prerequisites.

### Rust workspace lane

The Rust workspace has a dedicated `make rust-test` lane, separate from the 100-case catalog. Provide the exact `CONNECTOR_ROOT` and `CONNECTOR_REVISION`, `CONNECTOR_TEST_PROFILE=rust-workspace`, an existing external `CONNECTOR_TEST_OUTPUT_ROOT`, the Framework-owned `PYTHON`, and an external `BUILD_ROOT`.

The runner selects root `Cargo.toml` and `Cargo.lock`, or the legacy pair under `rust/` when neither root marker exists. A present invalid root pair is rejected without fallback. Workspace files must be regular files, and the manifest must contain a `[workspace]` table within the 1 MiB input bound. Connector recognition also requires the Rust Core, FFI and connector directories. Exact Git root and revision checks remain mandatory.

The runner requires cargo-nextest `0.9.154`, selected by `CARGO_NEXTEST` or PATH. Its pinned experimental `libtest-json-plus` format `0.1` provides actual test events; a separate complete nextest JSON inventory binds every test identity. Repeated compatibility-suite chunks do not inflate case counts. Tests run without retries or fail-fast. Ignored or filtered tests produce `blocked`, never `passed`.

Cargo metadata identifies every workspace package with doctests enabled. For each package the runner lists and executes rustdoc tests separately, reconciling stable harness output with the inventory. Packages with zero doctests still require both successful steps. The receipt adapter uses no nightly flags. Its nextest tool can be built with a separate Rust toolchain of at least 1.91; tests still build and run with the project MSRV 1.90.

Each unique `rust-test-*` directory contains `summary.json` (schema version `2`) and separate `.stdout`/`.stderr` files for each stage. The receipt records exact revisions, both dirty-worktree flags, manifest/lock digests, the Rust source digest, and selected Framework runner source digests. Source bindings are checked before and after each child. The existing Framework supervisor retains process-group cleanup, with one shared 600-second budget across stages. Raw logs remain local; test payloads are not copied into the summary.

The first real Framework run passed 585 tests and checked all nine doctest packages (currently zero doctests). Thirty-one focused parser/runner/process/layout regressions passed under Python 3.15.2. These results do not change the standard inventory or prove host-runtime support. Full Framework QA and current-head CI remain separate requirements.

### Native Envoy process workers

The explicit native Envoy runners `connector_native_tests.envoy_native` and
`connector_native_tests.envoy_catalog` accept `--engine-workers 2` (or `auto`,
`1` through `8`) for direct `ext_proc` or composite `ext_authz`, service entry
`engvoyext_proc`, with `--authz-transport grpc`. Omitting the option (`None` in
the selector) keeps the existing single native owner. The separate
`envoy-ext-authz` entry and HTTP authorization reject explicit worker selection
before the build. The fixture retains its aggregate limit of eight active
streams and 4 MiB messages; worker limits and funding remain product-owned.
The existing explicit source, Envoy artifact, SDK and external-output arguments,
`ON_DEMAND_TESTS=1` and the selected profile remain required:
`CONNECTOR_TEST_PROFILE=envoy-rust-native` for direct `ext_proc`, or
`CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native` for composite `ext_authz`.

Option admission and the focused unit checks are not proxy-host acceptance.
Actual composite N2 host runs on both compilers are **NOT_RUN** at this caller
checkpoint. Resolved `auto` above one, runtime coverage of all accepted counts
and HTTP pools remain unqualified; HTTP pools are still refused. Full profile,
worker/multicore and load acceptance remain open.

A fresh execution-context preflight includes the private Unix socket root.
Each configured slot records the kernel peer PID/UID/GID, direct parent,
process group, process birth, exact executable and live selected SDK mappings.
These observations are repeated after requests, before stopping the supervisor.
The supervisor's own SDK mappings are not evidence of child native execution.

Original journals remain separate, for example
`events.jsonl.worker-0-12345` for slot 0 and its actual PID 12345.
The reader verifies private regular-file
descriptors and original inode/ownership/mode, applies one aggregate 4 MiB
limit, and rejects extra files or a shared legacy journal. Each original hash
chain is recomputed independently and each transaction stays in one journal.
The original phase, native decision, host/client/origin and cleanup assertions
still apply. Existing catalogue assertions receive the original rows without
writing a combined journal or changing case IDs, YAML, rules or expectations.

For worker mode, shutdown signals the supervising PID; it must drain and reap
its children and remove its endpoints before fixture directory cleanup. The
existing five-second grace and failed-qualification status on forced group
cleanup remain in effect. An idle configured worker can have an empty journal:
its live identity does not prove that it executed a native transaction. A
catalogue scenario has one original case and can use only one slot. Multi-case
native scenarios, CPU scaling, memory accounting and full profile acceptance
therefore require their own measured evidence.

### On-demand triage

Modules behind `ON_DEMAND_TESTS` never run in the 100-case default suite, so
they can break unnoticed. `make test-on-demand-triage` runs every such module
once, each in its own child process with a timeout, and writes `summary.json`
and `summary.md` below `ON_DEMAND_TRIAGE_OUTPUT` (default
`TEST_STORAGE_ROOT/on-demand-triage`). It needs `CONNECTOR_ROOT` and
`CONNECTOR_REVISION`; many modules also expect the Framework at the Connector's
`modules/ModSecurity-test-Framework` path. All children share the run's
storage root, so Unix socket paths that tests bind below it stay as short as in
a run outside the triage. Each child gets its own `TMPDIR` and `RUNNER_TEMP`
below the output directory, which must therefore lie inside the storage root:
tools that accept outputs only below the storage root also check temporary test
directories. Each test is sorted into:

| Category | Meaning | Next step |
| --- | --- | --- |
| `passed` | The test ran and succeeded. | None. |
| `environment_missing` | Skipped, `BLOCKED`/`NOT_EXECUTABLE`, or a tool, privilege, historical I12 evidence root or path outside both checkouts is absent on this host. | Provide the prerequisite where the test matters. |
| `stale` | An import, a name, a source string or a file inside one of the checkouts no longer exists. | Repair the test against the current source or delete it. |
| `failed` | Any other error, an assertion failure, a timeout or a crashed child. | Investigate; this can be a real regression. |

The scheduled `on-demand-triage.yml` workflow runs the same runner nightly
against both master heads: it clones the Connector master and attaches the
Framework checkout as a detached worktree at the submodule path, then uploads
the summary. The run is a triage aid: it
gates no pull request, is not part of the default suite, and a `passed` entry
is no runtime evidence. `ON_DEMAND_TRIAGE_JOBS` limits parallel children.

## Result integrity and host-specific contracts

Live evidence binds run, case, request and source revision. Host evidence
additionally requires an unambiguous host transaction. A request-local receipt
bounds captured logs. A foreign or ambiguous transaction cannot enrich the case.

A completed request with a valid closed receipt may produce a client-only
`request_bound` observation with `transaction_id: null` and
`promotion_allowed: false`. Observed client status stays separate from
intervention status. Write failures, missing mandatory rows and empty required
result sets fail the run. Executed Envoy traffic remains visible after assertion
failure, including probes before the first catalog case.

Apache merges duplicate headers before the adapter observes them. The explicit
`apache-native` rule materializer preserves the original wire case, HTTP 200,
rule `1100504` and its audit assertion, and records the adaptation. Historical
artifact-pinned overrides retain their requirements.

NGINX's two injected internal pointer faults require HTTP 500,
`phase1_error`, `MSCONN_EVENT_CONNECTOR_ERROR` and `reason=connector_error`.
Malformed client input retains HTTP 400 and its protocol-error type.

Protected brokers authenticate the protected Parent base and its exact
Framework gitlink before selecting privileged test code. Gate-required Parent
paths remain authenticated entrypoints. Privileged runners treat candidate
Framework content as untrusted. Missing protected-host prerequisites remain blockers.

## Integration and evidence

The clean-pair CLI checks a committed Connector revision against its recorded
Framework gitlink by default. Both source repositories must contain the selected
Git objects. The CLI creates clean local checkouts, verifies required interfaces,
invokes Parent `test-framework-integration-probe` and validates the admitted
Common header test result. It requires Git, Make, compatible Python, `cc`
and existing private external output storage. It uses committed source objects.

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1
```

An explicitly selected development revision records `mode: development` and
`standard_combination: false`:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1 \
  --development-framework-revision "$(git -C "$FRAMEWORK_ROOT" rev-parse HEAD)"
```

A successful probe establishes the repository interface for the actual Common
case. Hosted lifecycle and protected-gate qualification need matching host
evidence. Keep receipts in private external storage and exclude customer
payloads and credentials from versioned records.

Publish the Framework commit before updating dependent Connector gitlink and
full-SHA workflow references. Integrate the Framework PR before its dependent
Connector PR under the applicable user authorization and gates.

Change Records distinguish executed checks, failures, blockers and checks not
run. Earlier migration checkpoints, pair receipts and scanner inventories are
available in the [historical guide](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/3ee3ac86a76e4b732a366bd3c72ca3e9213f0216/docs/connector-test-suite.md).

## Traefik Rust Wasm SDK evidence

The explicit `traefik-rust-wasm-api` investigation is documented in the
[native runner guide](../connector_native_tests/README.md#explicit-traefik-rust-wasm-api-investigation).
Its committed Rust fixture and independently checked real-host receipts cover
outbound Unix/TCP callbacks, binary bytes, buffering/first-byte behavior,
deadline/protocol errors, physical HTTP completion and owned cleanup. They
record zero native WAF transactions. Preserve that distinction when maintaining
per-connector migration checklists: a successful SDK API investigation does not
complete the native middleware, replace Go, or qualify response-stream P3/P4.

`test-common` explicitly selects nine component guard modules, including the
25 SDK API controls and20 new NGINX H2 controls. The combined selection has150
guards and passes1553 without a Parent environment. The named step now sets
ON_DEMAND_TESTS=1 explicitly; the earlier step could omit the SDK test loader.
The actual Traefik lanes remain explicit opt-in runs; they do not join the
default case inventory or change any existing YAML case expectation.

### Native NGINX TLS HTTP/2 checkpoint, 2026-12-24

The new explicit Framework `nginx-rust-native-h2` lane reuses the four protected
stock Mainline1.31.11/Stable1.30.9 modules read-only, with their actual ELF
producers Rust1.90.0/Stable1.100.1 and native SDK3.0.19. Actual1548–1551 and
independent1552 PASS72 HTTP/68 native transactions/324 original events. Each
run has18/17/81, two initial and two replacement UID/GID65534 workers; eight of
the16 observed workers execute the native transactions. Eight verified TLS1.3/
ALPNh2 connections produce eight actual Strict/default-Off RST_STREAM code2
frames. Unaffected concurrent traffic, same-connection follow-up after the
Strict reset, Safe full-body continuation, P1/P2/P3 deny, HEAD, disabled bypass,
four outstanding streams, reload and unforced exit/resource/key cleanup pass.

Original wire receipts retain response SHA256/length/status and original stream
terminals. Trusted host URI/connection/worker records associate these with
unmodified Native IDs, Common hashes/sequences/phases and single normal cleanup.
Fresh same-launcher root-master/worker/path preflight, actual DSO/SDK maps,
host/compiler/artifact/input hashes and before/after source bindings pass.
The first Native1546 physically exercised18 requests but its final query-based
join failed because Native correctly redacts query strings. The failed receipt
and candidate sources remain retained. Unique synthetic path components fix
the fixture association; Native redaction and validators stay strict. No native
transport-abort event is inferred from the physical client reset.

Parent Rust remainsbc36454f with209 frozen source/lock files and160 selected
packages; Framework candidate runtime isef51d8a8, plus the explicitly hashed
shared WireClient. The helper adds only HEAD and explicit request Content-Type,
preserving default encoded requests. Final1553 PASS150 guards across nine CI
modules, including20 new H2 and25 prior SDK controls; legacy H2 helper1545
PASS27. The named CI guard step now explicitly sets ON_DEMAND_TESTS=1 so its
SDK loader runs. An initial combined legacy-guard import without Parent context
failed1543 and remains retained; the separate context-correct runs pass.
Generator1554 records9444 available definitions/741 sources, not9444 executed
WAF cases. Default80 selectors/100 cases, old YAML/rules/expectations, release
tuple, fallback host, Parent Framework gitlink and MRTS pin remain unchanged.

This bounded synthetic H2 fixture adds no H3/QUIC, client-abort/upstream-reset,
large/slow-body, general streaming/load/memory, complete legacy/C-differential/
configuration/fault/fuzz/mutation/version or full-profile acceptance. The source-
qualified6d570be1/b61835bc candidate remains distinct from later publication
heads and exact-head CI. Normal separate Framework/Parent publication, current
CI and both maintained PR readbacks are recorded separately. Full acceptance0/10.


## Apache original P3 source selection and evidence boundary (2026-12-29)

The Framework caller adds only the unchanged
`tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml` singleton:
GET `/no-crs/response-header`, original `X-Modsec-Upstream: block`, Rule
`1100201`, `response_headers` / `phase3`, Deny and HTTP 403. The Shared origin-
response-header API is explicit and default-off; Apache enables its bounded
materializer only for that exact original selection. The original preamble
and effective rules are hashed, and the complete original response/request/
expectation/YAML/rules binding remains checked. Existing body/audit assertions
and normalizers are not replaced; the P3 YAML adds no invented audit assertion.
The required origin request and readiness remain distinct observations.

The five prior definitions, including the already buffered P2 baseline case
and both pass singletons, keep their existing scope. No additional P2/P4
singleton or automatic matrix selection is introduced. V1's full Shared/Apache
48-method selection passed. V2's targeted metadata test first failed on `None`
and then the complete 27-method Apache module passed with identical test bytes;
Shared22 and its source/test bytes are unchanged and were not rerun in V2.
These source results qualify no real P3 host: status **NOT_RUN**, Prefork
Stable **NO_GO** pending Root's separate post-Envoy funding and authorization.
Overall full-profile acceptance remains 0/10.

Official authors refresh only two existing Rust digests and the archive's two
test-source records: 10271 available definitions / 769 sources, nine new
unit definitions from the 10262 baseline. Availability is not execution.
Registry membership stays 320 Parent + 128 Framework paths, 14 rows x 448,
13 core + one offline. All 523 Default bindings were resolved before the
update with zero intersection against the four source files; Default bytes
and 75 selectors / 98 cases stay unchanged. Product pins, updater helpers,
Parent gitlink and MRTS stay unchanged. See the
[native caller notes](../connector_native_tests/README.md) and the existing
[Rust Workspace Change Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.md).


## Bounded Envoy composite gRPC/H1 host evidence (2026-12-29)

The actual runtime source pair is Parent `028f61494071637d7862c1df55f1aebba7a83b51`
and Framework `dceec0249dc9c973864efd9d230f79a6c1435eea`, with SDK 3.0.19,
Envoy 1.40.2, physical Rust 1.100.1 and 1.90.0. Each compiler ran the two
existing public CLIs with explicit `engvoyext_proc` / `ext_authz` / gRPC /
`--engine-workers 2`, downstream and upstream HTTP/1.1 TLS.

| Per compiler selection | HTTP | Pools | Native TX | Common events | P5 cleanup |
| --- | ---: | ---: | ---: | ---: | --- |
| Native controlled scenarios | 17 | 6 | 16 | 69 | 15 normal + 1 expected `transaction_error` / `error` |
| Ten unchanged original YAMLs | 10 | 10 | 10 | 32 | 10 normal |

Across both compilers: 54 HTTP checks, 52 Native TX, 202 Common events,
50 normal P5 cleanups and two expected Native-limit error cleanups. The
host-body admission cohort has two HTTP observations but only one Native TX.
EOS flags retain their actual per-transaction values.

Per compiler, 32 concrete children were observed/configured and 20 executed
transactions in original journals. Both children actually executed in the
four normal multi-request cohorts: `streaming-off` (8 HTTP),
`streaming-safe` (2), `streaming-strict` (2) and `buffered-off` (2).
Each original YAML starts a new pool; its single transaction does not prove
that both children executed. Original journals remain separate, with each TX
owned by exactly one child and its original FNV chain. Sources and the bound
32-artifact manifests stayed unchanged; shutdown was unforced and left no
owned process or port.

Both compiler producers and both public CLI selections passed. The independent
Stable and MSRV reviews of their 273 raw files each passed with zero findings.
Native17 retains actual original validator/client observations, without saved
raw HTTP body bytes. The ten catalogue bodies and audits were replayed from
their original files. Owned-process/port checks are bounded to the recorded
identities; they are not a full OS census.

The separate source/SDK evidence remains 39 cases per compiler plus both
Clippy checks; the caller at Framework `dceec024` has 23 unit methods.
Apache's component checkpoint `3342d1bb8293c433705aaa6ebb01c840e0cebf7b`
contains 49 source-unit definitions: V1 ran the complete 48-method selection,
then V2 ran 27 Apache methods while the unchanged Shared22 were not rerun.
That checkpoint's genuine Rust product admission, 17 infrastructure methods
and Canonical passed. Its earlier pre-checkpoint Exit2 remains historical.
The original Apache P3 host case remains `NOT_RUN` / `NO_GO`; its required
origin request and separate readiness have not been newly executed.

This qualifies only the recorded explicit two-child gRPC/H1 selections.
The earlier source-only `NOT_RUN` and pending-checkpoint paragraphs retain
their historical cutoffs. The integrated Main sources/readers are not a new
Main host run. Auto greater than one, HTTP pools, H2/H3, reload and load
acceptance remain open; Main/full-profile acceptance stays 0/10.

## HTX-only retirement source checkpoint, 2026-12-29

SPOP is removed from active execution and selection; native HAProxy HTX remains
one of nine canonical profiles. Full-profile acceptance remains **0/9**. The
legacy HAProxy CRS cell is explicitly unavailable until separate real HTX CRS
qualification. Old SPOP results and defaults are not transferred.

The active legacy inventory now selects70 rows /92 cases, with1015 offline rows
/2364 cases. The case cap remains100. The separate Rust contract retains its
13 core rows plus one offline overflow row. Its source closure is311 Parent
paths plus124 Framework bindings,435 indices per row. Sixteen original native
extracted definitions remain;53 SPOP-only definitions are retired. These are
selection/source facts, not host results. Earlier dated checkpoints retain their
original counts, source pairs and evidence limits.
