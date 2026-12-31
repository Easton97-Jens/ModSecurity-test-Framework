# Connector native regression tests

**Language:** English | [Deutsch](README.de.md)

## Current HAProxy scope, 2026-12-29

SPOP is retired from active execution and selection. Native HTX remains one
of nine canonical product profiles; full-profile acceptance remains **0/9**.
Use `connector_native_tests.haproxy_direct_native` for the retained native lane.
`haproxy_native.py` supplies shared guards and has no standalone agent fallback.
Old SPOP evidence is historical and cannot qualify HTX. The legacy HAProxy CRS
cell is explicitly unavailable until separate real HTX CRS qualification.
Earlier dated counts below describe their original selections only.

## Current rust-base integration, 2026-12-27

The legacy C inventory selects77 execution selectors expanding to100 cases, under
the unchanged cap of80 selectors/100 cases. The current rust base adds real host
controls and explicitly documents five offline exceptions. Older80/100 snapshots
below describe their recorded checkpoints. They are not the current selection.
Python is pinned to3.15.3. After integration,245 focused native/direct-execution/
source-projection/isolation guards pass on that actual interpreter. This does
not repeat the historical host runs or qualify the ten unfinished full profiles.

This package owns native self-test definitions extracted from the Connector
product translation units. `extraction-manifest.json` records the original
function digests. Definitions and assertions were preserved during extraction.
The product binaries expose their service, configuration and metadata commands;
they no longer execute this test corpus through `--self-test`.

These are explicit specialist tests. They do not enlarge the automatic default
inventory, and a native self-test pass is not hosted connector runtime evidence.
The runner requires `ON_DEMAND_TESTS=1` or an inventory-admitted execution.

```sh
ON_DEMAND_TESTS=1 python connector_native_tests/run.py \
  --connector-root /absolute/Connector \
  --connector-revision FULL_40_CHARACTER_CONNECTOR_HEAD \
  --test-root /absolute/Framework/connector_native_tests \
  --profile native-selftest \
  --target envoy-bridge \
  --output-root /absolute/existing/external/output
```

| Target | Preserved checks |
| --- | --- |
| `envoy-bridge` | Allow, header deny and URI deny |
| `lighttpd-bridge` | Starter capability and non-promoting probe contract |
| `traefik-decision-service` | Allow, URI deny and header deny |
| `traefik-engine` | Protocol parsing and private listener ownership |
| `haproxy-modsecurity-binding` | Native rule, request/body and lifecycle checks |

`traefik-engine` additionally requires `--socket-parent` naming an existing short
external parent. The runner allocates its own private child there.
`haproxy-modsecurity-binding` requires either
`--argument=--self-test --argument=/absolute/lifecycle-rules.conf` or
`--argument=--self-test-crs --argument=/absolute/crs-preamble.conf`.
Complex targets require a compatible native ModSecurity SDK/library; explicit
`--modsecurity-include` and `--modsecurity-lib` select existing installations.

The Framework creates a private external translation unit that includes the
explicit product source and Framework-owned definitions. This preserves access
to package-private C helpers without adding a Framework dependency to product
binaries. Compilation retains C17, `-Wall -Wextra -Werror` and pthread support.
Each invocation owns bounded compiler/test process groups and separate output.

`result.json` records both repository revisions, the profile, actual exit status,
whether the product checkout is dirty, and a digest of `input-bindings.json`.
The latter binds the actual product/test inputs and is rechecked after execution;
an input change fails the invocation. `--build-only` records compilation only.
Failed specialist tests remain failed and retain their diagnostics.


## Common Rust probe using original header cases

The explicit product contract `rust-product-v1` has thirteen core cases: the
original `common.header-valid-length` and `common.header-duplicate-length` IDs,
three existing installer supply controls, four workflow fixture controls and
four runtime-path policy cases. The retained overflow vector is a separate
on-demand execution, `rust.common.header-overflow-length`. Each Common execution
has exactly its matching `.case` ID. The legacy C selectors and 80/100 budget
retain their own contract.

The fixed Common probe executes its two original cases and the explicit overflow
specialist. The eleven infrastructure cases run through their own admitted
groups; their results do not extend the Common parser or native host evidence.

The `rust-common` lane calls the selected Parent's
`modsecurity_core::headers::parse_content_length`. Its closed fixture preserves
the original length42, duplicate-header and host-`SIZE_MAX` overflow vectors.
Only the fixture's Core dependency path is projected into the private build;
its other source and lock bytes remain unchanged. Cargo runs offline and
locked with warnings denied, using explicitly selected physical compiler tools,
version and host. The fixture records zero native WAF transactions and events.

Use the clean-combination controller with existing absolute paths:

```sh
PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_SOURCE" \
  --framework-source "$FRAMEWORK_SOURCE" \
  --connector-revision "$CONNECTOR_REVISION" \
  --development-framework-revision "$FRAMEWORK_REVISION" \
  --output-root "$PRIVATE_EXTERNAL_OUTPUT" --python "$PYTHON" \
  --profile rust-common --cargo "$PHYSICAL_CARGO" --rustc "$PHYSICAL_RUSTC" \
  --cargo-home "$EXTERNAL_CARGO_HOME" \
  --rust-version "$EXACT_RUST_VERSION" --rust-host "$EXACT_RUST_HOST"
```

Both revisions must be full commit IDs. The controller authenticates private
clean clones, keeps the recorded Parent gitlink, and reaches
`test-rust-common-framework-probe` through the actual Parent Make dispatcher.
The explicit Framework override is reported as development with
`standard_combination=false`; the captured product admission also records both
revisions. Without an override, the authenticated recorded Framework pin is
required. Compiler and Python provisioning are disabled in this probe.

The fixed three-case Rust Make invocation composes the existing 600-second
per-case limits into a bounded 1,800-second Make execution window. Source
admission and setup inside Make consume this budget; the existing supervisor
additionally performs bounded cleanup. Individual case/step limits remain enforced.
Legacy single-probe, admission and interface controller calls retain their
180-second ceilings. The Rust controller also records physical Make identity
and owned process supervision, including failed or timed-out invocations.

Complete catalogue/source admission includes every core case and on-demand
exception before selection. Each invocation retains the exact case output,
compiler and fixture ELF hashes, source and fixture projection, measured tools,
format/Clippy/build stages, separated logs and owned process cleanup. The
controller consumes the physical receipts and files. Source or artifact drift,
missing cases, contradictory cleanup, diagnostics and nonzero exits fail the
probe. Actual case execution is a separate acceptance layer from guard tests;
this parser probe contributes no hosted connector qualification.

## Historical retired Rust HAProxy SPOP/HTX lane

This former entrypoint is retired. The following checkpoint description and
command are historical, not an active invocation or current qualification.

`haproxy_native.py` selects `CONNECTOR_TEST_PROFILE=haproxy-rust-spop-htx-native`.
It runs an actual HAProxy with the Parent Rust HTX response-companion filter,
the actual Rust SPOP/MRC1 service and the explicitly selected native SDK. The
private current-identity HTTP/1 fixture is separate from the pure native HTX
engine profile. Parent and Framework revisions remain independent; it does not
update the Parent gitlink or promote an entire connector profile.

Build the selected host using Parent's
`modsecurity-connectors/haproxy/tools/build-native.py`. Select the exact checkout,
revision, Framework-owned Python, external Cargo target/cache, native SDK paths,
private external output and short external `TMP_ROOT`, then invoke:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

The review must match current Rust/lock/builder/host/static-library bytes and the
checked-in HAProxy archive contract. The invocation verifies the actual compiler,
host executable child, service executable, loaded SDK and SDK version
through modsecurity-rs. A fresh same-context private-UDS preflight precedes host
launches. Each invocation has a 600-second limit and bounded process/thread cleanup.

The lane checks original P1-P4 ownership, deny/redirect, P1 TX variables used by
P3/P4, HEAD/204/304, separate/coalesced 100 replies, first client bytes before
upstream EOS, Off/Safe/native Reject, four parallel requests per ordinary mode,
active-owner SIGTERM, real IPC timeout/recovery, client reset and premature
upstream close. The byte relay creates no second MRC1 decoder, engine or fabricated
reply. The client-reset fixture explicitly enables backend `option abortonclose`
to monitor the finished request connection, sends only the observed six-byte
body prefix, and keeps upstream open until the original native owner confirms
the client failure. Exact native byte accounting is therefore independent of
post-reset DATA scheduling; two peer failures are not conflated.

`summary.json` binds sources/artifacts/configuration, actual host log associations,
client observations and independently recomputed original Common event hashes.
It requires one cleanup with the original typed cause and peer flags, no invented
EOS/outcome, and removal of every owned process group, origin/relay thread and
private socket. The measured Stable fixture passes45 HTTP/45 transactions/220
original events. This is consistency evidence, not cryptographic authentication.
Full direct-HTX, H2/H3/TLS/version/configuration/C-differential/fault/fuzz/mutation/
load/reload/CPU-worker/hard-hang acceptance remains required. Strict startup stays
refused under the canonical profile's unchanged zero postcommit capability.

## Native Rust NGINX host lane

`nginx_native.py` builds and loads the Parent Rust module against explicitly
selected NGINX source/build directories. This is an on-demand host lane and
keeps the standard inventory unchanged. It does not grant or request privileges;
the caller supplies the approved root-master execution context. The existing
Framework preflight requires real `nobody:nogroup` workers, chown, access to the
public fixture, worker-owned state, denial of private rules/configuration, and
the actual loopback listener. A failed preflight returns `BLOCKED` / exit 77.

Select the exact Connector checkout/revision, Framework paths, external Cargo
cache/target, existing SDK include/library directories and private external
output root in the environment. `CONNECTOR_TEST_PROFILE` must be
`nginx-rust-native-h1`. Use the Framework-owned Python, Cargo and libclang:

```sh
"$PYTHON" -P -m connector_native_tests.nginx_native \
  --nginx-source "$NGINX_SOURCE_DIR" \
  --nginx-build "$NGINX_BUILD_DIR" \
  --worker-parent "$WORKER_PARENT"
```

The selected build directory must contain the matching `nginx` executable,
`Makefile` and generated headers. Each ABI configuration receives its own Cargo
target child; one host's bindings are never reused for another configuration.
The worker parent is an approved external directory for a temporary public
fixture and worker state. Rules, configuration, event logs and receipts remain
private; no private ancestor is made traversable.

The lane checks Allow, P1/P2/P3 denial, a split file-backed request body,
committed P4 Safe/Strict and default-Off inspection, HEAD, explicit WAF-off,
internal redirects, a byte-preserved redirect, keepalive, parallel requests and
reload. It verifies actual initial/reloaded worker identities and supervises
its owned process group through shutdown. A 600-second invocation deadline is
followed by a separate bounded teardown grace period.

`summary.json` binds both source trees, revisions and dirty flags, NGINX build
configuration, binary/module/SDK digests, runtime rules/configuration and event
file. Before PASS, it rechecks the bindings, all artifacts and inputs after
shutdown. Common event projection/hashes, predecessor links, transaction
sequence, ordered allowed P1-P4, EOS and exactly one successful logging/cleanup
are checked with the trusted launcher run ID and observed worker identities.
The Common hash verifier is shared with the existing lighttpd evidence harness.
It checks private same-host evidence consistency; it is not authentication.

Strict's truncated HTTP response and engine decision are independently retained;
an unobserved reset/abort event is not invented. This bounded H1 evidence does
not qualify every directive, error, host version, compression, H2/H3, large-body,
fuzz, differential, sanitizer, load or production-readiness requirement. Parent
connector promotion and the dedicated submodule-update workflow remain separate.

## Native Rust Apache Prefork lane

`apache_native.py` selects profile `apache-rust-native-prefork-h1`, an explicit
external Apache SDK and the same source/artifact/worker/preflight boundary as
NGINX. The SDK supplies APXS, headers, httpd and the selected MPM/core/proxy DSOs.
`APACHE_SDK_PREFIX` names its external install prefix; `WORKER_PARENT` is an
approved external fixture/worker parent. Use the same explicit Connector,
Framework, Cargo, engine and output environment described above:

```sh
"$PYTHON" -P -m connector_native_tests.apache_native \
  --apache-prefix "$APACHE_SDK_PREFIX" \
  --worker-parent "$WORKER_PARENT"
```

The lane checks 47 HTTP cases and eight configuration rejections: P1/P2/P3,
static/progressive Safe P4, Strict/Off truncation with actual body delivery and
missing chunked termination, unchanged32,014-byte spool/replay, HEAD, vhost-off,
redirect, keepalive, parallel requests and reload. Directory/Location cases verify
parent-first rules, nested Off/On, an On directory in an Off vhost, scoped P2/P4,
sibling isolation and reload. A worker-readable .htaccess file is rejected even
with host AllowOverrideList. Threaded MPMs remain rejected. The bounded loopback echo
fixture contains only test data and stops with the host. SDK headers determine
the separate Cargo ABI identity.

`native_common.py` shares source/artifact binding, HTTP reads, process supervision
and Common event validation; existing NGINX defaults remain unchanged. Both lanes
verify actual master mappings of the module/engine before and after reload in
addition to ldd and file digests. Apache checks exact rule counts, P4 bytes/EOS/
prefix and observed Safe/abort outcomes. A transport event with status0 does not
claim a transmitted status line. PASS follows final source/artifact/input
rebinding and complete teardown. This bounded Prefork H1 acceptance does not
replace complete directory/regex/vhost, .htaccess, Worker/Event, TLS/H2/fault/load
or complete legacy parity. Phase/decision URI records must match their prepared
destination; canonical cleanup records omit URI metadata. Both private event
files retain independent Common hash/sequence checks: 203 events and 44 complete
transactions in the scoped run. Two disabled cases and the pre-fixups .htaccess
rejection intentionally start no transaction.
Default selection and MRTS remain unchanged.

### Three original Apache baseline cases

The separate on-demand `apache_catalog.py` caller reuses the Prefork H1 host
preparation and existing cleanup owner. Its baseline selection accepts exactly
these three original YAMLs:

```sh
ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml \
  --case tests/cases/no-crs-baseline/deny_request_body_marker_403.yaml
```

Use the existing profile and explicit source/output/SDK environment above, an
installed physical Rust tool directory on `PATH`, and an explicit private external
`CARGO_TARGET_DIR`. Reuse requires the recorded producer and unchanged build
inputs; the caller records the actual compiler and module ELF producer. Cargo
remains offline and locked. The existing
47-case caller, its eight rejection controls and 600-second limit remain intact.
Use the normal native-child umask `0022` for the public worker fixtures; private
runner directories and files keep their explicit `0700` and `0600` modes.

The original paths, headers, body, baseline preamble and assertions stay unchanged:
1100001/P1/403, 1100002/P1/429 and 1100101/P2/403. Their identical rule blocks are
rendered once through `runner_core.write_rules_file`. Audit paths use the existing
worker state projection; the rules move byte-for-byte into the private runner
directory before worker ownership is assigned. Rules/config remain worker-denied.
The unchanged materializer first requires the audit path to be absent. Only after
rendering does the fixture exclusively prepare an empty `0600` audit output file
for the actual SDK writer, without adding rules or binding audit as a source input.
After host shutdown the actual audit bytes are retained privately before removing
the worker projection. Audit is output, not a static source binding.

Original client bytes, audit assertions and native rule/phase/status are checked
through the existing shared validators. One additional readiness transaction is
accounted separately; it never becomes a YAML case. Actual native IDs identify
which observed worker executed each original. Merely observing two workers does
not establish that both executed native transactions. The caller records separate
source, host, artifact, client, audit and cleanup evidence. No default inventory
selection changes.

**Historical Prefork H1 checkpoint, c98/970c90, 2026-12-28.** Parent
`c98c04594a88a4ab64a206f213bf32b63565b4e3` with explicitly selected Framework
`970c90ae28d6c500828034aed6fe9beb76ca2ed5` passed all four actual Apache 2.4.72 /
libModSecurity 3.0.19 cohorts:

| Actual compiler | Original YAML executions | Additional readiness | Original TX/events | Legacy HTTP/TX/events |
| --- | ---: | ---: | --- | --- |
| Rust 1.100.1 | 3 | 1 | 4/15 | 47/ 44/ 203 |
| Rust 1.90.0 | 3 | 1 | 4/15 | 47/ 44/ 203 |

These are three unique old YAMLs executed on two compilers, giving six original
executions and, with separate readiness, eight original-lane TX / 30 events.
Legacy totals are 94 HTTP / 88 TX / 406 events. Combined, the four runs performed 100
case checks, 102 actual client requests, 96 TX with 96 normal cleanups, 436 events
and 32 startup controls. All four masters and 12 observed workers were gone at
the final cutoff; all worker projections were removed after normal SIGWINCH /
master exit 0. The original lanes retain actual client body and audit bytes.
Legacy bodies were checked live; stored legacy evidence covers status, length
and framing, without a raw body or audit archive.

Stable reused the fresh c98 artifact from the retained earlier retry,
`a4509f032fcc4962e2b4be7d298803ccaf508852f01ac97feeb8e98729027345`, for both
cohorts. Physical Rust 1.90.0 first built
`c897cf0b29d58bc6d8f451b416baa65c3ca721836aca51be0dfc2b897c2d4cef` in its own
previously empty target with 35 compilation lines; its legacy cohort reused that
artifact. Unchanged build inputs and artifacts were checked before/after, and
the normal offline/locked Cargo command ran for every cohort. Reuse produced no
compilation lines; these are not four new builds. Earlier BLOCKED and
FAIL/NOT_VERIFIED attempts remain unchanged.

Native results are bound to that explicit development pair, while Parent's
recorded Framework pin `42f34b33aeec5751ebc6829edf23996f11f3d23f` remains unchanged.
The selected SDK maps system PCRE outside its full prefix; complete SDK dependency
closure is not established. Coverage remains unmeasured because the installed
Framework Python has no coverage package; full-profile acceptance remains 0/10.
At Framework 970c90, Common 52323821042, connector contract 52323820886 and
Lint 52323820828 passed. Parent c98 Rust CI passed; its two separately recorded
integration gates remain FAIL. These CI results do not promote full-profile
acceptance. Private native verification 43 and immutable artifact manifest 44 bind
the four cohorts; their final Parent read cutoff is 2026-12-28T15:23:18.784257+00:00.

**Two original pass-through singletons and c98/fac1d0 qualification, 2026-12-28.** The same caller
also accepts either of the following original YAMLs individually. They cannot be
combined with each other or the baseline trio:

```sh
ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/response/body/response_body_pass.yaml

ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml
```

Both retain `GET /`, their original headers and rules 2701/P4 or 3362/P1, and their
original HTTP 200/body expectations. The response-body case keeps `rule_id: none`;
the header-name case still has no `expect.rule_id`. Preamble and audit paths remain
`None` in the existing materializer, and no audit output file is created. The
baseline trio retains its original preamble, audit setup and assertions. The
response-body PASS qualifies pass-through; response-body blocking remains unproved.

For a singleton, an exact `ProxyPassMatch "^/$"` sends only `/` to its own backend.
That handler returns `core.response_body(document)` as HTTP 200 `text/plain` with
the actual content length, and records the one actual backend `GET /`.
`/allow` stays static readiness. The finalizer requires exactly the original and
readiness native TX, unchanged Common IDs/hash chains and original shared
assertions. The default handler remains Echo and the default extra proxy config
is empty. P3-header and NGINX-specific MIME cases are outside this selection.

All eight actual Apache 2.4.72 Prefork H1 /libModSecurity 3.0.19 cohorts passed at
Parent `c98c04594a88a4ab64a206f213bf32b63565b4e3` and explicitly selected Framework
`fac1d0167c74c33ebc1f66efaaae49778296a62b`. Each row ran once with physical
Rust 1.100.1 and once with physical Rust 1.90.0:

| Lane per compiler | Case checks | HTTP requests | Native TX/events |
| --- | ---: | ---: | --- |
| Response-body singleton | 1 | 2 | 2/10 |
| Header-name singleton | 1 | 2 | 2/10 |
| Baseline trio | 3 | 4 | 4/15 |
| Legacy47 | 47 | 47 | 44/203 |

Five unique original YAMLs therefore yielded ten original executions, alongside
94 legacy checks. These 104 case checks and six separate readiness requests give
110 HTTP requests, 104 native TX, 476 events, 104 normal cleanups and 64 startup
controls.
Each of the four singleton backends recorded exactly one `GET /`; native IDs
show one actual original executor among two observed workers in each singleton.
All eight masters, 20 observed workers and eight CLI groups were absent, all eight
projections removed, after normal SIGWINCH /exit 0. Original client bodies and
Baseline3 audit bytes are retained. Legacy bodies were compared live; only status,
length and framing are stored for legacy responses.

Both compiler cohorts used independent new cache copies of the qualified
`a4509f…` /`c897cf…` modules identified above. All eight normal offline/locked Cargo
commands ran without compilation lines; module bytes, producers and
c98/lock/ABI/SDK/physical-tool inputs stayed equal before/after. No new target file
shared an inode with an old source file; no Cargo command ran in sealed old
targets. This is artifact reuse, without a fresh-build claim.

The immutable 503-artifact bundle binds these runs through native verification 24
and artifact manifest 25, SHA256
`831392f2ca0a17376c803023cf26e28b02787e38411bbc7ba843236893bc729e`.
Runtime source and independent reader cutoffs are 2026-12-28T16:30:07.926212Z and
16:30:24.175533Z, with zero remaining task processes. The earlier c98/970c90
checkpoint and both BLOCKED/FAIL attempts keep their original binding and status.
The current result qualifies this development pair; recorded Framework pin `42f34b33`,
system-PCRE dependency outside the full SDK prefix, unmeasured coverage and
full-profile acceptance 0/10 remain unchanged.

## MTP1 Go/Rust component interoperability

`traefik_mtp1.py` selects the explicit on-demand profile
`traefik-rust-mtp1-peer`. It runs the unchanged Parent Go response observer
against the Rust TrustedBinding, actual loopback authorization service, private
MRC1 transport and original native Runtime. The Go outer response writer uses
httptest's recorder. This scope proves component interoperability; actual
Traefik host, physical-client late action, full controller/CLI, bounded workers,
multicore and all-profile acceptance remain separate work.

Select the exact Connector revision, Framework sources/Python, external Cargo
home/target/output, existing SDK include/library directories and a short owned
private socket parent. An existing compatible Go compiler is required;
`GOTOOLCHAIN=local` prevents implicit toolchain downloads. Rust1.90 and Stable
are independently executable selections. No privileges or packages are installed.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-mtp1-peer \
  "$PYTHON" -P -m connector_native_tests.traefik_mtp1 \
  --socket-parent "$PRIVATE_SOCKET_PARENT"
```

The lane builds a regular Cargo consumer from hash-identical product sources
materialized outside both checkouts. Only the test projection's workspace
membership/fixture are added. All resolved package versions, sources and checksums
must match the original Parent Cargo.lock; an additional locked build verifies
the selected graph. The unchanged product RPATH helper and independent loader
check bind the executable to the explicit SDK. Source/projection/artifact digests
are rechecked through teardown. Production sources, pins and gitlinks stay unchanged.

A fresh same-launcher UID/GID/private-UDS preflight precedes execution. Four cases
exercise Allow, native P1/P2 denials and committed Safe-P4 using the actual Go
reservation/confirmation/writer code. The receipt requires four authorizations,
two MRC1 sessions, sixteen Common event hashes and four normal P5 cleanups.
Trusted private case IDs, ordered phases, original-handle routing, rules
992001/992002/992004 and the Safe log_only outcome with thirteen inspected bytes
must agree. No reuse assertion is inferred from the opaque Go correlation ID.
Private headers/capabilities must not reach the upstream or public recorder.

Compiler/peer work uses bounded process groups and separate logs. The Rust owner
checks zero pending/private sessions, removed endpoints and no surviving peer;
the Framework retains failed diagnostics before removing its private runtime
projection. Eight focused guards reject malformed metadata, substituted rules,
missing Safe evidence, transaction loss/duplication, changed resolved packages,
modified build inputs and modified final artifacts. The default inventory and
MRTS remain unchanged; this profile does not promote the full forwardAuth host.


## Actual forwardAuth product service

The explicit profile `traefik-rust-forwardauth-service-peer` selects the actual
Parent `traefik_forwardauth_service` executable instead of the default bounded
library fixture. It reuses the unchanged Go compatibility bridge and all source,
projection, lock, artifact, native-rule, private-provenance and Safe validators.
It is a product-service component check, with an httptest outer writer; it does
not qualify a real Traefik host, WASM replacement, multicore or physical late action.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-forwardauth-service-peer \
  "$PYTHON" -P -m connector_native_tests.traefik_mtp1 --service \
  --socket-parent "$PRIVATE_SOCKET_PARENT"
```

The byte-identical external product projection builds the actual Cargo binary,
then performs a locked build against the Parent package identities. Its live
process maps must match the selected executable and libModSecurity. The actual
config CLI precedes startup; readiness is observed without consuming a request.
Four unchanged Go cases require4 authorization replies,2 MRC1 sessions,13 whole
frame/results,16 Common events and4 normal P5 cleanups. The service must drain
its finite quota normally, remove endpoints and exit; opaque capabilities are
never written into receipts or diagnostics.

`traefik_service_lifecycle.py` adds two independent real product invocations,
each with a fresh same-launcher preflight and live executable/SDK maps. A single
HTTP slot plus a one-request quota must return408 for incomplete headers and
never process a queued second peer; no native transaction starts. A second case
uses actual MTP1 admission/query and MRC1v3 CLAIM, then sends SIGTERM while the
original response lease waits for input. Signal grace overrides quota draining;
the native owner records one local connector failure and P5 cleanup, with no
invented client/upstream disconnect. Its four Common events retain exact owner,
private identities, order and hash checks. All native/socket/process state must
be gone before runtime projection removal. Failed nested diagnostics survive.

Stable432 and actual Rust1.90 product run437 passed these cases. Complete MSRV
workspace434 passed640 unique tests plus2 doctests. Ten focused guards433 passed;
the additional forced-event JSON is explicitly synthetic, with normalized owner/
timestamp, and is only validator test input. The original component mode also
passed435. No Go production/reference changes, default selection, Parent gitlink/
pins or MRTS changes. Full Parent migration and startup/config/host/protocol/
fault/fuzz/mutation/load/CPU-worker qualification remain separately required.


Native outcome validation also requires the retained fixed public intervention
explanation in P1/P2/P4. Missing, empty or substituted values are rejected by
existing guard methods; this requires the paired Parent NativeOps correction.
462 passes51 focused guards;463 actualMSRV product/lifecycle and464 legacy mode
pass.461 regenerates the source identity only:9285 definitions,100 defaults.
446 complete local lint reached the report reader but rejected a task-selected
external report-input root.458 corrected this read-only selector to existing
Framework reports and passed all8 remaining unchanged recipe commands, including
documentation. Build/cache/runtime data remain external. This is prefix plus
corrected remainder; a fresh complete current-head CI is still required.

## Actual Rust Envoy host lane

The explicit on-demand profile `envoy-rust-native` builds the Parent
`engvoyext_proc` binary with `cargo build --locked` and runs it through an
explicit official Envoy executable. Supply its protected absolute path,
independently reviewed release SHA-256 and expected version. The usual explicit
Parent/Framework roots and revisions, Framework Python, private external
`CARGO_TARGET_DIR`/output root and selected native SDK are required.

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=envoy-rust-native \
  "$PYTHON" -P -m connector_native_tests.envoy_native \
  --envoy-binary "$ENVOY_BIN" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version "$ENVOY_VERSION" --modsecurity-version "$MODSECURITY_VERSION"
```

For entry `engvoyext_proc` with `--authz-transport grpc`, direct `ext_proc` and
composite `ext_authz` accept explicit `--engine-workers 2` (or `auto`, `1` through
`8`). The native and original-catalogue
runners share the [worker evidence contract](../docs/connector-test-suite.md#native-envoy-process-workers).
Omission (`None` in the selector) retains the original owner. HTTP authorization
and the separate `envoy-ext-authz` entry reject explicit worker selection before
the build. Selecting a pool is not a host result. The fixture keeps eight active
streams and 4 MiB messages; product funding checks remain unchanged.

At this caller checkpoint, actual composite N2 proxy-host runs on both compilers
are **NOT_RUN**. Resolved `auto` above one, runtime coverage of all accepted counts
and HTTP pools remain unqualified; HTTP pool selection is still refused. Full
profile and worker/multicore/load acceptance remain open.

Select `CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native` and add
`--adapter ext_authz` for the composite gRPC authorization/response path.
It loads the Parent composite template, keeps request SKIP/NONE on the
observer, and forwards only the original untyped ext_authz association.
The33-byte complete host request buffer remains separate from native engine
limits. Both selected Runtime request modes receive complete authorization
samples. Six configurations add two boundary cases to the direct lane's15:
33 bytes pass admission, while34 bytes produce the original host413 with no
invented native transaction. The origin independently verifies complete body
bytes, P1/P2 gating and removal of the client-supplied reserved lease header;
client HTTP headers must also contain no internal association.

Composite events must identify integration `ext_authz`; direct events remain
`ext_proc`. Source/artifact/SDK binding, native chains, real first-byte barrier,
host causes, client framing and unforced cleanup retain the same checks.
This profile does not qualify separate HTTP ext_authz, native dynamic modules,
the complete version/protocol matrix, worker/multicore or load acceptance.

The lane records the actual compiler version, both source identities, build
argv, artifact hashes, actual service/SDK mappings and actual Envoy process.
It validates the Parent TLS streaming template with Envoy. Fixture overrides
select ephemeral loopback ports, temporary TLS credentials, external request-ID
correlation, the receiving metadata namespace, a bounded payload-free host
access log and the separate buffered-request case. The template's failure
controls and RPC deadlines remain in force. Native engine limits belong to
libModSecurity; fixture data/frame bounds do not define WAF inspection policy.

A fresh same-launcher current-identity preflight precedes the host. This
same-user TCP profile's default mode requires no unrelated NGINX worker
transition or UDS; explicitly selected workers add a private UDS preflight.
The client verifies the temporary certificate. Accepted TLS handshakes and
fixture I/O are bounded. Host/service process groups, the upstream thread and
the temporary private key must be gone before PASS. Inputs/artifacts are
checked unchanged through exit; failed observations and protected logs survive.

The direct lane uses five configurations for15 HTTP/1 TLS cases: allow, P1/P2/P3 deny,
split request delivery, checked redirect, HEAD, late Off/Safe/Strict,
buffered requests and native response Reject under Safe. For late cases the
upstream waits until the client has received a prefix before sending late
bytes/EOS. The original Core events retain their own RPC-local meaning;
independent Common hash verification, owner/run/case association and exactly
one expected cleanup are required. No synthetic Core host-action event is added.

HTTP framing completion and fixture-payload completion are separate fields.
At native P4/EOS, all payload bytes may already have reached the client.
Strict and native Reject require an actual incomplete HTTP message after
the measured first byte; they do not establish withheld payload. The receipt
records `message_framing_complete`, `fixture_payload_complete`,
`framing_error`, byte count and digest without storing response body bytes.
Safe late-rule continuation requires a complete response. Native Reject keeps
its typed `body_limit` event and `error`/`transaction_error` cleanup.
Ordinary rules keep normal cleanup; redirects remain distinct from denies.

Correlated Envoy access records must report gRPC 10 for Strict and gRPC 9 for
native Reject, distinguishing their causes from a timeout. Host-reported and
actual client-visible HTTP status remain separate after commit. This is
observed HTTP termination, without an unobserved TCP-reset classification.

Stable 1.100.1 (566) and actual Rust 1.90.0 (567) each pass 15 cases,
15 original native transactions and 64 independently verified events:
14 normal cleanups plus one expected native-limit error cleanup. Sixteen
focused evidence guards pass (557). Both runs use Envoy 1.40.2 and unchanged
libModSecurity 3.0.19, Parent 0e5b33b0 Rust source
`90ff51ebef4133b974b7663cded0a62785aa812ffbde72e739f568bc7b37ee98`,
Framework executable source
`ddb6e5077169fdeeff341d9b3c19af9d2812b60c0f7450c157864c1ca757fcc8`.
These receipts qualify the identified local source bytes; published-head pair
and CI are verified separately at delivery.

This bounded real-host lane does not complete the full Envoy matrix,
HTTP/2/HTTP/3, ext_authz/composite ownership, C-reference differential,
fault/fuzz/mutation/load or native CPU multicore qualification. It does not
replace the retained C-specific shell runner's CLI/completion contract.
Default inventory selection, Parent gitlink/revision pins and MRTS stay
unchanged. Full Parent/Framework Rust migration remains required and unfinished.

## Actual Rust stock-lighttpd host lane

The separate on-demand module `lighttpd_stock_native.py` selects profile
`lighttpd-rust-stock-native`. Its architecture is client -> Rust traffic-owning
sidecar -> unchanged stock-lighttpd backend. It is an ordinary same-identity,
loopback fixture. The protected stock artifact-attestation profile and the
native patched-lighttpd plugin retain their own admission and acceptance rules.

Use explicit Parent/Framework roots and exact revisions, the Framework Python,
SDK include/library paths, and an external existing `BUILD_ROOT` with an external
`CARGO_TARGET_DIR` below it. The caller must prepare that private build parent.
Select an existing approved external evidence parent using
`CONNECTOR_TEST_OUTPUT_ROOT`. No source checkout is used for build/runtime data.
For example, with those environment variables configured:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=lighttpd-rust-stock-native \
  "$PYTHON" -P -m connector_native_tests.lighttpd_stock_native \
  --lighttpd-build-review "$LIGHTTPD_HOST_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_HOST_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

The review is operator-reviewed local build evidence, not a signed attestation.
Its SHA-256 must be explicitly selected. It contains `version`, source-archive
`sha256`, `archive_url`, `owned_or_third_party_c_source_changed=false`, and an
`artifacts` object with `lighttpd`, `mod_accesslog.so` and `mod_proxy.so` entries.
Each entry contains an absolute regular `path` and its `sha256`; all three share
the same protected build directory. Source metadata must match the selected
Parent `connectors/lighttpd/lighttpd-version.contract`. Build official unmodified
source after checksum/license review, keep its build evidence, and hash the
resulting review. The exercised host was lighttpd 1.4.85, source SHA-256
`18de51b393bac4a6827879e1a7ff377c169e414bae92cd245091d80fc2601d13`.
The task-local CMake build selected lighttpd/accesslog/proxy with upstream
extra warnings; staticfile/setenv are built in. No system installation changes.

The runner builds the actual Rust executable, records the actual compiler,
checks its loader selection, invokes the existing modsecurity-rs native-version
test, and checks live service/SDK and host/module process mappings before and
after exchanges. Fresh current-identity preflight proves prerequisites only.
Source bindings include Parent Rust/lock identities, Framework Python, the
selected canonical case source, host contract, generated configs and reviewed
artifacts; they are checked again after owned-process cleanup.

Eight unchanged `REAL_BACKEND_CASES` supply Allow/empty, P1/P2/P3 deny, native
request Reject, Safe-P4 rate limit and Strict-P4 semantics. A HEAD case and
post-intervention recovery extend the static backend checks. A separate generated
mod_proxy fixture enables upstream request/response streaming to a bounded
controlled origin; it is not called a canonical Parent template. Real client
first bytes precede origin EOS for Off/Safe/Strict and native-Reject-in-Safe.
Large fixed-length, ProcessPartial and chunked requests must reach the actual
origin with their complete length and SHA-256. Backend access logs must prove
that pre-P2 denials made no backend request.

Original event hashes are independently recomputed with the Common projection;
identities, phase order, one cleanup and actual host outcomes must agree with
client observations and the final one-shot snapshot receipt. Payloads and opaque
handles are absent from receipts; origin observations retain length/hash only.
All child process groups and origin threads must end without forced shutdown.
Missing/changed evidence, duplicate JSON keys, nonfinite JSON, reduced catalog
selection, false first-byte claims and fabricated aborts fail the lane.

Final prepublication Stable 657 and actual Rust 1.90 MSRV 658 each passed
22 checks/22 transactions/112 original events for Parent a78a66d4 and the dirty
Framework implementation. Both bind Framework Python source
348204533c5e50b055c9c47a11aec06c599364c1700b4ab9646871a907af794c
and Parent Rust source
24ad82224983309e5412bd1308a8b37f65c0b256e1e92b75a73606d6358ea32b.
All owned groups exited zero and disappeared. The Strict and native-Reject chunked fixtures
received all 18/22 payload bytes but had incomplete message framing; the static
fixed-length Strict case can already be a complete HTTP message. These are
separate observations; neither proves payload withholding or TCP RST.
Final Stable/MSRV and published-pair qualification are recorded separately.

This bounded HTTP/1 fixture does not complete protocol/version/configuration,
C-reference differential, fault/fuzz/mutation/load, reload, native plugin or
CPU multicore acceptance. It does not promote connector capabilities, update
Parent pins or replace retained references. Full migration remains required.

## Native Rust HAProxy direct HTX lane

`haproxy_direct_native.py` selects
`CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native`. This is a separate
native-engine path: an actual HAProxy with the Parent Rust filter calls the
existing Core Runtime and modsecurity-rs on the same original native transaction.
It starts no SPOP/MRC1 service. The current bounded lane selects HTTP/1,
`nbthread 1` and the explicitly reviewed native SDK.

Build the Parent host with its existing `build-native.py --direct-engine`
helper, explicit SDK paths and a fresh external build directory. Select both
exact repository revisions and the Framework-owned Python, external Cargo/
evidence/temp roots, `ON_DEMAND_TESTS=1`, then invoke:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_direct_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

The review must match current Rust/lock/builder/host/static-library bytes, the
selected HAProxy archive contract and `native_engine_feature=true`. Its
`native_sdk` must identify the exact selected protected library. Compiler,
native SDK identity and live host/library mappings are checked independently.
The inherited same-context preflight, 600-second invocation bound, source/input
binding and owned process/thread cleanup remain required.

The fixture checks configuration/default/repeated-mode controls and controlled
startup refusal for missing/invalid native rules. HTTP cases cover P1/P2/P3 deny,
redirect, same-owner TX variables through P3/P4, HEAD/204/304, separate/coalesced
100 replies, late Off/Safe, native request/response Reject, Safe late rule Drop,
parallel requests, real client reset, premature upstream close, graceful active
response drain and follow-up admission. Late fixtures use actual client prefix
bytes before releasing upstream EOS. Framing completion and terminal incomplete
messages remain separate observations.

Direct P2 is streaming. The bounded `/p2-wait` origin reads original request
bytes and stays open without sending a competing response until the actual P2
client outcome. Its observed dispatch count is explicitly recorded as zero or
one; any dispatch must preserve exact body length/digest and original headers.
The lane does not claim pre-P2 request withholding. Core's request offered
counter is checked separately from its established zero inspected counter;
native P2 rule/limit events provide independent decision evidence.

Actual HAProxy access records associate case names with original
`haproxy-htx-<native-stream-id>` identities. The trusted operator run ID,
`htx-filter` integration, original global Common hash chain, exact phase order,
typed error/peer flags, counters, actual actions and one original P5 cleanup must
agree. Synthetic validator rows are clearly unit-test input, never runtime proof.
Complete profile/config/version/protocol/C-differential/fault/fuzz/mutation/load/
reload/multicore/hard-hang acceptance and all remaining Rust migration work stay
required. Parent gitlink/revision pins and MRTS remain unchanged.

Direct receipts retain payload-free `origin_errors` and `origin_observations`,
including case identity, exception type, body length/digest and fixture request-ID
metadata. The final snapshot follows origin-thread cleanup. Any origin error,
including one arriving during cleanup, fails the run. A synthetic negative guard
checks that late-error boundary; it is not host evidence. Failed earlier runs
remain retained alongside later observations.

For direct P3 deny/redirect cases, the origin sends the response headers with a
pending declared entity, then waits for the actual client outcome before closing.
It sends no competing body after the host's header decision. A missed P3 action
still fails status/framing, native-rule, phase and origin-timeout checks. Late
P4 cases retain their separate real-prefix-before-EOS barriers.

## Native Rust patched-lighttpd lane

`lighttpd_patched_native.py` selects
`CONNECTOR_TEST_PROFILE=lighttpd-rust-patched-native`. It loads the Parent Rust
`mod_msconnector.so` in the actual selected lighttpd 1.4.85 ABI-2 host and uses
the original Core native transaction through modsecurity-rs. The stock sidecar
lane remains separate. This lane neither activates a default inventory case nor
changes Parent pins.

First produce the Parent build review with
`modsecurity-connectors/lighttpd/tools/build-native.py`. Select both exact
repository revisions, Framework-owned Python, external Cargo/evidence/temp
roots and `ON_DEMAND_TESTS=1`, then invoke:

```sh
"$PYTHON" -P -m connector_native_tests.lighttpd_patched_native \
  --lighttpd-build-review "$LIGHTTPD_BUILD_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Review/source/lock/compiler, archive/patch/version contract, SDK configuration,
closed bootstrap inputs, host/module/library bytes and live process mappings
must agree. Separately hashed bootstrap outputs are not claimed independently
reproduced. The current-identity host preflight proves prerequisites only.
All inputs and source bindings are checked again after owned cleanup.

Twelve startup controls cover Off/Safe/Strict, disabled configuration, unsupported
buffered modes, required request gate, incompatible gate/body policies, Strict
without observed responses and malformed/missing runtime input. Six actual-host
scenarios cover 22 HTTP cases/22 native transactions/108 original events: P1/P2
pre-upstream deny, P3/P4 deny, same-original-context TX state, redirect, HEAD,
204/304, 100+final response, recovery, late Safe/Strict, native request/response
Reject and actual upstream truncation. Late scenarios require real client prefix
bytes before source EOS; incomplete framing is checked separately from payload.

Trusted host identities and operator run provenance, original Common hash chain,
phase order, typed error, native rule/outcome, body counter and exactly one cleanup
must match actual observations. Synthetic negative guards exercise evidence
substitution and framing/cleanup errors; they are not native runtime proof. Any
origin error, including after thread cleanup, fails the lane. Actual native PIDs
receive graceful SIGINT; zero exit and absence of owned process groups/threads
are required, without forced cleanup.

Stable and actual Rust 1.90 runs with libModSecurity 3.0.19 qualify bounded,
single-process, identity-encoded H1 only. Full version/protocol/configuration,
reload/worker/multicore, encoding, C differential, fault/fuzz/mutation/load and
hard native-hang acceptance remain required. Retained reference code and the
default selection cap remain unchanged.

## Existing catalogue cases against Rust Envoy

The opt-in module `connector_native_tests.envoy_catalog` executes explicitly
selected existing `tests/cases/*.yaml` inputs through the actual selected Envoy
and production Rust service. Select `envoy-rust-native` for `--adapter ext_proc`,
or `envoy-rust-ext-authz-native` for `--adapter ext_authz`. Set the exact Parent
and Framework revisions, selected SDK roots, Framework Python, external
build/evidence/temp roots and `ON_DEMAND_TESTS=1` as for the native lane:

```sh
"$PYTHON" -P -m connector_native_tests.envoy_catalog \
  --adapter ext_proc \
  --envoy-binary "$ENVOY_BINARY" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version 1.40.2 --modsecurity-version 3.0.19 \
  --case tests/cases/phases/phase2/phase2_args_pass.yaml \
  --case tests/cases/response/headers/response_header_basic.yaml
```

Repeat `--case` for 1–32 explicit files. This adds no default execution or case.
The existing RunnerCore loader, runtime case IDs, rule/audit placeholder renderer,
request/body materializers and response/body/audit assertions are reused.
Original YAML, rules, request and effective expectation hashes remain bound;
native correlation IDs map to the unchanged catalogue IDs in the receipt.
The existing YAML files and expectations are not rewritten.

Each case uses a private, independently configured native service and real
Envoy instance. The controlled TLS origin serves `RunnerCore.response_body`,
HTTP 200, text/plain and a fixed Last-Modified header. The client preserves
original method, target, header order/values and body, adding a Host when absent,
bounded Content-Length framing and an explicit x-request-id correlation header.
The composite additionally probes removal of the reserved lease header.
The selected complete request must fit the composite template's unchanged
33-byte authorization buffer; larger inputs are not silently truncated.

HTTP outcomes and original native decisions are checked separately, including
the original rule ID, status and declared phase. Source/artifact/live-mapping,
event-hash/order/one-cleanup, host-access, original request body/target at the
origin, audit and post-exit checks remain mandatory. A successful pass-through
case does not establish response-body blocking or streamed wire behavior.

Unsupported host configuration, expectation evidence, transport, ambiguous
phase, named non-disruptive rule telemetry, framing or correlation collisions
are visibly refused before building or host traffic. They are not skipped as
passes. This bounded implementation does not execute the whole archived catalogue:
remaining cases, other connector profiles, CRS and full configuration/version/
protocol/fault/fuzz/mutation/load/worker/multicore acceptance remain required.

## Canonical standalone Envoy entry

Both the native and existing-catalogue Envoy runners accept the explicit
`--service-entry envoy-ext-authz` together with `--adapter ext_authz`.
The default remains `--service-entry engvoyext_proc` for both original adapters.
The standalone entry is refused with direct ext_proc before lane allocation.
The receipt records the selected package and binary; build, ELF/live mappings,
SDK, source, native/host/origin/client checks and owned cleanup remain unchanged.
This selects the canonical composite service, including its response observer;
it does not qualify separate HTTP authorization or experimental native modules.

## Explicit private HTTP authorization

Both Envoy runners additionally accept `--authz-transport http` with
`--adapter ext_authz`, using either service entry above. The default remains
`grpc`. Invalid HTTP/direct combinations fail before allocation or build.
Parent owns the separate HTTP service/template; this Framework path selects
and verifies that implementation with the mandatory gRPC response observer.

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native \
  "$PYTHON" -P -m connector_native_tests.envoy_native \
  --adapter ext_authz --service-entry envoy-ext-authz --authz-transport http \
  --envoy-binary "$ENVOY_BINARY" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version 1.40.2 --modsecurity-version 3.0.19
```

The operator must supply a short, canonical external `TMP_ROOT`. The runner
allocates a private 0700 directory there because ordinary evidence paths may
exceed the Linux Unix-socket path bound. The actual service creates a 0600
socket and authenticates the same kernel UID/GID; its identity/mode/inode and
absence after graceful service shutdown are recorded. The runner removes its
directory only after checking socket removal. No TCP fallback is selected.
This verifies the HTTP link; the response observer's loopback RPC still needs
its own protected deployment.

The renderer refuses changed fixed context formatters, missing client-header
removal, partial host bodies, wrong association namespace, extra request-phase
ownership, metadata leakage matchers, RPC deadlines or a TCP authorization
endpoint. Benign client context-header collisions must not affect host-selected
metadata or reach the origin. Client/origin receipts record only presence flags;
internal association values are never copied to the report. Source, actual
executables/SDK/live mappings, host causes, original event hashes and all prior
physical client/first-byte/cleanup assertions remain mandatory.

The HTTP smoke uses seven configurations and 24 HTTP cases, with 23 native
transactions and 84 original events. Its extra host body rejection has no
invented native transaction. It adds native request terminal cases: P1 statuses 500–504,
P2 status 503 and P1 redirect 307. It checks exact native denial body bytes,
original rule/status/phase/cleanup, no origin traffic and ext_authz_denied host
cause rather than accepting a service error with the same visible status.
These are additional controlled fixtures, not rewritten original YAML cases.

The same flag works with `connector_native_tests.envoy_catalog` and its explicit
`--case` selection. Existing rules, IDs, original requests and expectations,
body/audit assertions and before/after hashes stay unchanged. The HTTP variant
adds reserved-context collision probes and repeats the private-header check
after child exit. The default inventory and selection cap do not change.
Remaining catalogue cases, complete protocol/configuration/version/error/load
matrices, dynamic modules, workers/multicore and hard native hangs remain open.

## Explicit Traefik Rust Wasm API investigation

`connector_native_tests.traefik_wasm` tests a Framework-owned Rust guest in a
real, explicitly selected Traefik executable. This is the separate
`traefik-rust-wasm-api` test profile: its receipts identify
`sdk_host_api_investigation`, `native_engine_exercised: false` and zero native
transactions/events. It does not replace the Go middleware or complete
`traefik-native-uds` acceptance.

Supply the normal explicit Parent/Framework revisions and roots, Framework
Python/PYTHONPATH, external build/evidence/temp roots, `ON_DEMAND_TESTS=1`, and
an installed `RUSTUP_TOOLCHAIN` with the `wasm32-wasip1` target. `TMPDIR` must
be a canonical private 0700 directory whose ancestors cannot be replaced by
another user. The runner verifies these prerequisites; it installs nothing.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-wasm-api \
  "$PYTHON" -P -m connector_native_tests.traefik_wasm \
  --traefik-binary "$TRAEFIK_BINARY" --traefik-sha256 "$TRAEFIK_SHA256" \
  --traefik-version 3.8.3
```

The closed fixture uses registry `http-wasm-guest = 1.2.0`, Preview1
`wasi = 0.11.1` and the already selected `serde_json = 1.0.157`. Its standalone
lock retains Parent package identities except for the exact reviewed guest SDK;
the Parent lock is unchanged. Builds use `--locked`, explicit external targets
and warnings denied. Compiler, fixture files/lock, actual compiled Wasm, host,
generated configuration and before/after source bindings accompany the receipt.

Four real host instances exercise Unix sockets and loopback TCP, each with and
without response buffering. The 20 HTTP checks include binary request/response
bytes, an origin/client first-prefix barrier, eight expected HTTP 502 controls
for a withheld reply or invalid acknowledgement, and valid follow-up traffic.
There are 32 outbound callback attempts. The guest uses a single absolute
500 ms deadline per exchange; the outer lane is bounded to 600 seconds. The
unbuffered variant deliberately reads no response body: http-wasm response
callbacks do not establish incremental response-body inspection or P3/P4 parity.

Each host gets a fresh preflight in its actual launcher context. Kernel
SO_PEERCRED binds Unix peers to the host PID/UID/GID; connected TCP tuples and
the host's socket FD bind the loopback variant. Neither checks a deployment
under a different identity. Bounded fixture threads, private socket inode
ownership, exact HTTP framing, no native SDK mapping, normal host exit and
complete owned-resource cleanup are checked before PASS. These observations
establish the SDK/host API path; native engine decisions need separate evidence.

## Current stock NGINX host matrix

The unchanged `connector_native_tests.nginx_native` lane additionally passes
NGINX1.31.11 Mainline and1.30.9 Stable on actual Rust1.90.0/Stable1.100.1 with
native SDK3.0.19. Four fresh compiler/ABI targets retain their actual module ELF,
compiler producer, stock archive/source/build identities and original receipts.
Each lane passes27 HTTP checks/26 native transactions/123 Common events; total
108/104/492. Initial and replacement workers use kernel UID/GID65534; all16
observed worker PIDs are represented in original native transaction IDs.

The real runs include fresh same-launcher root-master/worker/path preflight,
actual module/SDK maps, Native P1–P4/default/Off/Safe/Strict, keepalive, split
file-backed request body, internal redirect,12 parallel requests, worker reload
and unforced cleanup. Independent1531 checks exact published6272f71b/81c5dce5,
unchanged RootRustbc36454f/Framework runtimeb9e1cd70, original hashes/journals,
actual compiler ELF producer, stored client observations and post-exit workers.

The frozen runner compares client body bytes live. Its receipts store lengths/
status/truncation rather than raw client bodies/body hashes; independent review
cannot re-read those bytes. Strict client truncation remains separate from its
unobserved transport-abort event. H2/H3, general memory/CPU/fault/soak and full
profile acceptance remain open. The canonical version tuple,80 default selectors/
100 cases,9424 archived definitions/740 sources and Parent/MRTS pins stay unchanged.
See the [existing Change Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.md).

## Native NGINX TLS HTTP/2 lane

`connector_native_tests.nginx_h2` is an explicit `nginx-rust-native-h2` profile.
It requires `ON_DEMAND_TESTS=1`, the usual explicit Parent/Framework revisions,
an external output root, and these arguments:

```sh
"$PYTHON" -P -m connector_native_tests.nginx_h2 \
  --native-review /external/private/native-matrix-independent-review.json \
  --native-review-sha256 <exact-lowercase-sha256> \
  --nginx-version 1.31.11 --rust-version 1.100.1 \
  --worker-parent /external/traversable/task-tmp
```

The alternative explicit build mode replaces those two review arguments with
`--build-review /external/private/nginx-h3-build-review.json`,
`--build-review-sha256 <exact-lowercase-sha256>` and
`--original-build-receipt /external/private/original-build-receipt.json`.
Modes cannot be mixed. It reuses the full H1 build/ABI/compiler/actual Cargo
production and SDK-loader checks; the historical build source remains separate
from the current H2 caller. A BuildReview alone grants no H2 runtime acceptance.


The private review selects exactly one previously qualified stock H1 tuple.
The review, original successful receipt, current Parent Rust source, closed
host/module/SDK artifact hashes and original ABI/configuration inputs must agree
before lane allocation. Artifacts remain read-only; this lane never builds them.
The worker parent must support the documented root-master/non-root-worker path
preflight. The fixture creates a private temporary TLS CA/key, verifies TLS1.3
and ALPN h2, and removes the private key during cleanup. The installed public
libnghttp2 HPACK decoder and existing bounded H2 wire helper are reused.

Four actual host runs cover Mainline1.31.11/Stable1.30.9 and actual module
producers Rust1.90.0/Stable1.100.1, with SDK3.0.19. Each passes18 HTTP streams,
17 native transactions and81 original events; total72/68/324. Eight verified
TLS connections cover initial/reloaded workers. All16 observed workers use
kernel UID/GID65534; eight workers execute the recorded native transactions.
P1/P2/P3 deny, Safe full-body continuation, Strict/default-Off physical
RST_STREAM code2, an unaffected concurrent stream, same-connection follow-up,
HEAD, four outstanding streams, disabled bypass and reload are checked.

Wire receipts retain actual response hashes, lengths, status and original
END_STREAM/RST_STREAM frames. Unique synthetic URI paths and trusted host
connection/worker records associate these streams with original Native IDs and
Common hashes/sequences/single normal cleanup. Query strings remain redacted;
the initial query-based join failed and is retained. No native transport event
is invented from a client reset. Host exit must be unforced with no surviving
process group, worker projection or private TLS key. Invocation timeout is600s.

Independent review1552 confirms the four runs1548–1551 and frozen candidate
Framework runtimeef51d8a8; Parent Rust remainsbc36454f. Guards1553 pass150 tests
across nine explicit CI modules, including20 new H2 controls and the existing25
SDK controls. CI explicitly sets ON_DEMAND_TESTS=1 for that named guard step;
the old step could omit the SDK loader. Legacy H2 helper regressions1545 pass27.
Generator1554 archives9444 available definitions/741 sources; these are not9444
executed WAF cases. Default80 selectors/100 cases, release/pin identities and
original cases/expectations stay unchanged. H3, client abort/upstream reset,
large/slow bodies, full streaming/configuration/C parity, fault/load/native
memory and complete profile acceptance remain open. Full acceptance is0/10.


## Native NGINX HTTP/3 lane and optional client

`connector_native_tests.nginx_h3` selects the explicit on-demand profile
`nginx-rust-native-h3`. It adapts the native H2 fixture with a persistent HTTP/3
client process. It never installs dependencies, builds hosts, changes the
default case selection or falls back to TCP/H2. The first real stock-host run
failed at HEAD parsing and P3 stream completion. Its original receipt remains
FAIL; the four corrected source-bound H3 runtime results are recorded below.

The optional standalone client requires CPython 3.15.3 on Linux x86_64 in a
**separate task-owned venv**. Its direct dependency is aioquic 1.10.0; eight
transitive packages and all nine exact wheel hashes are pinned in
[nginx-h3-client-linux-x86_64.txt](../connector_suite/modsecurity_connector_ci/requirements/nginx-h3-client-linux-x86_64.txt).
After separately authorizing and creating that venv, install only its locked
binary wheels and check their compatibility:

```sh
"$CLIENT_PYTHON" -m pip install --require-hashes --only-binary=:all: \
  -r "$FRAMEWORK_SOURCE/connector_suite/modsecurity_connector_ci/requirements/nginx-h3-client-linux-x86_64.txt"
"$CLIENT_PYTHON" -m pip check
```

The standard Framework venv, system packages and automatic CI selection stay
unchanged. The client identity includes actual Python/package versions and
consumed aioquic source hashes. This dependency contract is not a general
distribution or combined-license guarantee.

Run the lane with both Framework import roots, the normal explicit Parent and
Framework context, the approved root-master execution context, and an external
output root:

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=nginx-rust-native-h3 \
  CONNECTOR_ROOT="$CONNECTOR_ROOT" CONNECTOR_REVISION="$CONNECTOR_REVISION" \
  TEST_ROOT="$FRAMEWORK_SOURCE" FRAMEWORK_ROOT="$FRAMEWORK_SOURCE" \
  FRAMEWORK_REVISION="$FRAMEWORK_REVISION" \
  CONNECTOR_TEST_OUTPUT_ROOT="$CONNECTOR_TEST_OUTPUT_ROOT" \
  PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$PYTHON" -P -m connector_native_tests.nginx_h3 \
  --build-review /external/private/nginx-h3-build-review.json \
  --build-review-sha256 <exact-lowercase-sha256> \
  --nginx-version 1.31.11 --rust-version 1.100.1 \
  --client-python "$CLIENT_PYTHON" \
  --worker-parent /external/traversable/task-tmp
```

The private build review must record factual completed build checks, status
`PASS_NGINX_H3_BUILD_REVIEW`, `nginx_version`, `rust_version`, the current
`connector_rust_source_sha256`, absolute `nginx_source`/`nginx_build`, and a
closed `artifacts` object containing `nginx`, `module` and `libmodsecurity`
path/SHA256 records. Its `runtime_inputs` map includes the selected source's
`src/core/nginx.h`, build `Makefile` and `ngx_auto_config.h`, with HTTP/3 enabled.
It is build evidence only. Historical H1/H2 receipts cannot satisfy this new
source/ABI contract. Host/module/SDK artifacts are immutable during execution.

The selected stock host needs `--with-http_v3_module`, TLS and a freshly bound
Rust module; cached official archives can be extracted to new source/build/
prefix roots. The fixture reserves UDP separately from the existing TCP-only
port preflight. It retains root/chown/worker/path checks, trusts a private
fixture CA and requires actual ALPN h3 plus a TLS 1.3 negotiated cipher from
aioquic's original handshake event. Raw payloads, TLS secrets, packet traces
and raw QUIC connection identifiers are not stored.

The fixture retains its original nineteen synthetic requests: native P1/P2/P3 deny, Safe
full-body continuation, Strict/default-Off original server `StreamReset`
0x102, an unaffected concurrent stream, later follow-up on the same persistent
QUIC client, disabled bypass, HEAD, four overlapping requests, a split/file
request body, and initial/reloaded workers. Actual response lengths/SHA256,
status and original FIN/reset events are retained. The client JSON keeps the
overall result in `status` and the per-stream HTTP status map in
`response_status` as separate fields. The selected stock source
uses stream IDs 0/4/8 and sets `$connection_requests=(stream_id>>2)+1`; the
runner checks this ordinal per unique synthetic URI and original native ID.
`$connection` is a different virtual connection for each H3 stream and is never
used as the H2 shared-connection invariant. Original Common hashes/sequences,
P1–P4 and single cleanup remain required; a client reset never fabricates a
separate native transport event. Client UDP closure, normal host exit/reload,
no surviving process group, worker projection and private key removal are
checked under the unchanged 600-second invocation budget.

One separate P3 redirect request is appended after the original initial cases.
It requires native rule 991007 at response headers, status 307, the exact
`https://redirect.invalid/keep%2Fbytes` Location, clean FIN and suppression of the
original static entity. Location length/SHA256 must agree with the original
decoded `HeadersReceived` event. Its expected 164-byte entity is the unchanged
stock `ngx_http_error_307_page` plus `ngx_http_error_tail`, fixed before execution;
only this new location selects `server_tokens off` and `msie_refresh off`.
The build review additionally binds that selected stock source file. Actual
request/native-event counts are reported from the completed receipts.

The probe remembers the actual outbound method for each allocated stream.
For HEAD only, its own H3 subclass permits a valid representation
`Content-Length` with an empty body and requires zero received DATA bytes.
The installed parser still validates header syntax and every other stream's
body length. Real QPACK/`handle_event` guards retain failures for missing GET
bytes, nonempty HEAD DATA and invalid length syntax. This changes no installed
library or dependency lock. A complete P3 denial body followed by reset remains
a failure; P3 requires its original clean FIN. Further Parent H3 precommit
changes require a fresh source-bound host tuple; the completed result below
qualifies the recorded runtime producer pair.

Focused optional guards run with the client venv and both import roots:

```sh
env PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$CLIENT_PYTHON" -B -m unittest tests.connector_adapter.test_nginx_h3_lane -v
```

They exercise actual aioquic request/reset/H3 event classes without network
traffic, plus wire/host association, fresh artifact selection and failure
cleanup. Their result does not establish a real QUIC handshake or hosted
NGINX transaction; actual host receipts remain a separate required layer.

### Four native NGINX H3 cohorts (2026-12-29)

The bounded `nginx-rust-native-h3` result belongs to runtime producer Parent
`be9a4b144c297ddb9baaf6a9e0305df4d6934b61` / Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`, with unchanged native SDK 3.0.19
through modsecurity-rs. All four selected stock-host/physical-compiler cohorts
pass the synthetic H3 fixture, including its separate P3 redirect request.

| Stock NGINX | Physical Rust | HTTP requests | Original native transactions | Common events | Normal cleanups |
| --- | --- | ---: | ---: | ---: | ---: |
| 1.31.11 | 1.100.1 | 20 | 19 | 91 | 19 |
| 1.31.11 | 1.90.0 | 20 | 19 | 91 | 19 |
| 1.30.9 | 1.100.1 | 20 | 19 | 91 | 19 |
| 1.30.9 | 1.90.0 | 20 | 19 | 91 | 19 |
| Total | Four cohorts | 80 | 76 | 364 | 76 |

Eight verified TLS 1.3/ALPN h3 connections use actual UDP and retain eight
original Strict/default-Off `StreamReset` events with code `0x102`. Sixteen
initial/reloaded workers have captured kernel UID/GID 65534; eight distinct
workers actually own native transactions. These counts describe observed
workers and executing owners separately. Each original transaction has one
normal cleanup. Common hash predecessors continue per worker, while transaction
sequences remain separate; all 364 original event hashes are independently
recomputed.

All four cohorts observe P3 deny HTTP 403 with a complete 17-byte body and FIN,
HEAD HTTP 200 with zero body bytes and FIN, and P3 redirect HTTP 307 with the
fixed 164-byte stock entity, FIN and exact Location
`https://redirect.invalid/keep%2Fbytes`. Safe returns the full 13-byte body;
Strict/default-Off reset their request streams, while the unaffected stream,
post-reset follow-up and traffic after reload pass. Trusted URI/stream/worker
access records retain association with the original native transaction IDs.
The client reset is a separate wire observation, not a new native reset event.

The four Rust module productions have `fresh=false` in their actual Cargo
records. Four Root build reviews bind physical compiler/ELF metadata, selected
HTTP/3 ABI inputs, host/module/SDK artifacts and recorded live mappings. The
existing Mainline stock host is explicitly reused read-only. Original stock
source files remain byte-identical to their archives: 519 for 1.31.11 and 504
for 1.30.9. This result does not rerun or requalify historical H1/H2 receipts.

Independent read-only review passes at cutoff 2026-12-29T05:49:12.488446Z,
receipt SHA256
`8f6d068a9c28a1cdef2ce2a975202ecbd777b45835e8f47a508393fd30eb7978`.
It reads all 128 runtime files, 774431 bytes, from evidence manifest SHA256
`82c3b21e1a02608bbef9b4ca490c55b9d563caf14252a7b04b76e4c6c7514c71`.
At that review cutoff all 17 bound source inputs match. The older 28-file
runtime FAIL and 6034 sealed target files retain their exact paths, hashes,
sizes and modes. Three separate setup refusals retain exits 2, 1 and 77, each
with zero native hosts and zero HTTP requests. All 20 recorded host PIDs, four
process groups and 12 UDP ports are absent; masters exit zero without forced
termination, and private keys and worker projections are removed.

Stored response lengths and SHA256 are compared against fixed source fixtures;
separate raw response-body files and packet traces are unavailable. This is a
bounded synthetic H3 result. Full protocol/version/configuration/fault/load,
legacy/C differential and profile acceptance remain required; full migration
acceptance stays 0/10. No VM identity, whole-heap bound or coverage percentage
is established. Later Reader commits are not new host qualifications.

## Separate Traefik WASM MSE1 buffered handoff/action lane

`connector_native_tests.traefik_wasm_mse1` selects the explicit
`traefik-wasm-mse1-handoff` profile. It builds the published Parent Guest
`modsecurity-connectors/traefik/wasm-mse1-handoff` and the actual
`traefik_engine_service` on fresh, separate native/WASI targets. It requires
actual Traefik 3.8.3, locked Guest SDK 1.2.0, native SDK 3.0.19 and an explicitly
selected physical Rust compiler with its preinstalled `wasm32-wasip1` library.
The existing SDK API investigation remains separate with its original
40 HTTP/64 callback/zero-native result. This lane does not reuse its fake peer.

After setting the ordinary explicit Parent/Framework/source/output environment:

```sh
export ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=traefik-wasm-mse1-handoff
"$PYTHON" -P -m connector_native_tests.traefik_wasm_mse1 \
  --traefik-binary /external/private/traefik \
  --traefik-sha256 <selected-ELF-sha256> --traefik-version 3.8.3 \
  --toolchain-root /external/private/selected-toolchain/bin \
  --compiler-version 1.100.1 --cargo-home /external/existing-cargo-cache \
  --sdk-prefix /external/private/sdk-v3.0.19/prefix \
  --target-root /external/private/fresh-empty-target \
  --socket-parent /external/private/short-owned-socket-parent
```

Add `--actions` to include eight additional functional host cases: original
P1/P2/P3/P4 Deny YAMLs and the original P1 Redirect YAML, plus three explicitly
separate P2/P3/P4 Redirect markers. Each keeps one original MSE1 owner. Original
rules, IDs, URI, headers, audit requirements and expectations are rendered through
the existing catalogue contract. P3 materializes the required Last-Modified
origin header. The three markers are not original catalogue coverage.

The native decision and its separate OUTCOME report are checked independently
of actual client status, Location, exact replacement body and backend dispatch.
P1/P2 must dispatch zero backend requests; P3/P4 retain the original request
bytes. All original Common events remain retained and independently checked;
the original catalogue assertions consume the native decision, while the
additional host report has its own check. No original-response COMMIT or client
success is inferred from SDK mutations. The default three Allow cases, global
default selection and all existing deadlines remain unchanged. Both SDK buffers
remain required; this is no first-byte/streaming or complete Go-replacement claim.

The target and socket parents must already be physical owned `0700` directories;
the target must be empty. The socket parent must leave room for the direct
`/s` and preflight `/p` paths within the 107-byte Unix-socket limit. Scenarios
run sequentially with one quota-limited engine and one Traefik process each.
The same-context runtime preflight precedes traffic. Readiness uses engine
stdout/socket metadata and the Traefik administration endpoint; it never opens
a readiness connection to the quota-one native UDS. Cargo runs offline/locked.
No artifacts are relabelled from protected earlier targets.

The first two runs reuse the unchanged original
`tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml`,
including rule 3362, GET `/`, `X-Smoke-Header`, status 200 and the original
`TEST-OK-IF-YOU-SEE-THIS` assertion. The second runs the same definition with
a measured origin wait above 500 ms; it does not change case deadlines or the
Guest connect budget. A third, separate native-state marker uses the same HTTP
shape but its own rules: only P1 sets TX value 47, and both P3/P4 check presence
and value. It is not an original corpus case. Request and response buffering
remain mandatory; the trusted listener IP/port come from the actual fixture.

Receipts retain selected source/lock/compiler/ELF/WASM/SDK hashes, actual engine
module/library maps, the native-free Traefik maps and the original engine event
file. The narrow validator preserves native `traefik-<seq>` IDs and calls the
existing Common event-integrity projection for P1-P4 and one normal cleanup.
One successful UDS connection/BEGIN and the original cross-callback owner are
explicitly a source-plus-run inference from quota one, terminal service exit,
one original transaction and the published Guest ContextSlot/RequestHandoff.
They are not syscall counts or direct peer-PID observations. Runtime scalar
observations do not attest complete effective configuration or include closure.
PASS requires natural engine completion, unforced host exit, joined fixture
threads and removed owned socket. No COMMIT, HostOutcome or disruptive physical
action is inferred from SDK mutations. Actual run results are recorded in the
[existing Change Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.md);
full-profile acceptance remains 0/10.


### Historical Allow-only host checkpoint

Observed at published Parent `d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5` and
selected Framework runtime `0c3e6f07737d079a06fac1be83fbd7464eae85aa`: actual
Rust 1.100.1 and 1.90.0 each build fresh native/WASI artifacts and pass all three
selected real Traefik 3.8.3/SDK 3.0.19 observations. Total: 6 product HTTP
requests, 6 native transactions, 30 original Common events and 6 normal cleanups.
One unchanged original YAML definition runs four times; two executions use the
separate marker definition. Delayed original waits measure 750.285129 and
750.217218 ms. Thirty owned plugin directories are observed as `0700`; all
twelve engine/host process groups end unforced with exit 0. Original source,
client bytes, event projection, engine ELF/library maps and native-free Traefik
are bound to those runs. Private retained copies preserve the four actual new
Native/WASM binaries and their compiler/Cargo producers; the actual MSRV WASM
hash starts `4c3439ff`, independently of the earlier component artifact.

This remains the explicit development combination; recorded Framework gitlink
`42f34b33` stays unchanged. Connection/BEGIN and cross-callback ownership remain
source-plus-run inferences, not direct peer-PID or syscall observations. The
existing native SDK uses system PCRE; at that Allow-only checkpoint, complete
dependency/configuration closure, unbuffered paths, disruptive physical actions
and full profiles remain open.
No COMMIT/HostOutcome is inferred. The old zero-native SDK mode is unchanged.
Full-profile acceptance remains 0/10.

### Qualified complete action selection, 2026-12-28

The complete `--actions` selection passes at Parent
`90690b9b2b40c1e8f1623506081e7c8ecf4af65a` / Framework
`d8fcacc189195f6019a91b274e0b33f9c64038b1`, with actual Traefik 3.8.3,
Guest SDK 1.2.0 and native SDK 3.0.19. Physical Rust 1.100.1 and 1.90.0 each
complete 11 HTTP executions, 11 original native transactions, 51 Common events
and 11 normal cleanups: total 22/22/102/22. Eleven scenarios execute twice,
including eight actions per compiler. Six unique original YAML definitions
produce fourteen executions; eight executions use the separate TX/Redirect
markers. These counts do not enlarge original catalogue coverage.

Actual clients receive P1-P4 Deny as 403, original P1 Redirect as 302 with
`https://no-crs.invalid/redirect`, and separate P2/P3/P4 Redirects as 307 with
exact Locations `https://example.test/mse1/p2?q=%2f#fragment`,
`https://example.test/mse1/p3?q=%2f#fragment` and
`https://example.test/mse1/p4?q=%2f#fragment`. Actions return exactly the
17-byte `request rejected\n` body; Allow retains the expected 24 bytes.
P1/P2 actions dispatch zero origin requests, P3/P4 one. Original rule/ID/URI/
header/audit/expectation assertions remain unchanged and pass.

The original `engine_decision` is checked separately from the completed SDK
mutation reported as `phase1_intervention` through `phase4_intervention` for
both actions. Actual client bytes/status/Location and origin dispatch are
independent observations; no original-response COMMIT is inferred. P2 action
events retain zero `body_bytes_inspected` with nonzero `body_bytes_seen`;
content-matching rules and actual actions pass, but this counter does not
establish an exact inspected-byte count.

Four actual Cargo artifacts have `fresh=false`, proving new native/WASM
compilation per compiler in independent targets. All 44 engine/host process
groups exit zero without forced termination; fixture threads and owned sockets
are gone. Independent read-only verification passes; the Change Record retains
its receipt and producer hashes. The earlier schema/parser aggregate FAILs
retain their original summaries and events.

This qualification belongs to the source pair above, including the recorded
selected-Framework development combination. Later Reader heads are not new
host qualifications. Connection/BEGIN cardinality and cross-callback ownership
remain source-plus-run inferences, without direct FD/syscall, peer-PID or
VM-identity proof. BufferRequest/BufferResponse remain required; retained-copy
bounds are not total heap bounds. Streaming, first-byte behavior, late actions,
complete Go replacement and full-profile acceptance remain open at 0/10.

## HAProxy original P1 catalogue (on demand)

`haproxy_catalog.py` selects exactly the existing
`tests/cases/no-crs-baseline/deny_header_marker_403.yaml` and
`tests/cases/no-crs-baseline/deny_with_alternative_status.yaml`. Original rules,
requests, expectations and YAML digests remain unchanged. The caller renders the
canonical `tests/rules/no-crs-baseline.conf` preamble and existing audit macros,
then checks rules 1100001/1100002, actual HTTP 403/429 and original audit messages.
It adds only the required default Host field when absent; it adds no correlation
header. Actual HAProxy method/URI access records associate the two requests with
their original `haproxy-htx-<native-stream-id>` transactions. The Common hash
chain, P1 action, one normal P5 cleanup and zero origin dispatch must agree.

Select the same Framework interpreter, explicit repository revisions, external
roots, native SDK 3.0.19 and `CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native`
as for the existing direct lane. Build a fresh reviewed native host using the
Parent `build-native.py --direct-engine` with its exact current HAProxy archive
contract (3.2.28 at this preparation checkpoint). With `ON_DEMAND_TESTS=1`, run:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_catalog \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

The existing preparation verifies the build review, actual compiler/native SDK,
live host/library mappings and same-context preflight. Existing source rechecks,
the 600-second bound and owned process/thread cleanup remain required. Raw client
body and audit bytes stay in bounded private evidence; the receipt binds their
digests. The additional producer is consumed by the native Framework source digest
and declared in the existing Rust source pool. Default cases, selectors and quotas
are unchanged; functional guards remain explicitly on demand.

The original `deny_request_body_marker_403.yaml` requires
`request_body_buffered` and is refused before native preparation or traffic.
This caller retains the direct route's `nbthread 1`, streaming request semantics
and Strict refusal. It adds no SPOP, worker, reload or late-abort qualification.
Focused materialization/assertion guards pass. The bounded 3.2.28 host result
with both physical compilers is recorded below.

### Two original P1 cases on HAProxy 3.2.28 (2026-12-29)

The runtime producer pair is Parent
`cbc0a6c23f6420417ed8f365f8f37ba7cba81e3c` / Framework
`8d2c8b241aab4b48babb9c9ed51b935878fd9a55`. Both unchanged original P1
cases ran against freshly built stock HAProxy 3.2.28 with physical Rust 1.100.1
and 1.90.0, using the unchanged libModSecurity 3.0.19 SDK through modsecurity-rs.
Each compiler has a fresh host and Rust static library, the selected 3.2.28
ABI/header flags, a same-context preflight and an actual SDK identity probe;
ELF producer metadata confirms the selected compiler.

| Physical Rust | HTTP requests | Original native transactions | Common events | Normal P5 cleanups | Origin dispatches |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.100.1 | 2 | 2 | 6 | 2 | 0 |
| 1.90.0 | 2 | 2 | 6 | 2 | 0 |
| Total | 4 | 4 | 12 | 4 | 0 |

The two definitions remain `deny_header_marker_403.yaml` and
`deny_with_alternative_status.yaml` in the Framework's
`tests/cases/no-crs-baseline/`. Original rules, inputs, expectations and YAML
bytes are unchanged. Rule 1100001 produces HTTP 403 with audit message
`no-crs phase-1 deny`; rule 1100002 produces HTTP 429 with
`no-crs phase-1 alternative status`. The existing baseline preamble and audit
macros are retained. The complete client bodies have identical SHA256 on both
compilers: 403 is 93 bytes with
`0d3e98ca727fc1201b436170af5a63f23348aaf146a3ac6234f6c4da283e8b34`;
429 is 117 bytes with
`ae138caf8767f7be2fe6f47f1663b0e2e28d903264707aa9b6f73bb7b223902c`.
Original-request identity combines unchanged source serialization with actual
method/URI/access, native transaction and rule observations. Only the required
default Host is supplied when absent; no correlation header is added. There is
no packet or syscall trace claim.

Independent read-only review passes at cutoff 2026-12-29T05:26:57.416879Z,
receipt SHA256
`daf365827c9a6d0824e3142f64f8e63aade35b417c87ece30e9dab8320e3f9e5`.
It reads and verifies the 67-file, 152027-byte runtime evidence manifest SHA256
`132cb99c6af1953477b475e1cef27157a2f888521c05dfeffc9fb74032d6599c`,
including all 12 original Common event hashes and normal cleanup. All recorded
host/controller/build PIDs and process groups, origin threads, four TCP
listeners and the current private UDS root are gone without forced host
termination. A separate earlier setup invocation retains Exit 2, zero hosts and
zero HTTP requests; its correction only supplied `CONNECTOR_TEST_OUTPUT_ROOT`.

This qualifies these two P1 definitions in four HTTP/1 executions with
`nbthread 1`. Buffered P2, Strict, multithreading, reload, SPOP, other host
versions, native heap bounds, production readiness and full-profile acceptance
remain open; coverage is unmeasured. The older 47-case Legacy observation on
3.2.26 is not a new 3.2.28 qualification. Full migration acceptance remains
0/10. Later documentation commits do not constitute new host qualifications.


## Bounded Apache H1 results, 2026-12-29

- [x] All 24 selected cohorts pass: Prefork, Worker and Event, each with the
  physical Rust 1.100.1 and 1.90.0 compilers and the selected httpd 2.4.72 /
  libModSecurity 3.0.19 SDK.
- [x] Five unchanged original YAML definitions complete 30 selected executions;
  18 catalogue readiness HTTP requests are separate. The 47 synthetic native
  legacy47 definitions complete 282 selected executions.
- [x] The selected runs total 330 HTTP requests, 312 native transactions, 1,428
  verified Common events and 312 normal P5 cleanups. The independent review
  verifies all 24 actual summaries and all 1,506 retained native raw files.
- [ ] Complete protocol, configuration/version, load, heap/resource, hard-hang
  and full C differential acceptance, and the remaining old YAML cases are open.
  Full migration profile acceptance remains 0/10.

Every successful cohort uses Parent
`567686a62c49b58a8b84fe9508cebfb316c9a64d`. The actual Framework revisions are
`c33159394ed352fb766f98c53a30d24b193f8eeb` for cohorts 1–16,
`6f3db1501da4057a90a67a785b00bf8c8a24d91f` for 17–20 and
`75778f3d5e606c0ad0cc532d3156e7b6258b6006` for 21–24: 16/4/4 successful
invocations. Later reader heads do not acquire these runtime identities.

| MPM | Physical Rust | Selected cohorts | Actual Framework | Result |
| --- | --- | --- | --- | --- |
| Prefork | 1.100.1 | 13–16 | c3315939 | 4 PASS |
| Prefork | 1.90.0 | 17–20 | 6f3db150 | 4 PASS |
| Worker | 1.100.1 | 1–3, 21 | c3315939 / 75778f3d | 4 PASS |
| Worker | 1.90.0 | 4–6, 22 | c3315939 / 75778f3d | 4 PASS |
| Event | 1.100.1 | 7–9, 23 | c3315939 / 75778f3d | 4 PASS |
| Event | 1.90.0 | 10–12, 24 | c3315939 / 75778f3d | 4 PASS |

Each MPM/compiler pair selects the baseline trio, the original body-pass and
header-name-pass singletons, and one synthetic legacy47 run. These are exactly
five original YAML definitions: `deny_header_marker_403.yaml`,
`deny_with_alternative_status.yaml`, `deny_request_body_marker_403.yaml`,
`response_body_pass.yaml` and `v3_request_headers_names_pass_no_match.yaml`.
Their original inputs, rules, headers and expectations remain unchanged.
The 30 original executions, 18 readiness requests and 282 synthetic executions
must not be counted as additional original definitions or a full old catalogue.

The synthetic runs qualify only their concrete H1 fixture: server/vhost and
Directory/Location inheritance, nested Off/On and ordered scoped rules,
keepalive, P1–P4 including Safe/Strict/Off outcomes, 32,014-byte spool/replay,
parallel requests and graceful reload. The six invalid controls and two
syntax-only controls remain distinct from runtime evidence. Same-context
preflight, exact source/artifact/SDK bindings, observed owner/frontend execution,
worker UID/GID/PGID/TIDs, live module/engine mappings and normal teardown remain
required. Legacy reloads retain two disjoint generations of two workers; observed
thread counts alone are not executed-owner counts.

| Final synthetic cohort | MPM / Rust | Executed frontend TIDs | Executed owner TIDs |
| --- | --- | --- | --- |
| 22 | Worker / 1.90.0 | 7 | 4 |
| 23 | Event / 1.100.1 | 6 | 4 |
| 24 | Event / 1.90.0 | 6 | 3 |

The last three runs verify 141 HTTP requests, 132 transactions, 609 events and
132 normal cleanups. All 66 recorded process/thread identities and six listener
ports are absent after teardown; the worker projection parent is empty and no
task-owned process remains.

The earlier cohort-17 initial-observation failure on `c3315939` and reload
failure on `197b44d3` retain their original evidence and unclassified causes.
The separate Worker cohort-21 failure on `6f3db150` retains its 44 passed checks,
`worker_reload_drain_timeout` and already-read snapshot containing one new,
correctly credentialed worker. The later positive cohorts do not relabel those
failed invocations. Only the Worker/Event fixture capacity changed to
`MinSpareThreads 3` / `MaxSpareThreads 5` for the unchanged two-worker guard;
Prefork, Rust, Core, SDK and the original cases did not change. This is a fixture
capacity correction, not a native Rust or C fix.

For synthetic legacy47 responses, unchanged checks compare actual bodies live;
retained metadata records lengths/framing, without stored raw bodies or body
hashes. The original YAML body assertions and baseline audit readback retain
their separate evidence. Broader body/differential claims do not follow from
the synthetic metadata.

The frozen evidence belongs to private run `finish-apache-mpm-20261228`, phase
`two-worker-spare-fixture-native`, continuation `remaining3-20261229`.
The 24-row `cohort-table.json` SHA256 is
`b9b75f2dcf51fba98d4be0730e9899fb51141f3b4ec92e812b038a13bf314d39`;
its CSV and Markdown companions preserve the same rows. The final
`final-manifest.json` SHA256 is
`cee68eaddb185776e7cb13684322aacb7dc470c7d41722787f5f14811d05c7ef`.
The independent `remaining3-independent-review` receipt `result.json` SHA256 is
`222cffba9aa6be7582dbf2d184f0da691bfbcce8f7199960eb41a37bdbb9a13a`;
it reports no findings. The selected source counts remain 316 Parent paths,
123 Framework bindings and 14 Rust rows × 439 source indices. Default
selection, inventory, archive, revision pins and MRTS are unchanged by this
reader follow-up. Complete Apache/profile acceptance remains open.


### Main source integration, 2026-12-29

The preceding host evidence remains the isolated Parent `567686a6` with
16 Framework cohorts on `c3315939`, four on `6f3db150` and four on `75778f3d`.
Its projection is 316 Parent paths, 123 Framework bindings and 439 source indices
in each of the 14 Rust rows (13 core plus one offline). The combined current Main
projection is 316 Parent paths, 126 Framework bindings and 442 source indices in
each of those 14 Rust rows. The default 75 selectors / 98 cases remain unchanged.
The shared Main reader history for HAProxy, Traefik and NGINX is preserved.

The already recorded Main source checks cover 55 Apache/infrastructure unit
checks, Ruff, official metadata and formatting. This source integration adds no
new Main host qualification: native Main host execution is NOT_RUN. The
330 HTTP / 312 transactions / 1,428 events / 312 normal P5 cleanups above retain
their actual isolated runtime source pairs. Complete profile acceptance remains
0/10. Earlier Prefork-only and unsupported-threaded-MPM paragraphs in the retained
history describe their recorded checkpoints, not the integrated caller contract.


### Current MPM invocation

Both integrated Apache callers accept `--mpm prefork|worker|event`; omission
keeps Prefork. Set the matching `CONNECTOR_TEST_PROFILE` to
`apache-rust-native-<mpm>-h1`. With the same explicit source, physical compiler,
SDK and private external output environment described above, the Worker example
is:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=apache-rust-native-worker-h1 \
  "$PYTHON" -P -m connector_native_tests.apache_native \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --mpm worker
```

The catalogue caller inherits this same MPM parser and additionally requires its
unchanged original `--case` selection. The two syntax-only controls remain
configuration evidence; the selected host cohorts retain the separate source
identities recorded above.


## NGINX original P1 catalogue source integration (2026-12-29)

The combined Main source tree now carries `connector_native_tests/nginx_catalog.py` and its reviewed producer
tests. This integration preserves all existing Main Apache/MPM, HAProxy,
Traefik buffered-action and NGINX H3 code, reader text and open requirements.
The two lighttpd preparation hooks retain all previous execution statements
in order; no validation or runtime guard changes. Main keeps its 126 existing
Framework sources and 316 Parent paths, adds the two real catalogue callers,
and therefore declares 128 Framework plus 316 Parent inputs in all 14 unchanged
Rust rows: 444 references each, 13 core and 1 offline. Default 75 selectors/98 cases
and the recorded Framework/MRTS/version pins remain unchanged. The official
archive now records 10259 retained definitions in 769 sources.

The combined source integration passes 97 focused source methods, Ruff on 7
affected Python files, syntax/import, official Rust/default binding checks and
the official archive author/check. These are source checks. Native/HTTP/Cargo
runs are not part of this integration; Main Canonical waits for Root's new
checkpoint, and shared Rust compilation remains separately scheduled.

The following capsules preserve their exact original dated source, failure and
runtime sections from the frozen component reader bytes. Their smaller
historical source-graph counts and source-validation totals belong to those
recorded stages. Their qualified host runs retain the isolated producer pairs
printed in the capsules; later reader heads and this combined Main do not
inherit a new host qualification. Full-profile acceptance remains 0/10.

### Original NGINX H1 P1 catalogue (source checkpoint, 2026-12-29)

[The H1 catalogue](nginx_catalog.py) selects exactly the existing `deny_header_marker_403` and
`deny_with_alternative_status` YAMLs. Original GET targets, `X-Modsec-Smoke`
values, canonical no-CRS preamble, rules, normalizers and expectations remain
unchanged: HTTP403/audit1100001 and HTTP429/audit1100002. No correlation header
is added. The planned original native ID remains `ngx-workerPID-sequence`;
trusted access method/URI/PID records join it to the observed nonroot worker.
For429 the engine requests `rate_limit`, while NGINX's actual host action is
`deny`. Buffered P2 and every other selection are refused before artifact or
lane preparation.

This explicit H1 consumer reads unchanged `PASS_NGINX_H3_BUILD_REVIEW`
provenance for stock1.31.11/1.30.9 and physical Rust1.100.1/1.90.0. Closed
host/module/libModSecurity3.0.19 hashes, selected ABI inputs, compiler hash and
actual compiler/ELF/loader/production logs must agree. Original build producers
remain Parent `be9a4b144c297ddb9baaf6a9e0305df4d6934b61` and Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`. Their H3 profile and historical
Framework fingerprint are retained. The current H1 caller captures and rechecks
its own separate Framework source binding. Root Rust fingerprint must remain
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098`;
the different Main fingerprint cannot reuse these build reviews.

The explicit entry `python -m connector_native_tests.nginx_catalog` requires
`ON_DEMAND_TESTS=1`, profile `nginx-rust-native-h1`, both repeated `--case`
arguments, `--build-review`, its exact `--build-review-sha256`, explicit
`--nginx-version`, `--rust-version` and an external `--worker-parent`.
Three historical reviews contain the original build-receipt SHA without its
path: `--original-build-receipt` must supply that path and match that authentic
SHA. An embedded path, when present, must also agree exactly. No old review or
missing hash is fabricated. This consumer never calls Cargo or rebuilds a host.

The source enforces the root-master/nonroot-worker/path preflight, private
original audit output, TCP-only readiness with zero HTTP requests, full client
body/framing checks, zero P1 origin dispatch, original Common hash chains and
one normal P5 cleanup per transaction. Extra native transactions fail; an empty
non-HTTP TCP access record is counted separately. Every host/controller or
cleanup failure returns1; forced teardown cannot pass.

- [x] New caller and32 source-only units;17 unchanged infrastructure units also
  pass (49 total). Initial RED assertions and unchanged-test GREEN are retained.
- [x] The four authentic build tuples pass read-only admission. A real new
  producer binding is registered through the unchanged official author:
  126 Framework plus311 Root inputs,437 references for each of14 executions.
  The default75 selectors/98 cases, identities/groups and protected pins stay
  unchanged. The official archive now retains10206 definitions in767 sources.
- [ ] New original-case H1 host runs and independent runtime review. This caller's
  host/HTTP evidence is `NOT_RUN`; existing H3 runtime receipts do not qualify it.
- [ ] Full H1/profile/migration acceptance, including remaining corpus, buffered
  P2, worker/reload, differential, fault and load requirements. Overall full-profile
  acceptance remains0/10; coverage is `NOT_RUN` because the owned tool is absent.

This checkpoint performs no native build, host, H1/H2/H3 rerun or full-profile
promotion. All existing history and open criteria remain; later Reader commits
are not new runtime qualifications.



### Retained H1 preflight block and fixture permission fix (2026-12-29)

The first public original-case CLI at Parent `bb9ad70d9ea4b1885654b0455a562bcedcbb738f`
and Framework `aa535c7c1458bb5b581a79aa49f313b9a70a1c45`, selecting NGINX1.31.11
and Rust1.100.1, returns1 after the fresh execution-context preflight returns77:
`worker_read_denied` for the harmless `allow` fixture. Root identity, mapped
UID/GID65534, identity transition, capabilities, chown, state write, all four
private-path deny checks and the port probe pass. Host-version, ELF-producer
and SDK-loader metadata stages also pass. No NGINX master/worker, original HTTP
request or native transaction starts. The origin fixture thread and worker
projection are removed, the CLI process group is gone and both observed ports
have no listener. The remaining three cohorts are `NOT_RUN`; there is no retry.
The retained public failure receipt has SHA256
`0d600b0de2fbbfbbd12018c4ef1b6f3b54aa4d8214babe5a0a65da0dd4702c33`.

The source keeps `umask0077`, but `mkdir0755` alone creates `www0700` under that
mask. The removed runtime projection cannot be measured after cleanup; this
cause is derived from the source and actual launcher mask. A new source test
runs the real `execute` filesystem preparation under0077 and0022 and intercepts
the unchanged preflight before any host start. Its real pre-fix0077 assertion
observes0700 instead of0755. Exactly one statement, `docroot.chmod(0o755)`, now
sets the declared public static directory mode after mkdir. It contains only
`allow` with bytes `ordinary-response\n` and mode0444. State remains0700 owned
by65534:65534; the runtime/audit directories remain0700, rules/config/audit/events
remain0600 and the global mask and every preflight/isolation check remain exact.
External command metadata, networking, the origin thread and host launch are
intercepted in this source-only test; projection preparation is real.

The identical RED/GREEN test bytes pass both masks. All32 prior catalogue and17
infrastructure method bodies remain byte-identical; the complete focused suite
now passes50 methods. The official author refreshes only the real caller digest;
126 Framework plus311 Root inputs still give437 references in all14 unchanged
executions, with13 core/1 offline and default75 selectors/98 cases unchanged.
The official archive now retains10207 definitions in767 sources.

The historical13-file source snapshots, first preflight block, earlier private
mode-comparison failure,128 old H3 raw files,28 old H3 failure files,6034 sealed
target files and519/504 original stock source members remain retained. Rust
source fingerprint `13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098`
and the original ELF/compiler/SDK identities stay unchanged. The new caller and
12-file source checkpoint receive fresh source hashes; older snapshots are
historical provenance, not substituted current sources.

- [x] One-line fixture permission fix and source-only RED/GREEN regression.
- [ ] Independent source review, source checkpoint/Canonical and a separately
  authorized single retest. This source fix performs no native or HTTP run.
- [ ] Original-case matrix and full H1/profile acceptance; full migration remains
  0/10. No Rust/SDK or C fix, production qualification or coverage percentage
  follows; coverage remains `NOT_RUN` because the owned tool is absent.



### Original NGINX HTTP/1 cases: requested Deny correction (2026-12-29)

The earlier catalogue wording that the original429 rule should request
`rate_limit` is superseded by this correction. The actual Rust emitter preserves
`DecisionKind::Deny`: both `engine_decision` and `phase1_intervention` request
`deny`, including HTTP429, and the host event retains `actual_action=deny`.
The separate host-dispatch classification of status429 does not change that
original engine action. The unchanged original YAML intervention and rule1100002
are deny. Only the two expected `requested_action` fields in this explicit
two-case caller are corrected; no generic RateLimit, Rust, Core or SDK code
changes. The original403/429 inputs, headers, rules, preamble, audit IDs1100001/2,
phase, status, PID/owner joins, FNV chains, event counts and normal-P5 guards
remain strict. The previous explicit public-directory chmod fix remains.

The retained execution history has three distinct results:

- The first public invocation was `BLOCKED77` at worker-read preflight, with
  zero NGINX masters, original HTTP requests or native transactions.
- The first Root Canonical invocation failed because child umask0077 made
  cloned public fixture files0600. A small real clone reproduced0077/0600 and
 0022/0644 with identical bytes; the subsequent Canonical v2 under0022 passed
  without a product or test-guard change. Both results remain retained.
- The separately authorized1.31.11/Rust1.100.1 retest passed preflight and sent
  the two original requests. It retained complete403/154-byte and429/170-byte
  bodies, both original body/audit assertions, six FNV-valid events and two
  normal P5 cleanups. It still ended `FAIL` on the incorrect caller expectation.
  No origin counter was retained in that failure summary, so `Origin0` and a
  lane `PASS` are unproved. The other three cohorts remain `NOT_RUN`.

The actual retest producers remain Parent
`38f93835b7ebf167b64beaf0a78b402f2693831b` / Framework
`c6cc483a7daaa454d7333c72d6df1535a070c643`; these later source-only changes do not
qualify a new host run. The43-file raw manifest has SHA256
`40db5cdbadde1889fd3ab1359b768d53c9d5a238cc692a2712984b6e8af190d0`;
the independent diagnosis has SHA256
`b70a91f7bfba84cf838b42e4bdd5d973f5f40f47da9e618f2922e29eb701a301`.
Master exit and owned process/projection/port cleanup passed in the retained
failing run. No native product bug or successful lane is inferred.

Two new source tests first fail on the unchanged caller: true original429 Deny
events are rejected, while changing both action fields to `rate_limit` with a
valid recomputed FNV chain is wrongly accepted. Identical new test-method bytes
then pass after the two-field fix, including negative checks of each event and
both events together. The synthetic helper now uses the original deny
intervention; two existing assertions follow that correction, while48 other
old test methods remain byte-identical. All52 focused source methods, Ruff,
syntax/import and official inventory/archive checks pass. The official author
refreshes only the real caller digest.126 Framework plus311 Root inputs still
give437 references in each of14 unchanged Rust rows:13 core and1 offline.
Default75 selectors/98 cases remain unchanged. The official archive now retains
10209 definitions in767 sources.

All eight readers retain their earlier bytes as history. Historical source
snapshots, both public failures, earlier private failures, both Canonical
results,128 old H3 raw files,28 old H3 failure files,6034 sealed targets and
519/504 original stock source members remain retained. Rust source fingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098` and the
original ELF/compiler/SDK identities remain unchanged. This source-only step
performs no native/public-CLI/HTTP, Cargo/build or Canonical execution.

- [x] Two-field caller correction with genuine same-test RED/GREEN evidence and
  strict negative rehashed-action checks.
- [ ] Independent source review, new source checkpoint and genuine Canonical,
  then a separately authorized single retest.
- [ ] Original-case matrix and full H1/profile acceptance; full migration remains
  0/10. No production, heap or coverage qualification follows; coverage remains
  `NOT_RUN` because the owned tool is absent.




### Verified original P1 HTTP/1 cases: four NGINX/compiler cohorts (2026-12-29)

All four bounded H1 cohorts independently pass: NGINX 1.31.11 and 1.30.9, each
with physical Rust 1.100.1 and 1.90.0. Two unchanged original YAML definitions
produce eight original case executions: 8 HTTP requests,8 native transactions,
24 Common events and8 normal P5 cleanups. Every run stores explicit
`backend_requests=0`, `origin_observations=[]` and `origin_errors=[]`. Across
the four runs, readiness uses 4 TCP connections and 0 HTTP requests/0 native
transactions. This completes the limited original-P1 H1 matrix described here.

The actual H1 runtime producer pair is Parent
`8d948212dbf70b5ef9314fb3c86cbba02948747f` / Framework
`32bca75a6332eced7afbf480b2e6c8e04f557b93`, with Rust-source fingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098` and caller
fingerprint `47349ebeec6ec2b484448dadbca06e959acc008a5f6f31166394598d1a20e4c4`.
The four original H3 builds remain at Parent
`be9a4b144c297ddb9baaf6a9e0305df4d6934b61` / Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`, whose Framework fingerprint is
`fdfa3cabc43f392ff7fa183c9b0fd04a2109a8c761787f4e42d5b780dc4d8160`. The
unchanged original build proofs and immutable ELFs are admitted separately from
the current H1 caller closure. They retain profile `nginx-rust-native-h3`; H1
host qualification comes from the actual new runs. Original receipts retain
Cargo `fresh=false`; these H1 runs perform no module rebuild or Cargo execution.

Actual physical identities and H1 summaries from the four-row aggregate:

| NGINX / physical Rust | Compiler SHA256 | Host SHA256 | Module SHA256 | H1 summary SHA256 | Original H3 build-review SHA256 | Original build-receipt SHA256 |
| --- | --- | --- | --- | --- | --- | --- |
| `1.31.11 / 1.100.1` | `4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df` | `24873f5a82f630fa8bd29319aca2fc6926846e84b306a9bfab74d7827097c044` | `f294fd5ee00f347ce4dd99bedcefedd4bba404620ec02aa7a469b7e8749bf997` | `5fef9ee1d72c2004ad584781b79996eff91be8922a5652524bf19376646d5843` | `d785665a791caff7efa9c14f3083302e875c1655f63b7c6a335d2e5a24cdc282` | `dbc34d0624901a1d2f7a307a9649fd97c885b8cf0ef3641fc9bb83eaf6fc2f91` |
| `1.31.11 / 1.90.0` | `e6abf55ab1859e7c990be77fd593f51661ea99fb2fde626ae9f4108aaa34e7fa` | `24873f5a82f630fa8bd29319aca2fc6926846e84b306a9bfab74d7827097c044` | `76ea2917b1b7a3c5ad132c8cff4509ec25112578145509be0eb1db054090fca1` | `58a404be085c72d76b788e2e9ae6ff726f5d33eaa8592b599cfc3db6a282fa4a` | `9848c9bea93ed773618460fb97ec8d7b5f74eadf1490169285b654637bf7c2c0` | `8cc0634e534575b1b7f2ad029b67dab154d8d292ac10fab7bf2a23e8599a624d` |
| `1.30.9 / 1.100.1` | `4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df` | `cd5e3032d61514f193a19ce873f0ca5443817757e1ac07013f5572ae040fe57c` | `55a2eda2249758f6c884deca4dbc4eb34944d085aaf4003f317d083e24e18783` | `fe6c5098c658534bc848b76274a7a357e245780f354d2b04362d39bdc63b2d79` | `d9bea36e2d2cd6d085232b06996e26f06645812f93e3ae62f67d1252ada8cc7e` | `dc88f68a8b7211e05fb3a8a0bf2a5c0a3616a90e99632a2034bb9093e382ed1c` |
| `1.30.9 / 1.90.0` | `e6abf55ab1859e7c990be77fd593f51661ea99fb2fde626ae9f4108aaa34e7fa` | `cd5e3032d61514f193a19ce873f0ca5443817757e1ac07013f5572ae040fe57c` | `5b14c35b81cf168e161677446b6dfef994aa0bf490a6d5702f68980783b581f7` | `74453262ab681e35e73e2edb988e15ef4994205d8a92c079e122ebd3baef2558` | `62d13ff841cd80e0049ae67aad8cd7b6507b092d1a2136a78aa61ad1489a5132` | `53ddbc0dba119e8fb57d31e5e1f0ea8fd26fb6b902e98b816727a5aefb0d0588` |

All four tuples use libModSecurity3.0.19, SHA256
`57ac2eae5b21603213cd853d141287410847b4e114e6fda3004bbba8671da298`. The
first d785 build review contains `root_review.build_receipt` and its authentic
receipt hash. The other three original reviews contain only
`root_review.build_receipt_sha256`. Their admission requires the explicit
`--original-build-receipt` path and checks it against that original hash; an
embedded path must agree with the explicit path. No historical review or
receipt is rewritten, relabeled or supplied with an invented missing property.

Both `deny_header_marker_403` and `deny_with_alternative_status` keep their
original method, URI, headers, rules, preamble, expectations and normalizers.
No correlation request header is added. Their audit rule IDs remain 1100001/2,
with actual statuses 403/429. Both original body/audit assertions and the
unmodified Common FNV/original-event verifier pass in every tuple, including
`requested_action=deny`, `actual_action=deny`, real PID/native-owner joins and
one normal P5 per original transaction. Complete client bodies are retained
and reported separately by host version; both compilers agree within each
version:

| NGINX | 403 body bytes | Complete 403 body SHA256 | 429 body bytes | Complete 429 body SHA256 |
| --- | --- | --- | --- | --- |
| `1.31.11` | `154` | `a2ca9c630b7725f33a632bf563da396cddbb1f8648721b238113eba2e4504769` | `170` | `b9c46004d604647f8b496fe6cd93c83e3e1d55fae9d62e7b601f98a2c8e558d2` |
| `1.30.9` | `153` | `206c2f0b4ecdda6c36ff9efabe0f84440f887763a7d8d52ad9554551a28a890a` | `169` | `5c82cd249b6095493c8dbdf5b8dcbf79c09f392f76ea086f62ca691129bf11e6` |

Each tuple passes 14 unchanged same-context preflight checks. Four actual root
masters and eight observed, executed workers with UID/GID65534 are bound to
the runs. Load maps are retained only on the master side, twice per tuple,
matching the selected module and SDK; separate worker memory maps were not
collected. All four masters exit normally with code0 and no forced shutdown.
The 12 native PIDs, owned CLI process groups, origin threads and worker
projections are gone; all 8 observed listener ports have no LISTEN entry at the
independent review cutoff.

Independent first-run review SHA256:
`6e15bebf733b7b62ee0abb3e186265dc7d66ffeca00cddb239ecaf9badc70175`.
Independent remaining-three review SHA256:
`b55ae7bd61776cd3b65425a9d577e872500c2bd98edb659204f910de7477cd40`.
The actual `aggregate-four.json` has SHA256
`cb30d601d722069590f601aa6b3e7ce4a855d5417b3d97fbe74277bcbbef80ff`.
The first package retains 40 raw files; the separate three-run package retains 94.

The source checkpoint retains 52 passing focused source methods and genuine
RED/GREEN evidence. Independent source review SHA256
`d589716bccc79fd2c0350bbd058b98926752501f504691a478163dec7c42b1c7` confirms the
two-field caller expectation fix and preserved guards; Rust, Core and SDK
behavior is unchanged. The actual current-head Canonical passed, log SHA256
`e4634ceb4c0fcd5d2e98ccebece206a4e1ed94661c5086fb4ed4b6e9118b4a94`.
Normal fast-forward source publication of both exact 8d/32b checkpoints is
retained with SHA256
`bb460a2074f9f660544b9052b5db1d29e8167d00d05b70ee852457c95ad6def7`.
These are retained source/canonical/publication results, not tests rerun for
this reader-only addition.

Earlier results keep their original status: the 37-file `BLOCKED77` preflight
started0masters/0originalHTTP/0 nativeTX; the 43-file requested-action lane
`FAIL` retains its partial HTTP/body/audit/FNV/normal-P5 evidence but lacks an
origin counter and does not become an `Origin0` or lane `PASS`. The earlier
Canonical clone-fixture failure under 0077 remains `FAIL`, alongside the
subsequent genuine 0022 pass. Historical 13/12/12 source snapshots, 128 H3 raw files,
28 H3 failure files,6034 sealed target files and 519/504 stock source members stay
retained with their original producer boundaries. All previous reader bytes
and open requirements remain as history; this section updates the current
status only for the two original H1 P1 cases.

- [x] Four version/compiler tuples independently PASS for the two unchanged
  original H1 P1 definitions and eight executions.
- [x] Original assertions, source/artifact/receipt identities, native ownership,
  FNV chains, normal P5, Origin0, readiness0HTTP and cleanup are retained.
- [x] 52 source methods, actual Canonical, independent source review and normal source
  publication are retained.
- [ ] Full H1/profile acceptance, P2, complete effective configuration/dependency
  closure, load/reload and heap analysis remain open. This milestone performs
  no H2/H3 rerun.
  Full-profile acceptance stays at 0/10; coverage remains `NOT_RUN` because the
  owned tool is absent. This milestone does not qualify combined Main. Later
  reader/integration heads require their own admissible source binding and do
  not establish a new host run. This documentation step changes only eight
  readers, runs no native/Cargo/source tests and leaves guards, default
  inventory/archive and version pins unchanged.


## lighttpd original P1 catalogue source integration (2026-12-29)

The combined Main source tree now carries `connector_native_tests/lighttpd_catalog.py` and its reviewed producer
tests. This integration preserves all existing Main Apache/MPM, HAProxy,
Traefik buffered-action and NGINX H3 code, reader text and open requirements.
The two lighttpd preparation hooks retain all previous execution statements
in order; no validation or runtime guard changes. Main keeps its 126 existing
Framework sources and 316 Parent paths, adds the two real catalogue callers,
and therefore declares 128 Framework plus 316 Parent inputs in all 14 unchanged
Rust rows: 444 references each, 13 core and 1 offline. Default 75 selectors/98 cases
and the recorded Framework/MRTS/version pins remain unchanged. The official
archive now records 10259 retained definitions in 769 sources.

The combined source integration passes 97 focused source methods, Ruff on 7
affected Python files, syntax/import, official Rust/default binding checks and
the official archive author/check. These are source checks. Native/HTTP/Cargo
runs are not part of this integration; Main Canonical waits for Root's new
checkpoint, and shared Rust compilation remains separately scheduled.

The following capsules preserve their exact original dated source, failure and
runtime sections from the frozen component reader bytes. Their smaller
historical source-graph counts and source-validation totals belong to those
recorded stages. Their qualified host runs retain the isolated producer pairs
printed in the capsules; later reader heads and this combined Main do not
inherit a new host qualification. Full-profile acceptance remains 0/10.

### lighttpd original P1 catalogue: source preparation (2026-12-29)

The explicit on-demand `connector_native_tests.lighttpd_catalog` entrypoint
selects exactly the two unchanged original YAML definitions
`tests/cases/no-crs-baseline/deny_header_marker_403.yaml` and
`tests/cases/no-crs-baseline/deny_with_alternative_status.yaml`. It preserves
their rules, canonical No-CRS preamble, request method/path/header/body and
expectations. Original assertions require HTTP 403/429 and audit rules
1100001/1100002 with their original messages. The client adds only a default
Host when absent; it adds no correlation request header. Full client-body
length/SHA256/private body artifact and HTTP framing are retained for rechecking.

Stock and patched remain separate profiles. Stock starts one new sidecar per
original case because its receipt is one-shot. Existing stderr readiness and
stock-host TCP readiness send no extra HTTP transaction. Core generates
`lighttpd-1` independently in each fresh Runtime: association therefore includes
the owned service PID, event file, actual module/SDK mappings and matching live
snapshot, rather than inventing a PID-bearing global transaction ID. For the
429 denial Stock records `rate_limit`; patched records `deny`, as their existing
host actions require. Both retain original HTTP/audit expectations. Patched
associates the actual response transaction-ID header with its native host PID
and unchanged original method/URI. Original Common hashes/phases, one normal P5
cleanup and zero upstream/origin requests are required for each case.

Use the existing explicit Connector/Framework revision and private
`CONNECTOR_TEST_OUTPUT_ROOT` environment. `LIGHTTPD_BUILD_REVIEW` is the absolute
review path; `LIGHTTPD_BUILD_REVIEW_SHA256` is its verified digest. The review
must match the selected route and current source/artifact/SDK/compiler contract.

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=lighttpd-rust-stock-native \
"$PYTHON" -P -m connector_native_tests.lighttpd_catalog \
  --route stock \
  --lighttpd-build-review "$LIGHTTPD_BUILD_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19 \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml
```

For patched, use `--route patched`,
`CONNECTOR_TEST_PROFILE=lighttpd-rust-patched-native` and its independently
matching ABI-2 native build review. The unchanged native SDK/bootstrap/input
checks and all 12 existing patched configuration controls still apply. Both
Runtime body modes remain `streaming`; the original buffered-P2 case is refused
before any native runner/build/host, never relabelled as a streaming pass.

At Parent base `258423c6` / Framework base `e3e32d1f`, this is a source-only
candidate. Two initial public-entrypoint test methods retain three RED
assertions, then pass with unchanged test bytes. The focused set passes
43 methods: 16 new catalogue controls plus 27 unchanged stock/patched guards.
These are synthetic/unit checks, not new host qualification. Existing
preparation statements and all other native lane methods are preserved by AST
comparison. The real producer is registered in the Rust source graph; default
75 selectors/98 cases and the existing 13 core plus one offline row remain.
`coverage.py` is unavailable in the selected existing environments; coverage is
NOT_RUN, with no percentage or installation. Native builds, actual original-case
host runs, canonical acceptance, independent review and publication remain with
Root. Earlier receipts keep their own source pairs. No protected stock
attestation, buffered P2, Strict/late-action, threads, reload, whole-heap or full
profile acceptance follows; full-profile acceptance remains 0/10.

The two affected real metadata guards also pass: 45 focused methods in total.
Official Rust/default binding checks and archive generation/check pass with
125 Framework sources, 311 Parent sources and all 14 rows referencing the exact
436-source graph. The archive records 10181 available definitions/767 sources,
not executed WAF cases.




### Stock snapshot expectation follow-up (2026-12-29)

Historical native evidence stays at Parent `a25c0906` / Framework `0ef8a501`.
The Stable Rust 1.100.1 patched original-case run passed with two HTTP requests,
two native transactions, six events, two normal P5 cleanups and zero origin
requests. The first Stable stock run completed all seven preparation stages,
both original HTTP 403/429 and audit 1100001/1100002 assertions, six events and
two normal P5 cleanups in separate sidecar processes. Its overall result remains
FAIL: the final 429 snapshot reports `engine_decision=rate_limit`, while the new
caller requested `block`. Both original failure packages, including the earlier
private `nlink == 1` assumption failure, remain retained without relabelling.

This source-only correction changes that one caller argument to `rate_limit`
for the original 429 status and `block` otherwise. The shared strict snapshot
verifier, original YAML/rules/requests/audits/status expectations, Stock
`contract_action=rate_limit` and patched host action `deny` remain unchanged.
Two genuine RED regressions exercise the actual Stock execution and snapshot
reader with the unchanged strict verifier; identical test bytes then pass GREEN.
A wrong 429 block snapshot remains rejected. These two source checks accompany
the unchanged 45 methods. The source graph remains 125 Framework plus 311 Parent
inputs across all 14 rows, with 75 default selectors/98 cases and 13 core plus
one offline row. No native/Cargo/retry or canonical run is part of this source
correction; historical patched PASS does not qualify its new source revision.
Independent Root review, checkpoint/canonical verification and a separately
authorized stock retry remain pending. Full-profile acceptance remains 0/10.




### Original lighttpd P1 YAML results on both physical compilers (2026-12-29)

This dated result follow-up completes the two-case native milestone described
above. It reuses the unchanged `deny_header_marker_403.yaml` and
`deny_with_alternative_status.yaml`, with original rules, requests, headers,
expectations, normalizers and audit rule IDs `1100001` / `1100002`. Four passing
HTTP/1.1 tuples execute these **2 definitions 8 times**: **8 HTTP, 8 original
native transactions, 24 original events, 8 normal P5 cleanups and 0 origin
requests**. No request correlation header or readiness HTTP request is added.

All rows use external lighttpd **1.4.85** and libModSecurity **3.0.19**. The
physical compilers are Rust **1.100.1 (20ddd0171 2026-11-25)** and
**1.90.0 (1159e78c4 2025-09-14)**. Counts and PIDs below belong to each stored
runtime receipt; the earlier failed attempts are excluded from these totals.

| ID | Route | Physical Rust | Runtime Parent / Framework | HTTP / TX / events / normal P5 / origin | Body bytes 403 / 429 | Native PID 403 / 429 |
| --- | --- | --- | --- | --- | --- | --- |
| P-S | patched | 1.100.1 | a25c0906 / 0ef8a501 | 2 / 2 / 6 / 2 / 0 | 158 / 174 | 3763738 / 3764007 |
| S-S | stock | 1.100.1 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 0 / 0 | 4122931 / 4123046 |
| P-M | patched | 1.90.0 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 158 / 174 | 435859 / 436113 |
| S-M | stock | 1.90.0 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 0 / 0 | 684098 / 684190 |

`P-S` retains historical Parent `a25c0906c2a6f3364c68b92a06cfd589e794a68e` /
Framework `0ef8a50196ae4429f529649d1ca7ee84160f97ec`. The other three runtime
rows bind Parent `aa461499b14e5b8c7e8fd3271985f55b9f864637` / Framework
`d5027f5b50d5215bb7958563667c3584e37ea74c`. Their shared Parent Rust source is
`8f7a86ff89853afa153a3ec6b0cbda1dcd2d2f5f7de03f77608a2d76ffbf8a13`;
`P-S` has Framework native-source digest
`94c602513205a940d6938d186020a75f8b3f49dc309a1f9df31b8be928618096`, while
the three later runtime callers bind
`9ecdb75afe8e872f88ef6c36f4e0f819c88dd210dd9ee502fb579555396b0d8d`.
The Stable Stock ELF was physically produced before the caller correction, at
the historical pair with the same Rust bytes; its later runtime receipt keeps
its own caller/source identity. This is not a new four-row qualification of
current Main or of a later documentation commit.

| ID | Selected ELF SHA256 | Build/production receipt SHA256 | Independent artifact review SHA256 |
| --- | --- | --- | --- |
| P-S | `1b155d7c6dd623bfc6cc84926f011b9c0bab0bfd21b3af0259b9a4aae50b4757` | `f726030c40177a0309924c31b4c8f18859fbf01196acba47f6f551177f54d4c7` | `81b5f69006c1f18af0b6f56531d1ffe8e9fcad784f75e3fa266f3cf1bb31db0c` |
| S-S | `5585359729bce8b8016452feac5032ae88fc20ef7f916d88cb7390d69a038b44` | `9bbe05930b040757f0bc6fa3e1a99c83eb03225dbcc70501922afc638cac2804` | `ee9a6df538782acf756863d81a1c232c6977ac6c76385902f6ed672a23577641` |
| P-M | `7e23b49ca180059d1bc51fd5e1dca58e771e5c22a16e61294c83923804c09011` | `68c13346aca8252c667b19c6c975fd0bd77070f0d0dc41bc70086dba405d9ff5` | `f351a36b6105668162ff225c16d66ed11541e862805c0212d9c0d9b70a59802d` |
| S-M | `fb7f834aba7b27bd65b48a417c1d080410d8f891f277109e755b805c84742e1a` | `eea0e4ac1a3604e236a675ca9ff13564640a9e2c4efba17ac356dfd4e140b515` | `0a1aa4abb2b0410bafef9d131e3de974075ae69c53ba8f84cfbe71dd7d6f3ed9` |

The patched build receipts are the actual ABI-2 build reviews. `S-S` identifies
the read-only metadata follow-up to its original Cargo production; `S-M`
identifies the one new Stock production result. Their independent artifact
reviews are separate from the unchanged Stock C-host review
`4311a9dd704881736d671f39935db836c676fba28a96503746d4034e336cafbb`.
All selected SDK libraries bind
`57ac2eae5b21603213cd853d141287410847b4e114e6fda3004bbba8671da298`.

| ID | Raw summary SHA256 | Independent raw review SHA256 |
| --- | --- | --- |
| P-S | `4f6823842174b7f10ef2bf5af959c52ba18217fb1270a3c56df569ee53c3bb77` | `4a1a6b6eea0eafcdeb09a7b9dfd67972c3d4d404a53f9473599b76b38433a7cb` |
| S-S | `e4c94a82f3e127fcc643eaada3da7eef2a4406eb88a9fc024d47df921e547851` | `dd8feb74dc32220c09e3b95f053e77748fa9bf9448639266bebfe3456d618980` |
| P-M | `b33e46e2caab6dd0b9d81dea684626415310a936cde8373accf042b5966f10b5` | `7c7d62bef2a0a2f57ffb262bf3834975ea7147c5d21f4e666d308e8fc904bebd` |
| S-M | `b505e146d3e4f3714110db53eb3be540706e144868f273723c40836b8e6fecbf` | `46d76339540633cd8c18b0ab9c6adef47098ac9574a98eaef0bdc11cb3d6d4c2` |

Patched receipts retain the full **158 / 174-byte** bodies; Stock retains both
complete **0-byte** bodies. Original body/framing/status assertions, audit
messages/rule IDs, exact materialized rules and native FNV chains pass. In Stock,
`lighttpd-1` is local to each separate one-shot sidecar process: correlate the
original method/URI and case through its actual PID, event file, receipt binding
and individual schema-2 snapshot. Never join repeated IDs across these PIDs.

| ID | Original status | Native owner PID | Native TX | Individual snapshot SHA256 |
| --- | --- | --- | --- | --- |
| S-S | 403 | 4122931 | `lighttpd-1` | `79b8583eb23a981ad24b0b36104bfb6ac13423bb18b77360509b5fb0f8f70098` |
| S-S | 429 | 4123046 | `lighttpd-1` | `269fc069eb253375f5a55f04d7a45f5601741050ddd98c2fbfddf83f6d4b5f3f` |
| S-M | 403 | 684098 | `lighttpd-1` | `9101fb5e0dca9e87b8e91530189402ae75662c41e67f920c90310a76d859a067` |
| S-M | 429 | 684190 | `lighttpd-1` | `7143b02c0df2e41c61ba7124e06253b8432301908f98b61602f7085a9c8485c5` |

The Stock 403 snapshot is `engine_decision=block`, `contract_action=deny`; the
429 snapshot is `engine_decision=rate_limit`, `contract_action=rate_limit`.
Patched native host actions remain `deny` for both original statuses.

The independent four-row aggregate
`3cc61e107fa132a220827bb0278532db6fcaf292824e74583957696867ffc343`
records **404 physical comparisons / 337 files**, including all four raw
manifests and existing original-assertion/FNV/audit/rules/snapshot readers.
Primary Stock MSRV review
`46d76339540633cd8c18b0ab9c6adef47098ac9574a98eaef0bdc11cb3d6d4c2`
retains source-read cutoff **2026-12-29T11:45:54.904735Z**. The aggregate is a
read-only review of recorded exchanges, not another native run.

Stock MSRV production took **17.517s**, with **4** actual compile lines. Its
subsequent public CLI executed both unchanged mandatory Cargo actions—service
`build --locked` and the exact `engine_lifecycle` SDK-identity test—and each
actually reported **0** new compile lines. Patched MSRV production retains
**54** compile lines / **30.44s** Cargo time; its later mandatory SDK guard
compiled **1** unit and passed **1** test, with **17** filtered out. Reuse counts
are observed log facts, not an assumed cached result.

The retained source correction passed **47** focused methods and independent
source review
`83e8a76db784dadd821ea20091cbbf0ae2c1d4fb1e19cacdfd06edf73082f640`.
Its genuine canonical PASS log is
`e23d64d468c3936303d3c092bd1d4452b4ba1c6d2b48650d8a5b1e53ed924aee`
(**74.957s**); normal component publication is recorded in
`a846edceaf8dfb774faaa5c2d9615287a2e2caf6cc13d27ed6a3824dbb64dfcd`.
These source/canonical/publication checks are historical and are not rerun by
this reader-only update. Coverage remains NOT_RUN without an installed
`coverage.py`; no coverage percentage is claimed.

The original snapshot-expectation FAIL, private `nlink == 1` STOP, first MSRV
`PRIVATE_MONITOR_ABORT` from the ephemeral `.global-cache-journal` reader race
and private reader-path/schema failures remain retained. The **684** partial
files stay in their unchanged archive
`f97feab5fca108bb7d80040a57fdd25b23f0faa7d953c3a5b5b9e30fc9652cd3`.
No failed receipt is relabelled PASS, and no C/Rust/SDK defect is inferred from
those caller/observer failures.

Root closed the native window with
`69e6d9ea0f5416564a3ece97301d77e6450e736f1e3f7c7c5f6793760df90697`: owned
native/host/Cargo/CLI processes and sessions are **0**, actual owned ports are
gone, and no further Lighttpd start is scheduled. Root handed the serial Cargo
Home writer lease to Envoy. Only individual raw files and selected artifact
records are frozen; **the complete Home and targets remain unsealed**. Stored
live mappings qualify the recorded **UID0** execution context and PIDs only,
with no nonroot or general process-isolation claim.

All **38** recorded SDK bootstrap inputs retain their hashes, but independent
bootstrap reproduction remains unproved. The SDK still maps system PCRE
outside its full prefix, so complete SDK dependency closure is not established.
No code, guard, original case, default selection, inventory/archive or revision
pin changes belong to this result-documentation step. No new whole-Main, P2,
threads, reload, load or full-profile qualification follows. **Full-profile
acceptance remains 0/10**; the wider migration remains unfinished.


## Original Apache P3 response-header case: source-only follow-up (2026-12-29)

The explicit `apache_catalog.py` selection now also admits exactly
`tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml` as a singleton.
It preserves the original GET `/no-crs/response-header`, the origin response
header `X-Modsec-Upstream: block`, Rule `1100201`, native `response_headers` /
`phase3`, Deny and HTTP 403. The existing materializer loads the unchanged
`tests/rules/no-crs-baseline.conf` before the original YAML rules. The receipt
binds that actual preamble path and SHA256 through the existing artifact
contract, as well as the effective rules hash. No rule is reconstructed.

The Shared `load_cases` / `validate_supported` response-header contract remains
disabled by default. Only Apache's exact original P3 selection opts in to the
bounded scalar-header materializer; managed framing fields remain refused.
The header-case binding retains the full original response, request,
expectations, YAML and rules inputs. Existing `verify_unchanged`, body/audit,
owner, phase, original-ID, FNV-chain and normal-cleanup assertions remain.
This P3 YAML adds no invented audit requirement. Its caller requires a real
origin GET; readiness is a separate transaction and cannot stand in for that
request or establish P1-style zero-origin evidence.

The five previously selected definitions remain available: the baseline trio
already includes the buffered original P2 case, and the two old pass
singletons still have no preamble or audit materialization. This adds only
the one explicit P3 singleton, with no additional P2/P4 singleton capability.
The earlier paragraphs describing the older five-definition selection and its
historical host results retain their original scope.

Source V1 passed the complete 48-method Shared/Apache unit selection. Source
V2 added the preamble-metadata regression: a real `None`-versus-artifact RED,
then all 27 Apache methods passed with the same test bytes. The Shared module's
22 methods and both Shared source/test files are unchanged from V1 and were
not rerun in V2. Focused Ruff/syntax and exact old-singleton/trio metadata
checks passed; these are source checks, not a P3 host run.

The unchanged official authors refreshed two existing Rust source bindings
and generated 10271 available definitions / 769 sources, nine more definitions
than the 10262 baseline. The 320 Parent paths, 128 Framework bindings, 14 rows
of 448 indices, 13-core/one-offline split and byte-identical Default inventory
(75 selectors / 98 cases) remain unchanged. Resolving all 523 Default bindings
through the actual source map found none of the four changed source paths.

P3 host status is **NOT_RUN**; Prefork Stable remains **NO_GO** until Root
separately funds and authorizes the original P3 host run after Envoy. No new
MPM/compiler matrix row, native PASS, full profile, load or coverage claim is
created. Overall full-profile acceptance remains 0/10. See the
[existing original case](../tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml),
[Apache source checks](../tests/connector_adapter/test_apache_catalog_lane.py)
and [Shared catalog contract](catalog_cases.py).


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
