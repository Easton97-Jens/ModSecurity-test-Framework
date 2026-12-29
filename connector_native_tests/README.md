# Connector native regression tests

**Language:** English | [Deutsch](README.de.md)

**Apache H1 progress, 2026-12-29:** 24 selected cohorts pass; actual source pairs,
historical failed invocations and open full profiles appear in the final section
of this reader.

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
| `haproxy-spoa-starter` | Allow, local deny and invalid request |
| `traefik-engine` | Protocol parsing and private listener ownership |
| `haproxy-modsecurity-binding` | Native rule, request/body and lifecycle checks |
| `haproxy-spop-runtime` | SPOP framing, queue, failure, deadline and cleanup checks |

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

## Native Rust HAProxy SPOP/HTX lane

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

The current caller also accepts `--mpm prefork|worker|event`; omission keeps
Prefork. The explicit `CONNECTOR_TEST_PROFILE` must match
`apache-rust-native-<mpm>-h1`. The Parent product requires a successful known threading-query result 0/1.
Explicit user approval enables isolated Worker/Event testing. At the earlier
source-only checkpoint, host qualification still awaited its source freeze and
selected native cohorts. Those 24 selected cohorts now pass; their actual source
pairs and limits appear in the current results below.
The retained Prefork results below keep their original source pairs.

The candidate runner records actual client socket origins without changing
original headers, rules or request documents. Private ordinary Apache access
output joins each request's method/URI/status/bytes to its Common transaction
ID, worker PID, Linux frontend TID and native owner TID. Observed `/proc` tasks
must have the verified worker credentials; an observed process/thread count
alone does not establish execution. Apache `%{tid}P` is a pthread value on this
SDK, so the module provides separate actual Linux TID notes. Host acceptance
also rejects an owner shutdown error even when the master exits successfully.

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

The lane checks 47 HTTP cases, six invalid-configuration rejections and two
Worker/Event configuration-syntax acceptances: P1/P2/P3,
static/progressive Safe P4, Strict/Off truncation with actual body delivery and
missing chunked termination, unchanged32,014-byte spool/replay, HEAD, vhost-off,
redirect, keepalive, parallel requests and reload. Directory/Location cases verify
parent-first rules, nested Off/On, an On directory in an Off vhost, scoped P2/P4,
sibling isolation and reload. A worker-readable .htaccess file is rejected even
with host AllowOverrideList. The two MPM controls invoke actual `httpd -t` and
record `evidence_kind=configuration_syntax`, `runtime_status=NOT_RUN`. Only a
subsequent real cohort selected with `--mpm worker|event` can qualify that MPM. The bounded loopback echo
fixture contains only test data and stops with the host. SDK headers determine
the separate Cargo ABI identity.

`native_common.py` shares source/artifact binding, HTTP reads, process supervision
and Common event validation; existing NGINX defaults remain unchanged. Both lanes
verify actual master mappings of the module/engine before and after reload in
addition to ldd and file digests. Apache checks exact rule counts, P4 bytes/EOS/
prefix and observed Safe/abort outcomes. A transport event with status0 does not
claim a transmitted status line. PASS follows final source/artifact/input
rebinding and complete teardown. This historical Prefork H1 acceptance does not
replace complete directory/regex/vhost, .htaccess, Worker/Event full profiles,
TLS/H2/fault/load or complete legacy parity. Phase/decision URI records must match their prepared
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
47-case caller and its 600-second limit remain intact. Six genuine invalid-
configuration controls remain unchanged; the former two unsupported-MPM
rejections become syntax-only acceptance controls. Historical checkpoints keep
their original eight-rejection classification.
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

For direct ext_proc only, explicitly add `--engine-workers 2` (or `auto`,
`1` through `8`) to qualify the process pool. The native and original-catalogue
runners share the [worker evidence contract](../docs/connector-test-suite.md#native-envoy-process-workers).
Omission retains the original owner. Composite/HTTP worker selection is refused.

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


## Separate Traefik WASM MSE1 Allow handoff lane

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
existing native SDK uses system PCRE; complete dependency/configuration closure,
unbuffered paths, disruptive physical actions and full profiles remain open.
No COMMIT/HostOutcome is inferred. The old zero-native SDK mode is unchanged.
Full-profile acceptance remains 0/10.

### Apache worker observation diagnostics: historical four-code checkpoint

At Framework `197b44d3`, the Apache lane retained a private
`worker_observation_failure` only for four
closed failure codes: `worker_process_group_mismatch`,
`worker_thread_credentials_mismatch`, `worker_process_count_mismatch` and
`worker_process_credentials_mismatch`. Available observations are limited to
numeric master/worker/TID identifiers, four UID/GID values and at most eight
worker records with 64 thread IDs each; the actual observed worker count stays
separate. `verified_pgid` records the successful existing base group check.
If that unchanged base guard rejects before returning its snapshot,
`snapshot_available` is false: no rejected worker PID or observed PGID is
invented or reconstructed later. A thread failure retains its already-read
process and failing-thread credentials before rejection. Arbitrary exception
messages, unrelated fields and payloads are not exported.

This changes diagnostic detail only. The original `NativeLaneError` category,
FAIL/exit 1, cleanup, exact two-worker/process/thread checks, six invalid-config
controls, two syntax-only MPM controls and all existing deadlines remain.
There is no polling, new readiness request, timeout extension, shared-helper
change or Native SDK/Parent implementation change.

At that checkpoint, two focused regressions first failed through actual
`run_lane` and the original
worker-observation paths because the detail is absent; the same tests and all
29 existing guards then passed, together with four further diagnostic guards:
35 guard methods in total. The selected Framework environment has no installed
`coverage.py`; coverage is NOT_RUN, with no project-wide 80% claim or tool
installation. The original Parent `567686a6` / Framework `c3315939` cohort 17
failure remains unchanged and unclassified. That checkpoint did not prove a
startup race or a native fix. At its source-only cutoff, no Rust build, Apache
host retry or new canonical acceptance had run for that candidate. Root later
reviewed and checkpointed these four codes at Framework `197b44d3`; the
separately authorized host result is recorded below.

### Apache reload rejection diagnostics: historical six-code checkpoint

After independent review and genuine canonical acceptance, one fresh Prefork /
physical Rust 1.90.0 / legacy47 invocation on Parent `567686a6` and Framework
`197b44d3` failed after 44 successful initial/parallel HTTP checks. Initial
worker credentials and live module/SDK mappings were retained. The host log
records a graceful restart, but none of the three reload HTTP checks, the
reload-worker snapshot or the second mapping snapshot was retained. The generic
`NativeLaneError` does not identify whether the existing drain-deadline guard
or the reloaded UID/GID guard rejected. Neither that separate diagnostic FAIL
nor the original cohort-17 FAIL is retrospectively classified. Planned status
remains 16 PASS / 1 FAIL / 7 NOT_RUN; the diagnostic invocation is separate.

The Framework `6f3db150` source checkpoint extended the four historical codes with
`worker_reload_drain_timeout` for the existing graceful-drain rejection and
`worker_reload_credentials_mismatch` for the existing reloaded-credential
rejection: six closed codes in total. Exactly those two existing raises now
retain the worker snapshot already read in that loop iteration and the original
previous worker PID set. Optional `previous_worker_pids` is limited to eight
numeric values; existing master/worker/TID, UID/GID and worker-record bounds
remain. The code names identify the actual rejected guard; no elapsed-time
measurement or cause is invented. There is no new clock or `/proc` read, retry,
polling, deadline, readiness request or acceptance change. `NativeLaneError`,
FAIL/exit 1, cleanup, six invalid controls and two syntax-only controls remain.

Two new tests reach the actual `Lane.execute` rejection sites inside actual
`run_lane`, with earlier HTTP/checks isolated. Both first fail assertions for
missing diagnostic detail, then pass with identical test bytes. All 35 existing
guard methods remain unchanged and pass: 37 methods in total. The complete
`execute` AST is identical after normalizing only the two error factories.
The generated archive adds two on-demand definitions; default selection, case
IDs, legacy47, source counts and selector indices stay unchanged. Coverage is
NOT_RUN because the selected existing environment lacks `coverage.py`; no tool
installation or project-wide percentage is claimed.

At its source-only cutoff, that six-code extension had no new native host
invocation, Rust build or canonical acceptance. Shared helpers, Parent, Core
and the SDK were unchanged. Root subsequently reviewed/checkpointed it and
completed canonical acceptance before the separately authorized runs below.
No runtime fix or startup-race cause was claimed; complete Apache/profile
acceptance remains open.

### Apache two-worker spare capacity: historical source-only fixture correction

This section retains the source-only cutoff before Framework checkpoint
`75778f3d`. The later separately reviewed native continuation appears in the
following results; it does not overwrite that partial historical state.

On Parent `567686a6` / Framework `6f3db150`, the separate Prefork Rust-1.90.0
legacy47 diagnostic invocation passed all 47 checks, including three reload
checks, with 203 verified Common events, 44 original transactions and 44 normal
cleanups. Newly started cohorts 18–20 then passed the five original YAML
executions plus three separate readiness requests: 35 events and eight
transactions/cleanups. Cohort 21, Worker / Rust 1.100.1 / synthetic legacy47,
retained 44 successful checks before the exact `worker_reload_drain_timeout`
reject. Its already-read snapshot contained one new, correctly credentialed
worker and neither previous PID. Cohorts 22–24 had not started at that cutoff.

The partial planned matrix was then 20 PASS / 1 FAIL / 3 NOT_RUN; successful evidence
comes from 16 `c3315939` and four `6f3db150` Framework invocations. Five original
YAML definitions have 30 selected executions, distinct from the 47 synthetic
native case definitions. There is no all-current-head or full-profile claim.
Earlier `c3315939` initial-observation and `197b44d3` reload failures remain
separately preserved and unclassified.

[Apache worker operation](https://httpd.apache.org/docs/2.4/mod/worker.html)
manages idle threads across processes; [spare-thread limits](https://httpd.apache.org/docs/2.4/mod/mpm_common.html#maxsparethreads)
require the maximum to cover the minimum plus `ThreadsPerChild`. The old fixture
minimum of two spare threads with two request threads per child allowed the
observed single idle process, while the existing reload guard required two
new workers before further HTTP. The source correction sets only Worker/Event
`MinSpareThreads 3` and `MaxSpareThreads 5`: one idle child provides two threads,
two provide four, and the spare maximum satisfies the documented relation.
`StartServers 2`, `ServerLimit 2`, `ThreadsPerChild 2`, `MaxRequestWorkers 4` and
`MaxConnectionsPerChild 0` stay unchanged. Prefork is byte-identical.

A semantic test parses unique integer directives and checks required-process
capacity, integer request limits, `ceil(minimum / threads-per-child) == 2`, the
spare maximum relation and the retained one-worker scenario. Worker/Event both
first fail genuine capacity assertions, then pass with identical test bytes.
All 37 existing guard methods remain byte-identical and pass: 38 methods total.
The complete production file differs only in the two spare-setting digits.
The existing source-digest slot and generated on-demand archive are updated
through their official tools; default selection, IDs and 316/123/14×439 counts
are unchanged. Coverage remains NOT_RUN because the existing environment lacks
`coverage.py`; no tool installation or project-wide percentage is claimed.

This corrects fixture capacity for the unchanged two-worker contract. Count,
UID/GID, PGID, TID, body/source, queue, deadline, polling, initial readiness and
cleanup checks, six invalid controls and two syntax-only controls remain.
Parent/Rust/Core/shared helpers/SDK and original cases are unchanged. This source
candidate had no native retest, Rust build or canonical acceptance at that cutoff;
independent review and a genuine Root checkpoint/canonical freeze had to precede any one
separately authorized Worker Stable legacy47 retest. No native Rust fix or
retrospective explanation of the older failures is claimed.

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
