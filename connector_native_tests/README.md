# Connector native regression tests

**Language:** English | [Deutsch](README.de.md)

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
rtk bypass "$PYTHON" -P -m connector_native_tests.nginx_native \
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
rtk bypass "$PYTHON" -P -m connector_native_tests.apache_native \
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
rtk bypass env CONNECTOR_TEST_PROFILE=traefik-rust-mtp1-peer \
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
