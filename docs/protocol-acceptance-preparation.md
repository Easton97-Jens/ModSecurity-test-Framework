# Protocol acceptance preparation

**Language:** English | [Deutsch](protocol-acceptance-preparation.de.md)

These opt-in preparation adapters cover native NGINX H2/H3/h2c and separate
Apache and HAProxy HTX H2 paths without changing
the 100-case standard selection. Comprehensive
acceptance remains **NOT_RUN**. This document does not declare
`READY_FOR_FULL_ACCEPTANCE` or promote a connector capability.

## Scope and registration

The closed registry is `tests/runners/protocol_acceptance_contract.py:CASES`.
It contains 25 stable IDs. For each of `h2` and `h3`, the suffixes are
`parallel_stream_transaction_isolation`, `parallel_cleanup_balanced`,
`first_byte_before_response_end`, `no_full_response_buffering`, `upstream_reset`,
`phase3_deny`, `phase4_safe` and `phase4_strict`. The remaining IDs are:

| H2 | H3 |
| --- | --- |
| `h2_deny_does_not_abort_unrelated_stream` | `h3_deny_does_not_abort_unrelated_stream_preparation` |
| `h2_client_rst_stream` | `h3_client_stream_cancel` |
| `h2_server_rst_stream` | `h3_server_stream_reset` |

The three additional IDs are `h2c_prior_knowledge_preparation`,
`h3_reset_does_not_abort_unrelated_stream` and
`phase4_strict_http2_stream_reset`. Multiple IDs can select the same scenario;
each selected ID still requires its own complete evidence bundle.

[The existing native executor](nginx-native-protocol-execution.md) and its
canonical fixtures/assertions retain their previous scope. The separate entry
point is
`connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-protocol-acceptance.py`.
It is dedicated to `native-nginx-http-module`. Other profiles use their own
adapters and independent native evidence readers. A missing required path is
not resolved by declaring it unsupported. No Framework, Parent or MRTS promotion
follows from a preparation result.

## Independent observations

A source-built libcurl multi client forces the selected protocol and starts an
allow peer before the target. Peer, target and follow-up must use the same
transport connection and distinct streams and native transactions. Native
transaction creation/cleanup and rule/phase events bind each request; a queued
client request alone does not prove active multiplexing. H3 access records bind
streams through the remote transport endpoint because native NGINX
`$connection` is per request there.

Raw client debug observations supply stream identifiers and any client ALPN.
Missing client ALPN remains absent; server `$ssl_alpn_protocol` is recorded as a
separate observation. h2c requires HTTP/2 prior knowledge without TLS/ALPN.
H3 additionally needs bidirectional loopback QUIC packet metadata. Packet
payloads and raw QUIC connection identifiers are not retained. An H1 fallback,
contradictory protocol identity or missing original witness fails validation.

The controlled upstream pauses before EOS. The driver releases its barrier
only after actual client bytes are observed, or the expected blocked target
completes. The reader checks the observed byte count and the paused/not-EOS/not-
finished snapshot; elapsed time alone cannot satisfy streaming. P3 checks a
pre-commit deny; P4 Safe requires the rule witness and log-only behavior. Strict
keeps the original native `abort_connection` action distinct from the client-
observed server stream reset: H2 error `0x2`, H3 error `0x102`. It requires the
exact affected stream, a successful unrelated peer and a successful follow-up
on the same connection. Client cancellation and controlled upstream reset
have separate scenario expectations.

## Execution and evidence

Use the existing admitted host execution context and Framework-owned Python
environment. The driver executes the existing identity/runtime preflight in
that same context, then owns a loopback NGINX host, upstream, ports and client.
It creates no UDS. H3 needs the existing `AF_PACKET` observation permission.
Missing preflight prerequisites produce `BLOCKED`, never PASS. Do not change
global permissions or install dependencies to make a run pass.

Inspect `--help` through the selected interpreter before execution.
Supply `--case-id`, `--nginx-binary`, `--module`, `--output-root`, `--run-id`,
`--parent-sha`, `--framework-sha`, `--mrts-sha`, `--framework-root`,
`--curl-prefix`, `--client-build-root` and the applicable `--library-dir`.
Use full source SHAs, admitted source-matched binaries, a source-built curl
prefix with the required protocols, and fresh absolute external output/build
paths. Source context must expose both the Framework root and its
`connector_suite` directory on `PYTHONPATH`; set `TEST_ROOT` to the Framework
root and `CONNECTOR_ROOT`/`CONNECTOR_REVISION` to the selected Parent source.
The runner does not install software or escalate privileges.

`receipt.json` binds source revisions, source hashes, copied executable/module
hashes, actual configuration/rules and original client/access/native/upstream/
QUIC/role/cleanup evidence. The independent `validate_bundle` reader reopens
these files and verifies hashes, closed inventories, request completeness,
writer/driver errors, protocol identity, native cleanup and listener release.
Missing requests, incomplete JSONL, zero observations, mutations, mismatched
runs/streams/transactions or failed cleanup cannot yield PASS. Original native
event bytes are preserved. Task-owned keys/certificates and children are
removed; retained evidence remains external to the checkout.

Run `tests.no_crs.test_protocol_acceptance_contract` with the selected Framework
interpreter for positive and negative contract controls. These unit tests do
not substitute for host runs. Keep the existing
`tests.no_crs.test_nginx_protocol_executor` and
`modsecurity_connector_tests.test_nginx_full_lifecycle_protocol_wiring`
regressions. Run-scoped commands, identities, outcomes and outstanding checks
belong in the paired [Change Record](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/c8a56db5ead33bf7e00fdef61e46c768286ab8b9/reports/audits/change-records/20261106-01-protocol-acceptance-preparation.md).
Local Sonar is suspended for this task; existing GitHub Sonar and CodeQL checks
remain required. Preparation evidence and later full acceptance are separate.

## Separate non-NGINX H2 registry

`tests/runners/non_nginx_h2_acceptance.py:CASES` registers **31** additional
opt-in IDs, separately from the 25 NGINX IDs and the 100 standard cases.
Each prefix below has eight suffixes: `allow`, `phase1`, `phase2`, `phase3`,
`phase4_safe`, `phase4_strict`, `client_cancel`, `upstream_reset`.


Apache also registers `phase4_off`, `phase1_header`, `phase2_allow`,
`limit_reject`, `limit_partial`, `limit_at` and `limit_under` (15 cases).
The original URI-based `phase1` remains separate from header rule `1100001`.
The legitimate POST uses the same rule set as P2 deny and binds the complete
upstream request entity by byte count, SHA-256 and request completion. P1/P3
peer and follow-up controls use the same configuration and reject disruptive
rule matches. Native limit cases select `SecResponseBodyLimit 8` with explicit
Reject or ProcessPartial, retain native engine debug provenance, and measure
client bytes and stream completion. Reject after a seven-byte committed prefix
requires a positive target reset; partial forwarding requires the complete
synthetic entity with exactly eight engine-inspected bytes. At/under controls
forward eight/seven bytes. All cases preserve the healthy peer and follow-up
on the original TLS connection and independent native cleanup.

These new cases require fresh host qualification. The progressive Apache path
has no supported fixture that withholds original output until P4 EOS, so a
precommit P4 deny remains unqualified. A real API fault is a separate outstanding
H2 obligation: no instrumented module for it exists in this repository, and such
a module could not replace the native component-record module used by this
adapter. Upstream reset, native
limit rejection and a rule deny retain distinct causes.

| Prefix | Selected profile | Executable Framework adapter |
| --- | --- | --- |
| `apache_h2_` | Apache native module | `connector_suite/adapters/apache/harness/apache_h2_acceptance.py` |
| `haproxy_htx_h2_` | Local native HTX filter | `connector_suite/adapters/haproxy/harness/haproxy_h2_acceptance.py` |

The HAProxy build helper
`ci/provisioning/prepare-haproxy-h2-test-build.py` builds a logging-only native
observer from a verified source copy. Production source bytes remain unchanged.
Its manifest retains the historical build identity, exact transformation and
source/archive/library/binary hashes; reused outputs need fresh source admission.

For native HTX, admission logs bind the complete native transaction ID to the
host stream counter. Access `%rt` supplies that counter, not a complete native
ID. The reader requires a unique binding for peer, target and follow-up.
Malformed, duplicate or foreign records fail admission.

The postcommit HTX campaign explicitly uses `text/event-stream` responses and
matching native MIME rules. Ordinary small responses use the separate held
route. Off requires the original native deny, an exact native abort witness
and the observed truncated body/reset; Safe requires logging with forwarding.

Healthy P4 snapshots require actual EOS and a complete error-free native Allow
lifecycle. They contain only native logged RuleMessages added by P4, in order,
followed by one completion; `nolog` matches are outside that API. The actual
retained native body length supplies inspected bytes, including zero for an
excluded MIME type and a shorter ProcessPartial prefix. Missing optional APIs,
overflow or inconsistent snapshots remain explicitly incomplete. Engine
observations never claim a client-visible host action.

A verified TLS 1.3/ALPN-h2 raw-frame client holds peer stream 1 while target
stream 3 runs, then uses stream 5 for follow-up. It decodes native HPACK status
headers using the admitted libnghttp2 ABI and rejects missing/duplicate status,
H1 fallback and malformed frames. P2 submits an actual bounded POST body.
Native access, Common rule/phase decisions and profile-specific transaction
cleanup remain separate observations. A target must finish cleanup while the
TLS connection is open and the peer is still held; host shutdown cannot supply
that proof. Apache's test module observes actual mod_security request-context
release from an APR pool cleanup. HTX observes its actual detach.

Each case checks Allow/Block, applicable request/response phase and exact rule,
client-visible target outcome, active peer isolation, successful follow-up,
readiness and owned cleanup. Safe requires first bytes before upstream EOS plus
the actual log-only decision. Strict requires the real affected-stream reset,
with profile-specific error codes, rather than inferring transport action from
an engine decision or successful gRPC send. Corruption controls reject missing,
duplicate, foreign or mismatched evidence, malformed JSON, unsafe evidence files,
late cleanup and writer failures. The registry's completeness checker rejects
zero results, missing/duplicate/foreign IDs and every non-PASS terminal result;
it supplements the independent host readers.

## Proven H2 reset cause and versioned correction

The retained baseline reproduced all four failures at Parent
`adf75d05ced37ccab066b8608aed1ce297be84e3` / Framework
`b5d8d9442d7751c04ee84f478f594fc84a236e3b`. Independent verified TLS/H2 frame
observations showed target RST_STREAM after about 12 seconds without new input,
but immediately after a controlled PING with a healthy peer/follow-up. This
establishes pending server output rather than delayed libcurl processing.

NGINX queued the reset in `ngx_http_v2_close_stream`, then returned while another
stream was processing, leaving the real connection write event unscheduled.
`ci/provisioning/patches/nginx/h2-close-stream-flush.patch` posts the existing
write event when queued output remains and the connection is not blocked.
The native preparation path applies it to verified pinned source with zero fuzz;
its SHA participates in provenance/cache identity. It neither calls a recursive
flush nor retains a request pointer. Assertions and timeouts are unchanged.

Fresh H2 and H3 native builds passed. The four retained regressions and eight
H2/H3 neighbors passed in focused candidate runs. An independent no-PING frame
probe observed target reset after about 15 ms with healthy peer/follow-up.
Final committed-pair counts and current hosted CI belong in the run-scoped report
and paired Change Record; candidate runs alone do not establish global readiness.
The sealed earlier 21-PASS/4-FAIL observations remain retained as before evidence.

## Remaining profile boundaries and readiness

The current non-NGINX registry contains Apache and the two HAProxy H2 profiles. The selected lighttpd contracts remain H1. Registration and local contract tests do not establish host acceptance.

The preparation client permits only owned IPv4 loopback origins, verifies CA,
peer and host, sets a checked TLS 1.3 minimum before networking, and intentionally
uses plaintext only for the separately selected h2c fixture. Actual TLS-1.2-only
negative controls require rejected handshakes with no HTTP bytes. Callback ABI,
numeric stream logging and bounded h2c use are reviewed per Sonar occurrence;
local review is distinct from hosted issue disposition and required Gate status.
Local Sonar remains suspended. Comprehensive acceptance remains **NOT_RUN**.
Readiness is declared only in the final reconciled report when every mandatory
preparation criterion and required current-head hosted check is satisfied.
