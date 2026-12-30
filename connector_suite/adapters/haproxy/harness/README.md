# HAProxy HTX Harness

**Language:** English | [Deutsch](README.de.md)

HAProxy HTX is the sole active HAProxy integration. The request-side SPOP/SPOA
agent, runtime, smoke runner and H2 adapter have been retired without a
compatibility alias. Their earlier results remain historical and are not HTX
results. The Rust migration covers nine profiles; full acceptance remains 0/9.

## Native Rust HTX lane

The current Rust caller is
[`connector_native_tests.haproxy_direct_native`](../../../../connector_native_tests/haproxy_direct_native.py).
It selects `CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native` and uses the
Parent's Rust HTX filter, Core Runtime and modsecurity-rs on the original native
transaction. Its bounded HTTP/1 lane uses `nbthread 1` and Off/Safe; it does not
start a request-side agent or an MRC1 service.

From the Parent checkout, the retained Make targets are:

- `make -C connectors/haproxy build-htx-overlay`: invokes the Rust native builder
  with explicit `HAPROXY_HTX_SOURCE_DIR`, `HAPROXY_HTX_ARCHIVE` and external build
  roots. `build-starter` is an alias for this build.
- `make -C connectors/haproxy check-htx-overlay` and `test-htx-overlay`: source
  and helper checks; `self-test` selects the latter. These checks do not prove a
  live host result.
- `make -C connectors/haproxy runtime-smoke-haproxy-htx`: consumes the completed
  `HAPROXY_HTX_BUILD_REVIEW`, its `HAPROXY_HTX_BUILD_REVIEW_SHA256` and
  `MODSECURITY_VERSION`; native execution requires `ON_DEMAND_TESTS=1`.

The build always includes the direct native engine. The reviewed source/archive,
compiler, native SDK, host and static-library identities must match the selected
run. Use the Framework-owned Python, explicit Parent/Framework revisions and
external Cargo, evidence and temporary roots described in the
[native-lane guide](../../../../connector_native_tests/README.md).
From the Framework checkout, with that context already selected:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native \
  "$PYTHON" -B -P -m connector_native_tests.haproxy_direct_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version "$MODSECURITY_VERSION"
```

A build, configuration load, helper test or missing prerequisite is not hosted
runtime acceptance. Generic legacy HAProxy stage/matrix entrypoints cannot
substitute for this source-bound native lane.

## Shared YAML and original cases

The Framework owns the [shared YAML corpus](../../../../tests/cases/) and
[case runner](../../../../tests/runners/case_cli.py). The separate
[`haproxy_catalog`](../../../../connector_native_tests/haproxy_catalog.py) caller
executes the two existing P1 cases `deny_header_marker_403.yaml` and
`deny_with_alternative_status.yaml` with their original rules, requests and
expectations. It requires the same native build review, SDK and explicit context
as the direct lane, plus repeated `--case` arguments and `ON_DEMAND_TESTS=1`.
It checks client 403/429, original audit rule IDs/messages, transaction ownership
and normal cleanup. It does not turn the whole shared corpus or a legacy
No-CRS/CRS result into a passing HTX matrix.

## Explicit HTX H2 specialist

The retained H2 CLI is
[`haproxy_h2_acceptance.py`](haproxy_h2_acceptance.py), with bundle identity
`haproxy_htx_h2`. It requires its own compatible prepared build manifest and
source/run identities. That manifest is a different contract from the Rust
direct lane's build review; neither result qualifies the other route.

From the Framework checkout, after selecting that specialist context:

```sh
"$PYTHON" connector_suite/adapters/haproxy/harness/haproxy_h2_acceptance.py \
  --connector-root "$CONNECTOR_ROOT" \
  --framework-root "$TEST_ROOT" \
  --runtime-root "$HAPROXY_H2_RUNTIME_ROOT" \
  --build-manifest "$HAPROXY_H2_BUILD_MANIFEST" \
  --run-id "$RUN_ID"
```

Without `--case`, the CLI selects twelve specialist cases: `allow`, `phase1`,
`phase2`, `phase3`, `phase4_safe`, `phase4_strict`, `client_cancel`,
`upstream_reset`, `phase4_off`, `limit_reject`, `limit_high_control` and
`limit_mime_control`. This is a case selection, not a claim that the current Rust
filter passes all twelve. It adds no default inventory cases.

An explicit `--case` selection is partial. Its selected originals may pass while
`complete_profile` remains false. The
[`haproxy_h2_bundle`](../../../../modsecurity_test_framework/haproxy_h2_bundle.py)
validator reopens original evidence, verifies hashes and source/run identity and
recomputes the results. Require all twelve with `--require-complete-profile` or
`required_cases=CASES`; a missing required case fails. `catalog_promotion` remains
`not_performed`. The native HTX bundle requires no companion socket.

P2 evidence binds actual sent bytes to the native rule/phase decision and EOS;
client bytes alone do not prove native inspection counters. Healthy P4 evidence
requires the expected rule matches and exactly one complete native phase
observation. Engine decisions, host actions, client/stream effects and cleanup
remain separate observations; a snapshot alone does not prove a host action.

## Shared MRC1 and response-companion contracts

The retained HTX observer, shared binding and Core MRC1 response-companion
interface are separate from the removed request transport. An explicitly
selected companion configuration still needs a compatible private producer,
the valid original Core context/handle and matching owner credentials. Missing
ownership or a producer does not enable another transport. The direct Rust lane
above starts no such service, and native HTX H2 evidence is not companion proof.

For applicable companion consumers, the typed body-limit path requires actual
native owner EOS, the host's target-stream action and original client/stream
observations. A fabricated Common BODY_LIMIT record cannot replace that proof.
The shared ownership and single-cleanup requirements remain in force.

## Historical HTX H2 result

The recorded Parent `d8b629e135d8090ce4130b61bbf05a7a8f6e3162` / Framework
`15dfb99ed7bb8294e4bf2872b7e7da8b288de61a` pair produced `h2-htx-dec12-06`:
twelve native HTX profile cases and separate bundle revalidation passed with
`complete_profile=true`. Its HTX bundle receipt is
`02f62d7984cc63735648ea976a31860e550cc8489a8e93c967700c5ae88feb52`.

This result qualifies only that historical source pair and selected build. It
supplies no current Rust-HTX H2, full-profile, matrix or PR-gate acceptance.
Earlier SPOP results are not transferred or relabelled. Every later head needs
its own applicable host evidence and gates; full migration acceptance remains
0/9.
