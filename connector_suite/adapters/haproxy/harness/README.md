# HAProxy Harness

**Language:** English | [Deutsch](README.de.md)

Status: framework live-YAML runtime entrypoint
Runtime status: live request-side YAML execution through HAProxy, SPOA/SPOP,
and libmodsecurity. Current evidence:
No-CRS `46 PASS / 0 FAIL / 8 BLOCKED`; With-CRS
`48 PASS / 0 FAIL / 7 BLOCKED`.

`run_haproxy_smoke.sh` exists as the connector-side entrypoint for the framework
runtime-smoke runner. It lists shared YAML cases with `case_cli.py`,
materializes each selected case, live-starts local HAProxy, the SPOP runtime,
and a local backend, sends the case curl request through HAProxy, asserts the
observed status, writes per-case `result.json`, appends
`haproxy-results.jsonl`, and emits the standard
`{ "haproxy": { "summary": ..., "cases": ... } }` summary JSON.

The full-lifecycle dispatcher deliberately does not reuse this SPOA/SPOP
compatibility entrypoint. It invokes `runtime-smoke-haproxy-htx` through
`full-lifecycle-haproxy-htx`, which builds a disposable patched Framework-synchronized HAProxy
worktree and selects only `filter modsecurity-htx`. It loads the Framework's
canonical No-CRS rules and uses real host socket requests: P1 rule `1100001`
returns 403, P1 rule `1100002` returns 429, and P3 rule `1100201` returns 403
after one upstream response is observed. P2/P4 remain payload-free host
observations only. The harness writes raw bounded host evidence separately
from metadata events and keeps `capability_promotion=not_permitted`; it is not
safe/strict late-action, first-byte, Common-runtime-bridge, or capability-
promotion evidence.

## Explicit H2 specialist acceptance

The separate adapters [`haproxy_h2_acceptance.py`](haproxy_h2_acceptance.py)
(`haproxy_htx_h2`) and
[`haproxy_spop_h2_acceptance.py`](haproxy_spop_h2_acceptance.py)
(`haproxy_spop_htx_h2`) validate each route against its own prepared binaries,
original host/client observations and source identities. Their explicit H2
campaign without `--case` selects twelve cases: `allow`, `phase1`, `phase2`,
`phase3`, `phase4_safe`, `phase4_strict`, `client_cancel`, `upstream_reset`,
`phase4_off`, `limit_reject`, `limit_high_control` and `limit_mime_control`.
This specialist selection does not activate additional default inventory cases.

An explicit `--case` selection supplies a partial profile result. Its selected
originals may validate with `status=PASS`, while `complete_profile` remains
`false` until all twelve cases are present. Bundle consumers requiring the
whole profile must use `--require-complete-profile` or `required_cases=CASES`;
a missing required case fails validation. The
[`haproxy_h2_bundle.py`](../../../../modsecurity_test_framework/haproxy_h2_bundle.py)
validator reopens the original files, verifies their hashes and source/run
identity, and recomputes the selected results. `catalog_promotion` remains
`not_performed`.

P2 binds the sent body bytes and hash to the target rule/phase decision.
A benign follow-up POST independently requires native healthy EOS,
`body_bytes_seen`, `body_bytes_inspected` and `body_truncated`, together with
the upstream method, body length and SHA256. The denied HTX P2 target requires
native EOS. The legacy denied SPOP target records its native rule/phase block
without healthy EOS/counter fields; validation preserves that evidence limit
and still requires the exact client body. It does not derive native inspection
counters from client bytes.

For healthy P4 owners, admission requires the expected native `rule_match`
records followed by exactly one `phase_complete` with reason
`native_phase4_matches_complete`. The benign logged rule is `1100302`;
the MIME control requires a complete zero-match observation. Missing or
incomplete observations, including `observation_incomplete`, fail admission.
Phase, transaction, body counters and expected response bytes must agree.
SPOP additionally joins native owner EOS through unique handle/lease claims
to the HTX transaction and independently observed wire behavior. A later
`host_outcome` must follow the snapshot and agree with the same owner;
contradictory Allow/Abort, transport or visible-status records fail validation.
Without OUTCOME, native snapshots leave actual host action unobserved.

Companion Reject follows the MRC1 v3 typed body-limit path: admission requires
the actual native owner EOS, target host abort and original client/stream
observations. It rejects a fabricated Common BODY_LIMIT record for this route.
Engine decisions, native host actions and client effects remain separate
observations, including the peer and legitimate follow-up streams.

Earlier component checkpoints passed 31 HTX/P4 validator tests and 30
SPOP/bundle tests. Subsequent security fixes added negative mutations for
retained disruptive P4 outcomes, extra abort/error rows, precommit denials,
interrupted targets and duplicate/foreign Common records. The final combined
HTX/SPOP validator checkpoint passed 39/39 tests (`fix6`). The later four-module
regression passed 65/65 tests, and an independent replay of real-case positive
and negative controls passed 87/87 assertions. The native H2 probe records the
SHA256 of the request body actually sent. Generic SPOP teardown errors require
independent client-RST or upstream-abort evidence for the selected target.

At Parent `a1d16ab72ebab6e206ba3755e459eb86593bb81d` and Framework
`71b734d128b5a0246d21c906a07c4a718bfd42dd`, the prepared HTX/SPOP builds
passed. `h2-htx-dec11-05` and `h2-spop-dec11-03` each passed all twelve native
profile cases and separate bundle revalidation with `complete_profile=true`.
Neither profile contains a case-level `NOT_EXECUTED`. The bundle receipts are:

- HTX: `921352328aaddcd6a0fc46c5a07cc89fe5c2b49b0708bd0b7a085bafa02e852b`
- SPOP: `571ca640878e40f1333cf2bfaf3134438e0efc6521cb44d49b28971801439905`

These runs qualify their selected source pair. `catalog_promotion` remains
`not_performed`; the SPOP report records `full_acceptance_campaign=NOT_RUN`.
The historical 51 cases, full active matrix and final-source delivery checks
remain open.

The framework can prepare a local HAProxy binary without global installation
through `modules/ModSecurity-test-Framework/ci/provisioning/prepare-haproxy-runtime.sh`.
The generic SPOA/SPOP compatibility harness uses the Framework-synchronized
HAProxy release, pinned only in framework `ci/lib/common.sh`; its official
checksum file and source Makefile were verified before adding the pin. The
prepared binary path is:

```text
/src/ModSecurity-conector-build/haproxy-runtime/haproxy/sbin/haproxy
```

A local SPOA agent starter exists and can run a local self-test through:

```sh
make -C connectors/haproxy self-test-spoa
```

That self-test does not start HAProxy, does not parse SPOP frames, does not load
libmodsecurity, and must not be reported as a HAProxy runtime smoke.

A separate SPOP runtime binary can be built through:

```sh
make -C connectors/haproxy build-spoa-runtime
make -C connectors/haproxy self-test-spoa-runtime
```

This binary verifies local HELLO/AGENT-HELLO, NOTIFY request argument parsing,
verified `set-var txn.modsecdiag.blocked true` ACK encoding, and DISCONNECT
handling. During `make smoke-haproxy`, HAProxy sends `method`, `uri`,
`req.hdrs_bin` with a safe `req.hdrs` fallback, and `req.body` to this runtime.
The runtime feeds those bytes to libmodsecurity. This is request-side live
evidence, not a complete production SPOA implementation.

Framework runtime-smoke entrypoint:

```sh
make smoke-haproxy
```

Framework HAProxy matrix entrypoints:

```sh
make runtime-matrix-haproxy
make test-haproxy-no-crs
make test-haproxy-with-crs
```

`make runtime-matrix-haproxy` runs the live No-CRS and With-CRS HAProxy smokes
and then updates the runtime snapshot from those summary JSON files. Split
targets write their own directories:

- `/src/ModSecurity-conector-build/results/no-crs/haproxy-summary.json`
- `/src/ModSecurity-conector-build/results/with-crs/haproxy-summary.json`

The combined root summary is copied from the selected live variant, currently
With-CRS.

The current `run_haproxy_smoke.sh` entrypoint writes PASS evidence under
`/src/ModSecurity-conector-build/results/` only when live HAProxy sends NOTIFY
to the runtime, libmodsecurity evaluates the materialized rules file, HAProxy
enforces disruptive 403 decisions through the set-var/deny path, and the
observed status matches the YAML expectation.

The entrypoint checks HAProxy runtime prerequisites before writing evidence. If
the local HAProxy binary is missing, it attempts the framework prepare helper.
When that helper succeeds, the HAProxy binary/source-acquisition blockers are
removed from `blocked_reasons`. When all live enforcement checks pass:

- `make smoke-haproxy` live-starts HAProxy and the SPOP runtime, sends local
  HTTP requests through HAProxy, and records fresh per-case evidence;
- `spoe_runtime_status` is `live-request-side-verified`;
- `modsecurity_binding_status` is `live-enforcement-verified`;
- `runtime_verified` is `true` for live-executed PASS/FAIL case rows;
- `crs_verified` is evidenced by the With-CRS `crs_sqli_anomaly_block` PASS.

The ModSecurity binding self-test can be run directly:

```sh
make -C connectors/haproxy build-modsecurity-binding
make -C connectors/haproxy self-test-modsecurity-binding
make -C connectors/haproxy self-test-modsecurity-binding-crs
```

That self-test verifies in-process phase-1 header blocking, request-body
processing, and CRS SQLi decisions when the CRS target is used. Only
`make smoke-haproxy` may promote live enforcement status.

Current live request-side evidence covers:

- `REQUEST_URI`
- `REQUEST_HEADERS` and `REQUEST_HEADERS_NAMES`
- `ARGS` and `ARGS_NAMES`
- `REQUEST_COOKIES` and `REQUEST_COOKIES_NAMES`
- `REQUEST_BODY` for URL-encoded, JSON, XML, and multipart requests
- `FILES`
- CRS SQLi anomaly blocking with the prepared CRS preamble

The request-body path uses HAProxy request buffering, `tune.bufsize 65536`,
SPOE `max-frame-size 65532`, and one `req.body` argument. Larger, streamed, or
multi-frame bodies remain outside the proven surface.

Future HAProxy promotion beyond current partial status still requires:

- full production SPOA/SPOP implementation evidence or a selected alternative
  integration path
- response header/body phase evidence
- audit/log assertion evidence
- redirect and non-403 disruptive status mapping
- broader performance and failure-mode evidence

Executable cases and runners are framework-owned, for example:

- `modules/ModSecurity-test-Framework/tests/cases/`
- `modules/ModSecurity-test-Framework/tests/runners/case_cli.py`

An advertised `body_len` that differs from the received `req.body` sample is rejected as an unsupported incomplete transport sample (admission status 503), without a BODY_LIMIT classification. The complete one-frame sample is handed to libModSecurity; this route does not implement full-body incremental transport.
