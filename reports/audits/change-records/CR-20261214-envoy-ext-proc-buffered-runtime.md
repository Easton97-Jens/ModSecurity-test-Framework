# Change Record: CR-20261214-envoy-ext-proc-buffered-runtime

**Language:** English | [Deutsch](CR-20261214-envoy-ext-proc-buffered-runtime.de.md)

## Identity


| Field | Value |
| --- | --- |
| Change ID | CR-20261214-envoy-ext-proc-buffered-runtime |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation and problem statement


The adopted request-body hold policy requires blocking profiles to keep request-body bytes from the upstream until the Phase 2 verdict. The Envoy ext_proc runtime harness hard-asserts `request_body_mode: STREAMED` in the rendered Envoy config and `request_body_mode=streaming` in the Common runtime config, so no buffered-mode host run can be produced or evidenced.

## Affected components and security boundaries

The Envoy ext_proc runtime harness and its upstream helper are affected. Security boundary: the Phase 2 hold guarantee for buffered runs; STREAMED runs and their checks are unchanged.

## Acceptance criteria


The harness accepts an explicit request-body mode (`ENVOY_EXT_PROC_REQUEST_BODY_MODE=STREAMED|BUFFERED`, default STREAMED, existing runs unchanged), renders the selected mode, asserts the matching Envoy and Common runtime settings, and — in BUFFERED mode — runs a Phase 2 deny receipt probe whose upstream receipt marker must stay absent. The default run path and its summary fields remain identical for STREAMED.

## Alternatives considered

Rewriting the harness to always run buffered was rejected: the established streamed run, its CRS use, and its summary consumers stay valid, so the mode is an explicit run parameter with STREAMED as default.

## Implementation decision


Mode-conditional assertions plus a dedicated receipt path (`/vector/p2-receipt`) in the upstream helper: the helper writes the marker before reading the body, so marker presence proves the upstream received the request at all and marker absence proves the hold. The receipt probe runs only in BUFFERED mode because the streamed mode may forward earlier chunks by design. The parent render and runtime-config scripts already understand the Envoy body-mode env; the Common runtime config script honors the mode only after the matching Parent change, and a BUFFERED run against the current Parent pin fails its assertion loudly instead of silently keeping `streaming`.

## Changed files and tests


- `connector_suite/adapters/envoy/harness/run_envoy_ext_proc_runtime.sh`
- `connector_suite/adapters/envoy/harness/envoy_smoke_helper.py`
- `connector_suite/config/testing/active-cases.json` (reviewed source digest refresh via `update-inventory-bindings.py --apply`)
- `connector_suite/modsecurity_connector_tests/test_logical_connector_all_examples.py`: the envoy ext_proc `all` expectation drops its hard `STREAMED`/`streaming` requirement in favor of a dedicated consistency test that accepts either mode during the transition, requires the Envoy template and Common runtime config to state the same mode, pairs the HAProxy buffered mode with `option http-buffer-request`, and requires an absolute Traefik hold directory. Framework CI stays green against the unflipped Parent; a follow-up pins the hold once the Parent lands.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-logical-connector-example-matrix.py`: the envoy ext_proc per-variant requirement no longer pins `request_body_mode=streaming`; a dedicated consistency check requires the rendered template and Common runtime config to state exactly one consistent mode (streaming or buffered) per variant. The matrix check passes against the unflipped and the flipped Parent.
- this EN/DE Change Record pair

## Commands and results


- `bash -n run_envoy_ext_proc_runtime.sh`: clean.
- `python3 -m py_compile envoy_smoke_helper.py`: clean.
- `update-inventory-bindings.py --check` before: two `SOURCE_DIGEST_DRIFT` rows; `--apply`: `INVENTORY_BINDINGS_UPDATED`.
- `test_envoy_transport_hardening_contract` (unittest, ON_DEMAND_TESTS=1): OK (403/200/302/200 probe statuses).
- `test_result_migration_regressions`: OK (20 tests).
- `test_with_crs_no_mrts_runtime`: OK (85 tests).
- `test_logical_connector_all_examples`: 1 pre-existing offline failure (`never introduces an unsupported \`all\` phase` missing from Parent `examples/README.md`); reproduced unchanged against pristine Parent master `04527454` with the unmodified pin, so it is not caused by this change.

## Security impact


The receipt probe enforces the hold-policy protection goal in host evidence: a Phase 2 deny in BUFFERED mode must leave the upstream with zero body bytes. STREAMED behavior, defaults, and all existing checks are unchanged.

## Documentation and runtime evidence


None for BUFFERED yet: the buffered variant requires the Parent runtime-config change and a real host run, which follow in the Parent pull request. The executed tests are source/content contracts plus local helper server probes, not Envoy host traffic.

## Checks not run


No real Envoy host run belongs to this framework-only change; the buffered host run requires the Parent change and the pinned Envoy binary and is exercised by CI after the pin chain.

## Limitations and residual risk


The receipt probe sends a fixed-length body; a chunked-body receipt case is not yet implemented in the helper. The CRS summary block does not emit the request-body mode yet. `request_body_stream_observed=true` is emitted only for STREAMED runs; BUFFERED runs emit `false` instead of claiming a stream.

Summary consumers that require `request_body_stream_observed=true` must select the streamed variant until buffered-mode collection exists. The buffered run depends on Envoy buffer sizing versus engine limits, as documented in the Envoy README.

## Final diff and review status


Draft for review. Framework-only change; no Parent source, no generated reports, no workflow change.
