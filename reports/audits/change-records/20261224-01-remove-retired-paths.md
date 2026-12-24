# Remove retired connector paths and archive old reports

**Language:** English | [Deutsch](20261224-01-remove-retired-paths.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261224-01-remove-retired-paths |
| Date (UTC) | 2026-12-24 |
| Base revision | c8a56db5ead33bf7e00fdef61e46c768286ab8b9 |

## Motivation and problem statement

The Connector `master` contains only the native C/C++ connectors for Apache, NGINX, HAProxy HTX and patched lighttpd. The Framework still carried tests and tools for products that no longer exist there. They failed on every run or kept unused Connector files alive. The owner approved a reviewed removal list on 2026-12-24.

## Affected components and security boundaries

Connector test suite, HAProxy adapters, active test inventory, source map, test catalog, Common and HAProxy checks, Sonar source list, Make targets, reports and their index. MRTS is unchanged. No product code belongs to this repository.

## Acceptance criteria

- A test is removed only when the product it checks is gone from the Connector `master` or is removed by the paired Connector change.
- Mixed tests keep every part that checks an existing product.
- The checks pass with the current Connector `master` and with the reduced Connector.
- Archived reports stay readable at a pinned revision.

## Alternatives considered

- Skip the affected tests: rejected, a skipped test hides missing coverage.
- Remove the complete list as approved: rejected for the entries whose evidence turned out to be wrong. See "Limitations and residual risk".

## Implementation decision

Remove the files, their registry entries and their Make targets together. Checks for unused Common sources go first, so that the Connector change can follow after the pin update. Reports whose last change on `master` is older than seven days move to the archive revision `c8a56db5`, which the branch `master_archiv_20261224` also keeps.

Pull request 314 was merged while this one was open. `master` was then merged into this branch. Pull request 314 changed three source digests in the active inventory and no entry, so the digests and the archive file were regenerated.

## Changed files and tests

Removed tests and their reason:

| Files | Removed product |
| --- | --- |
| `test_haproxy_spop_{config_security_contract,event_sink_failures,owned_decision,peer_isolation_contract,request_target,resource_limits_contract,response_timeout_contract,selftest_cleanup_contract,sigpipe_peer_isolation_contract,transaction_cache_contract,sink_capture}.py`, `test_haproxy_i12_spop_samples.py`, their helper module, C fixture and three harness tools | HAProxy SPOP agent `haproxy_spop_diagnostic_runtime.c`, missing on the Connector `master` |
| `test_http_authorization_service_{runtime,security_contract,worker_contract}.py`, five C drivers, the timeout check with its two active cases | Common HTTP authorization service for Envoy `ext_authz` and Traefik `forwardAuth`. No connector reaches it. The paired Connector change removes it |
| `check-connector-parser-fuzz.sh`, two fuzz targets and their seeds | The same two products. The daily Connector fuzz job has failed since 2026-12-21 because the SPOP sources are missing |
| `connector_native_tests/rust_invoke.py`, target `rust-test` | Rust workspace, not on `master` |
| `nginx_phase4_minimal_log_only.yaml` | NGINX mode `modsecurity_phase4_mode minimal`. NGINX now rejects it at start, which stopped the complete NGINX case run |

Shortened tests:

- `test_i10_service_callers`: authorization service cases removed. The three companion transport tests stay and pass again, because they no longer need the missing Envoy and Traefik mappers.
- `test_engine_response_limits`, `test_reported_security_regressions`, `test_sonar_reliability_contract`, `test_remote_rules_disabled`: only the parts for the authorization service and `rule_merge.c` removed.
- `test_haproxy_i12_spop_wire`: the comparison with the missing SPOP source removed, the frame check kept.

Adapted checks: Common helper, SDK, adapter, build and origin checks and the HAProxy source lists no longer require the 15 Common modules that no connector uses. The active inventory drops two executions, 49 unused source references and the 15 headers of these modules. The contract test expects 353 instead of 354 cases and rejects the removed identifier.

Reports: 242 record pairs and the seven files of `reports/audits/findings/` archived. No check, workflow or generator reads them. The MRTS record stays because `build-migration-map.py` names it.

## Commands and results

| Command | Result |
| --- | --- |
| 12 Common, HAProxy and connector checks, with Connector `1f76da80` and with the reduced Connector | exit 0 for all 12 in both cases |
| 46 parts of the Connector's `make lint`, with the reduced Connector and this Framework as pin | exit 0 for all 46 |
| `check-python-version-contract.py`, with the pin update alone and with the reduced Connector | valid in both cases |
| All 412 remaining Connector test modules, compared with 427 modules on `c8a56db5` | no new failing test. Two modules that failed before now pass because their retired parts are gone. One module missed its 30-second limit under load and passes alone |
| `run-active-tests.py --check`, `update-inventory-bindings.py --check`, `update-test-archive.py --check` | verified |
| `make test-contract-api` | exit 0, 24 tests |
| 36 parts of `make lint` in this repository | 30 parts exit 0. Five parts missed time limits in the parallel run and pass when their tests run alone. `test_sonar_analysis_contract` fails as on `master` |
| After the merge with `master` (314) and with the Connector branch that contains pull request 595: all 413 connector test modules | no new failing test. 258 modules pass, 155 do not, and those 155 did not pass before either. Three more modules in sub-packages, which the earlier runs missed, fail only tests that also fail on `master` |
| After the merge: 46 parts of the Connector's `make lint` | exit 0 for all 46 |

## Security impact

No validation, permission, pin or gate is weakened. The removed checks cover code that no connector builds. The Common security, memory-safety and header fuzz checks stay unchanged.

## Documentation and runtime evidence

The record index and eight documentation links point to the archive revision. Generated coverage pages keep their 2026-12-14 content and their visible `stale` marker. This change makes no host runtime claim.

## Checks not run

- No host traffic for this change alone. The paired Connector change builds and tests the four hosts.
- `make generate-test-matrix` was not run. It needs verified host results.

## Limitations and residual risk

These files were on the removal list and stay, because their product still exists:

- `test_haproxy_spop_h1_{admission,dispatch,observer,retention}` and `test_haproxy_spop_h2_acceptance` fail only on the removed import `connector_suite.adapters.envoy`. They check Framework code that is still in use.
- `transaction_phase_runtime_companion_test.c` and its two callers also check existing Common Runtime code. The companion transport is the only counterpart for the client behind the HAProxy option `response-companion-socket`.

The Connector workflow `fuzz-common.yml` still calls the removed target `check-connector-parser-fuzz` until the paired Connector change removes that job. The job already fails today. `check-python-version-contract.py` accepts this one job as absent, so that both the pin update and the Connector change can pass. A present job is still validated completely, and a new test covers both states. The exception can go after the Connector change.

## Final diff and review status

Draft pull request. The merge needs a separate approval by the owner.
