# NGINX header behavior and Framework test repairs

**Language:** English | [Deutsch](CR-20261215-nginx-header-iterator-behavior.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-nginx-header-iterator-behavior |
| UTC date | 2026-12-15 |
| Framework base revision | `0bf377f873acc405d290f980dbb99421777a33d5` |
| Issue or pull request | Framework Draft PR #305 supporting Parent PR #564 |

## Motivation and problem statement

Two tests checked the spelling of the NGINX shared header iterator and its callers. Those assertions did not execute list traversal. The replacement tests execute the current productive `ngx_http_modsecurity_next_header` function with controlled NGINX list representations. A broad on-demand run also exposed Framework fixture drift after the Parent thin-dispatcher and release-pin migrations.

## Affected components and security boundaries

The Framework owns the test module and generated specialist archive. The Parent supplies the selected productive function through the explicit connector source context. No runtime enforcement boundary changes.

## Acceptance criteria

The compiled iterator must return the original header pointers once and in order, skip empty leading/intermediate/trailing parts, retain duplicate header names as separate entries, and terminate consistently after all headers. Six explicit test methods cover those scenarios.

## Alternatives considered

Keeping source substrings would continue coupling tests to spelling. Compiling a copied iterator would permit the fixture to diverge from the product. The selected fixture extracts the function from the explicit current Parent checkout using the existing C-source helper.

## Implementation decision

Compile the extracted function with minimal list/header types under C17 and `-Wall -Wextra -Werror`. Each method invokes one named scenario with a bounded timeout. Temporary sources and binary live below the external `RUNNER_TEMP` and are removed by class cleanup. Existing active-case admission remains intact; these specialist cases stay on demand.

## Changed files and tests

- `connector_suite/modsecurity_connector_tests/test_nginx_header_iteration_contract.py`: replaces two source checks with six compiled behavior cases.
- `connector_suite/modsecurity_connector_ci/lib/focused_analysis_utils.py`: restore the existing safe JSON/text helper API as aliases of path-checked functions; use explicit module-attribute assignments so the repository-wide unused-import gate recognizes the compatibility exports.
- `connector_suite/modsecurity_connector_tests/{header_driver_test_support,test_apache_i12_control_review,test_apache_i12_package,test_optional_prerequisite_status,test_focused_analysis_utils,test_report_presentation_literals}.py`: repair wire-test stubs, renamed fixtures, isolated Git availability, current Framework target ownership, consumed helper assertions, and the canonical NGINX release fixture.
- `connector_suite/adapters/apache/harness/apache_h2_acceptance.py` and `connector_suite/modsecurity_connector_tests/test_apache_h2_acceptance.py`: separate read-only Framework source hashing from external artifact hashing and add four regression methods. The adapter previously rejected its own source hashes before host preflight.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py` and `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py`: admit a compact successful core-readiness table without an unevidenced extended-catalog result cell. Both languages must name the scope boundary, each selected-core cell must be exactly PASS, and all eight core evidence cells remain PASS.
- `connector_suite/config/testing/active-cases.json` and `connector_suite/reports/testing/test-selection-archive.generated.json`: refresh source digests and the specialist archive through their checked-in generators.
- `connector_suite/adapters/apache/harness/run_apache_smoke.sh` and `connector_suite/modsecurity_connector_tests/test_apache_process_guard.py`: wait for the supervisor PID with a bounded monotonic deadline and clean up a supervisor that exits before publishing its child PID; two process behavior tests cover delayed publication and timeout.
- `tests/runners/synchronized_upstream.py` and `tests/security_regression/test_synchronized_upstream_security_boundaries.py`: start one bounded release window when the first byte is actually paused; three behavior tests cover a delayed request, a missing release, and repeated polling.
- `connector_suite/adapters/envoy/harness/envoy_h1_phase2_lifecycle.py` and `connector_suite/modsecurity_connector_tests/test_envoy_h1_phase2_lifecycle.py`: accept one complete request-body callback in the selected BUFFERED mode while retaining the two-part wire, 26-byte and Phase-2 deny checks; STREAMED mode still requires multiple callbacks. Five regression tests cover both modes and failure paths.
- `connector_suite/modsecurity_connector_tests/{test_ci_security_workflows,test_nginx_exact_head_gate_contract,framework_sha_fixture}.py` and `connector_suite/modsecurity_connector_tests/ci_security/test_update_workflow_tools.py`: align CI contract fixtures with current Parent workflow pins and the narrowly scoped sealed document projection. Negative tests retain the trust boundary.
- This EN/DE Change Record pair.

## Commands and results

Focused `python3 -P -m unittest -v modsecurity_connector_tests.test_nginx_header_iteration_contract` ran with Python 3.15.3, explicit Parent/Framework roots, `ON_DEMAND_TESTS=1`, external `RUNNER_TEMP` and the Framework `PYTHONPATH`. GCC/cc passed 6/6 in 0.228 s; the same command with `CC=clang` passed 6/6 in 0.530 s. Both exited 0. The archive generator ran from this Framework worktree, and `update-test-archive.py --check` exited 0 with "Specialist archive matches current inventory and retained source definitions".

Focused repair checks passed: 57/57 report-helper and presentation tests, 11/11 Apache header-wire methods (one separate native setup skip), 46/46 Apache control/package methods, and 20/20 optional-prerequisite methods (one declared skip). `update-inventory-bindings.py --apply` refreshed the reviewed digest of the changed helper. The broad pinned-Framework triage preceded these repairs and is not represented as a passing suite.

Framework `make lint` passed before the additional Apache adapter repair, with 762 unittest methods across 19 groups. The repaired Apache adapter test module then passed 23/23 methods, including the four new source-boundary methods. Its source-only hash now accepts the exact Framework root while retaining descriptor-relative no-follow opens, regular single-link file checks, and before/after identity checks. Artifact writes still require external storage. The subsequent full lint and Apache H2 host rerun are described below.

The focused readiness-contract module passed 13/13 methods. It rejects missing EN/DE scope statements, free-text PASS masking a failed selected core, an extra extended-results column, duplicate connector rows, an incomplete eight-PASS core row, mismatched run IDs, and missing or failed aggregate evidence. No-core legacy reports retain their existing contract. The specialist archive was regenerated and checked after this change.

After the six-route Parent attempt exposed harness failures, focused checks passed: Apache supervisor launch 2/2, synchronized upstream security boundary 11/11, and Envoy Phase-2 lifecycle 12/12. The ten affected CI contract methods passed 10/10, and the repaired CI workflow module passed 48/48, when the Framework test sources were overlaid on the actual pinned Parent Framework context. The first Parent core attempt itself failed and is not accepted as readiness evidence. Both inventory-binding and specialist-archive generator checks passed after the fixture changes. Full Framework `make lint` then passed with 771 unittest methods in 19 groups, plus its checked-in workflow, security-data-flow, catalog and documentation checks. A corrected Apache H2 component build and nine native TLS wire cases passed 9/9 with `tls_alpn=h2` against the Parent product source and the clean `0c863037` Framework snapshot. This does not qualify the still-pinned `0bf377f8` Parent suite. A successful Parent core rerun remains pending.

The first remote CI run for Draft PR #305 found three compatibility exports in `focused_analysis_utils.py` recorded as new unused imports. The exports now use explicit module-attribute assignments, retaining the same function identities. The exact repository-wide Ruff `F821,F823` check passed, the unused-import baseline check passed with zero new imports, and all three exported identities passed a direct check. Inventory bindings and the generated specialist archive were refreshed and both generator checks passed. On repaired head `71c0f5f9`, all eight current-head CI workflows completed successfully: Python quality, OSV, secret scanning, Scorecard, common tests, CodeQL, lint, and SonarQube. The complete local fourteen-module CI contract against the candidate Framework recorded 354 tests: 332 passed, five declared skips, and 17 workflow-load errors caused by the Parent's still-old immutable Framework action pin. This local contract is not a full pass.

In the separate second six-route candidate run, clean Framework revision `24b1af6e` and Parent product revision `506f8e06` produced Apache selected-core PASS 21/21. Other routes were still running or blocked at this report revision. This result is a candidate result and does not qualify the still-pinned `0bf377f8` Parent suite. The route-by-route account, builds, and test inventory are in [Parent Draft PR #564](https://github.com/Easton97-Jens/ModSecurity-conector/pull/564).

## Security impact

No WAF security behavior was changed. The restored helper names alias the existing path-safe reader and writer functions. Apache source hashing remains read-only within the exact Framework root; artifact writes remain external. The compact readiness contract refuses unproved extended-catalog results and retains all selected-core acceptance gates.

The new timeout bounds supervisor startup and first-byte release without bypassing a deny or delivering a request to the backend after a failed gate. The Envoy validator remains mode-aware and checks the sealed host configuration before accepting a single BUFFERED callback. CI fixture repairs preserve negative trust-boundary cases.

## Documentation and runtime evidence

This Change Record has an equivalent German companion. The NGINX fixture establishes productive helper behavior only. The separate Apache candidate H2 host run supplies nine real TLS/ALPN and stream observations, but no current Parent-pin H2 result, no source-built-libcurl Phase-2 case, and no canonical six-route lifecycle acceptance.

## Checks not run

The remote Framework CI is complete and green on current head `71c0f5f9`. The complete local Parent CI security contract and six-route core have not passed on the current Parent pin. The Parent assessment owns its separate build/runtime checks.

## Limitations and residual risk

The fixture models NGINX list layout with minimal types and does not prove that every caller uses the helper correctly. The former caller-spelling assertions are intentionally removed; existing caller/adoption and real host checks remain separate evidence. Parent readiness can use the compact form only after this Framework revision is integrated and the six-route core passes. The Apache H2 candidate covers nine wire cases but does not include the libcurl-dependent request-body Phase-2 scenario.

## Final diff and review status

The first Framework repair set was committed as `bc3ca294`; the Apache adapter and compact-readiness contract as `0c863037`; the lifecycle/CI fixture set as `24b1af6e`; the compatibility export repair as `71c0f5f9`. Draft PR #305 is published. Edited sources, tests, EN/DE Change Record, and generated archive received explicit main-agent Secrets scans. The full local lint and nine Apache H2 wire cases passed at the recorded revisions, and all eight remote current-head workflows passed on `71c0f5f9`. Parent integration still requires the dedicated submodule-update workflow and a successful six-route core. No Framework merge was performed.
