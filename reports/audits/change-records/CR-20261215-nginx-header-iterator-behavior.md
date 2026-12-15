# NGINX header behavior and Framework test repairs

**Language:** English | [Deutsch](CR-20261215-nginx-header-iterator-behavior.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261215-nginx-header-iterator-behavior |
| UTC date | 2026-12-15 |
| Framework base revision | `0bf377f873acc405d290f980dbb99421777a33d5` |
| Issue or pull request | Local Framework change supporting Parent PR #564; no Framework PR created |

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
- `connector_suite/modsecurity_connector_ci/lib/focused_analysis_utils.py`: restore the existing safe JSON/text helper API as aliases of path-checked functions.
- `connector_suite/modsecurity_connector_tests/{header_driver_test_support,test_apache_i12_control_review,test_apache_i12_package,test_optional_prerequisite_status,test_focused_analysis_utils,test_report_presentation_literals}.py`: repair wire-test stubs, renamed fixtures, isolated Git availability, current Framework target ownership, consumed helper assertions, and the canonical NGINX release fixture.
- `connector_suite/adapters/apache/harness/apache_h2_acceptance.py` and `connector_suite/modsecurity_connector_tests/test_apache_h2_acceptance.py`: separate read-only Framework source hashing from external artifact hashing and add four regression methods. The adapter previously rejected its own source hashes before host preflight.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py` and `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py`: admit a compact successful core-readiness table without an unevidenced extended-catalog result cell. Both languages must name the scope boundary, each selected-core cell must be exactly PASS, and all eight core evidence cells remain PASS.
- `connector_suite/config/testing/active-cases.json` and `connector_suite/reports/testing/test-selection-archive.generated.json`: refresh source digests and the specialist archive through their checked-in generators.
- This EN/DE Change Record pair.

## Commands and results

Focused `python3 -P -m unittest -v modsecurity_connector_tests.test_nginx_header_iteration_contract` ran with Python 3.15.3, explicit Parent/Framework roots, `ON_DEMAND_TESTS=1`, external `RUNNER_TEMP` and the Framework `PYTHONPATH`. GCC/cc passed 6/6 in 0.228 s; the same command with `CC=clang` passed 6/6 in 0.530 s. Both exited 0. The archive generator ran from this Framework worktree, and `update-test-archive.py --check` exited 0 with "Specialist archive matches current inventory and retained source definitions".

Focused repair checks passed: 57/57 report-helper and presentation tests, 11/11 Apache header-wire methods (one separate native setup skip), 46/46 Apache control/package methods, and 20/20 optional-prerequisite methods (one declared skip). `update-inventory-bindings.py --apply` refreshed the reviewed digest of the changed helper. The broad pinned-Framework triage preceded these repairs and is not represented as a passing suite.

Framework `make lint` passed before the additional Apache adapter repair, with 762 unittest methods across 19 groups. The repaired Apache adapter test module then passed 23/23 methods, including the four new source-boundary methods. Its source-only hash now accepts the exact Framework root while retaining descriptor-relative no-follow opens, regular single-link file checks, and before/after identity checks. Artifact writes still require external storage. The specialist archive was regenerated after adding the methods; full lint and a host rerun of this additional repair remain to be confirmed.

The focused readiness-contract module passed 13/13 methods. It rejects missing EN/DE scope statements, free-text PASS masking a failed selected core, an extra extended-results column, duplicate connector rows, an incomplete eight-PASS core row, mismatched run IDs, and missing or failed aggregate evidence. No-core legacy reports retain their existing contract. The specialist archive was regenerated and checked after this change.

## Security impact

No WAF security behavior was changed. The restored helper names alias the existing path-safe reader and writer functions. Apache source hashing remains read-only within the exact Framework root; artifact writes remain external. The compact readiness contract refuses unproved extended-catalog results and retains all selected-core acceptance gates.

## Documentation and runtime evidence

This Change Record has an equivalent German companion. The fixture establishes productive helper behavior only. It supplies no NGINX host, HTTP/2 or canonical lifecycle evidence.

## Checks not run

Full Framework CI and remote Quality Gates have not been run for this local change. The Parent assessment owns its separate build/runtime checks.

## Limitations and residual risk

The fixture models NGINX list layout with minimal types and does not prove that every caller uses the helper correctly. The former caller-spelling assertions are intentionally removed; existing caller/adoption and real host checks remain separate evidence. Parent readiness can use the compact form only after this Framework revision is integrated and the six-route core passes.

## Final diff and review status

The first Framework repair set was committed as `bc3ca294`; the Apache adapter and compact-readiness contract form a follow-up commit on the same task branch. Edited sources, tests, EN/DE Change Record, and generated archive received explicit main-agent Secrets scans. Host validation, final diff review and integration decision remain. No push or Framework merge performed.
