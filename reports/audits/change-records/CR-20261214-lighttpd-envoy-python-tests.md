# Change Record: CR-20261214-lighttpd-envoy-python-tests

**Language:** English | [Deutsch](CR-20261214-lighttpd-envoy-python-tests.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-lighttpd-envoy-python-tests |
| UTC | 2026-12-14 |
| Framework base | `148f300c` (branch `claude/fw-lighttpd-envoy-tests-20261214`) |

## Motivation and problem statement

A coverage evaluation found the Framework's Python tests concentrated on NGINX, Apache, HAProxy and Traefik while lighttpd carried about 2.4 percent and Envoy about 1.8 percent of the Python test lines. Within the Framework-owned adapter code the Envoy H1 event-boundary and H1 sequence lifecycle harness validators and the Lighttpd shared runtime output boundary had no direct Python tests at all, although every Lighttpd harness producer depends on that boundary.

## Affected components and security boundaries

Framework-owned Python harness code only: `connector_suite/adapters/envoy/harness/envoy_h1_event_boundary.py`, `connector_suite/adapters/envoy/harness/envoy_h1_sequence_lifecycle.py` and `connector_suite/adapters/lighttpd/harness/safe_runtime_output.py`. Parent connectors, MRTS, `active-cases.json`, workflows and existing test assertions are unchanged.

## Acceptance criteria

New offline unittest modules pin (a) request and event framing plus redaction behavior, (b) fail-closed rejection paths and (c) configuration and provenance validation for the three modules. Every new module passes with the pinned Framework interpreter, ruff reports zero findings for the new files, and no existing test, inventory or workflow file is modified.

## Alternatives considered

Registering the new modules in `config/testing/active-cases.json` was deferred: the current task forbids inventory edits, so the modules follow the established on-demand discovery convention instead. Unit tests for `adapters/lighttpd/build/build_runtime_begin_smoke.py` were rejected because that module requires an explicitly pinned Parent connector checkout (`CONNECTOR_ROOT` and an exact revision) at import time, which would make an offline unit test environment-dependent. Host runtime runs were rejected as separate evidence.

## Implementation decision

Add three focused unittest modules following the existing suite conventions: Envoy validators are tested with synthetic sealed bundles and row fixtures in `modsecurity_connector_tests`, and the Lighttpd boundary is exercised against real private directories and descriptors below the run-scoped artifact tree, without recursive cleanup helpers.

## Changed files and tests

- `connector_suite/modsecurity_connector_tests/test_envoy_h1_event_boundary_validation.py` (22 tests)
- `connector_suite/modsecurity_connector_tests/test_envoy_h1_sequence_lifecycle_validation.py` (26 tests)
- `connector_suite/adapters/lighttpd/tests/test_safe_runtime_output_contract.py` (24 tests)
- this EN/DE Change Record pair

## Commands and results

- `python -m ruff check` (ruff 0.17.7 as a module from an isolated tools installation alongside the pinned Framework venv) on the three new files: 0 findings.
- `python -m unittest connector_suite.adapters.lighttpd.tests.test_safe_runtime_output_contract connector_suite.modsecurity_connector_tests.test_envoy_h1_event_boundary_validation connector_suite.modsecurity_connector_tests.test_envoy_h1_sequence_lifecycle_validation` with `TEST_ROOT` pointing at the task worktree and bytecode writing disabled: 72 tests, 0 failures, 0 errors (24 + 22 + 26). The Lighttpd module runs with `ON_DEMAND_TESTS=1` per its discovery hook; the two Envoy modules run without it, matching their sibling convention.
- After the SonarCloud S5778 findings, the flagged exception tests were refactored: the Lighttpd identity-token test was split into focused tests and guarded argument construction was hoisted outside the assertRaises contexts, so each exception test keeps exactly one possibly-throwing invocation with no assertion weakened or removed.
- Run artifacts (synthetic bundles, private runtime directories) were kept in a run-scoped directory outside the checkout.
- After the CI scaffold-lint gate flagged the new test sources, `update-test-archive.py` regenerated `connector_suite/reports/testing/test-selection-archive.generated.json`; `--check` reports "Specialist archive matches current inventory and retained source definitions".

## Security impact

The tests strengthen the fail-closed semantics they cover: symlinked roots, leaves and parents stay rejected, private modes (0700/0600), identity tokens, bounded reads and single-use cleanup stay enforced, and redacted event evidence stays mandatory. No check is weakened and no security control is removed.

## Documentation and runtime evidence

Unit and behavioral evidence only. No live Envoy, lighttpd or ModSecurity host run was executed by this patch, so no connector capability or promotion claim is derived from it.

## Checks not run

SonarCloud analysis for the new files, the full Framework test matrix, host runtime smokes and the on-demand triage pass were not executed. The inventory registration decision for the three new modules is left to review.

## Limitations and residual risk

The new modules are not yet admitted by `active-cases.json`, so the default inventory suite does not execute them until a reviewed expansion adds them. `build_runtime_begin_smoke.py` remains without direct tests because of its Parent-checkout import dependency. Test coverage of remaining thin modules (for example `envoy_smoke_helper` edge paths) is still partial.

## Final diff and review status

Draft for review only. The three test modules and this record are uncommitted working-tree additions; no existing file was changed, and no merge, push or Parent action was taken.
