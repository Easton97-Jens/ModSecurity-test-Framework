# Change record

**Language:** English | [Deutsch](20261212-01-nginx-upstream-profile.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261212-01-nginx-upstream-profile |
| UTC date | 2026-12-12 |
| Framework base revision | 07e233d3a5ca555845e28dca8ef43596d1c8412a |
| Issue or pull request | [PR #281](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/281) |
| Published implementation head | c3c533d14e2e4931a6148b5f47cb28ef1389d454 |

## Motivation and problem statement

The user requests a Framework integration that can be called by the standalone
upstream ModSecurity-nginx repository. The existing Connector entry point
assumes a different product layout and active inventory. Its profile field
does not select a different adapter. The upstream CI also compiles the
connector into NGINX, while the existing smoke harness requires a dynamic
module.

## Affected components and security boundaries

The new source-checkout entry point, inventory classifier, local NGINX adapter,
focused tests, composite action and documentation are Framework-owned. The
upstream repository is an external consumer and is not modified in this
change. The existing Parent context and inventory retain their validation.
Parent gitlink disposition: unchanged. MRTS impact: default_read_only.

## Acceptance criteria

- Account for every canonical catalog identity and YAML source without claiming
  that an inventory entry was executed.
- Accept a standalone upstream checkout with an exact selected revision.
- Use a caller-supplied NGINX build with an explicit built-in or dynamic module
  mode.
- Distinguish failures, unmet prerequisites, unavailable execution and
  non-applicability. An incomplete required scope cannot pass.
- Keep native upstream checks separate and usable alongside the Framework
  action.
- Supply paired English/German integration instructions and a pinned-checkout
  example.

## Alternatives considered

Changing only the existing profile name would retain the incompatible product
layout. Broadening the Parent context and inventory rules would change existing
consumers. A separate entry point and adapter reuse shared case and assertion
code while keeping those contracts intact. Copying cases into the upstream
repository would create a second source of truth.

## Implementation decision

Use the `nginx-upstream` profile with an explicit caller-supplied source and
build. Inventory includes entries outside the executable HTTP scope with a
reason. The default `all` selection requires applicable required coverage;
`http` and explicit case selection are visibly scoped runs. Each run writes
its reports and case artifacts below a private external output parent.

HTTP execution requires the existing reviewed PyYAML dependency. The minimal
standard-library parser preserves the inventory metadata used by selection,
but it changes trailing line feeds in three admitted body fixtures. Those
fixtures therefore cannot be executed through that fallback. Missing PyYAML
produces an explicit blocker, and reports retain its observed version. The
existing lock selects PyYAML 6.0.3 at this implementation base; this feature
does not add an unpinned installation or another dependency authority.

Provenance records whether the Framework worktree is clean. Binary and module
hashes are checked before and after the run, and a change invalidates the run.
The Makefile adds `test-upstream-nginx` to the Framework's `lint` sequence.

Independent review identified an outcome-accounting error after a completed
response. A matching HTTP assertion must not hide a nonzero NGINX process exit
or a shutdown that requires forced termination. The focused correction
preserves these outcomes as a failed case. Dedicated harmless process-mock
regressions for both paths passed in the final verification.

The composite action contains no checkout, build or dependency-install steps.
It passes inputs through environment values and a shell argument array to the
fixed Python module. The documented consumer verifies a complete Framework
commit before invoking its source, preserves native-test results and retains
reports after failures.

## Changed files and tests

- `modsecurity_test_framework/upstream_nginx.py`,
  `modsecurity_test_framework/upstream_nginx_inventory.py` and
  `modsecurity_test_framework/upstream_nginx_runtime.py`.
- Focused upstream-profile tests under `tests/upstream_nginx/`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  canonical generator refresh to include the three new test source files.
- `Makefile`: dedicated upstream-profile test target and additive lint gate.
- `.github/actions/nginx-upstream/action.yml`.
- `docs/nginx-upstream.md`, its German counterpart and both documentation
  indexes.
- The paired central variable reference for the two environment values used
  by the consumer example.
- This paired Framework Change Record.

## Commands and results

Unless explicitly marked hosted or supplemental, the following checks used the
isolated Framework environment with Python 3.12.16. The coordinator's final focused
test run passed 60 of 60 harmless or simulated tests: 19 CLI, 17 inventory
and 24 runtime-adapter tests. These self-tests and documentation checks do not
claim the maintained Python 3.15.2 CI matrix or execution of the actual
NGINX/ModSecurity case corpus.

| Command or check | Exit code | Result |
| --- | --- | --- |
| `make test-upstream-nginx` in the isolated Framework environment | 0 | Final coordinator result after the process-exit correction: 60/60 tests passed in 0.508 seconds; 19 CLI, 17 inventory and 24 runtime-adapter tests. Harmless fixtures and simulated host behavior only. |
| Focused upstream-profile suite in the Primary runtime | 0 | Final supplemental coordinator result: the same 60/60 synthetic/mocked tests passed in 1.067 seconds with Python 3.12.16 and PyYAML 6.0.3. |
| Inventory source-binding check with `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; existing bindings remain valid. |
| Hosted lint [run 49021513526](https://github.com/Easton97-Jens/ModSecurity-test-Framework/actions/runs/49021513526) at the published implementation head | Failed | Inventory bindings passed. The step `Verify Connector inventory bindings and archive` stopped before actual lint because the specialist archive differed from its inventory/source generator inputs. |
| `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py`, followed by `--check` | 0, 0 | The canonical generator refreshed the specialist archive. The check confirmed that it matches the current inventory and retained source definitions. No host or corpus tests were executed by this regeneration. |
| `make test-makefile-contract` | 0 | 3/3 Makefile contract tests passed. |
| `ci/tools/generate-framework-contract-catalog.py --check` | Blocked, then 0 | The isolated environment lacked PyYAML and stopped before the check. The supplemental check in the Primary runtime with Python 3.12.16 and PyYAML 6.0.3 passed. |
| `ci/checks/documentation/check-doc-links.py` | 0 | Documentation links valid, including the new tracked guide pair. |
| `ci/checks/documentation/check-variable-documentation.py` | 0 | Central variable references and bilingual documents valid after adding the two required reference entries. |
| `ci/checks/documentation/check-change-records.py` | 0 | Paired Change Record structure valid. |
| `ci/checks/documentation/check-repository-path-references.py` | 0 | No obsolete or forbidden repository paths. |
| `bash -n` on the composite action's run script | 0 | Bash syntax valid. |
| Composite action with a hermetic recording interpreter | 0 | Built-in and dynamic argument vectors preserve paths with spaces; child exit codes 3 and 0 propagate. No NGINX process is started. |
| `git diff --cached --check` | 0 | Staged documentation/action changes have no whitespace errors. |
| `ci/checks/security/check-github-actions-workflows.py --check all` with explicit source import path | 1, then 0 | Initially blocked in the isolated environment without PyYAML. A supplemental check using the Primary runtime's Python 3.12.16 and PyYAML 6.0.3 passed all 24 workflow files. No environment was changed. |
| Composite-action YAML metadata/default-input check | 0 | Supplemental Primary-runtime parser check; the new action has the intended inputs and `all`/`builtin` defaults. |

The inventory accounts for 356 canonical identities and all 202 YAML sources.
It classifies 148 entries as ready: 140 HTTP cases and eight configuration
checks. There are also 167 required entries without an executable upstream
implementation. These are selection counts, not executed or passed runtime
case counts. Consequently, an unfiltered `all` run remains incomplete.

The archive correction adds `tests/upstream_nginx/test_cli.py` (19 definitions),
`tests/upstream_nginx/test_inventory.py` (17) and
`tests/upstream_nginx/test_runtime.py` (24). Its source count changes from 737 to
740, and `on_demand_definition_count` changes from 9662 to 9722. These are
cataloged definitions; the separate focused test results above provide the
execution evidence. The correction changes no test expectations or gates.

## Security impact

This is a test-integration feature, not a vulnerability remediation. Source
revision, scope and output checks remain explicit. The new path does not relax
the existing Parent's checkout or inventory admission rules. No production
connector code, remote target or MRTS source is changed.

## Documentation and runtime evidence

The paired integration guide describes inputs, module modes, source-checkout
requirements, scoped success, incomplete execution and the downstream CI
steps. The 60 focused tests validate the implementation using harmless
fixtures and simulated host behavior. No real NGINX runtime or lifecycle
evidence has been collected. Static and self-test results cannot establish
that evidence.

## Checks not run

Complete hosted validation of the archive correction remains outstanding
after the recorded pre-lint failure. Real NGINX/libModSecurity execution and
downstream upstream-repository integration have not been run at this
checkpoint. The downstream workflow is a consumer example; it is not
installed into the upstream repository by this Framework-only change.

The repository-wide workflow check passed as a supplemental tool check using
the available Primary runtime. The maintained Python 3.15.2 environment and
its complete canonical CI dependency contract were not available for these
documentation/action checks.

## Limitations and residual risk

The complete catalog contains tests for other connectors, fork-specific
features and native instrumentation. The profile reports their applicability
or missing execution honestly. A successful scoped HTTP run does not qualify
the full catalog, HTTP/2, HTTP/3, native lifecycle or production readiness.
The caller remains responsible for building the supplied binary from the
selected connector revision and choosing a delivered Framework commit.

## Final diff and review status

The Framework-only implementation was published in PR #281 from
`codex/nginx-upstream-profile` at the head recorded above. The
action/documentation diff and whitespace were reviewed, and the 60 focused
implementation tests passed. The first hosted lint run exposed the stale
generated specialist archive before actual lint began. The canonical archive
refresh and this paired record update are prepared as a follow-up correction.
Complete hosted validation of that correction and real NGINX validation
remain outstanding. No merge, Parent gitlink update or MRTS change is claimed.
