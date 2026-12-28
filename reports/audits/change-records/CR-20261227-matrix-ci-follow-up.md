# Matrix and CI follow-up

**Language:** English | [Deutsch](CR-20261227-matrix-ci-follow-up.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261227-matrix-ci-follow-up |
| UTC date | 2026-12-27 |
| Runtime maintenance validation | 2026-12-28 |
| Framework base revision | 69ae009bf59514a70cc064af30a9536b59d7b157 |
| Status | PUBLICATION APPROVED / CI PENDING |

The base identifies the start of this Framework follow-up. The maintainer has
explicitly approved publication in PR #330. Runtime-code validation used
`db6a405662bab121e029c9ee1358ec5c75c5dfe4`; the current record update changes
publication status only. No public release or newer hosted gate is claimed.

## Motivation and problem statement

The inventory library and lifecycle matrix needed a bounded follow-up after the
native source-profile work. Library complexity should be reduced while retaining
the complete admission contract. Matrix clients need explicit executable,
argument, header, form-data and TLS boundaries without changing the existing
P1-P4 expectations.

This is a Framework change record. Native HTX Product corrections, temporary
stability/benchmark drivers and their acceptance records remain separate.

## Affected components and security boundaries

- Inventory loading, native projection proof, source bindings and execution
  selection remain Framework-owned and fail closed.
- Matrix data, host renderers, client invocation and their unit regressions
  remain inside the Framework runner surface.
- Native curl admission and argument-list invocation preserve explicit client
  and request boundaries. Form bodies use stdin and encrypted profiles use the
  local fixture CA.
- The native Product is a separate consumer. A bounded Core selection on its
  private base is integration evidence, not publication or release approval.

The closed native profile, default selection, source/owner/hash/revision checks,
external inventory proof, post-admission materialization and 100-case ceiling
remain applicable. No suppression or test exclusion is introduced as a shortcut.

## Acceptance criteria

- Extract coherent inventory and CLI tasks without removing admission checks.
- Preserve phase/action/mode/protocol expectations and the complete-body versus
  cut-off distinction, including timeout rejection.
- Keep native curl invocation, headers, POST stdin and CA verification explicit.
- Use the HTTPS redirect fixture without following its redirect.
- Regenerate the two affected inventory metadata files using official
  maintenance tooling.
- Retain actual failures, unexecuted skips and bounded integration scope.
- Publish only after explicit maintainer approval; keep raw evidence private.

## Alternatives considered

Suppressing complexity findings would leave the intertwined control flow in
place. Removing validation or loosening matrix expectations would weaken the
contract being tested. The chosen refactor separates preparation, admission and
request-result checks while retaining their existing decisions.

The current focused results are recorded independently of the older broad
Framework run. That run remains failed and is not reclassified by this work.

## Implementation decision

`active_test_inventory.py` extracts native projection input handling, complete
execution admission and the standalone overlay request into named helpers.
Materialization remains after admission. The unused projection-local binding
is removed.

The matrix expectation and host-rendering refactors extract response-completion,
cut-off and TLS tasks. Curl admission and invocation use the reviewed native
executable boundary, bounded capability probing, argument lists, loopback
no-proxy requests, controlled headers and POST stdin. Encrypted requests use the
generated fixture CA. The redirect fixture is `https://matrix.invalid/p` and is
not followed.

The official maintenance flow regenerates the active inventory and generated
selection archive. `connector_suite/source-map.json` is unchanged.

The runtime maintenance extension removes active RTK wrappers and inherited
RTK execution requirements from maintained commands, policies and tests.
Executable arguments, environment boundaries and failure checks are retained.
Generic native HAProxy and lighttpd runs keep their canonical capability
manifests; the obsolete closed-profile downgrade is removed without changing
the independent evidence validator. The explicit full-lifecycle overlay remains.

The extension removes an unused lifecycle shell binding and the obsolete
Go-host snapshot test. Unit fixtures now provide the required checkout identity
and canonical Framework producer path. The HTTP-version regression explicitly
rejects the unavailable request-only API and exercises the complete native HTX
lifecycle for allowed requests, retaining finite logging and cleanup checks.

The minimal NGINX adapter now configures its native event sink through the
same `location_if_missing` setting as the canonical baseline adapter.
The native HAProxy CRS entrypoint builds the verified HTX overlay and executes
the pinned SQLi fixture with real allow and encoded-query controls. The
isolated host must supply matching native intervention and SDK audit identities,
including trigger 942270 and intervention 949110. Cleanup and upstream isolation
are checked. This limited H1/phase-2 proof retains `UNATTESTED` compatibility
fields and does not promote full-lifecycle capabilities. Exact runtime tuples
and subsequent acceptance results are recorded separately.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/lib/active_test_inventory.py`.
- `tests/runners/live_matrix.py`.
- `tests/runners/live_matrix_hosts.py`.
- `tests/runners/live_matrix_run.py`.
- `tests/runners/test_live_matrix.py`.
- `connector_suite/adapters/haproxy/harness/haproxy_htx_smoke_helper.py`.
- `connector_suite/adapters/haproxy/harness/test_haproxy_htx_crs_case.py`.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-crs-case.sh`.
- `connector_suite/config/testing/active-cases.json`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`.
- This English/German record pair and the paired change-record indices.
- The three active local policy files, ten paired maintained documentation
  files, Apache/NGINX/HAProxy execution helpers, two lifecycle shell scripts
  and eleven affected native regression modules in the private diff.

Regression coverage addresses complete versus truncated responses, retained
cut-off results, CLI selections and paths, client admission, header/form
boundaries, TLS controls and host cleanup. Library and native-profile tests
remain separate from the matrix unit suite.

## Commands and results

These are main-agent-reported private results. This record does not reconstruct
unknown command arguments or copy raw evidence.

| Reported check | Result | Actual scope |
| --- | --- | --- |
| Matrix unit suite | 50 PASS | Host-free runner/expectation regressions |
| Native source-profile regressions | 18 PASS | Focused closed-profile contract |
| Library suite | 80 reported tests: 78 executed OK, 2 skipped | Skipped checks were not executed |
| Private NGINX protocol/TLS run | 189 PASS | Real H1/H2c/H2/H3 matrix on the private candidate |
| Local CA positive control | Accepted | Private TLS probe |
| Wrong CA negative control | Rejected with curl exit 60 | Expected rejection, not a successful TLS connection |
| Bounded native integration selection | 20 executions / 23 cases PASS | Native base `bd8f79e`, private Framework candidate |
| Runtime maintenance regression suite | 108 PASS | Twelve modules, native private base `8fc33cd`; real libModSecurity 3.0.18 probes and controlled shell/Git fixtures |
| Native CRS audit controls | 10 PASS | Isolated transaction identity, canonical trigger, native intervention, duplicate records/fields and allow controls |
| Inventory bindings and selection archive | PASS | Both official maintenance generators and checks; 60 default cases, 100 hard limit |

The complete default Core run on native `bd8f79e` / Framework `d9a2c10`
completed with 44 passed, three failed and three blocked executions out of 50.
The later runtime-maintenance changes are not part of that tuple. Runtime
manifest and environment corrections require fresh hosted/runtime verification;
the earlier failures remain recorded.

The older broad Framework result remains **FAIL**: 155 tests, 8 failures,
15 errors and 2 skips. It is a different run and is not replaced by the focused
successes above.

## Security impact

The follow-up retains the closed source and execution contracts while making
client/TLS boundaries explicit. Expected negative TLS behavior is part of the
private validation. No credential, private key or raw scanner finding is
included here.

The candidate received private source-level review before the maintainer's
explicit publication approval. Raw findings and evidence remain private;
publication approval does not establish a release or a green hosted gate.

## Documentation and runtime evidence

The paired record and index entry describe the Framework follow-up only.
Private source records retain candidate identity, command outcomes and artifact
correlation. Raw payloads, private server addresses and key material are omitted.

The 189-case NGINX run is actual protocol/TLS evidence for its named private
matrix. It does not establish a four-host or CRS release result. The 20/23 Core
selection is a bounded integration slice, not the complete default inventory.
The 50 unit tests establish logic and invocation contracts rather than native
host qualification.

On clean `db6a405`, 118 regression tests, official inventory/archive checks,
ShellCheck and six bilingual documentation pairs passed. The canonical native
HTX CRS entrypoint passed its bounded H1 allow/block/encoded-block probes,
with native transaction/rule attribution and cleanup. Two NGINX callback cases
passed through the official Core CLI. The remaining 49 default Core executions
are running separately because the callback requires its own protected root.
These observations do not promote full-host compatibility or a release tuple.

## Checks not run

- No newer hosted Sonar Quality Gate or complete hosted CI success is claimed.
- Publication is approved; final Product dependency handoff and release approval
  remain pending.
- Complete default-inventory, four-host, CRS and load/stability qualification
  are not established by the selected tests in this record.
- Record/source checks pass on the validated runtime-code candidate; the
  publication-status update receives the same focused documentation checks.

## Limitations and residual risk

Two library checks were skipped and remain unexecuted. The older 155-test broad
run still has its reported failures and errors. Neither limitation is waived.

Private candidate results cannot qualify a later public source/pin tuple
automatically. Native Product fixes and temporary measurement tools have their
own scope and must not borrow this Framework record's results.

## Final diff and review status

The local record pair follows the Framework's thirteen-section schema and
retains identical mandatory identity values. The reported focused tests, actual
NGINX TLS/protocol run and bounded Core integration slice are documented with
their limits. The two official metadata outputs are in scope; source-map content
is unchanged. Main-agent focused checks passed and publication is explicitly
approved. Current-head hosted CI, integration and release acceptance remain open.
