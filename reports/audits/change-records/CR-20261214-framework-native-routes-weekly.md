# Change Record: CR-20261214-framework-native-routes-weekly

**Language:** English | [Deutsch](CR-20261214-framework-native-routes-weekly.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261214-framework-native-routes-weekly |
| Date (UTC) | 2026-12-14 |
| Base revision | `d50668cca0658e918b824623d0bdb484bb1f639f` |
| Branch | `claude/fw-native-routes-weekly-20261214` |
| Scope | Framework only; no Parent edits, no MRTS changes |

## Motivation and problem statement

User decision of 2026-12-14: the weekly no-CRS five-connector run must exercise each
connector's **selected integration** (Parent readiness report, "Selected integration"
column) instead of the compatibility route the checked-in capability manifests describe
by default. Apache and NGINX already ran their native modules; the HAProxy, Envoy,
Traefik, and lighttpd weekly lanes still ran the SPOE/SPOP agent, the ext_authz service,
the forwardAuth service, and the stock header-mode host respectively.

## Affected components and security boundaries

- `five-connector-no-crs-profile.py` — closed profile rows and route verification.
- `run-no-crs-baseline.sh` — run-local effective capability overlay for the four
  connectors whose selected route differs from their default manifest identity.
- `run-connector-stage.sh` — closed-profile dispatch of the selected native routes.
- `ci/checks/catalog/no_crs_baseline.py` — evidence validation binds to the capability
  contract the run actually used when it differs from the default manifest.
- Boundary unchanged: the shared generic master runner keeps the compatibility routes
  whenever no closed profile is selected; the checked-in Parent manifests are never
  modified; the overlay never upgrades a capability state; the specialist native
  lifecycle targets stay gate-protected for every other caller.

## Acceptance criteria

1. Every profile row names the selected integration: `native-httpd-module`,
   `native-nginx-http-module`, `native-htx-filter`, `ext_proc`,
   `native-traefik-middleware`, `patched-native-lighttpd`.
2. Route verification is grounded in the Parent manifests: Apache/NGINX verify by
   manifest identity; the four other connectors verify that the manifest keeps its
   compatibility identity and declares the selected transaction contract profile
   (`haproxy-htx`, `envoy-ext-proc`, `traefik-native-uds`, `lighttpd-patched`).
3. The closed-profile weekly lanes dispatch the selected native runtime targets.
4. Canonical plan selection is unchanged: exactly the two inventory-pinned cases
   (`allow_without_marker`, `deny_header_marker_403`) per connector, so the
   plan-versus-inventory binding check still runs in the weekly.
5. No check, test, or permission is weakened; nothing is committed here.

## Considered alternatives

- Routing the weekly through the `full_lifecycle` artifact profile: rejected — the
  canonical runner explicitly rejects `full_lifecycle` under the closed five-connector
  profile, and full-lifecycle evidence carries additional required artifacts.
- Keeping the compatibility identity in the rows and expressing the route only via
  `host_profile`: rejected — the user decision requires the rows to name the selected
  native routes, and the aggregate binds the canonical result identity to the rows.
- Changing the Parent capability manifests to the native identities: out of scope
  (Parent edits are excluded; the manifests keep the documented compatibility default
  and declare both contract profiles).

## Implementation decision and rationale

- Rows updated to the selected native modes with `phase4_mode: not_applicable`,
  `connector_profile: full-lifecycle-native`, and evidence scope
  `no-native-body-host-path` for the four connectors (Apache/NGINX rows unchanged).
- Route-aware verification (`SELECTED_ROUTES`) binds each row to the compatibility
  manifest identity plus the declared transaction contract profile; the existing
  capability gates (HTTP/1 content-length availability, Phase-4 state classes) are
  unchanged.
- For the four overlay connectors the canonical run selects, initializes, and
  finalizes against the run-local effective manifest materialized by
  `resolve-full-lifecycle-profile.py` — the exact mechanism the full-lifecycle targets
  already use — so manifest, result, receipt, and aggregate all record the selected
  identity.
- Evidence validation (`validation_capabilities_path`) falls back to the run's
  inventory copy when its integration mode differs from the default manifest, matching
  the documented full-lifecycle overlay semantics; explicit `--capabilities` calls and
  provenance checks are unchanged.
- Closed-profile minimal-runtime dispatch: HAProxy runs the native HTX filter through
  the existing helper, Envoy runs `runtime-smoke-envoy-ext-proc`, Traefik runs
  `runtime-smoke-traefik-native` (native middleware with the persistent UDS engine
  service), lighttpd runs `runtime-smoke-lighttpd-patched`. Each dispatch path execs,
  so compatibility evidence cannot be reached from a closed-profile lane.
- Specialist authorization is explicit and narrow: the two dispatch helpers set
  `ON_DEMAND_TESTS=1` only for the child native target, mirroring how the
  full-lifecycle targets and the on-demand slice workflow authorize the same targets.
  The canonical runner's plan-versus-inventory check still executes because its own
  process does not see that variable.

### Per-connector route mapping (weekly no-CRS lane)

| Connector | Old route | New route |
| --- | --- | --- |
| Apache | `native-httpd-module` | unchanged (already native) |
| NGINX | `native-nginx-http-module` | unchanged (already native) |
| HAProxy | `spoe-spop-agent` compatibility smoke | `native-htx-filter` via `runtime-smoke-haproxy-htx` |
| Envoy | `http-ext-authz-service` compatibility smoke | `ext_proc` via `runtime-smoke-envoy-ext-proc` |
| Traefik | `http-forwardauth-service` compatibility smoke | `native-traefik-middleware` via `runtime-smoke-traefik-native` |
| lighttpd | `native-lighttpd-plugin` stock header-mode smoke | `patched-native-lighttpd` via `runtime-smoke-lighttpd-patched` |

### Per-PR CRS single case

Envoy, Traefik, and lighttpd already dispatch their native routes there
(`run-with-crs-no-mrts.sh`). The HAProxy single case stays on the SPOE/SPOP route:
this route does not live in the composite actions, and the Framework's own closed
contract (`five_connectors_with_crs_no_mrts.py`) enforces the SPOE/SPOP selection with
an identity-migration record that classifies the native HTX identity as legacy with
reject-and-regenerate disposition. The HTX runtime has no CRS case path (canonical
No-CRS rules only), so switching it would require new CRS support in that runtime — a
new behavior path that this change does not force.

### CI-cost delta

Weekly lanes keep the 120-minute timeout. Additional per-lane cost: HAProxy builds the
HTX overlay binary (the binding build already happens in the lane); lighttpd compiles
the patched host core instead of only the stock-sidecar plugin; Envoy and Traefik
build their Go native services in addition to the pinned host binaries (the Go
toolchain is already set up in those lanes). All four builds run today in the Native
security jobs on the same runner image.

### Feasibility evidence per route

- Builds: Parent `sonar-native-security.yml` native jobs build `haproxy-htx`,
  `envoy-ext-proc`, `traefik-engine-service`, and `lighttpd-patched-module` on every
  push/PR.
- Runtime execution: the `full-lifecycle-*` targets dispatch the same native targets
  through the same stage runner; the per-PR with-CRS runner already dispatches the
  Envoy, Traefik, and lighttpd native targets.
- Ingestion: the canonical collector already maps selected native host runner
  summaries to the canonical cases, and the HTX harness emits receipts bound to
  `allow_without_marker` and `deny_header_marker_403`.
- Selection: a dry run of the canonical selection against the materialized overlay
  manifests selected exactly the two inventory-pinned cases for all four connectors.

## Changed files and tests

- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-connector-stage.sh`
- `ci/checks/catalog/no_crs_baseline.py`
- `connector_suite/modsecurity_connector_tests/test_all_connectors_no_crs_workflow_contract.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`
- `connector_suite/config/testing/active-cases.json` (source-digest refresh via the
  canonical maintenance tool only; case selection unchanged)
- `connector_suite/reports/testing/test-selection-archive.generated.json` (canonical
  write mode)
- This Change Record pair.

No workflow or composite action file changed, so the reviewed action pins are
unchanged.

## Commands executed and results

All commands ran with `TEST_ROOT`/`PYTHONPATH` bound to this worktree, the pinned
framework virtual environment as `PYTHON`, and the pinned ruff on `PATH`.

- `update-inventory-bindings.py --apply` then `--check`: `INVENTORY_BINDINGS_UPDATED`,
  then `INVENTORY_BINDINGS_VERIFIED` (four drifted sources re-digested).
- `update-test-archive.py` write mode then `--check`: archive regenerated;
  "Specialist archive matches current inventory and retained source definitions".
- `check-unused-imports.py`: ok (0 recorded, none new).
- `ruff check` on the four changed Python files: all checks passed.
- `unittest`: `test_five_connector_no_crs_profile` 10/10 OK;
  `test_all_connectors_no_crs_workflow_contract` 7/9 (two failures pre-existing on the
  base, see below); `test_active_test_inventory` 75 OK (2 skipped);
  `test_no_crs_baseline_shell_environment`, `test_no_crs_outcome_projection` OK;
  `tests/no_crs/test_no_crs_baseline` OK; `tests.ci_security.test_connector_action_pins`
  12 OK; `tests.ci_security.test_five_connector_with_crs_no_mrts_contract` 29 OK.
- `run-active-tests.py --check`: exit 0 (expanded inventory consistent).
- `sync-canonical-workflow-pins.py --check`: PASS. `check-ci-security-contract.py`: pass.
- `lint_workflows.py` (actionlint plus shellcheck over the registered workflows):
  exit 0.
- `shellcheck` and `sh -n` on the two changed shell scripts: clean.
- Profile dry render: `--emit-github-matrix` renders the six native rows;
  `--verify-connector` passes for all six connectors against the real Parent manifests.
- Selection dry run: `no_crs_baseline.py select` against the four materialized overlay
  manifests selects exactly `allow_without_marker` and `deny_header_marker_403`.
- `check-repository-path-references.py`: ok, no local absolute path references.
- `check-bilingual-docs.py` over this record pair: the pair contributes zero findings
  (the worktree-wide run reports only pre-existing findings of the Parent-oriented
  checker, unchanged by this change).

Pre-existing failures, verified identical on a pristine worktree of the base revision,
therefore not caused by this change: the two `test_all_connectors_no_crs_workflow_contract`
failures (Makefile apr-util projection and the resolver unittest fragment — both are
Parent/Framework master-skew artifacts of the local mirror), the NGINX closed-profile
subtest and the compatibility/native-target distinctness test in
`test_no_crs_selected_runner_wiring` (the latter needs the Parent submodule content the
local mirror does not check out), three native-authority reservation failures, six
`test_collect_no_crs_source_helpers` attribute errors, and eight
`test_hostruntime_workflow_evidence_contract`/`test_collect_no_crs_source` failures.

## Security impact

No permission change and no weakened check. The specialist native lifecycle gate
remains in force for every caller except the two narrow dispatch helpers that encode
the closed profile's explicit authorization; the canonical plan-versus-inventory
binding, provenance binding, capability gates, receipt binding, and aggregate identity
checks all still execute. The run-local overlay never upgrades a capability and never
modifies a checked-in manifest.

## Runtime evidence and documentation

This change proves wiring, contract identity, and selection behavior only. It does not
claim host outcomes: no native weekly lane has executed here. Host evidence arrives
with the first green scheduled weekly run, whose receipts, canonical results, and
aggregate will carry the selected identities. Documentation of the selected routes
lives in the Parent readiness report; the profile module's row inventory remains the
single checked-in profile boundary.

## Known limitations

- The canonical `host_profile` field of these generic-profile lanes stays `default`;
  the selected route is recorded through the effective manifest identity, the receipt,
  and the aggregate. A follow-up could bind the route name into `host_profile` as well.
- The per-PR CRS single case for HAProxy remains on the SPOE/SPOP route (see above).

## Remaining risks

- The native harnesses have not finalized under the generic artifact profile before;
  if a lane cannot finalize, it fails closed (canonical FAIL/BLOCKED), never silently
  reroutes to compatibility evidence. The residual risk is therefore a red weekly
  lane, not silent evidence drift.

## Checks not run and rationale

- build-migration-map.py: blocked environment-wide (baseline blob unreachable);
  no test was renamed, so the migration map is not stale through this change.
- Host runtime execution of the four native weekly lanes (requires the pinned hosts).
- The full `make quick-check`/`smoke` portfolio beyond the checks listed above.
- `run-active-tests.py --group inventory` was covered equivalently by the direct
  inventory and contract test runs instead of the group runner.

## Final diff and review status

Working-tree diff over eight files (four sources, two contract tests, two canonical
generated artifacts) plus this record pair; uncommitted, ready for review and Draft-PR
creation. Honest-scope statement: the change claims wiring and identity only, not host
outcomes.
