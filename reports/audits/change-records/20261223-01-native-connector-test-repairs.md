# Native connector test repairs

**Language:** English | [Deutsch](20261223-01-native-connector-test-repairs.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261223-01-native-connector-test-repairs |
| UTC date | 2026-12-23 |
| Framework base revision | `c8a56db5ead33bf7e00fdef61e46c768286ab8b9` |
| Issue or pull request | Connector review findings 2, 3, 11, 12 and 13; separate Framework delivery |

## Motivation and problem statement

The Connector registry holds only the four native C/C++ hosts since the Envoy
and Traefik paths were retired. Several native tests still selected profiles
that no longer exist, so they failed or aborted without checking anything.
Four Apache fixtures ignored `MODSECURITY_INCLUDE_DIR` and compiled only with
system headers or `CPATH`. The NGINX provisioning step did not pass the Common
source root, so `make test` stopped at the NGINX build. The development PyYAML pin had moved away from the
reviewed lock. The Connector also needs a host regression test for request
bodies that the Apache content handler never reads.

## Affected components and security boundaries

On-demand connector tests, two development requirement files, one Framework
contract test, the NGINX provisioning script, the inventory bindings and the
generated specialist archive. No product source, workflow, runner, permission or active case selection
changes. MRTS is unchanged.

## Acceptance criteria

The three stale contract tests compile and pass, also with address and
undefined-behaviour sanitizers. The Apache fixtures use the selected
libModSecurity when system headers are absent. Both development files name the
canonical PyYAML release, and a mismatch fails an active test. The new host
test fails on the Connector state before its fix and passes after it.

## Alternatives considered

Deleting the stale tests would drop coverage of Common companion code that the
Connector still ships. Restoring the retired profiles in the product registry
would reintroduce removed routes. Raising the lock to PyYAML 6.0.5 needs its own
supply-chain review of the archive hash and build tools, so the development
files follow the reviewed 6.0.3 instead.

## Implementation decision

`companion_test_profiles.h` supplies companion and headers-only profiles to the
tests alone. The product registry is asserted to contain four direct routes.
The former `lighttpd-stock` sidecar block of `transaction_phase_contract_test.c`
is removed because that product no longer exists. The counter test follows the
documented contract: the response counter saturates, a request counter overflow
fails.

The response and request limit fixtures select `lighttpd-patched`, the one host
that uses the Common Runtime. libModSecurity v3.0.18 fills a rejected body up to
its limit and stores nothing without body access; v3.0.14 behaves differently.
The two affected expectations therefore depend on the engine version and stay
exact for both.

`c_source_contract.py` returns the include and link flags for the selected
engine. The oversized Apache event test now uses an oversized method, because
the Connector shortens a long URI instead of dropping its event.

`prepare-nginx-build.sh` hands `MSCONNECTOR_COMMON_SRC` to the NGINX configure
step, next to the include root it already passed. The materialized module copy
has no `common/src` beside it, and its `config` file stops without that root.

## Changed files and tests

- Ported: `transaction_phase_contract_test.c`,
  `haproxy_request_authorization_contract_test.c`,
  `response_companion_transport_test.c`, `engine_response_limit_test.c`,
  `request_body_telemetry_test.c`.
- Repaired: `test_apache_native_lifecycle.py`,
  `test_apache_event_sink_failures.py`, `test_apache_i09_filter_events.py`,
  `test_apache_native_response_limit.py`, `test_engine_response_limits.py`.
- Added: `test_apache_unread_request_body_host.py` (on demand, needs
  `APACHE_HTTPD` and `APACHE_SECURITY_MODULE`).
- Provisioning: `ci/provisioning/prepare-nginx-build.sh`.
- PyYAML: `requirements-dev.txt`, `connector_suite/requirements-dev.txt`,
  `test_sync_canonical_python_pins.py`, `test_ci_security_workflows.py`.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Three ported contract tests, plain and with `-fsanitize=address,undefined -Werror` | 0 | Before the change: 98 failed assertions and 2 aborts | External run root `master-c-findings-20261223/stale` |
| `test_engine_response_limits`, one process per test | 1 | 14 of 17 pass, before 185 failed subtests; see "Checks not run" | External run root `master-c-findings-20261223/f12` |
| Four Apache fixture modules with hidden system headers and the selected v3.0.18 | 0 | 67 tests pass; before, none of the four compiled | External run root `master-c-findings-20261223/f12` |
| `test_apache_unread_request_body_host` with httpd 2.4.72 | 0 | 4 tests pass on the fixed module; 14 subtests fail on the module built from Connector `87d2ba32` | External run root `master-c-findings-20261223/f12` |
| `python -m unittest tests.ci_security.test_sync_canonical_python_pins` | 0 | 16 tests; the new test fails with the previous file | Local run |
| `make lint`, remaining steps repeated separately | 0 | The first run stopped at the time limit of `test_pathological_platform_is_rejected_in_linear_time` (1.10 s instead of 1.0 s) while other builds ran. The repeated test takes about 0.25 s, also on the base revision; all remaining steps pass | External run root `master-c-findings-20261223/logs` |
| Apache cases of `make test-no-crs` and `make test-with-crs` with Connector `89edf25d` | 0 | 54 of 54 and 55 of 55 pass | External run root `master-c-findings-20261223/logs` |
| NGINX cases of the same targets, split into parts on one build | 1 | 58 of 60 and 59 of 61 pass. Before the provisioning fix the build stopped at configure. The two deviating cases are listed under "Checks not run" | External run root `master-c-findings-20261223/ngx` |
| `test_nginx_archive_digest` and `test_modsecurity_v3_git_ref_provenance`, one process per test | 1 | 21 of 21 and 16 of 21 pass; the same five tests fail on the base revision | External run root `master-c-findings-20261223/prov` |

## Security impact

No security boundary changes. The PyYAML files return to the release whose
archive hash and build tools are reviewed. OSV reports no advisory for it.

## Documentation and runtime evidence

The host test drives a real httpd process with raw requests. It establishes the
status codes of the listed static-file requests only, not a full H1 matrix.

## Checks not run

Three tests of `test_engine_response_limits` still fail as they did before. Two
compile `connectors/traefik/src/traefik_provenance.c` and one covers the
`http_authorization_service`. Their removal belongs to a separate, separately
approved deletion change. Other on-demand modules for retired Envoy, Traefik,
SPOP and Go paths are unchanged for the same reason.

`make test` still ends with an error at two outdated NGINX cases, so it is not
green. `nginx_phase4_minimal_log_only` selects the mode `minimal`, which the
Connector no longer accepts. The harness stops at that point; the remaining
cases were run separately. `nginx_phase4_safe_log_only` expects status 200 for a
small response, but the Connector evaluates local responses up to 64 KiB before
output and returns 403, also at Connector `87d2ba32`. Removing or changing these
cases needs a separate decision by the maintainer.

`build-migration-map.py --check` fails on the unchanged base revision as well,
because a retired Go case is missing.

## Limitations and residual risk

The protected exact-head NGINX workflow keeps its limits: manual start by the
owner on protected `master`, separate environment, read-only permissions. No
self-hosted runner is registered at present, so it was reviewed but not started.

## Final diff and review status

Delivered as a Draft pull request. Merging and the Connector pin update need a
separate decision by the maintainer.
