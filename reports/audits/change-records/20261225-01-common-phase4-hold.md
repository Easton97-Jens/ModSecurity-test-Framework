# Change record

**Language:** English | [Deutsch](20261225-01-common-phase4-hold.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261225-01-common-phase4-hold |
| UTC date | 2026-12-25 |
| Framework base revision | `bac21fddebc221122329cc44045fd6dc8d918058` |
| Issue or pull request | The pull request that contains this record |

## Motivation and problem statement

The Connector is about to give Apache, NGINX, HAProxy, and lighttpd the same
Phase 4 behavior: a response of up to 64 KiB waits until Phase 4 is decided, so
a denial replaces it completely in every mode. Rules also get the same view of
a request on every host. The Framework checks and tests describe the earlier
behavior and reject the new Connector.

## Affected components and security boundaries

Connector checks, native test fixtures, host harnesses, and the test cases for
late Phase 4 decisions. The Framework ships no product code.

## Acceptance criteria

- Every check and test accepts the Connector before and after its change.
- No test that passes with the current Connector fails after this change.
- A late decision is still tested with a response that is larger than the
  hold.

## Alternatives considered

Changing the Connector first is not possible, because its pull request must
pass with the pinned Framework. Removing the checks for the earlier behavior
now would break the current `master` of the Connector until the pin moves.

## Implementation decision

- `c_source_contract.py` has the function `holds_responses()`. It looks for
  `common/include/msconnector/response_hold.h` and tells the tests which
  Connector is bound. C fixtures use `__has_include` on the same header.
- The adoption checks for Apache and NGINX accept the hold functions of the
  new Connector next to the earlier ones.
- The runner has the option `fill_bytes`. Ten cases for a late decision use
  70000 bytes in front of the marker, so the first bytes leave the host before
  the rule matches. The upstream helpers can fill the first part in the same
  way.
- The lighttpd fixtures and the artifact handover accept version 3 of the
  stream hook interface next to version 2.
- The HAProxy harness sets `tune.bufsize 81920`, accepts transaction IDs that
  contain the start time of the process, and expects an aborted connection in
  the mode `off`.
- The configuration reference describes the hold for the new Connector.
- Two Apache checks also compile `msc_request_hold.c` when the Connector has it.
  A later Connector change adds this file.
- `test_request_view_contract.py` is new. It checks that rules get the path of
  an absolute URI, the accepting address, and one spelling of the response
  protocol, and that HAProxy loads the rules during a configuration check.
  `test_apache_i12_mapper.py` runs the same check against the real APR library.

The branches for the earlier Connector are removed in a later pull request.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/` for all four hosts
- `connector_suite/modsecurity_connector_ci/` checks, `lib/`, and `runtime/`
- `connector_suite/modsecurity_connector_tests/`
- `connector_suite/config/testing/active-cases.json`, only the digests of
  changed sources
- `modsecurity_test_framework/data/framework-contract-catalog.json`, generated
- `tests/cases/`, `tests/runners/`, and `tests/security_regression/`

No test was removed. Expectations that depend on the Connector keep their
earlier form for the earlier Connector.

## Commands and results

| Command | Exit code | Concise result | Run ID or artifact path |
| --- | --- | --- | --- |
| On-demand suite, 436 modules, against the new Connector | 1 | 275 pass, 161 do not pass | local development check |
| The same 436 modules against the current Connector `master` | 1 | 275 pass, 161 do not pass | local development check |
| `test_nginx_common_adoption`, 134 tests, against the new Connector | 1 | 131 pass, 2 fail as with the current Connector, 1 hit the time limit and passes alone | local development check |
| `check-apache-c-standards.sh` for C17, C23, and C2y | 0 | Passed | local development check |
| `make lint` | 0 | Passed | local development check |
| `generate-framework-contract-catalog.py --check` | 0 | Passed | not applicable |
| `update-inventory-bindings.py --apply` | 0 | Digests refreshed | not applicable |
| `check-change-records.py`, `check-bilingual-docs`, `check-doc-links` | 0 | Passed | not applicable |

Compared with the base revision, no module got worse and five more pass. The
two Connector runs differ in one module: `test_response_handle_contract` passes
only with the new Connector. One module failed in the first run against the new
Connector, because it expected the earlier wording of the Apache example guide.
It was corrected and passes with both Connectors.

## Security impact

No product code changes. The new checks fail when a path rule could be bypassed
with an absolute URI, or when the server address comes from the `Host` header.

## Documentation and runtime evidence

This record exists in English and German. The host runs were local development
checks. No canonical runtime evidence was collected or claimed.

## Checks not run

- The opt-in HTTP/2 acceptance run for HAProxy. It cannot start, because it
  imports a module of the removed Envoy adapter. This was already so on the
  base revision and is repaired separately.

## Limitations and residual risk

About 160 modules of the on-demand suite do not pass on the base revision
either. They still name removed products or need tools that are not installed
locally, and are repaired separately.

## Final diff and review status

The diff, whitespace and staged files were reviewed before the commit.
