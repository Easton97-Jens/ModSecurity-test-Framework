# Tests for responses that wait for Phase 4

**Language:** English | [Deutsch](CR-20261224-response-hold-contracts.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261224-response-hold-contracts |
| Date (UTC) | 2026-12-24 |
| Base revision | d72d769a6d8edfbb1663ec96ee65b1a4bc3f5653 |

## Motivation and problem statement

The Connectors for NGINX, Apache, and lighttpd are about to keep the start of a response
back, up to 64 KiB, until Phase 4 has decided. In `safe` and `strict` a rule can then
still replace such a response with its own status. In `strict` they also keep the end of a
longer response back. Several Framework checks compare the product source with one
reviewed form and reject every other form, so they would reject the new Connectors.

## Affected components and security boundaries

The change affects source contracts, extraction recipes, C fixtures, tests, the
description of the Apache option `modsecurity_phase4_mode`, and the generated test
inventory. No product code, permission, or trust boundary changes.

## Acceptance criteria

- The checks accept the current Connector revision and the one with the hold.
- A changed step of the hold, or a mixture of both forms, is rejected.
- New tests check the hold limit, the end of longer `strict` responses, event streams,
  and the capacity of the lighttpd sidecar.

## Alternatives considered

Looser patterns would accept both forms with less text. They would also accept a hold
without a limit or with lost bytes. This was rejected.

## Implementation decision

- The NGINX checker has a second complete contract. It covers the nine functions of the
  hold, the header decision, and the shared limit in `phase4_hold.h`.
- The Apache checker replaces the ban on `ap_save_brigade` with
  `phase4_hold_contract`. It accepts no hold at all, or exactly the reviewed one.
- The option reference selects its description from the complete Apache output path.
- The lighttpd recipe extracts the helpers of the hold when the product defines them.
- The lighttpd tests detect which form the bound Connector has.
- Two NGINX mutation tests use the source text of the current Connector again.
- The reviewed AST digest of the Apache checker was already outdated since the import
  cleanup in #286. It is now current. Without this change the checker has exactly the
  digest of the base revision, so no other predicate changed.

## Changed files and tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/lighttpd/tests/`: sidecar contract, empty response, I09 return
  values, response replacement
- `connector_suite/modsecurity_connector_ci/`: NGINX and Apache checkers, option
  reference, lighttpd diagnostic source
- `connector_suite/modsecurity_connector_tests/`: NGINX, Apache, lighttpd, option
  reference, and reported regressions, with two C fixtures
- Generated: `active-cases.json` and `test-selection-archive.generated.json`

## Commands and results

| Command | Exit | Result |
| --- | --- | --- |
| NGINX Common adoption (135 tests) on the current Connector and on the one with the hold | 0 | Pass on both. Two mutation tests failed on the base revision, because their text no longer matched the current Connector |
| Apache adoption, native, and Phase 4 wiring modules on both Connector revisions | 0 | Pass on both. The AST digest test failed on the base revision |
| `test_lighttpd_i10_adapter_errors` and `test_tech_delivery_commit` on both revisions | 0 | Pass on both. The hold test is skipped for the current Connector |
| `test_connector_config_reference` and `test_nginx_context_accounting` on both revisions | 0 | Pass on both |
| Active inventory, 17 groups, on both revisions | mixed | Same result on both: 14 groups pass. Three do not pass on either, because of the Framework pin of the Connector, the local run folder, and a time limit |
| Suites `ci_security` (459 tests) and `contract_api` (35 tests) | 0 | Pass |
| Generator checks for the active inventory and the test archive | 0 | Current |

## Security impact

The checks become stricter for the new form and stay unchanged for the current one. No
check becomes weaker.

## Documentation and runtime evidence

The option reference changes only together with a Connector that has the hold. All servers
ran on 127.0.0.1, and no runtime evidence is claimed.

## Checks not run

Host and runtime campaigns were not run. `gitleaks` checked the commits instead of the
local Sonar secrets scan. `build-migration-map.py` needs a historical Connector revision
that is no longer available, as in earlier changes.

## Limitations and residual risk

Most of the changed tests are archived and run on demand, because they need libModSecurity
or a host. The source contracts prove the reviewed form, not its behaviour. The Connector
change records the behaviour with real hosts.

## Final diff and review status

The complete diff was reviewed. The change is delivered as a draft pull request.
