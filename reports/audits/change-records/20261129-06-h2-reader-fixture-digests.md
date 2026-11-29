# HTTP/2 reader fixture digest compatibility

**Language:** English | [Deutsch](20261129-06-h2-reader-fixture-digests.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261129-06-h2-reader-fixture-digests |
| UTC date | 2026-11-29 |
| Framework base revision | `132d8162111749f089a685db378e08c0569419a4` |
| Issue or pull request | Local follow-up to Framework PR #208 |

## Motivation and problem statement

The shared HTTP/2 validator now requires client body digests. Archived companion metadata predates that field, causing four reader tests to fail before reaching their intended controls. A separate HAProxy wire-writer test constructed a client without initializing its new digest collection.

## Affected components and security boundaries

Only the companion reader test and HAProxy SPOP HTTP/2 test setup change. The production digest validator and archived client metadata remain unchanged. Generated specialist definitions follow their source generator.

## Acceptance criteria

Reader controls accept explicit synthetic digests and reject absent or corrupted digests. Archived metadata alone remains rejected by the current validator. The wire-writer failure control reaches its intended exclusive-write failure and closes its socket.

## Alternatives considered

Adding inferred digests to archived client observations would misstate their provenance. Disabling the validator would weaken its contract. The tests instead construct clearly synthetic digest inputs in memory.

## Implementation decision

A test helper derives digests from the harmless entities emitted by the current upstream producer and verifies their lengths against the archived byte counts. Test names identify synthetic digest inputs. Missing and corrupted digest controls remain effective. The manually constructed wire client initializes its digest collection exactly as its constructor does.

## Changed files and tests

`test_companion_h2_acceptance.py` adds synthetic setup and an explicit rejection of unmodified archived metadata; existing corruption checks also cover missing and wrong digests. `test_haproxy_spop_h2_acceptance.py` initializes the writer fixture. The native archive generator refreshes source hashes and renamed specialist definitions. Active inventory selection remains 80 selectors and 100 cases.

## Commands and results

All commands used the Framework-owned Python environment and explicit external temporary roots.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `rtk bypass python -m unittest -v tests.no_crs.test_protocol_acceptance_contract tests.no_crs.test_non_nginx_h2_registry connector_suite.adapters.composite_harness.test_companion_h2_acceptance` | 0 | 39 tests passed | `chat05-h2-fixture-repair-20261129` |
| `rtk bypass python -m unittest -v modsecurity_connector_tests.test_haproxy_h2_acceptance modsecurity_connector_tests.test_haproxy_spop_h2_acceptance` | 0 | 25 tests passed | Same run |
| `rtk bypass python -m unittest -v modsecurity_connector_tests.test_haproxy_combined_spop_htx_harness_contract modsecurity_connector_tests.test_haproxy_empty_header_driver modsecurity_connector_tests.test_no_crs_baseline_shell_environment.BaselineShellEnvironmentTests.test_haproxy_first_byte_stage_output_is_admitted_and_copied` | 0 | 27 tests passed | Same run |
| `rtk bypass python connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --check` and `update-test-archive.py --check` with the same interpreter | 0 | Existing bindings and generated archive match | Same run |
| `rtk bypass make check-documentation PYTHON=python` with external root overrides, and `rtk bypass git diff --check` | 0 | Passed | Same run |

## Security impact

No security remediation or production control change. Digest rejection remains enforced. No secrets or raw private traffic were added.

## Documentation and runtime evidence

This paired change record documents the test correction. No new host runtime or lifecycle evidence was collected or claimed. The synthetic digests do not establish that archived clients observed those fields.

## Checks not run

No full host matrix or GitHub workflow was started. Local Sonar was omitted under the user's explicit instruction; hosted quality checks remain a separate delivery requirement.

## Limitations and residual risk

These tests verify reader and writer contracts. They do not requalify historical host runs or supply missing historical client observations.

## Final diff and review status

The focused diff and whitespace were reviewed. Archived metadata is byte-identical to the base. The change is retained as a local Framework commit for later batching; no Parent or MRTS change is included.
