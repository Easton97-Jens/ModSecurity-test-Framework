# Change record: CR-20261211-apache-precommit-terminal-regression

**Language:** English | [Deutsch](CR-20261211-apache-precommit-terminal-regression.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-apache-precommit-terminal-regression |
| UTC date | 2026-12-11; validation in progress |
| Framework base revision | `2dd0f9498c9bcd31431f84bd4a6e7d180d317527` |
| Issue or pull request | [PR #256](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/256) |

## Motivation and problem statement

The Apache Phase-4 terminal regression needs a producer that reaches the connector before any response bytes have been committed. The original progressive producer sends a prefix and flush before the terminal marker, which cannot establish the precommit premise of the HTTP 403 oracle. The known HTTP/2 ErrorDocument regression remains part of the required host acceptance.

## Affected components and security boundaries

The Framework owns the Apache rogue producer, smoke harness, lifecycle regression selection, source wiring tests, configuration-reference generator and inventory metadata. The boundary under test is the connector's decision before host output, including ErrorDocument handling, discarded rogue bytes and subsequent requests. Connector implementation changes belong to the separate Parent repository. MRTS is outside this change.

## Acceptance criteria

The precommit variant must invoke Phase 3 with an empty brigade, then supply prefix, blocking marker and EOS together in the terminal brigade. Its trace must identify the selected variant. H1 and H2 ErrorDocument regressions must retain their HTTP status, byte-disclosure, event-identity and connection-reuse assertions. Existing progressive coverage must remain available. Source tests, inventory bindings, documentation generation and required host acceptance must pass on the delivered revision; CI and SonarQube Cloud results must bind that revision.

## Alternatives considered

Reusing the progressive producer would retain an already committed response while claiming precommit denial. The named precommit variant makes that premise observable. Framework fixtures and validators remain in their owning repository; the Parent supplies the corresponding Apache output-filter change.

## Implementation decision

Add `phase4-terminal-rogue-precommit`, selected through `APACHE_PHASE4_ROGUE_PRECOMMIT`. A NULL payload produces the empty first callback. The later brigade carries prefix, marker and EOS, followed by the rogue suffix used by the terminal-discard checks. The original producer continues to serve progressive scenarios. The lifecycle runner selects precommit mode for the H1/H2 deny and ErrorDocument cases. Validators retain the original denial, no-leak, rule-identity, precommit-event and follow-up checks.

Repair native test fixtures against current Parent wiring: supply fail-fast stubs for unhosted Apache transport symbols in the event-sink fixture; retain real APR-bucket evaluation in the response-limit fixture; locate the effective phase4-mode predicate; and verify Parent Make delegation plus the Framework target and lint wiring. Make the isolated Autotools transaction-ID control directory traversable by its Apache worker. These changes preserve the runtime assertions.

Update the EN/DE configuration-reference generator and regenerate inventory bindings and the test-selection archive from their source contracts.

Bind the smoke harness audit check for the rogue request to its actual fixture path `/__phase4_rogue`. The official unused-import baseline generator removes exactly two stale F401 entries for `test_root` from the cleanup fixtures. The check criteria and validators remain intact.

Repair the shared native fixtures discovered by the required suite: use a short private external storage root for transport paths and reject path truncation explicitly. Align the Envoy profile fixture with the current capability declaration: assert successful admission for the supported profile and retain rejection when the postcommit capability is disabled.

## Changed files and tests

- `connector_suite/adapters/apache/harness/mod_phase4_terminal_rogue.c` and `run_apache_smoke.sh`: named producer variant, explicit selection and trace validation.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-apache-phase4-response-regression.sh`: precommit deny and ErrorDocument selection.
- `connector_suite/modsecurity_connector_tests/test_apache_phase4_response_regression_wiring.py`: producer, filter-order and paired documentation assertions.
- `connector_suite/modsecurity_connector_tests/test_apache_event_sink_failures.py`, `test_apache_native_response_limit.py`, `test_apache_intervention_cleanup.py` and `test_apache_rules_set_cleanup.py`: native fixture and delegated-target checks.
- `connector_suite/modsecurity_connector_ci/checks/connectors/apache/check-apache-autotools-bootstrap.sh`: isolated worker access to the transaction-ID allow control.
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`: current EN/DE terminal-brigade semantics.
- `connector_suite/config/testing/active-cases.json` and `connector_suite/reports/testing/test-selection-archive.generated.json`: generated metadata refresh.
- `connector_suite/modsecurity_connector_tests/response_companion_transport_test.c` and `transaction_phase_runtime_companion_test.c`: short transport paths with truncation rejection, current Envoy positive admission and capability-disabled negative assertions.
- `ci/checks/analysis/unused-imports.baseline.json`: exactly two stale F401 entries removed by the official generator.
- This EN/DE Change Record pair.

## Commands and results

These are observed results reported by the coordinating agent. Evidence resides under `candidate-de557/` in the external task run root. Current checks belong to Parent `2547a4f5` and Framework `de557e2a`; the current Apache Autotools bootstrap check passed. Earlier revision results are not promoted to this pair or to later heads.

| Command or check | Exit code | Concise result | Evidence reference |
| --- | --- | --- | --- |
| Phase-4 response regression wiring unittest module | 0 | 23/23 tests passed | `apache-closeout-20261211` |
| `update-inventory-bindings.py --check` after native `--apply` | 0 | Current bindings match | `apache-closeout-20261211` |
| `update-test-archive.py --check` after regeneration | 0 | Current archive matches | `apache-closeout-20261211` |
| Active test inventory check / Parent `make check-active-inventory` | 0 | Inventory valid | `apache-closeout-20261211` |
| Framework `make check-documentation` | 0 | Documentation checks passed | `apache-closeout-20261211` |
| Parent `make check-connector-config-reference` and `make check-bilingual-docs` | 0 | Generated references and language parity passed | `apache-closeout-20261211` |
| Apache C-standard wiring, C standards and Common adoption checks | 0 | Targeted checks passed | `apache-closeout-20261211` |
| Apache intervention, response-limit, event-sink, request-transaction and RulesSet cleanup checks | 0 | Targeted suites and native harnesses passed after fixture repairs | `apache-closeout-20261211` |
| Parent `make check-apache-autotools-bootstrap` in host context | 0 | Current candidate module compiled, loaded and passed | `candidate-de557/logs/autotools-bootstrap-final-retry.log` |
| Common SDK, security, flow-integrity and helper checks | 0 | Targeted checks passed | `apache-closeout-20261211` |
| `make check-native-engine-body-inspection` (earlier diagnostic attempt) | 2 | 17 tests ran; transport-startup and strict Envoy-profile assertions exposed fixture defects subsequently repaired | `apache-closeout-20261211`, `logs/check-native-engine-body-inspection.log` |
| `make check-native-engine-body-inspection` with `TEST_STORAGE_ROOT` set to the private short external root | 0 | Complete suite passed, 17/17, on the selected worktrees after fixture repairs | `apache-closeout-20261211` |
| `make build-apache`, `make check-config-apache`, `make start-smoke-apache` | 0 | Current candidate build, config load and start passed | `candidate-de557/logs/` |
| `make smoke-apache` | 0 | All 54 Apache smoke cases passed | `candidate-de557/logs/smoke-apache.log` |
| Registered H2 wire suite | 0 | All 15 cases passed with original bundle validators | `candidate-de557/h2-final/h2-final-summary.json` |
| H1 config, current-response and SDK append-error controls | 0 | 5/5 config, five current modes and original SDK error oracle passed | `candidate-de557/controls/` |
| Original H1 and H2 ErrorDocument regression modes | 0 | Both passed; H2 403 and same-connection H2 200 follow-up | `candidate-de557/controls/error-document-h1/`, `error-document-h2/` |

## Security impact

This change supplies explicit adversarial precommit and terminal-byte fixtures for the separate Parent correction. The original H1/H2 ErrorDocument host regressions passed on the current candidate without changing their denial criteria. Complete H1 lifecycle, H2 SDK append-error and final-head/integrated-master acceptance remain open. No validator or denial criterion was relaxed.

## Documentation and runtime evidence

The generator updates English/German Apache configuration-reference text together. This record has an aligned German companion. Current Apache build, configuration, start, 54/54 smoke, registered H2 15/15, H1 config 5/5, five H1 current modes, H1 SDK error oracle, both ErrorDocument regressions, Autotools and native-engine body 17/17 passed on Parent `2547a4f5` / Framework `de557e2a`. The H2 ErrorDocument trace shows stream 1 returning 403 and stream 3 returning 200 on the same connection. The complete 21-case H1 lifecycle, H2 SDK error group, full suites and independent audit remain open on the candidate. A later head and integrated master require matching evidence.

## Checks not run

Validation continues. The coordinator must complete the remaining full suites, 21-case H1 lifecycle, H2 SDK error group and independent final audit, resolve any failures, and attach terminal CI plus SonarQube Cloud analysis with zero new PR issues and a green Quality Gate for the delivered head. These are open completion requirements.

## Limitations and residual risk

Static wiring checks establish fixture structure and source contracts, not actual HTTP/2 transport behavior or byte suppression. The earlier native-engine failures remain diagnostic history; the repaired fixtures passed the complete 17-test rerun. Build success alone does not establish configuration, traffic or lifecycle acceptance. This record does not claim delivery, merge, final host acceptance or a Cloud quality result.

## Final diff and review status

The coordinator reviewed the scoped working-tree changes and observed clean whitespace checks before this record was added. The Framework change is in PR #256 with candidate head `de557e2a`. Python CI reported two stale F401 baseline entries; the official generator removed them, and the local check reports no new entries. After this correction is committed, CI and SonarQube Cloud must complete again for the new PR head. This record pair is handed back for Secrets scanning, final diff review and further validation evidence; integration remains pending.
