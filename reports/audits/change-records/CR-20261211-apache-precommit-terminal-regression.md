# Change record: CR-20261211-apache-precommit-terminal-regression

**Language:** English | [Deutsch](CR-20261211-apache-precommit-terminal-regression.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | CR-20261211-apache-precommit-terminal-regression |
| UTC date | 2026-12-11; validation in progress |
| Framework base revision | `583545b2aed3ca0fdf8f75843f729b5b640eaf03` |
| Issue or pull request | Task branch; pull request reference pending |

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
- This EN/DE Change Record pair.

## Commands and results

These are observed task-run results reported by the coordinating agent. Evidence belongs to run `apache-closeout-20261211` under `<verified-run-root>`; the candidate has local modifications and these results do not establish a final commit identity.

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
| Apache Autotools bootstrap check in host context | 0 | Native bootstrap and host controls passed after directory-mode repair | `apache-closeout-20261211` |
| Common SDK, security, flow-integrity and helper checks | 0 | Targeted checks passed | `apache-closeout-20261211` |
| `make check-native-engine-body-inspection` (earlier diagnostic attempt) | 2 | 17 tests ran; transport-startup and strict Envoy-profile assertions exposed fixture defects subsequently repaired | `apache-closeout-20261211`, `logs/check-native-engine-body-inspection.log` |
| `make check-native-engine-body-inspection` with `TEST_STORAGE_ROOT` set to the private short external root | 0 | Complete suite passed, 17/17, on the selected worktrees after fixture repairs | `apache-closeout-20261211` |
| `make build-apache` | 0 | Apache build completed before configuration and traffic checks | `apache-closeout-20261211` |

## Security impact

This change supplies explicit adversarial precommit and terminal-byte fixtures for the separate Parent correction. It does not itself establish that the connector remediation succeeds. The original host path and H2 ErrorDocument test still require successful candidate-revision runs. No validator or denial criterion is relaxed to obtain a pass.

## Documentation and runtime evidence

The generator updates English/German Apache configuration-reference text together. This record has an aligned German companion. The Autotools host check, Apache build and complete 17-test native-engine body suite passed. Configuration checking is in progress. Complete H1/H2 lifecycle acceptance, four supplemental groups and the independent final audit have no completed candidate-revision result in this record yet. Earlier revision results are not promoted to this candidate.

## Checks not run

Validation remains in progress. The coordinator must complete the remaining prescribed suites, H1, H2, all four supplemental groups, the independent final audit and the known H2 ErrorDocument regression, resolve failures, and attach CI plus terminal SonarQube Cloud analysis with zero new PR issues and a green Quality Gate for the delivered head. These are open completion requirements.

## Limitations and residual risk

Static wiring checks establish fixture structure and source contracts, not actual HTTP/2 transport behavior or byte suppression. The earlier native-engine failures remain diagnostic history; the repaired fixtures passed the complete 17-test rerun. Build success alone does not establish configuration, traffic or lifecycle acceptance. This record does not claim delivery, merge, final host acceptance or a Cloud quality result.

## Final diff and review status

The coordinator reviewed the scoped working-tree changes and observed clean whitespace checks before this record was added. The new record pair is handed back for Secrets scanning, final diff review and validation updates. No commit or pull request is claimed by this record.
