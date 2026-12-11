# Change record

**Language:** English | [Deutsch](20261211-01-haproxy-spop-h1-admission.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261211-01-haproxy-spop-h1-admission |
| UTC date | 2026-12-11 |
| Framework base revision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue or pull request | Framework PR #247 (draft). |

## Motivation and problem statement

SPOP-H1 needs evidence admission for the complete original host case set and
its retained replay. The Framework must preserve the distinction between
passing protocol tests and an admitted host result. An absent, incomplete or
contradictory receipt cannot establish a canonical PASS.

## Affected components and security boundaries

The change affects the combined SPOP/HTX H1 observer, admission and dispatch,
retention validation, canonical obligation descriptors, output schemas and
their tests. The evidence boundary joins original observations, retained
artifacts and source/run identities. Connector runtime implementation remains
owned by the Parent repository.

## Acceptance criteria

The observer describes seven original cases, including Strict and Reject;
admission accounts for eight canonical obligations. Positive receipts and
legitimate follow-up behavior must be backed by the required observations.
Missing, mismatched and contradictory material must fail admission. Original
and retained artifacts must preserve the required source and run identities.
Protocol and cleanup regressions must pass focused tests. Host qualification
and canonical promotion remain outstanding until actual evidence is admitted.

## Alternatives considered

Replacing an unexecuted status with PASS would remove the evidence boundary.
Admitting only the earlier five-case set would omit required Strict/Reject
coverage. The selected approach extends the original-case and canonical
contracts while retaining explicit outcomes for missing evidence.

## Implementation decision

Extend observation, dispatch and admission to the complete H1 set. Validate
original, source, host and client facts together with retained material. Map
Allow only to its legitimate follow-up P1 POST obligation. Preserve negative
and partial outcomes where proof is absent. Extend the MRC1 v3 C fixtures and
executable HTX/native-owner tests to exercise typed Reject, contradictory
metadata, terminal cleanup and native P2 counters.

## Changed files and tests

Changes cover the H1 observer, lifecycle dispatcher and admission/retention
logic, obligation catalog, three schemas and paired H1 documentation. Focused
Python tests cover observer, admission, dispatch and retention. Additional
regressions exercise HTX terminal cleanup and native owner conversion and P2
events. `response_companion_client_test.c` and
`response_companion_transport_test.c` cover the protocol boundary, including
Reject and duplicate/contradictory outcomes. The transport fixture uses an
explicit bounded `uint16_t` conversion for its zero-or-one header count.

The real P1 host run `h1-dec11-02` exposed two native cleanup rows before
admission: an empty-ID target and a bound follow-up. Admission now requires
exactly these two cleanup/detach pairs in order and rejects missing, extra or
contradictory events. That failed run is not counted as PASS. Inventory source
digests, the shrinking unused-import baseline and the generated test archive
were refreshed with their repository tools after the Framework source changes.

## Commands and results

The main agent executed these commands in the isolated candidate context with
Python 3.15.2, explicit Parent/Framework roots and an external short `TMPDIR`.
The approved task evidence root is
`/var/tmp/codex/ModSecurity-conector/runs/chat05-continuation-20261211`.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python -P -m unittest -q connector_suite.modsecurity_connector_tests.test_haproxy_spop_h1_observer connector_suite.modsecurity_connector_tests.test_haproxy_spop_h1_admission connector_suite.modsecurity_connector_tests.test_haproxy_spop_h1_dispatch connector_suite.modsecurity_connector_tests.test_haproxy_spop_h1_retention` | 0 | 69 tests passed after the cleanup regression. | `chat05-continuation-20261211` |
| `/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python -P -m unittest -q connector_suite.modsecurity_connector_tests.test_haproxy_htx_filter_security_contract connector_suite.modsecurity_connector_tests.test_haproxy_native_companion_events` | 0 | 19 tests passed after updating three stale source-shape assertions. | `chat05-continuation-20261211` |
| `/var/tmp/codex/ModSecurity-conector/runs/chat05-continuation-20261211/c-tests/response_companion_client_test` | 0 | Client protocol tests passed; built as C17 with `-Wall -Wextra -Werror -Wconversion`. | `chat05-continuation-20261211/c-tests` |
| `/var/tmp/codex/ModSecurity-conector/runs/chat05-continuation-20261211/c-tests/response_companion_transport_test` | 0 | Transport protocol test passed after the explicit header-count conversion; same strict C flags. | `chat05-continuation-20261211/c-tests` |

| `update-inventory-bindings.py --apply` and `--check` | 0 | Four changed source digests refreshed; subsequent check verified. | `chat05-continuation-20261211` |
| `update-test-archive.py` and `--check` | 0 | Generated specialist archive refreshed and verified. | `chat05-continuation-20261211` |
| `check-unused-imports.py --update` and subsequent check with Ruff 0.17.4 | 0 | Baseline only shrank; no new unused imports. | `chat05-continuation-20261211` |

## Security impact

Evidence admission rejects missing or contradictory proof instead of granting
a passing result. Regression coverage exercises malformed terminal metadata
and its alternate acceptance paths. This checkpoint makes no connector
security-remediation or production-runtime claim.

## Documentation and runtime evidence

The English/German H1 observer documents describe seven original cases, eight
canonical obligations, Strict/Reject and admission prerequisites. They state
that unit passes and native compilation do not admit a host receipt. No new
native host or lifecycle qualification evidence has been collected for this
Framework candidate; canonical promotion is still outstanding.

## Checks not run

Full repository documentation/link gates, current-head CI and SonarQubeCloud quality gates remain pending. Native host execution and retained-original admission require committed matching product artifacts. The focused EN/DE pair, Change Record structure and staged whitespace checks passed; the main-agent Secrets scan passed before record review.

## Limitations and residual risk

The focused tests establish the tested Framework contracts. They do not prove
physical client behavior, host cleanup or stream isolation in an actual
HAProxy run. Delivery depends on real host evidence and the required current
revision CI and review gates. No missing runtime obligation is claimed as
complete.

## Final diff and review status

Independent read-only review found no concrete false-PASS defect in the changed Framework H1 admission path. The staged diff whitespace, focused EN/DE pair and Change Record structure checks passed. This record covers component evidence; native host and canonical qualification, current-head CI and delivery gates are tracked separately. No raw logs, bodies, credentials or sensitive material are recorded.
