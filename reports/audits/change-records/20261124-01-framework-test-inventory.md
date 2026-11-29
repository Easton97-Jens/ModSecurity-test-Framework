# Framework test inventory and execution receipts

**Language:** English | [Deutsch](20261124-01-framework-test-inventory.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261124-01-framework-test-inventory |
| UTC date | Started 2026-11-24, last focused validation 2026-11-29 |
| Framework base revision | `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` |
| Issue or pull request | [Framework PR #190](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/190) |

## Motivation and problem statement

A child process or an expanded inventory row could look like evidence of a test method that never started. Several preserved fixtures also used pre-migration source paths or stale fixture contracts.

## Affected components and security boundaries

The changes affect Framework selection, Python discovery, fixture tests and the generated specialist archive. The existing offline child, source binding, inventory ownership and output-path controls govern canonical execution.

## Acceptance criteria

The canonical selection admits at most 100 standard cases. The exact selected target, test method start, registered subcase count and strict skip behavior are observable. A specialist run can retain results following a failed attempt.

## Alternatives considered

Installing pytest would introduce a new dependency contract. Running host H2 cases automatically would require provisioned hosts, verified TLS and protocol clients, and admission under the same 100-case budget.

## Implementation decision

The standard suite gains the H2 register contract sentinel `protocol.h2-registry-opt-in`. The cap and selection-closure checks already protect the standard inventory partition. The more detailed count fixture `offline.inventory.offline-exception-counts-are-reported-separately` keeps its ID as an on-demand unit. The coverage-finalization selector registers its three independent receipt cases.

Use `--keep-going --strict-skips` on the existing connector CLI to collect attempts from an explicit selection. Use `python -m modsecurity_test_framework.supplemental_python --module tests/no_crs/test_non_nginx_h2_registry.py` for a distinct Framework Python run. The supplemental connector allowlist is limited to the two reviewed free-function modules and uses `ON_DEMAND_TESTS=1`.

## Changed files and tests

- `connector_suite/config/testing/active-cases.json`, `connector.mk`, the inventory runner, and the archive generator record and enforce the selection contract.
- Five fixture modules fix moved source resolution, package and interpreter arguments in in-process doubles, and required workflow lock fields.
- `supplemental_python.py`, `test_supplemental_python.py` and `test_active_execution_results.py` cover discovery, setup, required skips, duplicate Go leaves and failure aggregation.
- The native generator refreshed `test-selection-archive.generated.json`, including retained top-level function definitions.

## Commands and results

| Command | Exit code | Concise result | Run ID |
| --- | --- | --- | --- |
| `rtk make check-active-inventory CONNECTOR_TEST_PROFILE=parent` | 0 | Canonical inventory and archive admitted, 100 standard cases | `chat03-testinventar-20261124.4WI6053N` |
| `rtk bypass python -m modsecurity_test_framework.connector --keep-going --strict-skips --execution …` | 0 | Five selected standard executions passed | same |
| `rtk bypass python -m modsecurity_test_framework.connector --keep-going --strict-skips --on-demand --execution …` | 0 | Eight on-demand executions passed, including all three coverage-finalization subcases | same |
| `rtk bypass "$PYTHON" -P -B -m modsecurity_test_framework.supplemental_python --module tests/runners/test_supplemental_python.py` | 0 | Sixteen runner tests passed, including awaited success and failure paths | same |
| `rtk bypass "$PYTHON" -P -B -m modsecurity_test_framework.supplemental_python --module tests/no_crs/test_non_nginx_h2_registry.py` | 0 | Two H2 registry tests passed | same |
| `rtk bypass python -m unittest discover -s tests/connector_adapter -p test_active_execution_results.py -v` | 0 | Four focused receipt checks passed | same |
| `rtk make test-makefile-contract` | 0 | Makefile contract passed | same |

The commands used the Framework interpreter and task-owned external working roots. Exact selector lists and environment bindings are retained in the run handoff and selected-run receipts. Initial Parent integration checks used Parent `48c4672d` and Framework `b4d61912` with the local changes.

The update to Framework `3ee3ac86` produced one conflict in the generated test archive. `update-inventory-bindings.py --apply` verified the existing bindings and `update-test-archive.py` regenerated the archive from the combined sources. The archive retains the NGINX definitions from #189 and the new test definitions from #190. `rtk make check-active-inventory` passed with explicit candidate `TEST_ROOT` and the same Parent `48c4672d`. The targeted receipt and supplemental-runner tests, `test-makefile-contract` and `test-contract-api` passed on the combined tree.

## Security impact

Offline effects and source-binding rules remain enforced. A failing or skipped selected execution cannot satisfy the automatic required checks. No security vulnerability remediation was performed.

## Documentation and runtime evidence

This English and German record documents fixture and contract outcomes. No host lifecycle evidence was produced.

## Checks not run

The complete extended suite, historical I12 requalification, Go build variants, native SDK matrix and H2 host runs require their own profiles and prerequisites. The selected Framework interpreter lacks Ruff.

## Limitations and residual risk

Legacy declared cases may still lack individually observed leaf identities. Fixture-parameterized free functions require an admitted runner or conversion. The H2 sentinel verifies the registry contract. The full H2 matrix still needs host and client evidence.

## Final diff and review status

The local Framework diff was scoped to the stated files. Explicit Secrets checks covered the edited files and retained receipts. The Parent pin remains separate from this change.
