# Change record

**Language:** English | [Deutsch](20261202-03-traefik-h2-policy-fixtures.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-03-traefik-h2-policy-fixtures |
| UTC date | 2026-12-02 |
| Framework base revision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue or pull request | None at local implementation |

## Motivation and problem statement

The opt-in Native Traefik H2 response controls appended MIME Clear and MIME
selection in one parsed batch. The pinned engine clears the source MIME set
during that merge, preventing the positive sentinel from being inspected.
The CRS validator also expected a path without its query while pinned Traefik
records the full request path.

## Affected components and security boundaries

Framework Native H2 fixture construction and access/wire evidence validation.
The boundary is truthful inspection and request attribution. Parent product,
Parent gitlink, dependencies and MRTS are unchanged.

## Acceptance criteria

Opt-in policies replace the owned baseline controls with one explicit MIME
selection and preserve every phase rule. Missing or ambiguous baseline controls
fail. CRS access retains exact equality with the validated wire path including
its query. Focused positive and negative tests pass.

## Alternatives considered

Appending a Clear overlay depends on the demonstrated engine merge behavior.
Stripping CRS queries would discard the input that distinguishes the controls.
A fresh policy rules batch and exact full-path comparison preserve the evidence.

## Implementation decision

Baseline mode retains its original Include. Other response policies materialize
the owned base rules, replace only response access/MIME/limit/action directives,
and reject nested Includes or Clear directives. Receipts retain both base and
effective rule hashes. CRS access compares against the already validated client
request path, including the exact query.

## Changed files and tests

- `connector_suite/adapters/traefik/harness/traefik_native_h2_acceptance.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_h2_response_policy.py`
- This paired Change Record and its English/German index entries.

Tests cover selected/excluded MIME construction, preserved phase rules, missing
or duplicate controls, forbidden inherited rules, changed or absent CRS access
queries, and existing wire/native lifecycle contracts.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `rtk bypass "$PYTHON" -m unittest modsecurity_connector_tests.test_traefik_h2_response_policy modsecurity_connector_tests.test_traefik_native_h2_acceptance` | 0 | 42 tests passed | External task-owned `h2-fixture-plan.md` |
| `rtk bypass git diff --check` | 0 | No whitespace errors | Local isolated Framework worktree |
| `rtk bypass env FRAMEWORK_ROOT="$TEST_ROOT" PYTHON="$PYTHON" PYTHONDONTWRITEBYTECODE=1 TMPDIR="$CODEX_TEMP_ROOT" make check-documentation` | 0 | Links, variables, 2297 paths and Change Record passed | Local isolated Framework worktree |

Commands above use configured interpreter variables; the exact invocation and
external checkout/evidence paths are retained in the local task plan.

## Security impact

This repairs fixture configuration and evidence attribution. It preserves strict
query matching and rejects ambiguous policy inputs. No product security
remediation or connector promotion is claimed.

## Documentation and runtime evidence

This English/German record pair describes the change. No host runtime evidence
was collected for this follow-up; fresh host reruns are required on the resulting
revisions. Prior diagnostic results are not relabeled.

## Checks not run

Host reruns and hosted CI/SonarCloud remain coordinated by the parent task.
Local Sonar CLI/hooks are suspended by explicit user instruction. No dependency,
MRTS or Parent checks apply to this Framework-only fixture diff.

## Limitations and residual risk

Unit contracts establish the constructed rules and strict attribution logic.
Real selected/excluded MIME, limits and CRS controls still need fresh host
execution. Negative-only controls cannot establish a positive inspection result.

## Final diff and review status

The scoped implementation and whitespace diff were reviewed locally. No secrets,
raw audit contents, request bodies or private keys are included. Delivery is a
local task-branch commit for parent-task integration; no push, PR or merge here.
