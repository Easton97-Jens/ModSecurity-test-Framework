# Change record

**Language:** English | [Deutsch](20261202-11-traefik-request-ledger.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-11-traefik-request-ledger |
| UTC date | 2026-12-02 |
| Framework base revision | 0fb60d393b38701da74554be4e040776d28bc96c |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation and problem statement

Canonical Traefik finalization rejected retained genuine HTTP client observations
because its traffic ledger accepted only the Envoy client schema. A real Native
H1 run reached the host stage and then stopped at this validation boundary.

## Affected components and security boundaries

Framework canonical no-CRS finalizer and focused ledger tests. Parent source and
gitlink are unchanged; MRTS remains read-only. The boundary protects run identity,
payload absence and the distinction between observed traffic and case promotion.

## Acceptance criteria

Accept bounded Native and classic MRC1 producer fields with exact canonical run,
source, connector and adapter identities. Reject undeclared fields, invalid types,
malformed nested sentinel metadata and changed ledger digests. Preserve Envoy
requirements and independent case/capability qualification.

## Alternatives considered

Adding Traefik fields to the Envoy allowed list would mix incompatible schemas.
Dropping ledger validation would discard the evidence integrity boundary.

## Implementation decision

Dispatch on the explicit client evidence type to a closed Traefik variant.
Native and forwardAuth shapes have separate required metadata. Bound identity,
paths, digests, counts and flags, and validate nested sentinel identity and wire
metadata. Artifact bytes, audit and native lifecycle joins remain independently
validated by the collector; a ledger proves observed traffic only.

## Changed files and tests

`ci/checks/catalog/no_crs_baseline.py`, the focused Traefik ledger test module,
generated specialist archive and paired Change Records/index. Tests cover both
adapters, identity/type/field/digest/nested mutations, Envoy compatibility and no
capability promotion from client observations alone.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Framework-owned Python focused ledger and canonical collection tests | 0 | 21 tests passed | External task run t07-resume-20261202 |
| Read-only actual Native H1 source ledger validation | 0 | Seven real rows accepted against their canonical manifest | canonical-native-final-b |

**Hosted CI inventory follow-up.**

The first PR-head lint run rejected thirteen stale existing source digests in
`connector_suite/config/testing/active-cases.json`. The native
`update-inventory-bindings.py --check` reproduced `INVENTORY_BINDINGS_DRIFT`;
`--apply` refreshed only existing Framework-owned hash slots. Execution rows,
case selection, source membership and the default case limit are unchanged.
The generated specialist archive was refreshed through its own generator.

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `python -P connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --check` before correction | 1 | Thirteen stale source digests reproduced | t07-resume-20261202/inventory-binding-plan.md |
| `python -P connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --apply` | 0 | Existing digest slots refreshed only | Same task plan |

## Security impact

Unknown or unbounded metadata and wrong identity remain rejected. No raw bodies
are admitted. The existing Envoy validator remains active for its own evidence
type, and traffic observations cannot add a passing case or verified capability.

## Documentation and runtime evidence

Paired records explain the schema correction. Focused fixtures prove validation
behavior. The real failed-run ledger was read without changing original evidence;
this is not a fresh successful canonical host run.

## Checks not run

Hosted CI/SonarCloud and fresh host acceptance remain integration responsibilities.
Local Sonar CLI/hooks are suspended by explicit user instruction.

## Limitations and residual risk

This does not prove P4 precommit denial, full runtime matrices or production
readiness. Nested metadata validation cannot replace retained artifact/native
proof verification.

## Final diff and review status

Scoped source/test diff reviewed; documentation, archive and whitespace checks
are recorded in the external execution plan. No push, PR or master merge by this
worker. Local Secrets analysis was not run under the user's Sonar suspension.
