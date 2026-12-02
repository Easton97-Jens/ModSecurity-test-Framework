# Change record

**Language:** English | [Deutsch](20261202-04-traefik-native-p4-allow-proof.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-04-traefik-native-p4-allow-proof |
| UTC date | 2026-12-02 |
| Framework base revision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue or pull request | Not yet published |

## Motivation and problem statement

The Native H1 selection omitted the positive non-disruptive P4 rule1100399.
An audit match alone could not replace native phase completion and cleanup.

## Affected components and security boundaries

Framework Native runner, fixed artifact stager, collector, proof validator,
named on-demand selection, regression tests and paired documentation.
Parent impact: external dependency on the operator-owned engine `--run-id`
option and Common run-only provenance API in Parent `5f7af932df89d434904c1c812d1901a165b9db01`; no Parent source is changed here.
Parent gitlink: unchanged. MRTS: default read-only. Default active inventory
and its budget remain unchanged.

## Acceptance criteria

The Native H1 profile requires seven obligations including the positive P4
sentinel. A unique transaction-bound audit match, exact canonical base rules
and effective overlay with hashes, native P4 completion and normal cleanup,
and complete real client entity plus same-socket recovery must agree.
Missing, ambiguous, stale, swapped or tampered proof fails closed.

## Alternatives considered

Generic P4 audit fallback would allow a weaker source to replace native events.
Changing Common rule-ID decisions was unnecessary for this corroborating proof.
Whole-response buffering cannot qualify the current progressive precommit path.

## Implementation decision

Pass the selected run ID through the engine CLI in canonical Native execution.
Older Parents without the option fail closed. Stage only fixed audit/rule files.
Validate the exact rule closure and join unique native completion/cleanup before
emitting an explicitly audit-derived `native_audit_rule_match` projection.
Preserve raw native events and the existing generic P4 audit-fallback rejection.
Run-only provenance makes no downstream connection or transport-case claim;
wire reuse comes from the actual client's socket comparison.

## Changed files and tests

Native runner, lifecycle collector/stager, `traefik_sentinel_proof.py`, named
catalog selection, focused collection/staging/Native/CLI/Common tests, paired
testing and variable documentation, and generated specialist test archive.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| Focused Framework proof/stager/Native/CLI/Common unittest modules | 0 | 83 tests passed against frozen Parent 5f7af932df89d434904c1c812d1901a165b9db01 | External task run t07-resume-20261202 |
| `git diff --check` | 0 | Scoped diff has no whitespace errors | Framework Native proof candidate |

## Security impact

Proof joins reject duplicate audit fields/messages, wrong phase/transaction/run,
missing native events, altered hashes/rules, foreign/symlink paths and incomplete
wire entities. Native decisions and host actions remain source facts. No raw
bodies or audit logs are committed. Local Sonar remains suspended by the user;
hosted quality gates remain required for delivery.

## Documentation and runtime evidence

Paired guides describe seven Native versus five classic MRC1 obligations and
the explicit Parent capability dependency. Unit fixtures are contract evidence.
Fresh real-host receipts must bind the final Parent/Framework revision pair.

## Checks not run

Fresh host acceptance and hosted CI/SonarCloud gates remain pending. Local Sonar
CLI/hooks are omitted under the user's explicit suspension.

## Limitations and residual risk

This change does not qualify P4 deny before commit on a progressive host route,
complete specialist/H2 coverage, MRC1's positive sentinel, or full P4 CRS coverage.
The real host must independently satisfy the new evidence requirement.

## Final diff and review status

Scoped implementation and focused checks are ready for integration review.
No push, PR or master merge is performed by this worker.
