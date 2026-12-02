# Change record

**Language:** English | [Deutsch](20261202-01-traefik-canonical-evidence.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-01-traefik-canonical-evidence |
| UTC date | 2026-12-02 |
| Framework base revision | 8d5e7025f1ab0c07d91f58c61a69b5eca29a6654 |
| Issue or pull request | No new pull request at documentation handoff |

## Motivation and problem statement

Traefik H1 diagnostics did not publish durable per-request observations accepted
by the canonical collector. The classic MRC1 observer also lacked its own
full-lifecycle entry. Native H2 needs explicit engine MIME/access/limit controls
and prepared CRS identity rather than a hardcoded version label. The generic
hostruntime preflight also rejected the pinned static Traefik binary because it
used the wrong version command and treated the static `ldd` result as a failure.

## Affected components and security boundaries

Framework Traefik runners, H2 test observer, hostruntime preflight, selection/catalog, collector,
stager, lifecycle dispatch, focused tests and paired documentation. The evidence
boundary binds client results to run, source, request and transaction, then to
real structured host events. Parent product source is an external dependency;
current preparation uses Parent `d056959c8c6ee7ff79d816ed6932481c0b58b963`.
Parent gitlink: unchanged, update required only after separate Framework delivery.
MRTS remains read-only. The admitted default test selection is unchanged.

## Acceptance criteria

Named Native and MRC1 H1 selections retain six and five fixed obligations;
wrong identities, duplicates and foreign references fail validation. Durable
observations survive later failures. The P4 allow sentinel stays nonpromoting
without structured host evidence. H2 controls require actual wire/engine evidence
and prepared CRS Include identity. Paired documentation describes these limits.
Fresh clean-revision host acceptance and hosted delivery gates remain pending.

## Alternatives considered

Scalar summary promotion would lose request/event binding. Selecting the full
specialist catalog would obscure the bounded H1 obligation set. The implementation
uses named on-demand core selections and retains auxiliary diagnostics separately.
No whole-response buffering is introduced for a P4 precommit claim.

## Implementation decision

Persist typed Traefik client JSONL after verified responses and fsync each append.
Relocate only fixed observation/event paths. Validate typed identities, status,
adapter and duplicate case/request IDs before normal event correlation. Add a
classic MRC1 full-lifecycle target and preserve Native and Composite H2 separation.
Optional Native H2 policy controls record effective engine rules; Reject needs a
correlated actual body-limit result and stream reset. The CRS helper verifies the
prepared source through the repository verifier and hashes expanded Includes before
and after execution. The preflight uses Traefik’s `version` subcommand, requires
a successful exact version token, and verifies a static ELF independently before
accepting the exact `ldd` static diagnostic. Configuration identity alone does
not prove a rule hit.

## Changed files and tests

Traefik `runtime_native_smoke.py`, `runtime_smoke.py`, Native H2 runner and C
observer; lifecycle collector/stager/launcher/profile dispatch; catalog selection
and sentinel row; focused collector, staging, profile, mode, MRC1, CRS identity
H2 response-policy and hostruntime-preflight tests. Paired guides and variable references describe usage.
The public contract catalog and specialist archive were regenerated from their source contracts.

## Commands and results

| Command | Exit code | Concise result | Run ID or approved evidence path |
| --- | --- | --- | --- |
| `make check-documentation PYTHON=<Framework interpreter>` | 0 | Links, bilingual/variable references, 2,295 repository paths and Change Record contract passed | Framework candidate, 2026-12-02 |
| `make check-no-crs-catalog check-framework-contract-catalog` | 0 | 169 catalog cases and generated public catalog matched | Framework candidate, 2026-12-02 |
| `update-test-archive.py --check` | 0 | Specialist archive matched retained source definitions | Framework candidate, 2026-12-02 |
| Focused Framework unittest modules | 0 | 148 tests passed, three expected skips; two integrated Traefik collector tests passed | Framework candidate, 2026-12-02 |
| `cc -std=c17 -Wall -Wextra -Werror -fsyntax-only` | 0 | Native H2 observer syntax passed with Parent include paths | Framework candidate, 2026-12-02 |
| Hostruntime preflight unit module | 0 | 33 tests passed, including version and static-ELF negative cases | Framework follow-up candidate, 2026-12-02 |

## Security impact

This change strengthens test-evidence attribution. It performs no Parent security
remediation and makes no new product capability claim. Test observer receipts
preserve the actual engine result. No raw bodies, audit match values or credentials
are included in this record. Local Sonar CLI and hooks remain suspended by the
user's explicit instruction; hosted CI and SonarCloud requirements still apply.

## Documentation and runtime evidence

Updated English/German testing/evidence, variable and protocol-preparation guides,
plus paired record indexes. No fresh real-host acceptance evidence was collected
by the documentation task. Prior receipts retain their original revision binding.

## Checks not run

Fresh Native/MRC1 canonical hosts, Native/Composite H2 host controls and current
candidate CI/SonarCloud gates remain pending during implementation. Local Sonar
checks are omitted under the user's suspension. Generated outputs and scoped diff checks passed; fresh host and final
whole-diff delivery checks remain pending.

## Limitations and residual risk

The positive P4 sentinel lacks structured non-disruptive host evidence and cannot
be promoted. The current streaming Native route commits before P4 at EOS; a real
nonempty P4 body deny before commit remains unqualified. Scoped H1 core acceptance
cannot certify the complete specialist catalog or H2. CRS request controls do not
certify full P4 CRS coverage. Current master Cloud results do not analyze these
uncommitted Framework changes.

## Final diff and review status

The Framework candidate is uncommitted. Focused source, generator and documentation
validation passed; fresh host and exact-head delivery checks remain pending. No commit,
push, PR or merge was performed at this record update.
