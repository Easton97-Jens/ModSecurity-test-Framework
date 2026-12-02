# Change record

**Language:** English | [Deutsch](20261202-14-traefik-quality-and-completion.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-14-traefik-quality-and-completion |
| UTC date | 2026-12-02 |
| Framework base revision | f3137637dcd455757667651f7cbb40d6a5798430 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation and problem statement

Hosted analysis of PR #222 at fa4fce12 reported 25 new issues, including two vulnerabilities, and zero new Security Hotspots. Hosted inventory validation also found 13 stale source digests. A subsequent real classic MRC1 H1 run reached eight P1–P4 client observations with expected HTTP statuses, but its source result failed: the sentinel audit digest was captured while audit writers could still append, and readiness/follow-up clients could close before native transaction completion. These observations did not establish canonical acceptance.

## Affected components and security boundaries

Framework Traefik acceptance runners, canonical catalog/event validation, native preflight, CRS include identity, source collection and artifact staging, plus their tests and generated digest bindings/archive. Parent connector implementation and gitlink are unchanged; MRTS remains read-only. Private-path, identity, error and promotion controls remain enforced.

## Acceptance criteria

Keep accepted runtime semantics while addressing the reported quality findings. Read evidence files only through explicit root confinement and no-follow regular-file checks. Read each unique CRS include once within the existing cycle/file-count/size bounds. Before closing successful readiness/follow-up clients, require exact-run/exact-transaction normal P4 completion and cleanup. Capture sentinel hashes after the host/service audit writers stop. Accept only the additional public timeout token `transaction`, preserving technical-error classification and rejection of unknown values. Keep the closed catalog count aligned with its 169 cases, including the Traefik P4 allow sentinel.

## Alternatives considered

Disabling hosted checks, ignoring technical lifecycle events, accepting arbitrary timeout strings, or capturing a mutable audit digest would weaken evidence. Repeatedly reading already visited CRS files would amplify input work without adding closure evidence. These approaches were rejected.

## Implementation decision

The integrated sequence is f3137637 (safe staged host-version resolution), 3a54ffa3 (Traefik quality refactors), 580b9645 (evidence reads and validation contracts), e617b616 (unique CRS reads), 160dfaa0 (MRC1 completion barriers and final sentinel capture), f903515c (exact Common transaction-timeout vocabulary), and 1de69ee6 (strict final MRC1 event-tail validation). Inventory repair 1de65737 and startup-order fix 02abc018 precede that sequence. Named helpers and constants simplify validation while preserving its decisions. Native completion remains correlated to run, connector, integration mode and transaction; error cleanup remains an error. Live event polling may defer an incomplete last line while writers are active; final validation after writer stop rejects an unterminated tail, including a complete error object without its newline. The catalog assertion changes from 168 to 169 to match the current closed catalog.

## Changed files and tests

Changes cover `ci/checks/catalog/no_crs_baseline.py`, the no-CRS event schema, Traefik H2/native/MRC1 runner helpers, hostruntime preflight, CRS identity, collector/stager validation and focused regressions. Native generators refresh active-case source digests and the test-selection archive during integration. This record and both indices provide paired traceability.

## Commands and results

RTK-wrapped focused Framework unittest runs reported: 127 Traefik tests passed; 58 primary and 104 secondary contract tests passed with three context skips; 36 MRC1 lifecycle/sentinel tests passed; seven timeout-vocabulary tests passed. The targeted closed-catalog assertion passed after the 168-to-169 correction. Independent review reproduced the duplicate-Include regression at 62 reads and verified the fix at three unique reads. The actual prepared H2 CRS identity retained 32 files and the same closure digest. Five actual MRC1 timeout events validate with `engine_timeout`/`error` retained. Compilation, shell/JSON syntax and diff checks passed for the scoped changes. Detailed procedures remain in external `t07-resume-20261202` validation plans; these counts describe their respective focused runs, not a single combined suite.

## Security impact

The two evidence-read sinks reject traversal, symlinks and non-regular files using explicit roots and descriptor-based no-follow access. CRS closure checks reject cycles and excess files before another content read. Independent negative controls covered foreign paths, traversal, symlinks and FIFOs. The `transaction` enum addition records a genuine producer error; it does not make that transaction healthy or relax a PASS gate.

## Documentation and runtime evidence

Paired records retain the failed MRC1-g boundary and the pending integration evidence. Earlier Native H2 and MSC2 Composite H2 receipts remain bound to their source revisions. Native cleanup demonstrates backend completion; direct observer receipt of a terminal RELEASE/FINISH ACK is not independently captured. Composite H2 evidence does not establish classic MRC1 H2 support.

## Checks not run

Fresh host acceptance on the final integrated Framework head and its hosted SonarCloud/CI gates remain pending. The old-head hosted failure is not a result for the new head. Local Sonar CLI and hooks remain suspended by explicit user instruction. This documentation task ran no host or scanner.

## Limitations and residual risk

Successful focused tests or individual HTTP observations do not establish canonical H1 acceptance, full matrix coverage, H1 CRS attestation, direct terminal ACK evidence or production readiness. Final native/MRC1 H1 and CRS retakes must use the final integrated source pair and retain honest failure/cleanup evidence.

## Final diff and review status

Scoped changes and independent security observations are documented without payloads, secrets or raw sensitive logs. This paired record is prepared for the integration branch; final generated bindings, hosted gates and fresh host receipts belong to Root integration. No push or merge is performed by this documentation task.
