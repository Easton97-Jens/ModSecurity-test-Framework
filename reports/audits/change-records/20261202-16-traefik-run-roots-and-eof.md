# Change record

**Language:** English | [Deutsch](20261202-16-traefik-run-roots-and-eof.de.md)

## Identity

| Field | Value |
| --- | --- |
| Change ID | 20261202-16-traefik-run-roots-and-eof |
| UTC date | 2026-12-02 |
| Framework base revision | 5c99e0fcb8604c77abbd0bf3d087c478797a3e94 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation and problem statement

Two retained H1 attempts on Framework `2cab372585c4b932734b8e201ffd7d724564a268` exposed independent Framework boundaries. CRS run `t07-crs-h1-20261202d` passed its fresh 33-file include identity, then exited 2 before host start because a component snapshot replaced the fresh CRS source paths with shared-cache paths. The original overwrite was independently reproduced; no client case or contract result was produced.

Native run `chat07-native-h1-20261202j` failed its first P1-Allow request at the physical socket EOF check before appending any client observation. It produced zero PASS and seven NOT_EXECUTED case results. The stored error retains `RuntimeError` from an `OSError`, but not its subtype. A transient EOF timeout is a plausible cause addressed by the new regression; it is not a proven diagnosis of that run. Cleanup and 22 manifest hashes passed independently.

## Affected components and security boundaries

Framework CRS orchestration and the Native H1 test client's completion observation are affected. Parent product code and gitlink are unchanged; MRTS remains read-only. Prepared-root confinement, pinned CRS provenance, real peer EOF and canonical evidence gates remain required.

## Acceptance criteria

Fresh run-derived CRS paths must reach the child despite conflicting snapshot defaults; missing or empty paths and wrong snapshot cache/target must fail before make dispatch. Non-CRS execution must retain snapshot defaults. EOF timeout handling must wait on the same socket only until the existing request deadline; extra bytes, reset, malformed or incomplete bodies must remain failures. Native generated bindings and paired documentation must match the integrated source.

## Alternatives considered

Relaxing CRS include confinement, accepting cache paths as fresh run source, treating timeout as EOF, or resending the request during completion would compromise provenance or transaction identity. Those alternatives were rejected.

## Implementation decision

Integrated commit `0fcee582` derives and exports `SOURCE_ROOT`, `CRS_SOURCE_DIR` and `CRS_RUNTIME_DIR` after fresh CRS acquisition. The dispatcher captures them for an explicit CRS runtime and restores them after its existing snapshot cache/target checks. The native provenance verifier remains authoritative.

Integrated commit `5c99e0fc` passes the existing 15-second request deadline to the physical EOF helper. Only `TimeoutError` permits another receive on the same completion socket. Actual `recv() == b""` is still required. Extra-tail and reset errors remain immediate failures; response, connection and duplicated socket still close in the existing resource cleanup.

## Changed files and tests

`run-with-crs-no-mrts.sh`, `run-remaining-connector-target.sh` and `test_with_crs_no_mrts_runtime.py` cover fresh bindings, absent/conflicting ambient values, missing/empty paths, wrong snapshot cache/target and unchanged non-CRS behavior. `runtime_native_smoke.py` and `test_traefik_native_local_plugin.py` cover timeout followed by FIN with exactly one request/socket, bounded permanent timeout, and immediate extra-tail/reset failure. Existing closure/symlink and incomplete-body checks remain. Native generators refresh the two source digests and archive test-source hashes/method definitions without expanding active selection. Record16 and both indexes form the EN/DE documentation change.

## Commands and results

The next normal base sync for PR #222 uses Framework master `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` (HAProxy runtime-source reader). Its only merge conflicts were the active inventory and generated archive. Both sides had identical 80 active execution rows, offline exceptions and 535 source-path slots. The native inventory updater refreshed exactly the two changed upstream HAProxy source digests, and the archive was regenerated with its native generator. An independent comparison verified all 509 Traefik adapter/helper and shared-runtime files byte-identical to prior PR head `b9d8d8b6`; existing real-host receipts retain that revision. This base sync changes no Traefik runtime behavior or selection. The refreshed inventory/archive checks passed, the public contract API passed 30/30, focused Native/MRC1/upstream-reader tests passed 84/84, and documentation plus all four Change Record tests passed. The first focused attempt had one AF_UNIX temporary-path setup error; the same assertions passed with an approved short external temp boundary. Current-head hosted CI and SonarCloud remain pending for this candidate; no local Sonar step or push was performed.


Commands run through RTK with the existing Framework interpreter `$PYTHON` and external cache/temp roots. Isolated CRS focused validation: 89/89 PASS, shell syntax and diff checks PASS; evidence `t07-resume-20261202/crs-snapshot-binding-fix/summary.json`. Isolated Native validation: `rtk bypass <Framework interpreter> -m unittest -v modsecurity_connector_tests.test_traefik_native_local_plugin modsecurity_connector_tests.test_traefik_native_phase4_modes`, exit 0, 67/67 PASS; evidence `t07-resume-20261202/native-eof-readiness-fix/validation.json`.

In this integration task, `update-inventory-bindings.py --apply` and `update-test-archive.py` exited 0 through the same interpreter. Native `--check` verification, `rtk bypass make check-documentation test-change-record-contract` with explicit external `BUILD_ROOT`/`PYTHON`, and `rtk bypass git diff --check` are recorded in the external `t07-resume-20261202/final-bindings-docs/` validation receipt. Both generator checks exited 0; documentation checks passed 394 bilingual pairs and 2335 path references, and all four Change Record contract tests passed. The first documentation attempt rejected a local interpreter path; the record now uses `$PYTHON` and the corrected full run exited 0.

The first hosted lint on integrated revision `8617f586` exposed three public contract API test failures: the strict No-CRS count still expected 168 instead of 169, and the merged catalog expected 354 instead of 355 after adding `traefik_phase4_allow_sentinel`. The follow-up retains exact counts and adds explicit membership assertions for that case in the external CLI, No-CRS and merged catalogs. The count adjustment itself changes only test expectations and does not add or remove a case.

## Security impact

This repairs evidence/orchestration correctness; no exploitable control break was established. The old CRS path fails closed at provenance verification. The fix preserves that verifier and snapshot validation. EOF completion still requires actual peer close and does not create another request or transaction. Read-only independent source reviews found no concrete security blocker; focused tests are distinct from a fresh host result.

## Documentation and runtime evidence

The paired record and indexes document these Framework changes. The retained failed attempts keep their actual source revision. The coordinating task separately retains the Native-H1 and H1-CRS host receipts bound to `8617f586`; this record does not promote them to the later synchronized head.

The SonarCloud analysis of Framework PR #222 at `8617f586` reported S1192 for three identical physical-EOF diagnostics and S1854 for an MRC1 completion-wait result overwritten by the subsequent follow-up wait. The EOF text is now one module constant; the first wait still executes for its completion effect, and only the second result is assigned to `events`. This preserves the physical EOF gate and both transaction waits. Four targeted EOF tests and the MRC1 canonical suite passed together, 13/13; syntax and diff checks passed. The two changed script digests were refreshed through the native inventory generator, followed by native archive regeneration.

A normal Framework master sync preserves the new upstream execution identities and refreshes the merged inventory bindings. The public contract count fix keeps the explicit sentinel membership checks. Hosted CI and SonarCloud must be repeated on the final PR head; the earlier two findings are not reported as closed until that analysis completes.

## Checks not run

Fresh canonical Native-H1/CRS retakes on the synchronized source pair and hosted current-head CI/SonarCloud are pending in the coordinating task. The hosted target remains successful current-head gates, zero new open/confirmed issues and zero new hotspots. Local Sonar CLI/hooks are suspended by the user's instruction; no local Secrets PASS is claimed.

## Limitations and residual risk

The original Native error subtype is unknown; a fresh host retake must test the new behavior. Full matrix, separate hostruntime attestation, terminal RELEASE/FINISH-ACK evidence and production readiness remain independent requirements. These Framework fixes do not alter product capability claims.

## Final diff and review status

Scoped generated outputs and paired documentation were reviewed against the two integrated fixes. Validation outcomes and the documentation commit are handed to the coordinating task. No raw payloads, sensitive logs or credentials are recorded. No remote update, Parent gitlink change or master merge is performed here.
