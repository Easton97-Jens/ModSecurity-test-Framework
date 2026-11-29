# Änderungsnachweis

**Language:** Deutsch | [English](20261129-03-haproxy-first-byte-path.md)

## Identität

| Field | Value |
| --- | --- |
| Change-ID | 20261129-03-haproxy-first-byte-path |
| UTC date | 2026-11-29 |
| Framework base revision | d47d34f595d051c9bb4a981f88187267ae2c1a2c |

## Motivation und Problemstellung

The canonical HTX lifecycle passed a first-byte output outside the host runtime subtree. The host correctly rejected it before requests. / Der kanonische HTX-Lifecycle übergab die First-Byte-Ausgabe außerhalb der Host-Runtime; der Host wies sie vor Anfragen korrekt zurück.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework lifecycle orchestration and shell regression only. Parent/gitlink unchanged; MRTS default_read_only.

## Akzeptanzkriterien

Stage output stays under the HTX runtime. The existing canonical admission copies identical bytes and rejects symlink sources. / Die Ausgabe bleibt in der HTX-Runtime; die kanonische Prüfung kopiert identische Bytes und lehnt Symlinks ab.

## Untersuchte Alternativen

Weakening host ownership checks was rejected. / Die Host-Pfadprüfung bleibt bestehen.

## Implementierungsentscheidung

Select STAGE_RUNTIME_ROOT/first-byte-evidence.json for HAProxy full_lifecycle and reuse FIRST_BYTE_EVIDENCE_SOURCE admission/copy. Other profiles retain their routing.

## Geänderte Dateien und Tests

run-no-crs-baseline.sh and test_no_crs_baseline_shell_environment.py; generated metadata through native generators only; paired Change Record.

## Befehle und Ergebnisse

Focused shell behavior regression passed: real stage file copied byte-for-byte; symlink source rejected. Shell syntax, native inventory and documentation checks recorded in the external task plan.

## Sicherheitsauswirkung

No product vulnerability claim. Existing runtime ownership, raw-run containment and symlink checks retained.

## Dokumentation und Runtime-Evidenz

Shell contract evidence only; no host P1–P4 promotion. Parent agent owns the fresh canonical host rerun. / Shell-Vertrag geprüft; der Parent-Agent führt die Hostabnahme aus.

## Nicht ausgeführte Prüfungen

No Sonar per current explicit user instruction. No heavy host run in this subtask. Additional ShellCheck check reports the pre-existing SC2034 unused SCRIPT_DIR warning at line 7, reproduced identically on base d47; no suppression added.

## Einschränkungen und Restrisiko

Fresh terminal HTX lifecycle required for runtime acceptance. / Für die Laufzeitabnahme ist ein neuer terminaler HTX-Lauf erforderlich.

## Finaler Diff- und Review-Status

Local commit only. No push/PR/merge. Parent gitlink disposition: unchanged. MRTS impact: default_read_only.

