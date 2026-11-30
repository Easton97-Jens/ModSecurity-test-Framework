# Änderungsnachweis

**Language:** Deutsch | [English](20261129-03-haproxy-first-byte-path.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-03-haproxy-first-byte-path |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | d47d34f595d051c9bb4a981f88187267ae2c1a2c |

## Motivation und Problemstellung

Der kanonische HTX-Lifecycle übergab einen Pfad für die First-Byte-Ausgabe außerhalb des Host-Runtime-Unterbaums. Der Host wies ihn vor der Ausführung von Anfragen korrekt zurück.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind ausschließlich die Lifecycle-Orchestrierung des Frameworks und die Shell-Regression. Parent und Gitlink bleiben unverändert; für MRTS gilt default_read_only.

## Akzeptanzkriterien

Die Stage-Ausgabe bleibt unterhalb der HTX-Runtime. Die vorhandene kanonische Zulassungsprüfung kopiert identische Bytes und lehnt Symlink-Quellen ab.

## Untersuchte Alternativen

Eine Abschwächung der Prüfungen der Host-Zuständigkeit wurde verworfen. Die Host-Pfadprüfung bleibt bestehen.

## Implementierungsentscheidung

Für HAProxy full_lifecycle wird STAGE_RUNTIME_ROOT/first-byte-evidence.json gewählt und die vorhandene Zulassungsprüfung und Kopie über FIRST_BYTE_EVIDENCE_SOURCE wiederverwendet. Andere Profile behalten ihre bisherige Pfadführung.

## Geänderte Dateien und Tests

Geändert werden run-no-crs-baseline.sh und test_no_crs_baseline_shell_environment.py sowie der gepaarte Änderungsnachweis. Generierte Metadaten werden ausschließlich über die nativen Generatoren aktualisiert.

## Befehle und Ergebnisse

Die gezielte Shell-Verhaltensregression bestand: Eine echte Stage-Datei wurde bytegleich kopiert und eine Symlink-Quelle wurde abgelehnt. Die Prüfungen der Shell-Syntax, des nativen Inventars und der Dokumentation sind im externen Aufgabenplan erfasst.

## Sicherheitsauswirkung

Es wird keine Produktschwachstelle behauptet. Die vorhandenen Prüfungen der Runtime-Zuständigkeit, der Begrenzung auf den Raw-Run und von Symlinks bleiben erhalten.

## Dokumentation und Runtime-Evidenz

Der Nachweis gilt ausschließlich für den Shell-Vertrag; daraus wird keine Host-P1–P4-Freigabe abgeleitet. Der Parent-Agent ist für den neuen kanonischen Host-Wiederholungslauf zuständig.

## Nicht ausgeführte Prüfungen

Sonar wurde gemäß der aktuellen ausdrücklichen Nutzeranweisung nicht ausgeführt. Dieser Teilauftrag enthielt keinen umfangreichen Hostlauf. Eine zusätzliche ShellCheck-Prüfung meldet die bereits bestehende Warnung SC2034 für die ungenutzte Variable SCRIPT_DIR in Zeile 7; sie wurde identisch auf der Basis d47 reproduziert. Es wurde keine Unterdrückung ergänzt.

## Einschränkungen und Restrisiko

Für die Runtime-Abnahme ist ein neuer abgeschlossener HTX-Lifecycle-Lauf erforderlich.

## Finaler Diff- und Review-Status

Nur lokaler Commit. Kein Push, PR oder Merge. Parent-Gitlink: unverändert. MRTS-Auswirkung: default_read_only.
