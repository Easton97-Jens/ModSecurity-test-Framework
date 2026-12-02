# No-CRS-Receipt-Cleanup einmal abschließen

**Sprache:** Deutsch | [English](20261202-03-haproxy-no-crs-cleanup.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-03-haproxy-no-crs-cleanup |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` |
| Issue oder Pull Request | Lokale Fortsetzung; kein PR erstellt |

## Motivation und Problemstellung

Der neue SPOE-/SPOP-No-CRS-Receipt-Erfolgspfad bereinigte und reapte Host-, SPOA- und Backend-Kinder ausdrücklich, schloss sein Receipt ab und beendete sich bei weiter aktivem ursprünglichem EXIT-Cleanup-Trap. Im tatsächlichen kanonischen Hostlauf meldete das zweite Cleanup `cannot wait for backend during cleanup`; das Kind endete trotz beobachtetem HTTP 200 und Pass-Zeile mit Exit 1, und die äußere Aufnahme wies den Widerspruch korrekt zurück. Der Versuch bleibt ein fehlgeschlagener Hostlauf.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener Erfolgs-Lifecycle in `run_haproxy_smoke.sh` und ausführbare Receipt-Regression. Bestehendes Fehler-Cleanup, CRS-Receipt-Grenze, Parent-Quellen und MRTS bleiben unverändert.

## Akzeptanzkriterien

Ein vollständig geprüftes No-CRS-Receipt muss Cleanup im Erfolg einmal ausführen und null zurückgeben. Fehler in Cleanup, Prozess-Stoppprüfung und Receipt-Helper müssen EXIT-Cleanup und ihren Fehlerstatus erhalten. Der gewöhnliche Erfolgspfad ohne Receipt muss sein ursprüngliches EXIT-Cleanup weiter ausführen.

## Untersuchte Alternativen

Das Unterdrücken wiederholter Wait-Fehler würde die Cleanup-Fehlererkennung anderer Pfade schwächen. Global idempotente Cleanup-Operationen würden diese fokussierte Korrektur ausweiten. Der bestehende CRS-Receipt-Pfad entfernt seinen EXIT-Trap bereits nach erfolgreichem Cleanup; derselbe Übergang passt zum abgeschlossenen No-CRS-Receipt-Pfad.

## Implementierungsentscheidung

EXIT-/INT-/TERM-Traps werden erst entfernt, nachdem der No-CRS-Zweig Cleanup, Stoppprüfung und erfolgreiches Receipt-Schreiben abgeschlossen hat. Jeder vorherige Fehler erhält den ursprünglichen Trap. Keine Ausnahme, Prozess- oder Validierungsprüfung wird ignoriert.

## Geänderte Dateien und Tests

Drei Quellzeilen im No-CRS-Erfolgszweig; eine ausführbare Shell-Korridor-Regressionsmethode mit fünf Erfolgs-/Fehlerszenarien; native Quellbindungen/Archiv und dieses EN/DE-Paar. Die Regression führt den tatsächlichen eingecheckten Erfolgsblock und EXIT-Handler mit einer Cleanup-Probe aus, die ein zweites Reapen ablehnt. Das Erfolgsszenario scheitert vor der Korrektur und besteht danach; Negativ- und gewöhnliche Pfadszenarien erhalten erwartetes Cleanup-/Exit-Verhalten.

## Befehle und Ergebnisse

Die fokussierte Regression scheiterte vor der Quellkorrektur (Exit 1 statt 0 im Erfolg) und bestand danach (eine Testmethode, fünf Szenarien). Die vollständige fokussierte Receipt- und bestehende HAProxy-Evidenz-/Cleanup-Auswahl bestand: 25 Tests, Exit 0 in 18,575 Sekunden. Exakte Befehle, native Generator-/Dokumentationsergebnisse sowie Syntax- und Diffprüfungen liegen unter externer Run-ID `chat05-hostruntime-cleanup-20261202`.

## Sicherheitsauswirkung

Cleanup- und Stoppprüfungen bleiben verpflichtend; ihre Fehlerpfade führen weiterhin EXIT-Cleanup aus. Nur der bereits abgeschlossene Erfolgsübergang entfernt den Trap. Kein Laufzeitgate, Schema, Receipt-Validator oder Sicherheitskontrollpunkt wird abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieser Record hat einen vollständigen englischen Begleiter. Der auslösende kanonische Lauf auf externem Parent `d056959c8c6ee7ff79d816ed6932481c0b58b963` / Framework `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` ist terminal: Make-Exit 2 nach 1073,863 Sekunden, kanonisches FAIL mit zwei NOT_EXECUTED-Fällen und null PASS. Allow HTTP 200 und sein Producer-Receipt wurden vor dem EXIT-Fehler beobachtet; Deny lief nicht und kein getrenntes Hostruntime-Record wurde erzeugt. Kanonisches `validate --check all` bestand für die intern konsistenten Fehlerartefakte. PID-Verfolgung und unabhängiger Hostkontext-Scan fanden null laufende Taskprozesse. Beleg: externe Run-ID `chat05-hostruntime-host-20261202/spop`.

## Nicht ausgeführte Prüfungen

Dieser Worker führte auf der Fortsetzung keinen Host-Retest aus; die koordinierende Aufgabe prüft ihren exakten gebündelten Auslieferungs-Head nach Quellintegration. Lokaler Sonar-Scan/Hooks wurden vom Nutzer ausgenommen. Push, PR, CI-, Cloud-Ergebnis und Merge werden nicht behauptet.

## Einschränkungen und Restrisiko

Ein frischer echter kanonischer SPOE-/SPOP-Host-Retest bleibt nötig. Frühere native HTX- und CRS-Läufe verwenden getrennte unveränderliche Quellen und Belege. Der fehlgeschlagene Lauf bleibt erhalten und wird durch diese Korrektur nicht zu PASS umbenannt.

## Finaler Diff- und Review-Status

Die isolierte Fortsetzung erhält den ursprünglichen Framework-36af-Arbeitsbaum für parallele Läufe. Quelländerungen begrenzen sich auf den Erfolgsübergang. Finaler lokaler Commit, geprüfter Diff und Validierungsübergabe stehen im externen Bericht; Remote-Auslieferung bleibt bei der Koordination.
