# Change Record: CR-20261214-require-six-host-execution

**Sprache:** [English](CR-20261214-require-six-host-execution.md) | Deutsch

## Identität

| Field | Value |
| --- | --- |
| Change-ID | CR-20261214-require-six-host-execution |
| UTC | 2026-12-14 |
| Framework base | `39c7c574427573fafbf2786a3d6ec58346a378ef` |

## Motivation und Problemstellung

Ein aggregierter Prozess konnte bisher mit Exit 0 enden, ohne aktuelle vollständige Host-Nachweise für alle sechs Connectoren.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener nativer HTTP/1.1-Gesamtlauf, Nachweisprüfung und dokumentierte Regel. Parent, Submodule, CI-Rechte, Sicherheitsprüfungen und historische Belege bleiben unverändert.

## Akzeptanzkriterien

Genau sechs unterschiedliche Connectoren, frische Lauf-ID, finaler PASS je Host sowie erfolgreiche Katalog- und Kernprüfung. Fehlende oder übersprungene Pflichtfälle verhindern die Abnahme.

## Untersuchte Alternativen

Das Löschen eines Status oder der reine Exit-Code würden Nachweislücken verdecken. Historische und nicht ausgewählte Fälle bleiben wahrheitsgemäß; Smoke und erweiterter Umfang bleiben getrennt.

## Implementierungsentscheidung

Erlaubte Connector-Menge und Auswahlprofile vor Ausführung festlegen. Fehler und blockierte Hosts aufzeichnen, verbleibende Hosts versuchen. Nach sechs Erfolgen beide vorhandenen Validatoren ausführen.

## Geänderte Dateien und Tests

Gesamtlauf-Dispatcher, neun Fixture-Tests, regeneriertes Auswahlarchiv, EN/DE-Leitfaden und Nachweis sowie Framework-Evidenzregel.

## Befehle und Ergebnisse

Gezielte Unittest-Suiten: 21 bestanden. Shell-Syntax, Quellbindungen, erzeugtes Archiv, Nachweisformat und Diff-Whitespace bestanden.

## Sicherheitsauswirkung

Bei Nachweislücken keine Abnahme. Keine Privilegienänderung, Testangriffe, produktiven Ziele oder Abschwächung der Nachweisregeln.

## Dokumentation und Runtime-Evidenz

Fixture-Tests verwenden kontrollierte Mock-Runner und prüfen nur die Orchestrierung. Kein nativer Host-PASS erzeugt.

## Nicht ausgeführte Prüfungen

Kein vollständiger nativer Sechs-Host-Build, keine exakte GitHub-CI und keine reale Laufzeitabnahme ausgeführt.

## Einschränkungen und Restrisiko

Der spätere Lauf braucht den geprüften Framework-Pin und eine neue Lauf-ID. Nicht gewählte und historische Fälle zählen nicht zur Abdeckung.

## Finaler Diff- und Review-Status

Entwurf zur Review. Historische Ergebnisse unverändert; kein Merge oder Parent-Eingriff.
