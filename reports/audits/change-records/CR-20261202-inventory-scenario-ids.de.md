# Einzelfall-IDs im Testinventar erfassen

**Sprache** | [English](CR-20261202-inventory-scenario-ids.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | CR-20261202-inventory-scenario-ids |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `89d437bafc653e361db1ad3752470a4e7d9be518` |

## Motivation und Problemstellung

Zehn Connector-Testmethoden prüfen 25 Szenarien. In ihren Ergebnisbelegen fehlten bisher die einzelnen Fall-IDs. Sechs Methoden prüfen 17 vorhandene HAProxy-ACK-Szenarien. Vier Methoden prüfen je zwei Go-Updater-Modi, NGINX-Publikationsmodi, Symlinkpositionen am Ergebnisbeleg und Traefik-Peer-Identitäten.

Sechs Lighttpd-Null- und Safe-Prüfungen brauchen beim Kompilieren auch den aktuellen Helfer für den Responseabschluss. Die vorige Fixture stoppte vor den nativen Assertions.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Testabrechnung, Quellbindungen und das daraus erzeugte Auswahlarchiv. Die bestehenden Launcher-, Offline-, Pfad- und Quellhash-Guards gelten weiter.

## Akzeptanzkriterien

Jeder Ergebnisbeleg enthält die vorhandenen Fall-IDs in Inventarreihenfolge. Der Runner prüft erwartete Anzahl und IDs. Die Standardauswahl expandiert weiterhin auf 100 Fälle.

## Untersuchte Alternativen

Eine Zählung ganzer Methoden lässt unabhängige Szenarien ununterscheidbar. Ein neuer Runner-spezifischer Beleg würde den vorhandenen Vertrag `inventory_case_id` duplizieren.

## Implementierungsentscheidung

Die vorhandenen Assertions laufen in Python-`subTest`-Blöcken mit den bestehenden Fall-IDs. Die Traefik-UID/GID-Einträge folgen der ursprünglichen Testreihenfolge mit GID zuerst. Fixture-Eingaben, Operationen und Assertions behalten ihren bisherigen Vertrag.

## Geänderte Dateien und Tests

Die fünf Testquellen prüfen HAProxy-ACK, den Go-Updater, NGINX-Evidenzpublikation, Belegeingaben und Traefik-Peers. Das Inventar deklariert die tatsächlichen Subcase-Zahlen. Die nativen Generatoren erneuern Quellhashes und Spezialauswahlarchiv. Die Aktualisierung übernimmt auch die bereits separat integrierte Änderung der Entwicklungsanforderungen in die Quellbindung.

Die Lighttpd-Fixture verwendet die aktuelle Signatur des Abort-Helfers und scheitert, falls er bei diesen Null- und Safe-Eingaben unerwartet aufgerufen wird. Die bestehenden nativen Assertions und Compilerflags bleiben wirksam.

## Befehle und Ergebnisse

Die Standard- und On-demand-Connector-Selektoren mit strenger Skip-Prüfung, die Inventar- und Archivprüfungen sowie beide Dokumentationsprüfungen ausführen. Der Traefik-Peer-Test braucht den bestehenden isolierten Hostidentitätskontext.

## Sicherheitsauswirkung

Der Runner ordnet jedes Szenario seinem registrierten Fall zu. Die vorhandenen Isolationsprüfungen gelten weiter.

## Dokumentation und Runtime-Evidenz

Dieser Eintrag beschreibt die Abrechnung von Fixtures und nativen Identitätstests. Host-Lifecycle-Belege behalten ihre eigene Quell- und Runnerbindung.

## Nicht ausgeführte Prüfungen

Für die vollständige Hostqualifikationsmatrix gilt ein eigener Ausführungs- und Evidenzvertrag.

## Einschränkungen und Restrisiko

Der Nachweis einzelner Szenarien gilt für die in dieser Änderung benannten Methoden. Die Releaseabnahme benötigt die jeweiligen Host- und Protokollbelege.

## Finaler Diff- und Review-Status

Die fünf Testquellen, das Schema-5-Inventar, das generierte Archiv und beide Sprachfassungen gemeinsam prüfen.
