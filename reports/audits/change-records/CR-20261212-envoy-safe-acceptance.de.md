# Historische Envoy-P4-ID mit Safe prüfen

**Sprache** | [English](CR-20261212-envoy-safe-acceptance.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-envoy-safe-acceptance |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `74c6c3f419d4b0587ea6e2322a423250fed4a302` |

## Motivation und Problemstellung

Die ID behält ihren historischen Wortlaut. Fachlich gilt das aktuelle Verhalten von Safe bei einem späten Eingriff nach dem Commit. Der kanonische Aufruf benötigt außerdem einen Fehlerexit, wenn einer der 80 ausgewählten Fälle unvollständig bleibt.

## Betroffene Komponenten und Sicherheitsgrenzen

Privater Envoy-Loopback mit TLS, Common-Belegartefakte und kanonische Ergebnisvalidierung.

## Akzeptanzkriterien

Regel 1100301, tatsächliche späte Deny-Entscheidung, Log-only unter Safe, HTTP 200, reguläres Stream-Ende und Cleanup prüfen. Ein vollständiger Plan oder ein unvollständiges Endergebnis lässt den Abnahmeaufruf fehlschlagen.

## Untersuchte Alternativen

Eine Ablehnung ungültiger Konfiguration belegt den positiven Eingriff nach dem Commit nicht.

## Implementierungsentscheidung

Die historische ID führt den nativen H2-Safe-Test aus. Common-Entscheidung, Eingriff, Clientstream, Upstream-EOS und Cleanup werden aus demselben Lauf erneut geprüft. Die H2-spezifische Fixture-Prüfung sitzt in der H2-Belegöffnung.

## Geänderte Dateien und Tests

Katalog und Fixture, Envoy-Protokollzuordnung, kanonische Vollständigkeitsprüfung, versionierte Soll-Auswahl, generiertes Inventar und Regressionstests zur Belegintegrität.

## Befehle und Ergebnisse

Katalog und generiertes Inventar wurden geprüft. 35 fokussierte Unit-Tests bestanden. Der kanonische Kandidatenlauf bestätigte 64 ausgeführte PASS-Ergebnisse. 16 ausgewählte Fälle blieben offen. Der native P4-Safe-Fall, 25 etablierte Protokollzeilen und der P2-Split wurden verifiziert. Die Vollständigkeitsprüfung endete mit Exit 1.

## Sicherheitsauswirkung

Der native positive Nachweis verlangt die gespeicherten Beobachtungen von Host und Client. Die Vollständigkeitsprüfung erhält die aufgezeichneten Ergebnisse.

## Dokumentation und Runtime-Evidenz

Das Envoy-Ergebnis bindet den nativen Safe-Lauf mit seinen Artefaktdigests.

## Nicht ausgeführte Prüfungen

Eine bestandene Vollabnahme verlangt Live-Belege für alle 80 IDs.

## Einschränkungen und Restrisiko

Die Korrektur erfasst einen bisher nicht ausgeführten Fall. Die übrigen fehlenden Ausführungspfade behalten ihren bisherigen offenen Status, bis native Belege vorliegen.

## Finaler Diff- und Review-Status

Die historische Fall-ID und die unabhängige NGINX-Erwartung für Safe bleiben erhalten.
