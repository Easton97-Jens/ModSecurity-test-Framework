# Change Record: CR-20261215-reviewed-handoff-fixtures

**Sprache:** [English](CR-20261215-reviewed-handoff-fixtures.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-reviewed-handoff-fixtures |
| Framework base | `adafdf0c` |

## Motivation und Problemstellung

Framework #299 aktualisierte die geprüften Releases; zwei migrierte Tests erwarteten noch die Vorgängerversionen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Testdaten, generierte Quellbindungen und Testarchiv. Keine Änderung an Produkt oder Berechtigungen.

## Akzeptanzkriterien

Die Testdaten entsprechen NGINX 1.31.11 und libModSecurity 3.0.18. Bewusst alte und synthetische Eingaben bleiben erhalten.

## Untersuchte Alternativen

Prüfungen nicht überspringen, geschützten Broker nicht ändern.

## Implementierungsentscheidung

Geprüfte Positivbeispiele aktualisieren und ihre Quellbindungen und das Archiv neu erzeugen.

## Geänderte Dateien und Tests

Tests für Compiler-Anleitungen und Kandidatenprüfung sowie generiertes Inventar und Archiv.

## Befehle und Ergebnisse

Beide Generatorprüfungen und 62 gezielte Tests bestanden gegen die lokal vorbereitete passende Connector-Übernahme.

## Sicherheitsauswirkung

Keine Prüfung, Herkunftsvorgabe oder Berechtigung gelockert.

## Dokumentation und Runtime-Evidenz

Dieses Dokument belegt die Konsistenz der Tests, nicht die Einsatzreife.

## Nicht ausgeführte Prüfungen

Kein echter Hostlauf und keine veröffentlichte Connector-CI ausgeführt.

## Einschränkungen und Restrisiko

Der Connector benötigt eine getrennt geprüfte Übernahme mit dem gemergten Framework-Stand.

## Finaler Diff- und Review-Status

Entwurf; kein Merge und kein Neustart des Updaters.
