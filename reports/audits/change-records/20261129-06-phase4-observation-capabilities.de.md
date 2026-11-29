# Änderungsnachweis für die P4-Regelbeobachtung

[English](20261129-06-phase4-observation-capabilities.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-06-phase4-observation-capabilities |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | a5060c1a40f6aa53dda57784afb1c557c40c49a3 |

## Motivation und Problemstellung

Der Apache-Host protokollierte Regel `1100301` in Phase 4 für eine gebundene Anfrage. Die separate Evidenzprüfung lehnte die Beobachtung ab, weil die Katalogzeile Vollantwortpufferung verlangte. Apache verarbeitet diese Antwort inkrementell.

## Betroffene Komponenten und Sicherheitsgrenzen

Katalog und Katalogvalidator definieren die Anforderungen für den Fall `phase4_rule_observed`. Die bisherigen Prüfungen von Eventidentität und Capabilities gelten weiter.

## Akzeptanzkriterien

Wähle und validiere einen beobachteten P4-Regeltreffer für Hosts mit P4-Auswertung und strukturierten Events, einschließlich Apache. Verlange die deklarierten Aktions- und Pufferungsfähigkeiten in den Fällen, die diese Eigenschaften prüfen.

## Untersuchte Alternativen

Eine Deklaration von Apache als voll pufferndem Host würde seinem beobachteten Verhalten und Capability-Vertrag widersprechen.

## Implementierungsentscheidung

Verlange für diese Beobachtung Phase 4, Regelauswertung und strukturierte Eventevidenz. Die Anforderungen an Eventidentität und Regel bleiben aktiv.

## Geänderte Dateien und Tests

Quellkatalog, Validierungsvertrag und Regression decken die inkrementell verarbeitete Antwort ab.

## Befehle und Ergebnisse

Die frühere originale Apache-Evidenzprüfung stoppte an der bisherigen Pufferungsvoraussetzung. Vier gezielte Auswahl- und Evidenztests bestanden nach der Korrektur.

## Sicherheitsauswirkung

Die Evidenzprüfung prüft weiter die Fall-Capabilities und weist fehlende oder fremde Hostbelege ab.

## Dokumentation und Runtime-Evidenz

Das originale Hostevent dokumentiert P4-Regeltreffer und Connectoraktion für die gebundene Transaktion.

## Nicht ausgeführte Prüfungen

Die native Abnahme verwendet einen eigenen revisionsgebundenen Originalentrypoint.

## Einschränkungen und Restrisiko

Die Regelbeobachtung belegt die P4-Auswertung. Durchsetzung und Clientwirkung haben eigene Fallverträge.

## Finaler Diff- und Review-Status

Gezielter Folgeschritt in Framework-PR #207.
