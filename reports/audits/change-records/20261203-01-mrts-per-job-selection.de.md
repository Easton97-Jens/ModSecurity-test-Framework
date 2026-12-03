# MRTS-Auswahl je Job begrenzen

**Sprache:** [English](20261203-01-mrts-per-job-selection.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | `20261203-01-mrts-per-job-selection` |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Zugehörige Arbeit | [Connector-PR #335](https://github.com/Easton97-Jens/ModSecurity-conector/pull/335) |

## Motivation und Problemstellung

Jeder Connector-Job braucht eine eigene Fallgrenze und eine Zusammenfassung
der ausgeführten MRTS-Fälle. Die Grenze gilt für die aufgelösten FTW-Fall-IDs
dieses Jobs.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework liest Auswahlen und go-ftw-Ergebnisse unter dem zugelassenen
Runtime-Root. Die Zusammenfassung gibt validierte Fall-IDs und Statuswerte aus.

## Akzeptanzkriterien

- Zwei getrennte Auswahlen mit je 100 Fällen akzeptieren und 101 Fälle in einem Job ablehnen.
- Leere Auswahlen, ungültige IDs und doppelte Fälle ablehnen.
- Ausgewählte Fälle ohne Ergebnis als `NOT_OBSERVED` ausweisen.
- Doppelte JSON-Schlüssel, unerwartete IDs und ungültige Evidenz ablehnen.

## Untersuchte Alternativen

Eine Dateizählung würde YAML-Dateien mit mehreren Fällen zu niedrig bewerten.
Das Framework zählt die aufgelösten IDs aus demselben Verzeichnis, das go-ftw
erhält.

## Implementierungsentscheidung

`check-job-selection` und `summarize-job` sind eigenständige Aufrufe und nutzen
die vorhandenen begrenzten Reader für Auswahl und Ergebnisse. Die bestehende
Ergebnisnormalisierung unterstützt weiterhin native MRTS-Läufe mit größeren
Inventaren.

## Geänderte Dateien und Tests

- `ci/lib/mrts_results.py` ergänzt die Auswahlprüfung und Zusammenfassung.
- `tests/security_regression/test_mrts_result_integrity.py` deckt Grenzen,
  getrennte Auswahlen, ungültige Evidenz und fehlende Beobachtungen ab.
- `docs/mrts-preparation.de.md` und die englische Begleitdatei erklären beide Aufrufe.
- `connector_suite/reports/testing/test-selection-archive.generated.json` erfasst
  die zwei neuen Testdefinitionen für Läufe auf Abruf und ihren Quelldigest.

## Befehle und Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| `python -m unittest discover -s tests/security_regression -p test_mrts_result_integrity.py` | 25 bestanden |
| Gepinntes MRTS-Paket | Vier aufgelöste Fälle ausgewählt und das vollständige ungefilterte Verzeichnis abgelehnt |
| Inventar- und Archivgeneratorprüfung | Nach der Neugenerierung des Spezialtestarchivs bestanden. Das aktive Inventar blieb unverändert. |

## Sicherheitsauswirkung

Die Fallgrenze und die Reader begrenzen die Ausgabe. Die Zusammenfassung gibt
validierte IDs und bekannte Statuswerte aus. Ungültige Evidenz führt zum Fehler.

## Dokumentation und Runtime-Evidenz

Die englische und deutsche MRTS-Dokumentation zeigen die Auswahlprüfung und
Zusammenfassung. Paket- und Ergebnisformatprüfungen decken diese Änderung ab.

## Nicht ausgeführte Prüfungen

Connector-Hostläufe und Hosted-Prüfungen des finalen Commits stehen aus.

## Einschränkungen und Restrisiko

Aufrufer müssen go-ftw und der Zusammenfassung dieselbe private Auswahl
übergeben. Der Ausführungspfad und die Runtime-Evidence pro Connector sind
Voraussetzungen für einen beobachteten Abdeckungsnachweis.

## Finaler Diff- und Review-Status

Auswahlprüfung und Zusammenfassung werden getrennt im Framework geprüft.
