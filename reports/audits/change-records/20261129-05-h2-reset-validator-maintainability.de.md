# Wartbarkeit des HTTP/2-Resetnachweises

**Sprache** | [English](20261129-05-h2-reset-validator-maintainability.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-05-h2-reset-validator-maintainability |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `ed2de63098effb27933506a043cc7c55b7620568` |

## Motivation und Problemstellung

Die gehostete Prüfung von Framework-PR #196 meldete zwei Komplexitätsbefunde und einen Hinweis auf einen fehlenden const-Zeiger im Protokollrunner. [SonarQube-Cloud-Check](https://github.com/Easton97-Jens/ModSecurity-test-Framework/runs/141352945530)

## Betroffene Komponenten und Sicherheitsgrenzen

Der Protokollclient und der Belegvalidator erhalten die Prüfungen von Verbindung, Stream, Fehlercode, Ereignisreihenfolge und empfangenem Frame.

## Akzeptanzkriterien

Gültige Resetbelege erhalten. Fehlende, doppelte oder widersprüchliche Nachweise weiter ablehnen. Den Client mit dem gepinnten Acceptance-libcurl kompilieren.

## Untersuchte Alternativen

Der Receive-Callback und der Resetvalidator können die etablierten Schritte an fokussierte Funktionen mit weniger Kontrollfluss delegieren.

## Implementierungsentscheidung

Die C-Funktion ordnet empfangene Resetframes zu und verwendet const-Zeiger auf Requests. Die Python-Funktion prüft Grammatik und Fehlercode. Der Aufrufer hält die gemeinsamen Nachweis- und Frameprüfungen.

## Geänderte Dateien und Tests

C-Client und Python-Protokollvalidator wurden überarbeitet. Die nativen Generatoren aktualisierten die vorhandene Quellbindung und das Spezialistenarchiv. Die Inventarauswahl und Fall-IDs behalten ihre Werte.

## Befehle und Ergebnisse

Alle 20 vorhandenen Protokoll-Vertragsmethoden bestanden. Der native Acceptance-Client ließ sich mit gepinntem libcurl kompilieren.

## Sicherheitsauswirkung

Die Belegbedingungen und die Zuordnung zu physischer Verbindung und Stream bleiben erhalten.

## Dokumentation und Runtime-Evidenz

Die Aufzeichnung belegt Client-Build und Vertragsprüfung. Der Connector-Hostnachweis ist an die einzelnen Laufbelege gebunden.

## Nicht ausgeführte Prüfungen

Die vollständige Hostmatrix und der erweiterte Testkatalog liegen außerhalb dieser gezielten Validierung.

## Einschränkungen und Restrisiko

Für echte Protokollläufe sind gepinntes Acceptance-libcurl und zugelassene Hostartefakte erforderlich.

## Finaler Diff- und Review-Status

Die Änderungen adressieren die drei gemeldeten Framework-Befunde. Die gehostete Prüfung erfolgt im Folge-PR.
