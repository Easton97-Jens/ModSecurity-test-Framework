# Change Record

**Sprache:** [English](20261212-03-haproxy-h1-renderer-checker.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-03-haproxy-h1-renderer-checker |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |
| Zugehörige Auslieferung | Parent-HAProxy-H1-PR #532; eigener Framework-Checker-PR ausstehend. |

## Motivation und Problemstellung

Parent-H1-PR #532 reduziert den nativen Metadaten-Renderer für Entscheidungen
auf sieben Argumente und beseitigt damit einen neuen Sonar-S107-Befund. Der
Framework-Common-Adoption-Checker erkennt nur den bisherigen Aufruf mit acht
Argumenten. Deshalb scheitern fünf Parent-CI-Prüfungen, obwohl der
quellgebundene native H1-Lauf sieben Original- und acht kanonische Fälle
bestanden hat. Diese Änderung ergänzt die sichere neue Form im Checker.

## Betroffene Komponenten und Sicherheitsgrenzen

Im Umfang liegen der Framework-Quelltextchecker für HAProxy, seine
Mutationstests, das neu erzeugte Testarchiv und dieser zweisprachige
Change Record. Der Parent besitzt die
Connector-Implementierung und Hostbelege. Der Checker muss Payload-Ausschluss,
begrenzten Reason-Code, Bindung an die aktuelle Transaktion und die Grenze
erhalten, dass Metadaten vor dem ACK keine physische Hostaktion oder
Transportwirkung behaupten.

## Akzeptanzkriterien

Der Checker akzeptiert sowohl das bisherige explizite Phase-4-Argument als
auch den neuen Renderer mit sieben Argumenten, der dasselbe Phase-4-Prädikat
aus aktueller Anfrage, Entscheidung und Verarbeitungszustand ableitet. Er
verwirft fehlende oder veränderte Bedingungen, einen nicht gebundenen Writer
oder Renderer, Payload-Felder und vorweggenommene Hostwirkungen. Ein statischer
PASS belegt kein Hostlaufzeitverhalten.

## Untersuchte Alternativen

Der Renderer mit acht Argumenten ließe den Sonar-Befund im Parent bestehen.
Das Entfernen der Renderer- und Vor-ACK-Prüfungen würde CI schwächen. Der
begrenzte Checker für beide Formen erhält bisherigen und neuen Vertrag.

## Implementierungsentscheidung

Zwei abgeschlossene Renderer-Aufrufformen erkennen. Für die abgeleitete Form
dasselbe fehlschließende Phase-4-Prädikat und seine Verwendung durch Writer
und Renderer verlangen. Alle bisherigen Prüfungen für Common-Events,
Payload-Ausschluss und Host-Beobachtbarkeit erhalten.

## Geänderte Dateien und Tests

Checker, fokussiertes Mutationstestmodul und generiertes Testarchiv sind
aktualisiert. Alle 17 fokussierten Tests bestanden gegen den H1-Kandidaten. Die Matrix umfasst
bisherige und neue H1-Form sowie gezielte unsichere Mutationen.

## Befehle und Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| Fokussierte Checker- und Mutationstests gegen Parent-H1 `00ce6e8e` und Master `dae4edfa` | Jeweils 17/17 bestanden |
| Eigenständiger Checker gegen Parent-H1 `00ce6e8e` und Master `dae4edfa` | 58/58 und 57/57 Assertions bestanden |
| Generatorprüfungen für Testarchiv und Inventarbindung | Beide bestanden nach Neuerzeugung von fünf Testdefinitionen |
| Framework-Dokumentations- und Diff-Prüfungen | Links, Sprachparität, Pfade, Change Record, Coverage-Aktualität und Diffcheck bestanden |
| CI des aktuellen Heads und SonarQubeCloud mit explizitem Projektschlüssel und null neuen Issues | PR-Analyse ausstehend |

## Sicherheitsauswirkung

Die Prüfung der abgeleiteten Form verlangt das vollständige native P4-Prädikat
in Writer und Renderer. Payload-Ausschluss und unbeobachtete Hostwirkung
bleiben erhalten. Laufzeitquellen und Host-Policy werden nicht geändert.

## Dokumentation und Runtime-Evidenz

Der separate Parent-Lauf `h1-dec12-sonar-final-01` bei Parent `00ce6e8e` und
gepinntem Framework `b24dbe79` bestand sieben Original- und acht kanonische
Fälle ohne fallbezogenes `NOT_EXECUTED`. Receipt-SHA256:
`1d3def39cd58f7913f38cfd94d7dfe4b7486a42494fd78eb5fb4df0394323b43`.
Diese statische Framework-Änderung erzeugt den Hostbeleg nicht erneut. Ein
aktualisierter Parent-Pin und PR-Head benötigen eine frische quellgebundene
Qualifikation.

## Nicht ausgeführte Prüfungen

Framework-PR-CI für den aktuellen Head, SonarQubeCloud-Issue- und Gate-Prüfung
mit explizitem Projektschlüssel, der offizielle Parent-Framework-Pin und die
finale Prüfung des Parent-H1-PRs stehen aus.

## Einschränkungen und Restrisiko

Der Checker erkennt nur die beiden geprüften Quellformen. CI und Sonar für
den aktuellen Head, offizielle Parent-Pin-Integration und finale H1-PR-Prüfung
bleiben eigene Auslieferungsgates.

## Finaler Diff- und Review-Status

Die EN/DE-Inhalte wurden unabhängig geprüft. Finale Diff-, CI- und
Auslieferungsprüfungen stehen aus. Roh-Payloads, Logs oder Zugangsdaten
werden hier nicht gespeichert.
