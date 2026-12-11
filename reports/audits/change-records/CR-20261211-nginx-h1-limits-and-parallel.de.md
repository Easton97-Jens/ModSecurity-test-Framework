# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-limits-and-parallel.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-limits-and-parallel |
| UTC | 2026-12-11 |
| Framework-Basis | `c6f4ad2e` |

## Motivation und Problemstellung

Für 13 NGINX-H1-Fälle fehlten Runner und Collector-Anbindung im vollständigen Lifecycle. Die Fälle betreffen vier Headergrenzen, drei Requestbody-Limits und sechs Parallelitätsszenarien.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind der No-CRS-Katalog, das geschlossene Register nativer Aufrufe, die NGINX-Fixtures und der authentifizierte Evidenzleser.

## Akzeptanzkriterien

Jeder neue Eintrag verweist auf einen nativen Runner. Der Leser bindet Fall, Revisionen, Quell-Digests, Clientmessungen und native Ereignisse an denselben Lauf und prüft das Cleanup.

## Untersuchte Alternativen

Native HTTP-Messungen, Connector-Ereignisse und der Backendbeleg liefern unabhängige Evidenz für die geprüften Grenzen.

## Implementierungsentscheidung

Die Parallelitätsfälle verwenden die native Lifecycle-Sequenz. Header- und Requestbody-Limits verwenden eigene begrenzte Runner. Live-Collector und nachgelagerte Validierung verwenden denselben Pfad für versiegelte Belege.

## Geänderte Dateien und Tests

Die NGINX-Lifecycle-Runner, der Dispatch, der Katalog, die Schemas und die Evidenzverträge decken nun 55 geschlossene native Aufrufe ab. Regressionstests prüfen das erweiterte Register, die Aufnahmegrenzen und die CLI-Zuordnung.

## Befehle und Ergebnisse

Die Katalogprüfung für 169 Fälle bestand. Der native Entwicklungslauf bestand alle 13 Fälle auf NGINX 1.31.8 und libModSecurity 3.0.14. Der Limit-Evidenzleser akzeptierte alle sieben Originale und wies 46 manipulierte oder ungültige Eingaben ab.

## Sicherheitsauswirkung

Jeder Beleg ist an die gemessene Transaktion und gegebenenfalls eine separate legitime Kontrolle gebunden. Die Parallelitätsfälle prüfen Überschneidung und genau ein Cleanup pro Transaktion. Native Ereignisse und abgeleitete Beobachtungen bleiben getrennt prüfbar.

## Dokumentation und Runtime-Evidenz

Der H1-Entwicklungsplan mit drei für die Auswahl aktivierten Fähigkeiten enthält 110 ausgewählte und 21 nicht ausgeführte Fälle. Die nativen Belege stammen aus dem externen Parent-Entwicklungsbuild.

## Nicht ausgeführte Prüfungen

Der vollständige kanonische H1/H2-Lauf mit integriertem Parent-Gitlink steht aus.

## Einschränkungen und Restrisiko

Das Parent-Fähigkeitsmanifest und der Framework-Gitlink benötigen eine eigene Integration. Offen sind Transportabbrüche und Timeouts, Phase 4 vor dem Response-Commit, eigener Phase-1-Drop und inkrementeller Requestbody-Eingang.

## Finaler Diff- und Review-Status

Die Änderung ist zur eigenständigen Prüfung im Framework-Repository vorbereitet.
