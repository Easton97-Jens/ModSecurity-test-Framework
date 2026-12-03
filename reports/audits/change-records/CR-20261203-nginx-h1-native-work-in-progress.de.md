# Change Record

**Sprache:** [English](CR-20261203-nginx-h1-native-work-in-progress.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-nginx-h1-native-work-in-progress |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation und Problemstellung

Für Parallelität, Headergrenzen und Requestbody-Limits fehlen native Nachweise im H1-Katalog.

## Betroffene Komponenten und Sicherheitsgrenzen

Eigenständige NGINX-Runtime-Fixtures, der Parallelsequenz-Reader und quellgebundene Katalogdefinitionen.

## Akzeptanzkriterien

Die Runner verwenden tatsächliche native Transaktionen, unabhängige Clients, geprüftes Cleanup und die exakten H1-Eingaben. Die kanonische Abnahme erfordert den gepinnten Finalizer und eine unabhängige Evidenzprüfung.

## Untersuchte Alternativen

Die vorhandenen nativen Receipts liefern die Vertrauensgrenze für Verkehr und Revisionsbindung.

## Implementierungsentscheidung

Sechs Parallelsequenzen synchronisieren Client und Origin. Zwei eigenständige Grenzfall-Runner werden zur Fortsetzung gesichert.

## Geänderte Dateien und Tests

Runtime-Sequenzen und Vertragsreader, Katalog und Schema, gezielte Tests und generierte Inventare sowie die eigenständigen P2- und Header-Runner.

## Befehle und Ergebnisse

Sechs frühere native Parallelproben und der Readback der Originalartefakte bestanden. Auf diesem Stand bestanden 24 Sequenztests, die CLI-Hilfe beider eigenständiger Runner und die generierten Inventarprüfungen.

## Sicherheitsauswirkung

Die Fixtures verwenden harmlose Daten auf Loopback. Native Beobachtungen behalten ihre Quell- und Cleanup-Anforderungen.

## Dokumentation und Runtime-Evidenz

Die früheren Header- und P2-Entwicklungsproben bestanden gegen Parent `9916d225`. Die beiden Framework-Runner dieses Stands brauchen noch einen Hostlauf.

## Nicht ausgeführte Prüfungen

Kanonische Laufabnahme, Capability-Freigabe und die Projektion der Transportartefakte sind offen.

## Einschränkungen und Restrisiko

Der Branch sichert einen Arbeitsstand. Die reguläre NGINX-H1-Auswahl kann die Fälle auf diesem Stand noch nicht freigeben.

## Finaler Diff- und Review-Status

Der Zwischenstand wird für die Fortsetzung nach der gewünschten Pause gesichert.
