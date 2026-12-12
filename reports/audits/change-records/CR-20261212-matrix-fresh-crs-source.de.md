# Frische CRS-Quelle in Matrixjobs erhalten

**Sprache:** Deutsch | [English](CR-20261212-matrix-fresh-crs-source.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-matrix-fresh-crs-source |
| Datum (UTC) | 2026-12-12 |
| Basisrevision | `2b75cbc20eeed8a5b2d89cb8a281d38ef366091b` |

## Motivation und Problemstellung

Der Runtime-Snapshot stellte einen gemeinsamen CRS-Quellpfad wieder her. Der Matrix-Fetch benötigt einen frischen Upstream-Checkout.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Matrix-Scheduler und der Runtime-Cache-Wrapper verwenden die geprüfte CRS-Quelle des aktuellen Matrix-Batches.

## Akzeptanzkriterien

Jeder CRS-Batch erhält einen eigenen geprüften Checkout. Jobs erhalten nach dem Snapshot-Laden denselben Pfad. Ein fehlgeschlagener Fetch blockiert den Hostaufruf.

## Untersuchte Alternativen

Die gemeinsame Wiederverwendung des Checkouts widerspricht dem bestehenden Herkunftsvertrag für frische Quellen.

## Implementierungsentscheidung

Die vorhandene Vorbereitung für frische Quellen wird wiederverwendet. Beim Wiederherstellen des Pfads wird die Zugehörigkeit zum aktuellen Batch geprüft.

## Geänderte Dateien und Tests

Gezielte Tests prüfen die Übergabe und die Ablehnungspfade in Scheduler und Runtime-Wrapper.

## Befehle und Ergebnisse

Drei gezielte Regressionen bestanden mit einem exakten lokalen Parent-/Framework-Paar. Sie prüfen erfolgreiche Vorbereitung, Fetchfehler vor Dispatch und Snapshot-Übergabe mit Ablehnung fremder und verlinkter Pfade.

## Sicherheitsauswirkung

Die Prüfungen von Ursprung, Commit, Tag und Checkout bleiben vollständig wirksam. Die Übergabe weist Pfade außerhalb des ausgewählten Batches ab und der gemeinsame Komponentencache bleibt getrennt.

## Dokumentation und Runtime-Evidenz

Die Integration verwendet den kanonischen Matrix-Launcher und protokolliert das Fetchergebnis vor der Hostausführung.

## Nicht ausgeführte Prüfungen

Die abschließende native Matrix benötigt das integrierte Framework und den offiziellen Parent-Pin.

## Einschränkungen und Restrisiko

Der Branch baut auf der MRTS-Paketvorbereitung für Matrixjobs auf. Weitere Dispatchpfade und die vollständige Matrixabnahme behalten ihre eigenen Anforderungen.

## Finaler Diff- und Review-Status

Die Runtime-Änderung betrifft die dem Batch zugeordnete Quelle, ihre Prüfung und den protokollierten Fehlerweg.
