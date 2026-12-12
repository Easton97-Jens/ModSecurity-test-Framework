# Workflow-Umgebung in lokalen Updater-Tests verwenden

**Sprache:** [English](CR-20261212-updater-workflow-env.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-updater-workflow-env |
| Datum (UTC) | 2026-12-12 |
| Basis-Revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation und Problemstellung

Die lokalen Git-Tests lesen Resolver- und Checkout-Schritte aus dem Parent-Workflow. GitHub Actions stellt den Schritten zusätzlich die Workflow-Umgebung bereit.

## Betroffene Komponenten und Sicherheitsgrenzen

Die lokalen Resolver- und Checkout-Fixtures starten die geprüften Parent-Shellschritte mit lokalen Testrepositorys.

## Akzeptanzkriterien

Dieselben Fälle bestehen mit dem aktuellen Workflow und mit dem Kandidaten, der Validierungskonstanten gemeinsam verwendet.

## Untersuchte Alternativen

Die Umgebung stammt aus dem getesteten Workflow. Änderungen an Workflow-Variablen gelangen dadurch in die Testausführung.

## Implementierungsentscheidung

Beide lokalen Shell-Fixtures laden die Workflow-Umgebung und verwenden anschließend ihre expliziten lokalen Vorgaben.

## Geänderte Dateien und Tests

Lokaler Git-Test, Inventarbindungen und generiertes Spezialtestarchiv.

## Befehle und Ergebnisse

Alle 13 Updater-Tests bestanden gegen Parent `dae4edfa` und den Kandidatenworkflow. Inventar- und Archivgeneratoren sowie ihre `--check`-Aufrufe bestanden.

## Sicherheitsauswirkung

Fixture-Pfade und Mock-Antworten behalten explizite lokale Werte. Die Publisher-Prüfungen verwenden weiterhin schreibgeschützte Stubs.

## Dokumentation und Runtime-Evidenz

Die Tests verwenden echte lokale Repositorys und prüfen fehlerhafte Refs, Commit-Abstammung und Publisher-Identität.

## Nicht ausgeführte Prüfungen

Die Produktabnahme am Host liegt außerhalb dieser Änderung des Testaufbaus.

## Einschränkungen und Restrisiko

Die Prüfungen decken den Updater-Shell-Vertrag und seine lokalen Fixtures ab.

Framework-CI und Sonar müssen den vorgeschlagenen Stand bestätigen.

## Finaler Diff- und Review-Status

Die geerbte Umgebung stammt aus dem getesteten Workflow. Die lokalen Fixture-Werte haben weiterhin Vorrang.
