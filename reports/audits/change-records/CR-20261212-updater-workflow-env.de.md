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

**Integrationsprüfung:**

Der PR wurde mit Framework-`master` auf `a6528e5adf0edba2809fba91601a121ff59c96d7` zusammengeführt. Beide Konflikte betrafen generierte Dateien: Die aktuelle Inventarauswahl aus master wurde erhalten, ihr Updater-Quelldigest mit `update-inventory-bindings.py --apply` aktualisiert und das Spezialarchiv mit `update-test-archive.py` neu erzeugt. Die Regression für Dokumentprojektionen aus master bleibt im zusammengeführten Modul erhalten.

Alle 14 Updater-Tests bestanden gegen den unveränderten externen Parent-Checkout `2f74f9b1294aeb66b375c9b68b4b041a8ded4704`. Beide Generatoraufrufe mit `--check` und `git diff --check` bestanden. Diese lokalen Prüfungen verwendeten die isolierte Framework-Umgebung mit Python 3.12.16 und der gepinnten PyYAML-Abhängigkeit; sie ersetzen weder den kanonischen CI-Lauf mit Python 3.15.1 noch die SonarCloud-Analyse des aktuellen Heads. Parent-Dateien und MRTS-Quellen wurden nicht geändert; der Framework-Gitlink im Parent bleibt unverändert.
