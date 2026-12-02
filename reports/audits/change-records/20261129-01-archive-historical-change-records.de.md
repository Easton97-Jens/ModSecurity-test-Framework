# Historische Change Records archivieren

**Sprache:** [English](20261129-01-archive-historical-change-records.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-01-archive-historical-change-records |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `853ee5486f8dfde6252499510426f8dd3d0b0020` |
| Issue oder Pull Request | Branch `codex/framework-reports-cleanup-20261129` |

## Motivation und Problemstellung

Ältere zweisprachige Change Records belegten im aktuellen Framework-Checkout 1.636.624 Bytes und 176 Dateien. Das Archiv hält diese Records auffindbar und reduziert die Dateizahl im Worktree.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Framework Change Records und deren Navigation. Das aktive Inventar und die Reportgeneratoren verwenden eigene Eingaben.

## Akzeptanzkriterien

Alle 88 englisch-deutschen Paare von Juli bis September 2026 archivieren, Git-Blob-IDs und Größen prüfen, einen navigierbaren Index in beiden Sprachen erhalten und die Framework-Dokumentationsprüfungen und Change-Record-Regressionstests bestehen.

## Untersuchte Alternativen

Die Ablage im Worktree erhält die lokalen Pfade aller historischen Paare. Die Archivierung in der veröffentlichten Basis-Revision verkleinert den Checkout und erhält die ursprünglichen Pfade innerhalb dieser Revision.

## Implementierungsentscheidung

Die feste Basis-Revision dient als historisches Archiv. Beide Indizes verlinken das archivierte Verzeichnis und jeden zuvor ausgewählten historischen Record. Das aktive Archiv enthält die Records ab Oktober sowie die bestehenden Vorlagen.

## Geänderte Dateien und Tests

`docs/change-traceability.md`, dessen deutsche Fassung und beide Record-Indizes aktualisieren. 176 Dateien archivieren und dieses Record-Paar ergänzen. Die vorhandenen Dokumentations- und Change-Record-Prüfungen decken die Änderung ab.

## Befehle und Ergebnisse

Die Befehle verwenden die Framework-eigene Python-3.15.2-Umgebung und das externe Laufverzeichnis.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `git ls-tree -rlz HEAD -- reports/audits/change-records` und GitHub-Tree-Abfrage per `gh api` | 0 | Lokales Git und GitHub lieferten für alle 176 Archivpfade dieselben Blob-IDs und Größen. | Obige Basis-Revision |
| `rtk make -j2 FRAMEWORK_ROOT="$PWD" CONNECTOR_ROOT="$PWD" BUILD_ROOT="$run_root/build" PYTHON="$python" check-documentation test-change-record-contract` | 0 | Dokumentationsprüfungen und vier Change-Record-Regressionstests bestanden. | `20261129-framework-reports-cleanup` |
| `git diff --check` | 0 | Whitespace-Prüfung bestanden. | Aufgaben-Worktree |

## Sicherheitsauswirkung

Die vorhandenen Record-Dateien bleiben bytegenau in der veröffentlichten Git-Historie. Die Navigation verweist auf genau diese Revision.

## Dokumentation und Runtime-Evidenz

Die englischen und deutschen [Record-Indizes](README.de.md#historische-records) erklären den Archivzugriff. Die lokalen Prüfungen validieren Dokumentation und Record-Struktur. Aus der Änderung folgen keine neuen Aussagen zum Connector-Laufzeitverhalten.

## Nicht ausgeführte Prüfungen

Connector-Laufzeittests und Reportgenerierung liegen außerhalb dieser Archivierung.

## Einschränkungen und Restrisiko

Flache Klone benötigen die festgeschriebene Revision für den lokalen Abruf archivierter Dateien. Lokale Werkzeuge, die Record-Pfade aus der Zeit vor Oktober verwenden, können diese Dateien aus der archivierten Revision lesen.

## Finaler Diff- und Review-Status

Der Archivumfang wurde im separaten Framework-Worktree geprüft. Der zugehörige PR dokumentiert die Veröffentlichung und den CI-Status.
