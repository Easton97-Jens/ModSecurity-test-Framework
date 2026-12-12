# MRTS in der Buildwurzel jedes Matrixjobs vorbereiten

**Sprache:** [English](CR-20261212-matrix-mrts-job-package.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | CR-20261212-matrix-mrts-job-package |
| UTC | 2026-12-12 |
| Framework-Basis | `791b980f` |

## Motivation und Problemstellung

Die Matrix bereitete MRTS in einer gemeinsamen Buildwurzel vor. Der Paketpfad ging beim Ende der Vorbereitungsshell verloren. Der Hostjob wechselte in seine eigene Buildwurzel und erwartete dort ein prüfbares Paket.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt Paketerzeugung, Job-Dispatch, Paketprüfung und Runner-Fixtures. Der gepinnte MRTS-Checkout liefert schreibgeschützte Eingaben.

## Akzeptanzkriterien

Das Paket liegt in der Buildwurzel des ausgewählten Jobs. Der Host übernimmt den Pfad erst nach bestandener Vorbereitung und prüft das Paket vor der portspezifischen Materialisierung.

## Untersuchte Alternativen

Der Paketprüfer bindet die Pfade an die aktuelle Buildwurzel. Ein gemeinsames Paket würde eine eigene Autorität für beide Wurzeln erfordern. Die Vorbereitung pro Job verwendet den vorhandenen Pfad- und Prüfvertrag.

## Implementierungsentscheidung

Der Job erzeugt das Korpus nach dem Anlegen seiner Buildwurzel und übergibt Paketpfad und Vorbereitungsstatus an den Host. Ein Vorbereitungsfehler wird im Joblog erfasst und beendet den Dispatch vor dem Hoststart.

## Geänderte Dateien und Tests

Matrix-Dispatcher, Scheduler-Fixtures und das daraus generierte Spezialtestarchiv.

## Befehle und Ergebnisse

Die gezielten Dispatch- und Negativkontrollen bestanden. Das echte gepinnte Korpus-Paket bestand separat die Vorbereitung und Manifestprüfung. Ein Timeout-Regressionstest der breiteren lokalen Scheduler-Suite scheiterte auf dem unveränderten Pin und auf dem Kandidaten gleich.

## Sicherheitsauswirkung

Das Paket bleibt unter der geprüften Buildwurzel des Jobs. Der Host verifiziert sein Manifest vor der eigenen Materialisierung.

## Dokumentation und Runtime-Evidenz

Die Prüfungen belegen Paketvorbereitung und Dispatch. Die native Abnahme einer MRTS-Matrixzelle benötigt ihren eigenen Lauf.

## Nicht ausgeführte Prüfungen

Integration, offizieller Parent-Pin und vollständige native MRTS-Zellen stehen aus.

## Einschränkungen und Restrisiko

Die CRS-Quellbindung und die MRTS-Einstiegspunkte der drei offenen Connector-Routen haben eigene Runnerlücken.

## Finaler Diff- und Review-Status

Die Scheduler-Fixtures ersetzen ausschließlich die Paketerzeugung für die Timing-Tests. Der Produktlauf verwendet weiterhin den gewöhnlichen Paketprüfer.
