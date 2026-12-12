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

Die Integration vom 2026-12-12 enthält die CRS-Übergabe aus PR #273 und Framework-Master `85e15ede0b4399a980b7baaaa543bf9b79e7ec98`; das generierte Spezialarchiv wurde aus den zusammengeführten Quellen erneuert. Mit isoliertem Python 3.15.1 und hash-gepinntem PyYAML 6.0.3 bestanden sowohl die MRTS-Vorbereitungsfehler- als auch die CRS-Fetchfehler-Kontrolle: Fehlgeschlagene Vorbereitung verhindert den simulierten Host-Dispatch. Das Snapshot-Übergabe-Fixture wurde übersprungen, weil der unveränderte Parent-Gitlink eine andere Framework-Revision auswählt. Ein breiteres Scheduler-Fixture wurde in dieser Umgebung nicht fertig und abgebrochen; es zählt nicht als bestanden. Shell-Syntax und der gepinnte Ruff-Check auf ungenutzte Importe bestanden. Diese Prüfungen qualifizieren keine native Matrixzelle; CI und SonarCloud des aktuellen Heads bleiben erforderlich.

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
