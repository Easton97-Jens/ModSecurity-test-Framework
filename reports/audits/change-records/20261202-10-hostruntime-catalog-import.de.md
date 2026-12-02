# Hostruntime-Import auf Receipt-Aufnahme begrenzen

**Sprache:** Deutsch | [English](20261202-10-hostruntime-catalog-import.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-10-hostruntime-catalog-import |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `53498a1` |
| Issue oder Pull Request | Framework PR #220 |

## Motivation und Problemstellung

Die HAProxy-Receipt-Erweiterung lud beim Import des allgemeinen No-CRS-Katalogs sofort Runtime-Helper der Connector-Suite. Eigenständige CRS-Validierung und portable CRS-Maintenance-Fixtures stellen absichtlich nur die Framework-Wurzel bereit und enthalten connector_suite nicht. Ihr Import scheiterte mit ModuleNotFoundError vor den eigentlichen Vertragsprüfungen; Lint in PR #220 zeigte diese Integrationsregression.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Katalogfinalizer und isolierte Importkontext-Regression. Echte Hostruntime-Receipt-Aufnahme, Pfadschutz und Validierung bleiben Framework-eigen. Parent-Produktquellen und Gitlink bleiben unverändert; MRTS bleibt nur lesend.

## Akzeptanzkriterien

Eigenständige und portable CRS-Verbraucher müssen den Katalog ohne Runtime-Abhängigkeiten der Connector-Suite importieren können. Die Aufnahme zweier echter Receipts muss weiter den vollständigen ursprünglichen Validator ausführen und ungültige, fremde oder widersprüchliche Belege ablehnen. Bestehende CI-Vertragstests und fokussierte Receipt-/Collector-Prüfungen müssen bestehen.

## Untersuchte Alternativen

connector_suite jedem Aufrufer hinzuzufügen würde portable Fixtures ohne dieses Verzeichnis nicht reparieren und den Abhängigkeitsvertrag erweitern. Unterdrückte Importfehler bei Receipt-Aufnahme könnten erforderliche Validierung verbergen. Der Import des optionalen Runtime-Helpers erst bei tatsächlich vorhandenen Receipts erhält die Grenze.

## Implementierungsentscheidung

Der Katalog importiert hostruntime_receipt erst, nachdem genau zwei gelieferte Receipt-Datensätze vorliegen. Bestehende Receipt-Validierung, Fall-/Statusbindung, Identitätsprojektion und Hashberechnung werden unverändert ausgeführt. Katalogplanung und reine CRS-Imports laden den Helper nicht.

## Geänderte Dateien und Tests

no_crs_baseline.py und test_catalog_import_context.py sowie betroffene generatorverwaltete Bindungen/Archiv und dieses EN/DE-Paar. Die Regression startet einen frischen isolierten Python-Prozess nur mit Framework-Wurzel, lädt den echten Katalog und prüft, dass weder Runtime-Receipt-Modul noch Connector-Runtime-Paket importiert wurden.

## Befehle und Ergebnisse

Die ursprünglichen zwei CI-Vertragspfade reproduzierten den Importfehler vor der Korrektur. Nach der Korrektur bestanden beide ursprünglichen CI-Pfade und die isolierte Importregression 3/3 Tests; die zwei vollständigen CI-Module bestanden 39/39 Tests. Generator-, Dokumentations- und Lintergebnisse liegen unter externer Run-ID chat05-hostruntime-ci-import-20261202. Der fokussierte Hostruntime-/Collector-/Exact-Reuse-/Importsatz bestand 95 Tests: 92 bestanden und 3 bestehende Kontext-Skips.

## Sicherheitsauswirkung

Keine Validierungsausnahme wird abgefangen oder zu PASS umgewandelt. Bei tatsächlicher Receipt-Aufnahme schlagen Runtime-Import- und Validierungsfehler weiter durch. Identitäts-, Artefakt-, Prozess- und Cleanup-Prüfungen bleiben unverändert.

## Dokumentation und Runtime-Evidenz

Dieser Record hat einen vollständigen englischen Begleiter. Die Änderung betrifft das Laden von Python-Abhängigkeiten und Validierungswerkzeuge; sie behauptet keine neue Connector-Runtime oder Fähigkeit.

## Nicht ausgeführte Prüfungen

Dieser Worker führte keine Host-/Buildausführung, vollständige aktive Suite, lokalen Sonar-Scan/Hooks, Remote-Push oder Merge aus. Lokaler Sonar-Scan/Hooks wurden vom Nutzer für diese Implementierung ausgenommen; CI-/Cloud-Gates bleiben bei der Koordination.

## Einschränkungen und Restrisiko

Finalisierung mit Receipts braucht weiter installierte Runtime-Helper der Connector-Suite. Die Änderung entfernt eine unnötige Abhängigkeit für reine Katalogverbraucher; sie paketiert oder ersetzt die Runtime-Helper nicht.

## Finaler Diff- und Review-Status

Der isolierte Taskzweig enthält nur die zugewiesene Framework-Korrektur, Regression, generierte Artefakte und gepaarte Records. Finale Prüfungen und lokaler Commit stehen im externen Bericht; Aggregate-Integration und Auslieferung bleiben bei der Koordination.
