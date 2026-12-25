# Change Record

**Sprache:** [English](20261225-01-test-archive-refresh.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-01-test-archive-refresh |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `8f7c8b1c4fc62d6b2ec66fbb94baf84e95f9ed05` |
| Issue oder Pull Request | Der Pull Request, der diesen Nachweis enthält |

## Motivation und Problemstellung

#318 und #320 haben Testquellen geändert, aber
`test-selection-archive.generated.json` nicht neu erzeugt. Der Connector führt
`check-active-inventory` aus und vergleicht diese Datei mit den Testquellen.
Das Submodul-Update auf `8f7c8b1c` ist deshalb fehlgeschlagen. Die Prüfungen
des Frameworks haben es nicht bemerkt, weil sie dieses Ziel nur mit `make -n`
ausgeben.

## Betroffene Komponenten und Sicherheitsgrenzen

Es ändern sich eine generierte Datei und der Lint-Workflow. Tests, Runner und
Produktcode sind nicht betroffen.

## Akzeptanzkriterien

- `check-active-inventory` ist mit dem aktuellen `master` des Connectors und
  mit dem Connector-Pull-Request #607 erfolgreich.
- Der Lint-Workflow des Frameworks schlägt fehl, wenn das Archiv veraltet ist.

## Untersuchte Alternativen

Nur die Datei neu zu erzeugen, würde das Update reparieren. Die nächste
vergessene Neuerzeugung fiele aber wieder erst im Connector auf.

## Implementierungsentscheidung

- Das Archiv wird mit `update-test-archive.py` neu erzeugt.
- Der Schritt des Lint-Workflows, der die Inventarbindungen prüft, führt auch
  `update-test-archive.py --check` aus.

## Geänderte Dateien und Tests

- `connector_suite/reports/testing/test-selection-archive.generated.json`
- `.github/workflows/lint.yml`

Kein Test wurde hinzugefügt, entfernt oder abgeschwächt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Lauf-ID oder freigegebener Nachweispfad |
| --- | --- | --- | --- |
| `update-test-archive.py --check` auf der Basisrevision | 1 | Archiv weicht von den Testquellen ab | GitHub-Actions-Lauf 51761598453 |
| `update-test-archive.py --check` nach der Änderung | 0 | Archiv stimmt überein | lokal |
| `make check-active-inventory` mit beiden Connector-Ständen | 0 | Zweimal erfolgreich | lokal |

## Sicherheitsauswirkung

Keine.

## Dokumentation und Runtime-Evidenz

Dieser Nachweis liegt auf Englisch und Deutsch vor. Laufzeitnachweise wurden
nicht erhoben.

## Nicht ausgeführte Prüfungen

- Der geänderte Workflow-Schritt läuft zum ersten Mal im Pull Request.

## Einschränkungen und Restrisiko

Keine bekannt.

## Finaler Diff- und Review-Status

Diff, Leerzeichen und vorgemerkte Dateien wurden vor dem Commit geprüft.
