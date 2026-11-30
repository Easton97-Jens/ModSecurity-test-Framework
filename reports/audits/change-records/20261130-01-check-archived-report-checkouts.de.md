# Archivierte Report-Checkouts prüfen

**Sprache:** [English](20261130-01-check-archived-report-checkouts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261130-01-check-archived-report-checkouts |
| UTC-Datum | 2026-11-30 |
| Framework-Basisrevision | `9f55598e5c8fcf22cf7c1d7f290a380d89bfc00d` |
| Issue oder Pull Request | Framework-Branch `codex/archive-generated-report-checks-20261130` zu Parent #462 |

## Motivation und Problemstellung

Connector-Checkouts können historische generierte Berichte in Git archivieren. Das reguläre Lint verlangte deren Ausgaben auch dann, wenn gepaarte Archivindizes sie bewusst ersetzten.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Archivauswahl betrifft die Report-Layout-Governance und die No-CRS-Dokumentkonsistenz des Frameworks. Quellregeln und registrierte Report-Metadaten bleiben Teil der Governance.

## Akzeptanzkriterien

Bei regulären Prüfungen gepaarte Archivindizes mit vollständig fehlendem Generated-Pfad akzeptieren. Quellprüfungen aktiv halten und fehlende Dateien bei strikter Evidenzprüfung ablehnen. Bei vorhandenem Ausgabepfad gilt die reguläre Governance.

## Untersuchte Alternativen

Eine allgemeine Lint-Ausnahme würde auch Quell-, Readiness- und Pfadprüfungen auslassen. Platzhalter würden erneut generierte Inhalte in einem bewusst archivierten Checkout ablegen.

## Implementierungsentscheidung

Der Archivmodus benötigt beide regulären Indexdateien und einen fehlenden Dateisystemeintrag am Generated-Pfad. Die Reportprüfungen melden, welche archivierten Ausgaben sie überspringen. Explizite strikte Prüfungen setzen Laufartefakte und Receipts voraus.

## Geänderte Dateien und Tests

Die beiden Report- und Dokumentprüfer sowie das gemeinsame Archivprädikat aktualisieren. Zwei gezielte On-Demand-Regressionen ergänzen, den geprüften Hash des Helfers im Inventar aktualisieren und das Definitionsarchiv mit seinem Generator neu erzeugen. Archiv- und Neuberichtsverhalten in beiden Testing-Leitfäden erklären.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Evidenz |
| --- | --- | --- | --- |
| `check-no-crs-doc-consistency.py` und `check-generated-report-layout.py --governance-only` | 0 | Beide bestanden am archivierten Checkout von Parent #462 mit dem Framework-Kandidaten. | Lokale Direktprüfungen |
| Gezielte Python-Methoden zur Report-Evidenzintegrität | 0 | Fünf bestanden, einschließlich gepaarter Indexdateien, fehlender Ausgaben, Quellregeln und strikter Ausgaberegeln. | Lokale Fixture-Prüfungen |
| `update-inventory-bindings.py --apply` und `--check` | 0 | Einen geprüften Helfer-Hash aktualisiert. Die Testauswahl blieb gleich. | Connector-Inventar |
| Parent `make report-governance` | 0 | Alle vier Fixtures zur Laufzeit-Pfadrichtlinie und die Archiv-Governance bestanden. | Parent #462 mit dem Framework-Kandidaten |
| `update-test-archive.py` und `update-test-archive.py --check` | 0 | Das neu erzeugte Archiv stimmt mit Inventar und On-Demand-Definitionen überein. | Framework-Testauswahlarchiv |

## Sicherheitsauswirkung

Symlinks an Indexpfaden und vorhandene Generated-Pfade behalten die normalen Prüfungen bei. Unzulässige Quell-URLs führen auch im Archivmodus zum Fehler. Der Archivstatus allein erfüllt die strikte Laufzeit-Evidenzprüfung nicht.

## Dokumentation und Runtime-Evidenz

Die gepaarten Testing-Leitfäden beschreiben Archivkonvention und explizite Neuberichts-Befehle. Die Änderung prüfte Struktur und Fixture-Verhalten ohne Connector-Laufzeitevidenz zu erheben.

## Nicht ausgeführte Prüfungen

Die historische Laufzeitmatrix und lokales Sonar wurden verschoben. Hosted CI prüft die veröffentlichte Framework-Revision.

## Einschränkungen und Restrisiko

Parent-Verbraucher benötigen einen separat geprüften Framework-Pin für dieses Verhalten. Bestehende explizite Generatorbefehle erzeugen neue Ausgaben zur Prüfung.

## Finaler Diff- und Review-Status

Der fokussierte Diff belässt die Berichtskonvention im zuständigen Framework-Modul. Der Framework-Draft dokumentiert Veröffentlichung, Reviews und CI.
