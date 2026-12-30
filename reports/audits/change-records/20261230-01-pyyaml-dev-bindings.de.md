# Change Record

**Sprache:** [English](20261230-01-pyyaml-dev-bindings.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-01-pyyaml-dev-bindings |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | Dependabot-Head `0145952e28e61effa16888a30fa72b598e1478c2`; der Integrator hat die konfliktfreie Integration der Framework-Revision `0a5bc7175515bc6478253b55bbec225be2fd878c` von `rust` vorbereitet. |
| Issue oder Pull Request | [Framework-PR #341](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/341), Zielbranch `rust`. |

## Motivation und Problemstellung

PR #341 deklariert bereits `PyYAML>=6.0.5,<7` in den Entwicklungsanforderungen
am Repository-Root und `PyYAML==6.0.5` in denen der Suite. Die Quellbindung der
Suite-Deklaration beschrieb noch deren vorherige Bytes. Der kanonische Check
vor der Aktualisierung reproduzierte genau diesen Digest-Drift.

## Betroffene Komponenten und Sicherheitsgrenzen

Diese Wartung aktualisiert Framework-eigene Metadaten und dieses Record-Paar.
Die bestehende Source-Map ordnet den logischen Pfad `requirements-dev.txt`
der Datei `connector_suite/requirements-dev.txt` zu. Parent und MRTS erhalten
keine Schreibzugriffe. Die Autoren verwendeten die tatsächliche Parent-Revision
`659f7956bb239c467f4b0790c67ec5343a1ff471` als expliziten, ausschließlich
lesbaren externen Quellkontext; alle 79 Legacy- und 312 Rust-Produktpfade
sind dort vorhanden.

## Akzeptanzkriterien

Der ursprüngliche Digest-Check muss vor der Wartung fehlschlagen; die sechs
offiziellen Autoren-/Prüfaufrufe müssen danach bestehen. Fallmitgliedschaft,
Selektoren, Budgets, Definitionslisten, Quellmitgliedschaft und Dateimodi
müssen unverändert bleiben. Das Record-Paar muss vor der Auslieferung die
Dokumentationsprüfung im eigenständigen Framework-Kontext bestehen.

## Untersuchte Alternativen

Die bestehenden kanonischen Autoren aktualisieren die genaue Digest-Kette
ohne manuelle JSON-Änderungen. Auswahl, Quellen oder Dependency-Locks müssen
für diese Integration einer Entwicklungsdeklaration nicht geändert werden.

## Implementierungsentscheidung

Der Legacy-Binding-Autor erneuerte ausschließlich den Digest der
Suite-Anforderungen. Der Rust-Binding-Autor erneuerte danach seinen bestehenden
Verweis auf das Legacy-Inventar. Der Archivgenerator änderte ausschließlich
`inventory_sha256`. Alle übrigen Inventar- und Archivfelder stimmen mit dem
Snapshot vor der Aktualisierung überein.

## Geänderte Dateien und Tests

- `connector_suite/config/testing/active-cases.json`: ein Requirements-Digest.
- `connector_suite/config/testing/active-cases.rust-v1.json`: ein abgeleiteter Inventar-Digest.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: abgeleiteter Inventar-SHA.
- Dieses englisch-deutsche Change-Record-Paar.

Testdefinitionen und Assertions wurden nicht geändert. Der reine Quellvergleich
erhielt 92 Legacy-Fälle in 70 Ausführungen, 2.364 Legacy-Offlinefälle in 1.015
Einträgen, 13 Rust-Kernfälle/-ausführungen und einen Rust-Spezialistenfall.
Das Archiv behält 9.832 On-Demand-Definitionen und 742 Quelldatensätze;
die Bytes aller 742 Quelldateien sind identisch. Native-Quelllisten und
Fallquelllisten bleiben unverändert.

## Befehle und Ergebnisse

`PYTHON` bezeichnet die vorhandene Framework-eigene CPython-3.15.3-Umgebung.
`TEST_ROOT` und `FRAMEWORK_ROOT` wählen den Integrationscheckout; `PYTHONPATH`
enthält diesen Checkout und dessen `connector_suite`. Die folgenden Befehle
rufen Skripte unter `connector_suite/modsecurity_connector_ci/tools/` auf.
Logs und Quellvergleiche gehören zum privaten Lauf
`merge-rust-prs-20261230/pyyaml341`.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `update-inventory-bindings.py --inventory connector_suite/config/testing/active-cases.json --check`, vor der Aktualisierung | 1 | Ausschließlich Drift an `requirements-dev.txt`; `INVENTORY_BINDINGS_DRIFT`. | `01-red-legacy-check.log` |
| `update-inventory-bindings.py --inventory connector_suite/config/testing/active-cases.json --apply` | 0 | Ein Requirements-Binding aktualisiert. | `02-apply-legacy.log` |
| `update-inventory-bindings.py --inventory connector_suite/config/testing/active-cases.rust-v1.json --apply` | 0 | Ein abgeleitetes Legacy-Inventar-Binding aktualisiert. | `03-apply-rust.log` |
| `update-test-archive.py` | 0 | Archiv mit seinem offiziellen Autor regeneriert. | `04-generate-archive.log` |
| `update-inventory-bindings.py --inventory connector_suite/config/testing/active-cases.json --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `05-check-legacy.log` |
| `update-inventory-bindings.py --inventory connector_suite/config/testing/active-cases.rust-v1.json --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `06-check-rust.log` |
| `update-test-archive.py --check` | 0 | Archiv entspricht den aktuellen Inventar-/Quelleingaben. | `07-check-archive.log` |
| Reiner JSON-, Quellhash- und Modusvergleich | 0 | Exakt erlaubte Digest-Kette; alle übrigen Felder erhalten. | `metadata-preservation.json` |

Das abschließende `make check-documentation` läuft im eigenständigen
Framework-Kontext ohne `CONNECTOR_ROOT` und `PROJECT_ROOT`. Sein beobachteter
Exit-Status und die finalen Dateihashes stehen im Auslieferungsbeleg.

## Sicherheitsauswirkung

Es wurde keine Security-Remediation durchgeführt. Bestehende Quellzulassung
und Validierung bleiben wirksam.

## Dokumentation und Runtime-Evidenz

Dieses englisch-deutsche Paar dokumentiert dieselbe Metadatenänderung und
Dependency-Grenze. Connector-Runtime- oder Lifecycle-Evidenz wurde nicht erfasst.

## Nicht ausgeführte Prüfungen

Unit-Suiten, Native-/Host-/C++-Ausführung, Dependency-Installation sowie Netz-
oder Scannerläufe lagen außerhalb dieser Hashwartung. Gehostete CI und
Mergestatus prüft der Integrator separat.

## Einschränkungen und Restrisiko

PyYAML 6.0.5 ist eine Deklaration für Entwicklungsanforderungen und keine lokale
Runtime-Qualifikation. Beide unveränderten CI-Lock-Kontexte wählen weiterhin
PyYAML 6.0.3; auch die vorhandene lokale Framework-Umgebung enthält 6.0.3.
Neue Locks, Artefaktauflösung oder 6.0.5-Kompatibilität werden nicht behauptet.
Digest-Konsistenz belegt Quellidentität statt Connector-Verhalten.

## Finaler Diff- und Review-Status

Der reine Quellvergleich bestätigt exakt die drei erlaubten
Metadatenfeldänderungen, erhaltene Modi und unveränderte Auswahl-/Definitionsdaten.
Die zwei neuen Records verwenden Repository-Template und Companion-Links.
Abschließende Whitespace-, Dokumentations- und Prüfungen der eingefrorenen
Quellen stehen im Auslieferungsbeleg. Commit, Push und Merge übernimmt der
Integrator; dieser Record behauptet keine dieser Aktionen und keine Änderung
des Parent-Gitlinks.
