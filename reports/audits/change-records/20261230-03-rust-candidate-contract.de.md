# Change Record

**Sprache:** [English](20261230-03-rust-candidate-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-03-rust-candidate-contract |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | `78b315011089482e9e2f1d2b6062bb5989876d4d` |
| Issue oder Pull Request | Integration der Rust-Kandidatenvertragstests; die Auslieferung übernimmt der Integrator. |

## Motivation und Problemstellung

Updater-Lauf `52697203689` wendete retirierte C-NGINX-Anforderungen auf das
Rust-Produkt an. Die getrennte Parent-Korrektur ergänzt explizite
Produktauswahl bei erhaltenem Legacy-Standard. Framework-Tests und ihre
kanonischen Quellmetadaten decken diese Trennung nun gegen die tatsächlichen
Parent-Quellen ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Die eingefrorenen Eingaben sind
`connector_suite/modsecurity_connector_tests/test_verify_framework_candidate_contract.py`
und `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`.
Ihre SHA-256-Werte lauten entsprechend
`80483330ccde278d6fef861e60010a6f12b9b35f2bec662fa426c8f784b426cb` und
`17cb9150f9303630785a6458822eff12b562133c5f33aec03e1092a29664d85b`.

Der explizite, nur lesbare Produktkontext ist Parent
`adf2e28fcb74a407b0476d755607bcc68802e50f` mit geprüftem Arbeitsstand von
Validator und Workflow. Parent-Implementierung/-Dokumentation und
Framework-Tests/-Metadaten erhalten getrennte Commits und Auslieferung.
MRTS und alle Gitlinks/Pins bleiben unverändert.

## Akzeptanzkriterien

Die sechs eingegrenzten Rust-Tests, zehn Legacy-Git-Kontexttests und drei
statischen Updater-Tests müssen tatsächliche Ergebnisse ausweisen.
Kanonische Metadatenprüfungen müssen bestehen und 70 Legacy-Ausführungen/92
Standardfälle, 2.364 Offlinefälle, Rust mit 13 Kernfällen und einem
Spezialistenfall sowie alle Quellindizes 0–435 erhalten. Alle bestehenden
Archivdefinitionen und 742 Quellmitgliedschaften bleiben erhalten;
Erweiterungen werden aus den eingefrorenen Quellen tatsächlich ermittelt.

## Untersuchte Alternativen

Veraltete C-Workflow-Erwartungen würden die Rust-Route falsch beschreiben.
Abgeschwächte Quellzulassung oder manuelle generierte Metadaten würden
beabsichtigte Quelländerungen verbergen. Die gewählten Tests behalten alte
Assertions bei und verwenden bestehende kanonische Autoren für die Metadaten.

## Implementierungsentscheidung

Sechs neue Rust-Methoden decken positive Auswahl vor/nach der Pinsynchronisierung,
Ablehnung abweichender NGINX-Tupel, aktive Cargo-/offizielle `ngx-rust`-Lock-Identität,
committed Basis/fehlende Common-Daten, passive Kandidaten-/CLI-Auswahl und
bestehende Framework-/MRTS-Pinguards ab. Maßgeblich ist der unveränderliche
Common-Blob aus dem Gitlink des committed Parent-`HEAD`, niemals Kandidatendaten
oder der aktualisierte Lock. Kein NGINX-Release wird geändert.

Der Testbeleg erhält alle 53 alten Funktions-ASTs und 39 alten Testmethoden in
der Verifier-Testquelle. Die Workflow-Testquelle behält 72 von 74 alten
Funktions-ASTs unverändert und alle früheren AST-Teile innerhalb der zwei
bearbeiteten Funktionen. Bestehende Negativtabellen und alle alten Methoden
bleiben erhalten; keine Skips oder Mocks wurden eingeführt. Die drei
Updater-Prüfungen prüfen außerdem expliziten Resolveroutput,
Validierungs-/Veröffentlichungsrouting und die unveränderten sechs
Produktionspfade.

Offizielle Autoren erneuerten zwei Legacy-Quelldigests, das abgeleitete
Rust-Inventar-Binding und die Inventar-/Quelldigests des Archivs. Das generierte
Archiv enthält nun 9.838 Definitionen: alle bisherigen 9.832 und genau sechs
neue Rust-Methoden. Die Quellmitgliedschaft bleibt 742; es wurde kein
automatischer Fall ergänzt.

## Geänderte Dateien und Tests

Der Testowner änderte ausschließlich die zwei oben genannten eingefrorenen
Testdateien. Dieses Metadaten-/Dokumentationspaket aktualisiert
`connector_suite/config/testing/active-cases.json`,
`connector_suite/config/testing/active-cases.rust-v1.json`,
`connector_suite/reports/testing/test-selection-archive.generated.json`
und dieses Companion-Record-Paar. Die Metadatenaufgabe ändert keine
Requirements, CI-Locks, Source-Map oder weitere Test-/Produktquellen.

## Befehle und Ergebnisse

Die Testowner-Evidenz ist im Beleg mit SHA-256
`eedaebd2abfd71eca6b34d675dc75394981790eabc1d3950643a7410b03ccb4b`
eingefroren. Das tatsächliche RED zeigte die fehlende Produkt-API an der
unveränderten Parent-Basis; dieselben positiven Test-/Fixture-ASTs wurden
für GREEN verwendet. Ein anfänglicher statischer Freigabedigestfehler
bleibt von der erfolgreichen Wiederholung getrennt erhalten.

| Befehl oder Prüfung | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Eingegrenzter Git-Kontextlauf des Testowners | 0 | 16 PASS: zehn Legacy und sechs Rust. | `GREEN-1.log` |
| Finale drei statische Updater-Tests des Testowners | 0 | Drei PASS nach Freigabeaktualisierung für die exakten Quellen. | `GREEN-static-v2.log` |
| Ruff- und AST-Prüfungen beider Dateien durch den Testowner | 0 | Beide Dateien bestehen jeweils beide Prüfungen. | Eingefrorener Testbeleg |
| Legacy `update-inventory-bindings.py --check`, vor der Aktualisierung | 1 | Drift exakt an den zwei geprüften Testdigests. | `01-red-legacy-check.log` |
| Legacy und Rust `update-inventory-bindings.py --apply` | 0 | Zwei Quelldigests und ein abgeleitetes Inventar-Binding aktualisiert. | `02-apply-legacy.log`, `03-apply-rust.log` |
| `update-test-archive.py` | 0 | Tatsächlich 9.838 Definitionen und 742 Quelldatensätze. | `04-generate-archive.log` |
| Legacy und Rust `update-inventory-bindings.py --check` | 0 | Beide `INVENTORY_BINDINGS_VERIFIED`. | `05-check-legacy.log`, `06-check-rust.log` |
| `update-test-archive.py --check` | 0 | Archiv entspricht aktuellem Inventar und Definitionen. | `07-check-archive.log` |
| Vollständiger JSON-/Quell-/Modus-Erhaltungsvergleich | 0 | Nur geprüfte Digestfelder und sechs Archivdefinitionen unterscheiden sich. | `metadata-preservation.json` |

Die sechs Autoren-/Prüfaufrufe verwenden vorhandenes Framework-eigenes CPython
3.15.3, explizites `TEST_ROOT`/`FRAMEWORK_ROOT`, den obigen tatsächlichen
Parent-Kontext und die jeweiligen kanonischen `--inventory`-Pfade.
Die Skripte liegen unter `connector_suite/modsecurity_connector_ci/tools/`.
Privater Lauf: `merge-rust-prs-20261230/candidate-contract/metadata-docs`.
Das finale eigenständige `make check-documentation` führt seine fünf Komponenten
ohne `CONNECTOR_ROOT` oder `PROJECT_ROOT` aus; Ergebnisse und finale Hashes
stehen im Auslieferungsbeleg. Dieser Worker wiederholte die gelieferten
Unit-Tests nicht.

## Sicherheitsauswirkung

Dies sind eingegrenzte Produktvertragsregressionen und Quellmetadatenwartung.
Bestehende Ablehnungsprüfungen bleiben wirksam; Connector-Bewertung oder
Remediation werden nicht behauptet.

## Dokumentation und Runtime-Evidenz

Dieser englisch-deutsche Record und der separat verantwortete Parent-Record
beschreiben ihre jeweiligen Ebenen. Die gelieferte tatsächliche Parent-CLI-Probe
lieferte `status=verified` für das unveränderte Tupel `release-1.31.11`.
Weder diese Probe noch statische Tests oder generierte Metadaten belegen
Host-/Native-/Runtime-Qualifikation.

## Nicht ausgeführte Prüfungen

Die 29 erhaltenen Captured-Parent-Copy-Testmethoden wurden in diesem
begrenzten Lauf nicht ausgeführt. Dieser Metadatenworker führt keine weiteren
Unit-, Host-/Native-/C++-Suiten, Installation, Netzoperation oder Scanner aus.
Coverage-Prozentsatz, gehostetes CI-Ergebnis oder Mergestatus werden nicht
behauptet.

## Einschränkungen und Restrisiko

Der separate vollständige Parent-Validator-Ruff-Lauf bleibt FAIL mit sieben
identischen bestehenden Diagnosen und ohne neue Diagnosen; das Ruff-PASS der
zwei Framework-Dateien ist eine andere Prüfung. Quell- und lokale
Vertragskonsistenz belegen weder Veröffentlichung durch den gehosteten Updater
noch Connector-Verhalten. Jedes Repository benötigt eigene finale Prüfung
und Auslieferung.

## Finaler Diff- und Review-Status

Der vollständige Vergleich erhält alle Auswahl-/Budgetfelder, bestehende
Definitions-IDs/-Reihenfolge und sämtliche 742 eingefrorenen Quelldateien
bytegleich. Bestehende Metadatenmodi bleiben 0644; beide neuen Records verwenden
0644. Exakte Digests, kompakte Diffs sowie Dokumentations-/Whitespace-Ergebnisse
stehen im eingefrorenen Auslieferungsbeleg. Git-Diff-Review, Commit, Push und
Merge übernimmt der Integrator; dieser Record behauptet keine dieser Aktionen
und kein Parent-Gitlink-Update.
