# Verträge der Parent-Rust-Updater-Route

**Sprache:** [English](20261228-01-rust-updater-route-contracts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261228-01-rust-updater-route-contracts |
| UTC-Datum | 2026-12-28 |
| Framework-Basisrevision | `42f34b33aeec5751ebc6829edf23996f11f3d23f` |
| Issue oder Pull Request | Root-Draftbranch `codex/rust-updater-contract-20261228`, Ziel `rust`; externe Abhängigkeit Parent #628 |

## Motivation und Problemstellung

Der Parent-Updater benötigt neben seiner bestehenden Master-Route eine explizite
offizielle Rust/Rust-Route. Die wiederverwendbaren Tests gehören ins Framework.
Der ursprüngliche Resolver wählt selbst bei gewünschtem Rust den Master-Stand;
der alte statische Workflowvertrag fordert Master-only-Zulassung und
Defaultbranch-Checkouts.

## Betroffene Komponenten und Sicherheitsgrenzen

Der unabhängige Framework-Draft ändert ein bestehendes Updater-Testmodul,
dessen generatorverwaltetes Spezialistenarchiv, dieses Record-Paar und den
Entwicklungsleitfaden. Das getrennte statische Updatermodul bleibt unverändert.
Die Parent-Workflowänderungen sind
eine separat verantwortete und gelieferte externe Abhängigkeit. Parent-Gitlink
und Pins, aktiver Migrationsworktree und echte MRTS-Quellen bleiben durch diese
Framework-Arbeit unverändert.

## Akzeptanzkriterien

Tatsächlichen ausgewählten Workflowshellcode gegen lokales Git ausführen: richtigen
offiziellen Master/Rust-Ref wählen, geschützte Validate-only- und Repair-Zulassung
erhalten, beide Folgejobs an dieselbe tatsächliche Parent-Baseline binden, Drift
ablehnen und Rust ausschließlich über einen frischen normalen Branch-Push
zulassen. Bestehende Master-Identitäts-/Ancestryregressionen und den unabhängigen
statischen Workflowvertrag erhalten.

## Untersuchte Alternativen

Parent-eigene Kopien von Framework-Tests würden die Eigentumsgrenze überschreiten.
Reine Stringprüfungen würden weder Git-Auswahl noch Pushverhalten belegen.
Deshalb erweitert die Umsetzung die bestehenden echten lokalen Git-Fixtures.

## Implementierungsentscheidung

Sechs Funktionstests führen Route, Capture, Folgeverifikation und finalen
Pushblock aus dem explizit gewählten Parent-Workflow aus. Getrennte lokale Refs
und tatsächliche Fixture-Commits machen eine falsche Auswahl sichtbar. Der
finale Rust-A-Push schreibt ausschließlich in eine private Bare-Fixture; der
Auth-Setup-Stub kann nichts auf GitHub publizieren. Rust-B/C-Zustände müssen vor
jedem Push scheitern. Die vorhandene Master-State-C-Fixture liest den tatsächlichen
`master:0:true`-Zweig des ausgewählten Workflows.

## Geänderte Dateien und Tests

`test_update_submodules_local_git.py` ergänzt die sechs ausführenden Verträge
und erhält sämtliche vorhandenen Tests. Die EN/DE-Entwicklungsleitfäden
dokumentieren ausdrückliche On-demand-Ausführung. Das Spezialistenarchiv wird
ausschließlich mit seinem bestehenden Generator aktualisiert. Die vorhandene
`test_ci_security_workflows.py` ist weiterhin unverändert: Die automatische
Freigabeprüfung lehnte beide vorgeschlagenen Vertragsanpassungen ab. Die nicht
angewendete Vorlage bleibt privat zur ausdrücklichen Prüfung erhalten.

## Befehle und Ergebnisse

Die vorhandene Framework-Python-3.15.3-Umgebung läuft mit explizitem `TEST_ROOT`,
`CONNECTOR_ROOT`, `CONNECTOR_REVISION`, Adapter-Importpfad und privatem
Temporärspeicher. Die ausgewählte Parent-Basis ist
`4348834dbeb4deaf400981abe203be2010ee5fdd`; die korrigierten Workflowbytes haben
SHA-256 `5fa603148162d38d5718a19d470b32071dcec9ec977ac1dd9c91abc6d95ee393`.
Dies sind Arbeitsbaumtests und keine Behauptung über einen neuen unveränderlichen
Parent-Commit. Belege liegen unter dem genehmigten
`RootRUN/rust-dependency-updater-20261228/framework-contracts`.

Root hat dieselben Workflowbytes später im veröffentlichten Parent-Codecommit
`d305b3c7870a49f07ae1d3a123999d382f05cd58` und reinen Reader-Folgecommit
`c157a61dcdf7e9d1ba565aeed60d22c082ae56ec` bestätigt,
[Draft-PR #628](https://github.com/Easton97-Jens/ModSecurity-conector/pull/628).
Dieser Quellenabgleich bezeichnet die ursprünglichen Läufe nicht als neue
Ausführungen. Der 20er-Testbeleg liegt vor der Formatierung; vollständige
AST-Brücke und finale sechs bestandene Tests binden die endgültigen
Testmodulbytes getrennt.

| Befehl | Exitcode | Kurzergebnis | Beleg |
| --- | --- | --- | --- |
| `storage-budget preflight --estimate-gib 2 --json` | 0 | Bestehender Ressourcenvertrag bestanden | `01-budget.*` |
| `python red_original_resolver.py` | 1 | Ursprüngliche Rust-Auswahl FAIL; Masterkontrolle PASS; insgesamt 5 Tests, 4 PASS/1 FAIL | `02-original-red.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` | 1 | 6 Tests: 5 PASS/1 ERROR; akzeptierter mehrzeiliger Run-Attempt erzeugte fehlerhaftes Outputformat | `03-route-green.*` |
| `python -m unittest modsecurity_connector_tests.test_ci_security_workflows.CiSecurityWorkflowTest.test_update_submodules_separates_validation_from_publishing -v` | 1 | Bestehender Master-only-Vertrag lehnt neue Route/Checkouts ab | `04-existing-contract-red.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` | 0 | 6 PASS/4.118s nach tatsächlicher Einzelwertkorrektur durch den Parent-Verantwortlichen | `05-route-corrected-green.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git -v` | 1 | Expliziter On-demand-Kontext fehlte; Zulassungs-ERROR, kein Produktergebnis | `06-local-git-regressions.*` |
| `ON_DEMAND_TESTS=1 python -m unittest modsecurity_connector_tests.test_update_submodules_local_git -v` | 0 | Alle 20 lokalen Git-Tests PASS/31.482s | `07-local-git-green.*` |
| `ruff format --range 282:1-481:1 …/test_update_submodules_local_git.py` | 0 | Neue Klasse formatiert; vollständiger Modul-AST unverändert | `08-scoped-format.json` |
| `ruff check --no-cache --select F821,F823,F401 …/test_update_submodules_local_git.py` | 0 | Fokussierte Diagnostik bestanden | `09-ruff.*` |
| `python connector_suite/modsecurity_connector_ci/tools/update-test-archive.py` und `--check` | 0 | Generiertes Archiv stimmt; 9785→9791 Definitionen, eine geänderte Quellzeile, Inventar unverändert | `10-archive.*`, `11-archive-check.*` |
| `python ci/checks/documentation/check-change-records.py` | 0 | Framework-Change-Record-Vertrag bestanden | `12-change-records.*` |
| `python ci/checks/documentation/check-doc-links.py` mit explizitem Parent-Kontext | 1 | Nicht initialisierte Parent-Submodullinks und vorhandene historische Referenzen fehlen; kein Reparaturversuch | `13-doc-links.*` |
| `python ci/checks/documentation/check-variable-documentation.py` | 0 | Framework-Variablen-/ENDE-Prüfung bestanden, 548 Paare | `14-bilingual.*` |
| `python -m unittest modsecurity_connector_tests.test_update_submodules_local_git.UpdaterRouteAndBaselineTests -v` nach Formatierung | 0 | Dieselben 6 Verträge PASS/3.996s an endgültig formatierten Quellen | `15-formatted-route-green.*` |
| `env -u CONNECTOR_ROOT python ci/checks/documentation/check-doc-links.py` | 0 | Native Framework-Selbst-Linkprüfung bestanden | `16-framework-doc-links.*` |
| `ruff format --check --range … …/test_update_submodules_local_git.py` | 0 | Neue Klasse bereits formatiert | `17-scoped-format.*` |
| Bestehender Parent-Schema-Paarhelfer auf Framework-Records | 1 | Nicht anwendbares Parent-Überschriften-/Identitätsschema; richtige native Framework-Prüfungen bestanden, kein Validator geändert | `18-scoped-docs.*` |

## Sicherheitsauswirkung

Dies ist normale funktionale Vertragsarbeit. Es wurden weder Scanner,
Sicherheitskampagne, Zugangsdatenänderung noch Sicherheitsbehebung ausgeführt.
Der beobachtete Fehler des mehrzeiligen Attempts wurde dem Parent-Verantwortlichen
gemeldet; ursprünglicher Fehleroutput und korrigiertes Funktionsergebnis bleiben
beide erhalten.

## Dokumentation und Runtime-Evidenz

Beide Sprachen des Entwicklungsleitfadens beschreiben denselben Aufruf und
dieselbe Beleggrenze. Lokale Fixture-Ausführung ist weder ein tatsächlicher
GitHub-Updater-Lauf noch Connector-Hostqualifikation oder vollständige
Migrationsabnahme. Vollprofile bleiben 0/10.

## Nicht ausgeführte Prüfungen

Die lokale Validierung führte keinen Workflowdispatch, GitHub-Publisher,
nativen Build, Hostlauf, Download, Installation oder zusätzlichen Scanner aus.
Roots unabhängige Draft-Lieferung ist von diesen Fixture-Ergebnissen getrennt.
Die blockierte statische Vertragsanpassung bleibt offen. In dieser offiziellen
Framework-Basis hat `test-common` weder Parent-Checkout noch Routentest-Ausführung
oder vorhandene Parent-Fixture-SHA; ein SHA-gebundener Bootstrap wäre eine
getrennte CI-Änderung und ist hier nicht enthalten. Die vorhandenen
On-demand-Workflows wählen weiterhin den wechselnden offiziellen Defaultbranch.
Es wird weder eine erfundene Revision noch vollständige gehostete
Vertragsabnahme eingesetzt.

## Einschränkungen und Restrisiko

Die vollständige Vertragslieferung bleibt durch die unveränderte statische
Master-only-Assertion blockiert. Beide Patchvorschläge wurden von der
automatischen Freigabeprüfung als dauerhafte CI-Kontrolländerung außerhalb ihres
ausgelegten Preserve-controls-Scope abgelehnt; keiner wurde angewendet oder
umgangen. Root verantwortet konkrete Freigabeanfrage und unabhängige
Draft-Lieferung; der vollständige Vertrag bleibt blockiert.

## Finaler Diff- und Review-Status

Ein getrennter funktionaler Review ergab keine Findings im eingefrorenen
Sechs-Dateien-Snapshot. Alle sechs Quellen und 47 gelesenen Dateien bleiben bis
zum Source-/Readercutoff 2026-12-28T17:06:02.907716Z unverändert, Reviewerprozesse
null. Er bestätigt Sechs-/20er-Testbindung, unveränderte 741 Archivquellen/Inventar
und den getrennten statischen FAIL. Roots spätere Vier-Reader-Klarstellung erhält
geprüftes Testmodul und generiertes Archiv; native Dokumentationschecks werden
für diesen neuen Readersnapshot vor seiner normalen Draft-Lieferung erfasst.

Der geschützte Helfer bleibt bytegleich zur Basis. Keine rohen Zugangsdaten oder
Runtime-Bodies im Record. Fokussiertes Ruff/Format und offizielle Archivprüfung
bestanden; ursprüngliche native Framework-ENDE-/Record-/Link-PASS sowie separate
Parent-Kontext-/Parent-Schema-Fehler behalten ihre tatsächliche Snapshotbindung.
Dieser unabhängige Draft behauptet weder vollständigen Vertrag noch gehostete
Abnahme oder Connector-/Profilabnahme.

**Quellenbindungsnachtrag nach dem ersten Draft-Push**

An Framework `272f70568bf9e1700f66009f2769dbd8a3d149e5` scheiterte
[Lint 52344632638](https://github.com/Easton97-Jens/ModSecurity-test-Framework/actions/runs/52344632638)
bei `Verify Connector inventory bindings` mit
`SOURCE_DIGEST_DRIFT tests/test_update_submodules_local_git.py` und
`INVENTORY_BINDINGS_DRIFT`; Common 52344632669 bestand. Der erste
Sechs-Dateien-Snapshot hatte das Archiv ohne den vorhandenen Quellfingerabdruck
im Default-Inventar aktualisiert. Dieser fehlgeschlagene Snapshot bleibt
unverändert in der Historie.

Das offizielle `update-inventory-bindings.py --check` reproduziert die einzelne
Abweichung. Sein ausdrückliches `--apply` mit anschließendem `--check` aktualisiert
nur diesen bestehenden `source_bindings`-Digest in
`connector_suite/config/testing/active-cases.json`. JSON-Normalisierung bestätigt
alle anderen Felder, Ausführungen, Selektoren, Fälle, Ausnahmen, Quoten und
Connectorpfade unverändert. Offizieller Archivgenerator und `--check` ändern
gegenüber dem ersten Archiv nur `inventory_sha256`; 9791 Definitionen und 741
Quellen bleiben erhalten. Testmodul, geschützter Helfer und tatsächliche
Abwesenheit von `active-cases.rust-v1.json` in dieser Basis bleiben unverändert.
Für diesen reinen Provenienznachtrag läuft kein Funktionstest erneut. Der finale
Draft enthält damit sieben geänderte Dateien; spätere Head-CI bleibt ein
getrennter Beleg, und vollständige Vertragsabnahme benötigt weiterhin die
ausstehende Entscheidung zum statischen Helper.
