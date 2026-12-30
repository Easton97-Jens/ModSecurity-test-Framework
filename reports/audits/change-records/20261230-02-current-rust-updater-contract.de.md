# Change Record

**Sprache:** [English](20261230-02-current-rust-updater-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-02-current-rust-updater-contract |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | `0a5bc7175515bc6478253b55bbec225be2fd878c`; der Integrator hat die normale Integration der `rust`-Revision `45151e8ebc4def2b8d97bd021e246569ef2cddbc` vorbereitet. |
| Issue oder Pull Request | Integration des aktuellen Rust-Updater-Vertrags; die Auslieferung übernimmt der Integrator. |

## Motivation und Problemstellung

Die statischen Updater-Assertions des Frameworks müssen den aktuellen
Rust-Publisher-Vertrag beschreiben. Der retirierte Pfad zur Produktion und
zum Staging von C-Dokumentation bleibt ausgeschlossen. Das reguläre CI-Setup
wählt außerdem die aktuelle Parent-Rust-Basis. Diese beabsichtigten
Quelländerungen erfordern aktualisierte kanonische Metadaten.

## Betroffene Komponenten und Sicherheitsgrenzen

Geprüfte Framework-Eingaben sind
`connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`,
`.github/workflows/test-common.yml` und
`tests/ci_security/test_native_guard_setup.py`. Diese Metadatenaufgabe ändert
nur die zwei Inventare, deren generiertes Archiv und dieses Record-Paar.
Parent und MRTS bleiben ausschließlich lesbar; es erfolgt kein Update des
Parent-Gitlinks.

Der explizite externe Quellkontext ist Parent
`9ce07cd22107e67b3240ac061dc7605ea49f813c`. Der SHA-256 seines Updater-Workflows
lautet `11d554bc2a30dd13f6cec8aacca7d7afc252379eb83b6937f9841816a05a6bac`.
Der geprüfte statische Testquelltext hat SHA-256
`5f1cbe77b71b1056f7c91f47adcf6110e18c9536b7cc32ac294b4d6d779d6d16`.

## Akzeptanzkriterien

Die sechs offiziellen Autoren-/Prüfaufrufe und fünf eigenständigen
Dokumentationsprüfungen müssen bestehen. Erhalten bleiben Legacy mit 70
Ausführungen/92 Standardfällen, Rust mit 13 Kernfällen und einem
Spezialistenfall, alle Rust-Quellindizes 0–435, sämtliche Auswahl-/Budgetfelder,
9.832 Archivdefinitionen und 742 Quellmitgliedschaften. Nur die geprüfte
Quell-Digest-Kette darf sich ändern.

## Untersuchte Alternativen

Veraltete Erwartungen an C-Dokumentation würden den aktuellen Publisher
falsch beschreiben. Manuelle Hashänderungen würden die zuständigen
Generatoren umgehen. Der gewählte Ansatz behält aktuelle Assertions und
kanonische Autoren bei.

## Implementierungsentscheidung

Der externe Publisher-Vertrag erlaubt zusätzlich zum Framework-Gitlink
genau diese sechs Produktionsbegleiter:

- `connectors/envoy/config/envoy-ext-proc-versions.env`
- `connectors/lighttpd/lighttpd-version.contract`
- `connectors/lighttpd/SOURCE_MAP.json`
- `connectors/haproxy/htx-overlay/version-contract.json`
- `ci/tooling/project-versions.lock.json`
- `.github/workflows/lint.yml`

Die eingefrorenen Tests behalten alle bestehenden Ablehnungsvektoren bei,
einschließlich der Tabelle mit 36 Validate-only-Mutationen sowie der
Publisher-Prüffälle für Pfade und Dateimodi. Die Metadatenaktualisierung
ändert diese Funktionen nicht und führt sie nicht aus.

Der Legacy-Autor aktualisiert einen Digest des statischen Tests. Der
Rust-Autor erneuert dessen abgeleitetes Legacy-Inventar-Binding. Der
Archivautor aktualisiert `inventory_sha256` und genau zwei Quelldigests:
den statischen Vertragstest und den CI-Setup-Test. Alle übrigen JSON-Felder
und Definitionslisten sind identisch.

## Geänderte Dateien und Tests

Die drei oben aufgeführten geprüften Framework-Eingabeänderungen gehören
dem Integrator. Dieses Paket ändert
`connector_suite/config/testing/active-cases.json`,
`connector_suite/config/testing/active-cases.rust-v1.json`,
`connector_suite/reports/testing/test-selection-archive.generated.json`
und dieses englisch-deutsche Paar.

Der Integrator lieferte ein grünes TDD-Ergebnis mit drei Tests gegen die
oben genannte tatsächliche Parent-Revision und den Workflowhash. Es ist von
den Metadaten-/Dokumentationsprüfungen dieses Workers getrennt; hier wurden
keine Unit-Tests erneut ausgeführt. Die fünf CI-Setup-Unit-Prüfungen und die
finale Auslieferung bleiben beim Integrator.

## Befehle und Ergebnisse

Das vorhandene Framework-eigene CPython 3.15.3 führte die folgenden Skripte
unter `connector_suite/modsecurity_connector_ci/tools/` aus, mit diesem
Checkout als `TEST_ROOT`/`FRAMEWORK_ROOT` und dem obigen expliziten
Parent-Kontext. Die Evidenz gehört zum privaten Lauf
`merge-rust-prs-20261230/frame-final-contract`.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Legacy `update-inventory-bindings.py --check`, vor der Aktualisierung | 1 | Ausschließlich Digest-Drift am statischen Test. | `01-red-legacy-check.log` |
| Legacy `update-inventory-bindings.py --apply` | 0 | Ein geprüftes Quellbinding aktualisiert. | `02-apply-legacy.log` |
| Rust `update-inventory-bindings.py --apply` | 0 | Ein abgeleitetes Inventar-Binding aktualisiert. | `03-apply-rust.log` |
| `update-test-archive.py` | 0 | Offizielle Archivgenerierung. | `04-generate-archive.log` |
| Legacy `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `05-check-legacy.log` |
| Rust `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`. | `06-check-rust.log` |
| `update-test-archive.py --check` | 0 | Archiv entspricht den aktuellen Inventar-/Quelleingaben. | `07-check-archive.log` |
| Reiner JSON-, Quellhash- und Modusvergleich | 0 | Nur erwartete Digests geändert; Auswahl und Definitionen erhalten. | `metadata-preservation.json` |

Legacy- und Rust-Aufrufe wählen explizit den jeweiligen kanonischen
`--inventory`-Pfad. Das abschließende `make check-documentation` führt seine
fünf bestehenden Komponenten ohne `CONNECTOR_ROOT` und `PROJECT_ROOT` aus.
Beobachtetes Ergebnis und eingefrorene Dateihashes stehen im Auslieferungsbeleg.

## Sicherheitsauswirkung

Es wurde keine Security-Remediation durchgeführt. Bestehende
Ablehnungsassertions und Validierung bleiben erhalten.

## Dokumentation und Runtime-Evidenz

Dieses Companion-Paar dokumentiert denselben Framework-Vertrag und
Metadatenumfang. Connector-Runtime- oder Lifecycle-Evidenz wurde nicht erfasst.

## Nicht ausgeführte Prüfungen

Diese Metadatenaufgabe führt keine Unit-, Host-, Native- oder C++-Suiten,
Installation, Netzoperation oder Scanner aus. Gehostete CI und
Integrationsprüfungen übernimmt der Integrator separat.

## Einschränkungen und Restrisiko

Quellidentität und statische Vertragsprüfungen qualifizieren kein
Connector-Verhalten. Die integrierten Entwicklungsdeklarationen aus PR #341
und dessen Change Record bleiben unverändert; hier wird keine
Requirements- oder CI-Lock-Version geändert.

## Finaler Diff- und Review-Status

Der vollständige JSON-Vergleich erhält alle Felder außerhalb der Digests,
2.364 Legacy-Offlinefälle, sämtliche 436 Rust-Quellindizes und alle 742
aktuellen Quelldateien bytegleich. Bestehende Metadatenmodi bleiben erhalten;
beide neuen Records verwenden 0644. Finale Dokumentations-/Whitespace-Ergebnisse
und exakte Hashes stehen im eingefrorenen Auslieferungsbeleg. Commit, Push,
Merge und Git-Diff-Review gehören dem Integrator; diese Metadatenaufgabe
behauptet keine dieser Aktionen.
