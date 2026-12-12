# Change Record

**Sprache:** [English](20261212-01-submodule-document-projection.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-01-submodule-document-projection |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |
| Issue oder Pull Request | Framework-Folgeänderung für die Submodule-Updater-Projektion. |

## Motivation und Problemstellung

Der Framework-Kandidatenrenderer ändert die Apache-Konfigurationsreferenzen
und das Konfigurationsinventar, während der Parent noch die vorherigen
Renderer-Ausgaben enthält. Der offizielle Submodule-Updater muss diese drei
generierten Dateien gemeinsam mit dem Framework-Pin prüfen und
veröffentlichen. Eine Prüfung ausschließlich der unveränderten
Parent-Dateien weist den Übergang als veraltet zurück.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft `connector_suite/connector.mk`, den
Konfigurationsreferenz-Checker und ihre Regressionstests. Der Kandidat rendert
weiterhin im unprivilegierten, tokenlosen Updater-Namespace. Ein gesonderter
vertrauenswürdiger Parent-Helfer versiegelt die abgeschlossene Projektion
und kopiert geprüfte Dokumentbytes im Publisher; er importiert keinen
Framework-Kandidatencode.

## Akzeptanzkriterien

Die Projektion erfordert den ausdrücklichen Namespace-Kontext mit `/source`
und `/external/submodule-docs`. Genau die Apache-Referenzen in EN/DE und das
Inventar-JSON dürfen aus der Projektion stammen. Ihre Bytes müssen dem
Kandidatenrenderer entsprechen und die bestehenden Struktur-, deutschen
Text- und Sprachparitätsprüfungen bestehen. Die übrigen achtzehn generierten
Ausgaben werden weiterhin gegen die Parent-Quellen geprüft. Normale
Prüfungen behalten ihren Quellvertrag. Ungültige Pfade, Dateitypen, Größen
oder Inhalte müssen die Zulassung verhindern.

## Untersuchte Alternativen

Ein eigenständiges Update generierter Dokumente scheitert an der Byteprüfung
des alten gepinnten Renderers; ein reines Gitlink-Update scheitert an der
Prüfung des neuen Renderers. Das Überspringen dieser Prüfungen würde den
quellgestützten Vertrag entfernen. Eine ausdrückliche externe Projektion
erlaubt den gemeinsamen Übergang und erhält die Quellintegrität.

## Implementierungsentscheidung

Das Make-Target wählt die Projektion nur im exakten Updater-Namespace und
weist einen abweichenden Validator-Kontext zurück. Der Checker liest die
drei festen Dateien als begrenzte UTF8-/JSON-Daten, weist Links und
ausführbare Dateien zurück und behält exakten Renderer-Vergleich und
Dokumentprüfungen bei. Andere generierte Dateien verwenden weiterhin
Parent-Quellen. Die Parent-Vorbereitung muss vor dieser Framework-Änderung
integriert werden, da die neuen Tests ihre Generator-API und ihren
Artefakthelfer benötigen.

## Geänderte Dateien und Tests

- `connector_suite/connector.mk`
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-connector-config-reference.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_parent_config_projection.py`
- `connector_suite/modsecurity_connector_tests/test_submodule_document_projection.py`
- `connector_suite/modsecurity_connector_tests/test_update_submodules_local_git.py`
- Dieser Change Record und sein englisches Gegenstück

Die Abdeckung umfasst Namespace-Bindung, die geschlossene Dateimenge,
exakte und fehlerhafte Bytes, Struktur und Sprache, unveränderte Quellen,
Manifestidentitäten, Links, ausführbare Modi, Größenlimits und einen
Austausch nach der Datenzulassung. Der zusätzliche Workflow-Grenztest
fordert für die drei Dokumentänderungen Git-Modus `100644` und weist neue
oder nicht registrierte Pfade zurück.

## Befehle und Ergebnisse

Der Hauptagent führte diese Tests mit ausdrücklicher Parent-/Framework-
Bindung, dem ausgewählten Python und externen Testwurzeln aus.

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `python -m unittest -v modsecurity_connector_tests.test_connector_config_reference` | 0 | PASS, einschließlich sechs Projektionstests | `chat05-continuation-20261211/updater-projection-tests/framework-checker-tests-01.log` |
| `python -m unittest -v modsecurity_connector_tests.test_parent_config_projection` | 0 | Neun Generator-Projektionstests PASS | `chat05-continuation-20261211/updater-projection-tests/test_parent_config_projection-02.log` |
| `python -m unittest -v modsecurity_connector_tests.test_submodule_document_projection` | 0 | Vierzehn Artefakttests PASS | `chat05-continuation-20261211/updater-projection-tests/test_submodule_document_projection-02.log` |
| `python -m unittest -v modsecurity_connector_tests.test_update_submodules_local_git` | 0 | Dreizehn bestehende Updater-Tests PASS | `chat05-continuation-20261211/updater-projection-tests/updater-local-git-tests-01.log` |
| `python -m unittest -v modsecurity_connector_tests.test_update_submodules_local_git.SubmodulePublisherIdentityTests.test_document_projection_paths_remain_bounded_regular_modifications` | 0 | Zusätzlicher Pfad-/Modus-Grenztest nach Beschränkung der Dokumentmodi PASS | `chat05-continuation-20261211/updater-projection-tests/updater-path-guard-test-02.log` |

## Sicherheitsauswirkung

Die Änderung erhält die Grenze zwischen tokenlosem Kandidaten und Publisher
mit ausschließlich geprüften Daten. Eine lesende Sicherheitsprüfung fand
keinen nachgewiesenen Fehler. Daraus wird keine Connector-Sicherheitsbehebung
abgeleitet. Echter Namespace und Artefaktübergabe bleiben als Belege für den
Updater-Übergang erforderlich.

## Dokumentation und Runtime-Evidenz

Der EN/DE-Change-Record beschreibt denselben Vertrag und dieselben
Testbelege. Für diese Projektionsänderung wurden keine
Connector-Laufzeitbelege oder Belege einer vollständigen HAProxy-Kampagne
erfasst.

## Nicht ausgeführte Prüfungen

Offizielle GitHub-Namespace-Validierung, Artefaktübergabe und resultierender
Pin-PR liefen noch nicht mit Projektionsunterstützung. Dafür müssen zuerst
Parent-Vorbereitung und diese Framework-Änderung integriert sein. PR-CI,
SonarQubeCloud Quality Gate mit null neuen Issues und normale
Dokumentprüfungen im endgültigen Pin-PR bleiben offen.

## Einschränkungen und Restrisiko

Lokale Tests qualifizieren die geprüften Fixtures und Datenverträge. Sie
belegen weder den GitHub-Host-Namespace noch Artefaktberechtigungen oder den
abschließend gestagten Pin-/Dokumentbaum. Nur drei registrierte Ausgaben
dürfen sich über diesen Übergang ändern; eine weitere Renderer-Änderung
muss an den beibehaltenen Prüfungen scheitern.

## Finaler Diff- und Review-Status

Der Hauptagent prüfte die Implementierung und erhielt ein lesendes
Sicherheitsreview. Dokumentations-, Whitespace- und Secrets-Prüfungen bestanden lokal.
PR-Gates und Master-Integration stehen noch aus.
