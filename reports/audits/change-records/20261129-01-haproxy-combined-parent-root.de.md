# Änderungsnachweis

**Sprache:** Deutsch | [English](20261129-01-haproxy-combined-parent-root.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261129-01-haproxy-combined-parent-root |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | ee3ae6ed09b164c933c5c93546b0c06954da444a |
| Issue oder Pull Request | Keiner; lokaler Task-Worktree |

## Motivation und Problemstellung

Der Combined-Harness wurde ins Framework verschoben, leitete die Parent-Quellwurzel jedoch weiterhin aus seinem eigenen Speicherort ab. Dadurch wurden Framework-Adapterpfade für Parent-MRC1- und HTX-Versionsdateien gewählt.

## Betroffene Komponenten und Sicherheitsgrenzen

`connector_suite/adapters/haproxy/harness/combined_spop_htx/run_combined_spop_htx.sh`, `connector_suite/modsecurity_connector_tests/test_haproxy_combined_spop_htx_harness_contract.py`. Die Änderung betrifft die explizite repositoryübergreifende Pfadauswahl vor jedem Hostprozess und jeder Runtime-Verzeichniserstellung.

## Akzeptanzkriterien

Eine fehlende oder falsche Parent-Wurzel wird vor Runtime-Erstellung abgewiesen; ein gültiger expliziter Parent erreicht die bestehenden Dependency-Prüfungen. Die Verträge für vorbereitete Artefakte, MRC1, private Sockets und Cleanup bestehen weiterhin.

## Untersuchte Alternativen

Das Kopieren von Parent-Quellen ins Framework oder ein weiterhin vom Speicherort abgeleiteter Fallback würde die Ownership verdecken. Explizites CONNECTOR_ROOT entspricht dem nativen HTX-Launcher.

## Implementierungsentscheidung

Absolute, unterstützte Pfadzeichen und ein vorhandenes CONNECTOR_ROOT verlangen, mit pwd -P kanonisieren und anschließend connectors/haproxy ableiten. Eine Wurzel ohne dieses Connectorverzeichnis wird mit BLOCKED/77 abgewiesen.

Die koordinierte zweite Korrektur ergänzt in `run_spop_sample_framing_self_test()` der Datei `connector_native_tests/connectors/haproxy/src/haproxy_spop_diagnostic_runtime.inc` die gültige HTTP/1.1-Version. Die positive Framing-Fixture war nach ihrer Nullinitialisierung ohne Versionsmetadaten und wurde daher vom Produkt korrekt als unvollständig verworfen. Es wurden keine Produktprüfungen oder Assertions abgeschwächt. Der unveränderte native Selbsttest bestand danach mit Exit 0. Die bestehende aktive Auswahl bleibt bei 80 Selektoren und 100 expandierten Fällen. Der Bindungsgenerator aktualisierte genau die beiden erwarteten Quelldigests des Shellrunners und der nativen Fixture.

## Geänderte Dateien und Tests

`connector_suite/adapters/haproxy/harness/combined_spop_htx/run_combined_spop_htx.sh`, `connector_suite/modsecurity_connector_tests/test_haproxy_combined_spop_htx_harness_contract.py`. Ergänzt wurden ein negativer Root-Vertrag mit drei Vorbereitungsvarianten und eine positive Kontrolle mit vorhandener Parent-Wurzel. Beide Record-Sprachfassungen wurden hinzugefügt.

Zusätzlich geändert: `connector_native_tests/connectors/haproxy/src/haproxy_spop_diagnostic_runtime.inc`, generierte `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`. Die Generatoren erhalten die aktive Auswahl.

## Befehle und Ergebnisse

Der fokussierte Befehl verwendet den Framework-eigenen Interpreter `/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python`, explizites `CONNECTOR_ROOT`, `CONNECTOR_REVISION`, `FRAMEWORK_ROOT`, `FRAMEWORK_REVISION`, `TEST_ROOT`, `CONNECTOR_TEST_PROFILE=parent`, Framework plus `connector_suite` in `PYTHONPATH`, `ON_DEMAND_TESTS=1` und externes `TMPDIR`.

| Befehl | Exitcode | Kurzergebnis | Beleg |
| --- | --- | --- | --- |
| `rtk bypass env ... python -B -m unittest modsecurity_connector_tests.test_haproxy_combined_spop_htx_harness_contract` | 0 | 23 Tests bestanden | Task-Terminalausgabe |
| Derselbe neue Root-Test mit RUNNER auf der unveränderten Basisshell | 0 (Wrapper für erwarteten Fehler) | Drei Assertionfehler vor der Korrektur | Task-Terminalausgabe |

| Befehl | Exitcode | Kurzergebnis | Beleg |
| --- | --- | --- | --- |
| `rtk bypass env ... make -C connectors/haproxy self-test-spoa-runtime PYTHON=/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python PYTHON_ENV_AUTO=0 ON_DEMAND_TESTS=1 SECURITY_TOOLS_AUTO=0` | 0 | Nativer SPOP-Protokollselbsttest bestanden | `chat05-continue-20261129.jjjNJL/spop-native/output/haproxy-spop-runtime-0ckxvh4o/result.json` |
| `rtk bypass env ... python -B connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --apply` | 0 | Genau zwei Quelldigests aktualisiert; Selektion unverändert | Strukturierter Vorher-/Nachhervergleich |
| `rtk bypass sh -n connector_suite/adapters/haproxy/harness/combined_spop_htx/run_combined_spop_htx.sh` | 0 | Shellsyntax gültig | Task-Terminalausgabe |
| `rtk bypass git diff --check` | 0 | Keine Whitespacefehler | Task-Terminalausgabe |
| `rtk bypass env ... python -B ci/checks/documentation/check-change-records.py` | 0 | Record-Vertrag bestanden | Task-Terminalausgabe |
| `rtk bypass env ... python -B ci/checks/documentation/check-variable-documentation.py` | 0 | Bilingualer Check bestanden | Task-Terminalausgabe |
| `rtk bypass env ... python -B ci/checks/documentation/check-doc-links.py` | 0 | Linkprüfung bestanden | Task-Terminalausgabe |
| `rtk bypass env ... make check-active-inventory PYTHON=/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python PYTHON_ENV_AUTO=0 SECURITY_TOOLS_AUTO=0` | 0 | Inventar und Archiv geprüft; 80 Selektoren/100 Fälle | `chat05-continue-20261129.jjjNJL/combined-inventory/check.log` |

## Sicherheitsauswirkung

Es wird keine Behebung einer Sicherheitslücke behauptet. Die explizite Quellenauswahl erhält die vorhandenen Provenienz-, Artefakt-, Socket-Privacy- und Prozessownership-Prüfungen.

## Dokumentation und Runtime-Evidenz

Dieses englisch/deutsche Change-Record-Paar dokumentiert den Framework-Fix. In diesem Unterauftrag bestand der native SPOP-Protokollselbsttest einschließlich seines begrenzten Fixture-Handshakes. Es wurde keine neue produktive Hostruntime- oder Lifecycle-Evidenz erhoben. Die Parent-Runtime-Prüfung ist eine externe Folgearbeit.

## Nicht ausgeführte Prüfungen

Auf ausdrückliche aktuelle Nutzeranweisung liefen weder Sonar-Hook noch manueller Sonar-Scan. Für diesen fokussierten Fix wurden keine vollständige Connectormatrix und kein CI-Lauf ausgeführt.

Die normalen Kontrollfälle umfassen auch die fehlende HTTP-Versionsmetadatenprobe, die weiterhin verworfen werden muss; nur die als gültig gedachte HTTP/1.1-Fixture wurde vervollständigt. Die aktiven und archivierten Selektionen bleiben getrennt. Die Archivdefinitionen steigen ausschließlich durch die zwei neuen On-demand-Vertragsmethoden von 8618 auf 8620. Exakte Befehle und externe Pfade sind im task-eigenen `chat05-continue-20261129.jjjNJL/combined-commands.json` erhalten.

## Einschränkungen und Restrisiko

Die Kanonisierung wählt einen vorhandenen, vom Aufrufer angegebenen Checkout. Die vorhandenen Provenienzprüfungen bleiben für die Zulassung von Produktquellen und Artefakten zuständig. Der lokale Fix aktualisiert keinen Parent-Gitlink und qualifiziert keinen anderen Checkout.

## Finaler Diff- und Review-Status

Für einen atomaren lokalen Task-Branch-Commit vorbereitet. Der genaue Commit und Delivery-Stand werden in der abschließenden Übergabe festgehalten. Dieser Record behauptet keinen Push, PR oder Merge. Diff- und Dokumentationsprüfungen bestanden nach der Generatoraktualisierung. Der abschließende native Inventarcheck bestand mit Exit 0. Keine Zugangsdaten oder sensiblen Rohdaten enthalten.
