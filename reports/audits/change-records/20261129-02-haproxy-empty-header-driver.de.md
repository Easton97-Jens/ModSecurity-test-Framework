# Änderungsnachweis

**Sprache:** Deutsch | [English](20261129-02-haproxy-empty-header-driver.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261129-02-haproxy-empty-header-driver |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | c44d609035c3093b29baef79276d26a9b466977f |
| Issue oder Pull Request | Keines; lokaler Task-Worktree |

## Motivation und Problemstellung

Der HAProxy-Fallsender übergab HTTP-Headerzeilen direkt an curl. Curl versteht `Name:` als Unterdrückung, weshalb ein Fall mit vorhandenem leerem Feld ohne dieses Feld beim Server ankam. Der historische Empty-Header-Fall enthielt seine Regel im wirksamen Regelsatz; dieses Clientverhalten verfälschte die beabsichtigte Fixture-Eingabe.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-HAProxy-Anfragesender und gezielte Loopback-Regression. Parent-Produktquelle, Parent-Gitlink und MRTS sind externe Grenzen und durch diese Korrektur unverändert. Es werden ausschließlich harmlose Loopback-Anfragen verwendet.

## Akzeptanzkriterien

Ein vorhandener leerer Header erreicht den Server als ein leeres Feld. Fehlende Felder bleiben fehlend; normale Werte mit Doppelpunkt und doppelte Felder behalten Werte und Reihenfolge. Der unveränderte Sender muss den ursprünglichen Fehler nachweisen.

## Untersuchte Alternativen

Eine Änderung des gemeinsamen Serialisierers würde curl-Syntax in HTTP-Headerdateien einführen und andere Clients betreffen. Die Übersetzung leerer Felder erfolgt daher nur an der HAProxy-curl-Grenze.

## Implementierungsentscheidung

Ein leerer Wert oder das einzelne Formatierungsleerzeichen des Serialisierers nach dem ersten Doppelpunkt wird in curls Syntax `Name;` übersetzt. Alle anderen Headerzeilen bleiben erhalten. Der gemeinsame Runner-Serialisierer bleibt unverändert. Explizite Standardzweige ohne Aktion erhalten andere Zeilen und Werte und adressieren die beiden shell:S131-Meldungen ohne Änderung des Transportverhaltens.

## Geänderte Dateien und Tests

`connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh` und `connector_suite/modsecurity_connector_tests/test_haproxy_empty_header_driver.py`. Der Test nutzt den vorhandenen echten curl-Client und Loopback-HTTP-Collector. Quellbindung und Spezialistenarchiv werden durch ihre nativen Generatoren aktualisiert. Dieses Nachweispaar dokumentiert die Änderung.

## Befehle und Ergebnisse

Gezielte Prüfungen verwenden den Framework-eigenen Interpreter, explizite Parent-/Framework-Revisionen, `ON_DEMAND_TESTS=1` und externe Temp-/Ausgabewurzeln. Der unveränderte Sender scheiterte in zwei Empty-Header-Unterfällen, während die Kontrollen für fehlende, normale und doppelte Header bestanden. Nach der Korrektur bestanden alle drei Tests einschließlich beider leerer Formen. `rtk bypass sh -n connector_suite/adapters/haproxy/harness/run_haproxy_smoke.sh` bestand. Native Inventargeneratoren und Dokumentationsprüfung werden in der Task-Übergabe festgehalten.


| Command | Exit | Evidence |
| --- | --- | --- |
| `rtk bypass env ... python -B -m unittest modsecurity_connector_tests.test_haproxy_empty_header_driver` | 0 | 3 tests; `chat05-empty-header-20261129/focused.log` |
| `rtk bypass env ... python -B connector_suite/modsecurity_connector_ci/tools/update-inventory-bindings.py --apply` | 0 | One source digest; 80 selectors/100 cases unchanged |
| `rtk bypass env ... python -B connector_suite/modsecurity_connector_ci/tools/update-test-archive.py` | 0 | Only inventory digest changed; 8620 definitions unchanged |
| `rtk bypass make check-active-inventory FRAMEWORK_ROOT=...` (Parent entry) | 0 | `chat05-empty-header-20261129/inventory.log` |
| Change Record, variable documentation and link checks | 0 | `records.log`, `variables.log`, `links.log` in the task evidence root |
| `rtk bypass git diff --check` | 0 | No whitespace errors |

## Sicherheitsauswirkung

Es wird keine Behebung einer Produktschwachstelle behauptet. Die Korrektur erhält die beabsichtigte synthetische Testeingabe; sie ändert keine Sicherheitskontrollen des Connectors.

## Dokumentation und Runtime-Evidenz

Echte curl-Anfragen wurden durch einen unabhängigen Loopback-HTTP-Server beobachtet. Dies validiert das Clientverhalten auf dem Transport und beweist weder HAProxy-Regelmatches noch eine gehostete P1–P4-Abnahme. Historische Angriffseingaben wurden nicht erneut gesendet.

## Nicht ausgeführte Prüfungen

Gemäß aktueller ausdrücklicher Nutzeranweisung liefen weder Sonar-Hook noch manuelle Sonar-Prüfung. Für diese gezielte Änderung liefen keine vollständige Connectormatrix und kein CI-Lauf.

## Einschränkungen und Restrisiko

Der historische Fall benötigt einen neuen Hostlauf, bevor er PASS erhalten kann. Vorhandene historische Belege bleiben unverändert. Der Fix unterstützt die vorhandenen Serialisiererformen und erhält die Semantik nichtleerer Header.

## Finaler Diff- und Review-Status

Nur lokale Task-Branch; exakter Commit und Prüfprotokolle werden in der Übergabe gemeldet. Kein Push, Pull Request oder Merge wird behauptet. Parent-Gitlink-Disposition: unchanged. MRTS-Auswirkung: default_read_only.
