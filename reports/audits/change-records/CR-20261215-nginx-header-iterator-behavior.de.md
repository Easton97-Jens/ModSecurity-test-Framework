# NGINX-Header-Verhalten und Framework-Testreparaturen

**Sprache:** [English](CR-20261215-nginx-header-iterator-behavior.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-nginx-header-iterator-behavior |
| UTC-Datum | 2026-12-15 |
| Framework-Basisrevision | `0bf377f873acc405d290f980dbb99421777a33d5` |
| Issue oder Pull Request | Lokale Framework-Änderung für Parent-PR #564; kein Framework-PR erstellt |

## Motivation und Problemstellung

Zwei Tests prüften die Schreibweise des gemeinsamen NGINX-Header-Iterators und seiner Aufrufer. Diese Assertions führten die Listentraversierung nicht aus. Die Ersatztests führen die aktuelle produktive Funktion `ngx_http_modsecurity_next_header` mit kontrollierten NGINX-Listendarstellungen aus. Ein breiter On-Demand-Lauf zeigte zudem veraltete Framework-Fixtures nach der Umstellung auf den dünnen Parent-Dispatcher und neue Release-Pins.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt Testmodul und generiertes Spezialistenarchiv. Der Parent liefert die ausgewählte produktive Funktion über den expliziten Connector-Quellkontext. Keine Runtime-Sicherheitsgrenze wird geändert.

## Akzeptanzkriterien

Der kompilierte Iterator muss die ursprünglichen Header-Zeiger einmal und in Reihenfolge zurückgeben, leere führende/mittlere/abschließende Teile überspringen, gleiche Headernamen als eigenständige Einträge erhalten und nach dem letzten Header dauerhaft beendet bleiben. Sechs explizite Testmethoden decken diese Szenarien ab.

## Untersuchte Alternativen

Quelltextfragmente würden Tests weiterhin an die Schreibweise koppeln. Eine kopierte Iteratorfunktion könnte vom Produkt abweichen. Die gewählte Fixture extrahiert die Funktion mit dem vorhandenen C-Quelltexthelfer aus dem expliziten aktuellen Parent-Checkout.

## Implementierungsentscheidung

Die extrahierte Funktion wird mit minimalen Listen-/Headertypen unter C17 und `-Wall -Wextra -Werror` kompiliert. Jede Methode startet ein benanntes Szenario mit begrenzter Laufzeit. Temporäre Quellen und Binärdatei liegen unter dem externen `RUNNER_TEMP` und werden durch das Klassen-Cleanup entfernt. Die bestehende Auswahl aktiver Fälle bleibt erhalten; diese Spezialfälle bleiben auf Anforderung.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_tests/test_nginx_header_iteration_contract.py`: ersetzt zwei Quelltextprüfungen durch sechs kompilierte Verhaltenstests.
- `connector_suite/modsecurity_connector_ci/lib/focused_analysis_utils.py`: bestehende sichere JSON-/Text-Helfer als Aliase der pfadgeprüften Funktionen wiederherstellen.
- `connector_suite/modsecurity_connector_tests/{header_driver_test_support,test_apache_i12_control_review,test_apache_i12_package,test_optional_prerequisite_status,test_focused_analysis_utils,test_report_presentation_literals}.py`: Wire-Fixture-Stubs, umbenannte Fixtures, isolierte Git-Verfügbarkeit, aktuelle Framework-Target-Zuständigkeit, Assertions zu tatsächlich verwendeten Helfern und kanonische NGINX-Release-Fixture korrigieren.
- `connector_suite/adapters/apache/harness/apache_h2_acceptance.py` und `connector_suite/modsecurity_connector_tests/test_apache_h2_acceptance.py`: reine Framework-Quellhashes von externen Artefakthashes trennen und vier Regressionsmethoden ergänzen. Zuvor lehnte der Adapter seine eigenen Quellhashes vor dem Host-Preflight ab.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py` und `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py`: eine kompakte erfolgreiche Kern-Readiness ohne unbelegte Ergebniszelle für den erweiterten Katalog zulassen. Beide Sprachen müssen die Geltungsgrenze nennen, jede ausgewählte Kernzelle muss exakt PASS sein und alle acht Kern-Evidence-Zellen bleiben PASS.
- `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`: Quelldigests und Spezialistenarchiv mit den eingecheckten Generatoren erneuern.
- Dieses EN/DE-Change-Record-Paar.

## Befehle und Ergebnisse

Der gezielte Aufruf `python3 -P -m unittest -v modsecurity_connector_tests.test_nginx_header_iteration_contract` lief mit Python 3.15.3, expliziten Parent-/Framework-Wurzeln, `ON_DEMAND_TESTS=1`, externem `RUNNER_TEMP` und Framework-`PYTHONPATH`. GCC/cc bestand 6/6 in 0,228 s; derselbe Aufruf mit `CC=clang` bestand 6/6 in 0,530 s. Beide endeten mit Exit-Code 0. Der Archivgenerator lief in diesem Framework-Worktree; `update-test-archive.py --check` endete mit Exit-Code 0 und bestätigte die Übereinstimmung mit Inventar und Quelldefinitionen.

Gezielte Nachprüfungen bestanden: 57/57 Berichtshelfer- und Darstellungstests, 11/11 Apache-Header-Wire-Methoden (ein separater nativer Setup-Skip), 46/46 Apache-Kontroll-/Paketmethoden und 20/20 Methoden für optionale Voraussetzungen (ein deklarierter Skip). `update-inventory-bindings.py --apply` erneuerte den geprüften Digest des geänderten Helfers. Die breite Triage des gepinnten Frameworks ging diesen Reparaturen voraus und wird nicht als grüne Gesamtsuite dargestellt.

Framework `make lint` bestand vor der zusätzlichen Apache-Adapter-Reparatur mit 762 unittest-Methoden in 19 Gruppen. Das reparierte Apache-Adapter-Testmodul bestand danach 23/23 Methoden, darunter vier neue Methoden für die Quellgrenze. Der reine Quellhash-Einstieg lässt nun die genaue Framework-Wurzel zu; deskriptorrelative No-Follow-Öffnungen, reguläre Dateien mit genau einem Link und Identitätsprüfungen vor/nach dem Hashing bleiben erhalten. Artefaktschreibzugriffe erfordern weiterhin die externe Speicherwurzel. Das Spezialistenarchiv wurde nach den neuen Methoden erneuert; vollständiger Lint und ein Host-Nachlauf dieser zusätzlichen Reparatur stehen noch aus.

Das gezielte Readiness-Vertragsmodul bestand 13/13 Methoden. Es lehnt fehlende EN/DE-Geltungssätze, frei stehendes PASS bei fehlgeschlagenem ausgewähltem Kern, eine zusätzliche Ergebnisspalte für den erweiterten Katalog, doppelte Connector-Zeilen, unvollständige Acht-PASS-Kernzeilen, abweichende Run-IDs sowie fehlende oder fehlgeschlagene Aggregat-Evidence ab. Für Berichte ohne Kernlauf bleibt der bisherige Vertrag erhalten. Das Spezialistenarchiv wurde nach dieser Änderung erneuert und geprüft.

## Sicherheitsauswirkung

Das WAF-Sicherheitsverhalten wurde nicht verändert. Die wiederhergestellten Helfernamen sind Aliase der vorhandenen pfadsicheren Lese- und Schreibfunktionen. Apache-Quellhashes bleiben reine Lesezugriffe innerhalb der genauen Framework-Wurzel; Artefaktschreibzugriffe bleiben extern. Der kompakte Readiness-Vertrag weist unbelegte Ergebnisse für den erweiterten Katalog zurück und erhält alle Akzeptanzprüfungen des ausgewählten Kerns.

## Dokumentation und Runtime-Evidenz

Dieser Change Record hat eine gleichwertige englische Begleitdatei. Die Fixture belegt ausschließlich das Verhalten des produktiven Helfers. Sie liefert keine NGINX-Host-, HTTP/2- oder kanonische Lifecycle-Evidenz.

## Nicht ausgeführte Prüfungen

Vollständige Framework-CI und entfernte Quality Gates wurden für diese lokale Änderung nicht ausgeführt. Die Parent-Auswertung besitzt ihre getrennten Build-/Runtime-Prüfungen.

## Einschränkungen und Restrisiko

Die Fixture bildet das NGINX-Listenlayout mit minimalen Typen ab und beweist nicht, dass jeder Aufrufer den Helfer korrekt verwendet. Die früheren Prüfungen der Aufrufer-Schreibweise entfallen bewusst; bestehende Aufrufer-/Adoptionsprüfungen und echte Hosttests bleiben getrennte Evidenz. Der Parent kann die kompakte Readiness erst nach Integration dieser Framework-Revision und bestandenem Sechs-Routen-Kernlauf nutzen.

## Finaler Diff- und Review-Status

Der erste Framework-Reparatursatz wurde als `bc3ca294` committet; Apache-Adapter und kompakter Readiness-Vertrag bilden einen Folgecommit auf demselben Aufgabenbranch. Geänderte Quellen, Tests, EN/DE-Change-Record und generiertes Archiv bestanden explizite Secrets-Scans des Hauptagenten. Host-Validierung, abschließendes Diff-Review und Integrationsentscheidung stehen noch aus. Kein Push oder Framework-Merge durchgeführt.
