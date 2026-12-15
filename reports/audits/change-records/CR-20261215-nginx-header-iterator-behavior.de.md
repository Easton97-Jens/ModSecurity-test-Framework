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
- `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`: Quelldigests und Spezialistenarchiv mit den eingecheckten Generatoren erneuern.
- Dieses EN/DE-Change-Record-Paar.

## Befehle und Ergebnisse

Der gezielte Aufruf `python3 -P -m unittest -v modsecurity_connector_tests.test_nginx_header_iteration_contract` lief mit Python 3.15.3, expliziten Parent-/Framework-Wurzeln, `ON_DEMAND_TESTS=1`, externem `RUNNER_TEMP` und Framework-`PYTHONPATH`. GCC/cc bestand 6/6 in 0,228 s; derselbe Aufruf mit `CC=clang` bestand 6/6 in 0,530 s. Beide endeten mit Exit-Code 0. Der Archivgenerator lief in diesem Framework-Worktree; `update-test-archive.py --check` endete mit Exit-Code 0 und bestätigte die Übereinstimmung mit Inventar und Quelldefinitionen.

Gezielte Nachprüfungen bestanden: 57/57 Berichtshelfer- und Darstellungstests, 11/11 Apache-Header-Wire-Methoden (ein separater nativer Setup-Skip), 46/46 Apache-Kontroll-/Paketmethoden und 20/20 Methoden für optionale Voraussetzungen (ein deklarierter Skip). `update-inventory-bindings.py --apply` erneuerte den geprüften Digest des geänderten Helfers. Die breite Triage des gepinnten Frameworks ging diesen Reparaturen voraus und wird nicht als grüne Gesamtsuite dargestellt.

## Sicherheitsauswirkung

Das WAF-Sicherheitsverhalten wurde nicht verändert. Die wiederhergestellten Helfernamen sind Aliase der vorhandenen pfadsicheren Lese- und Schreibfunktionen; die Tests verbessern die Beobachtung von Traversierungs- und Fixture-Grenzen ohne Aussagen zur Host-Sicherheit.

## Dokumentation und Runtime-Evidenz

Dieser Change Record hat eine gleichwertige englische Begleitdatei. Die Fixture belegt ausschließlich das Verhalten des produktiven Helfers. Sie liefert keine NGINX-Host-, HTTP/2- oder kanonische Lifecycle-Evidenz.

## Nicht ausgeführte Prüfungen

Vollständige Framework-CI und entfernte Quality Gates wurden für diese lokale Änderung nicht ausgeführt. Die Parent-Auswertung besitzt ihre getrennten Build-/Runtime-Prüfungen.

## Einschränkungen und Restrisiko

Die Fixture bildet das NGINX-Listenlayout mit minimalen Typen ab und beweist nicht, dass jeder Aufrufer den Helfer korrekt verwendet. Die früheren Prüfungen der Aufrufer-Schreibweise entfallen bewusst; bestehende Aufrufer-/Adoptionsprüfungen und echte Hosttests bleiben getrennte Evidenz.

## Finaler Diff- und Review-Status

Geänderter Test, EN/DE-Change-Record und generiertes Archiv bestanden explizite Secrets-Scans des Hauptagenten. Abschließendes Diff-/Whitespace-Review und Integrationsentscheidung stehen noch aus. Kein Commit, Push oder Framework-Merge durchgeführt.
