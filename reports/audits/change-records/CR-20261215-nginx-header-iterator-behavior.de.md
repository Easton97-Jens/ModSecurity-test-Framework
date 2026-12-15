# NGINX-Header-Verhalten und Framework-Testreparaturen

**Sprache:** [English](CR-20261215-nginx-header-iterator-behavior.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-nginx-header-iterator-behavior |
| UTC-Datum | 2026-12-15 |
| Framework-Basisrevision | `0bf377f873acc405d290f980dbb99421777a33d5` |
| Issue oder Pull Request | Framework-Draft-PR #305 für Parent-PR #564 |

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
- `connector_suite/modsecurity_connector_ci/lib/focused_analysis_utils.py`: bestehende sichere JSON-/Text-Helfer als Aliase der pfadgeprüften Funktionen wiederherstellen; ausdrückliche Modul-Attributzuweisungen erhalten die Kompatibilität, ohne neue ungenutzte Importe zu erzeugen.
- `connector_suite/modsecurity_connector_tests/{header_driver_test_support,test_apache_i12_control_review,test_apache_i12_package,test_optional_prerequisite_status,test_focused_analysis_utils,test_report_presentation_literals}.py`: Wire-Fixture-Stubs, umbenannte Fixtures, isolierte Git-Verfügbarkeit, aktuelle Framework-Target-Zuständigkeit, Assertions zu tatsächlich verwendeten Helfern und kanonische NGINX-Release-Fixture korrigieren.
- `connector_suite/adapters/apache/harness/apache_h2_acceptance.py` und `connector_suite/modsecurity_connector_tests/test_apache_h2_acceptance.py`: reine Framework-Quellhashes von externen Artefakthashes trennen und vier Regressionsmethoden ergänzen. Zuvor lehnte der Adapter seine eigenen Quellhashes vor dem Host-Preflight ab.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py` und `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py`: eine kompakte erfolgreiche Kern-Readiness ohne unbelegte Ergebniszelle für den erweiterten Katalog zulassen. Beide Sprachen müssen die Geltungsgrenze nennen, jede ausgewählte Kernzelle muss exakt PASS sein und alle acht Kern-Evidence-Zellen bleiben PASS.
- `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`: Quelldigests und Spezialistenarchiv mit den eingecheckten Generatoren erneuern.
- `connector_suite/adapters/apache/harness/run_apache_smoke.sh` und `connector_suite/modsecurity_connector_tests/test_apache_process_guard.py`: auf die Supervisor-PID mit begrenzter monotoner Frist warten und einen Supervisor bereinigen, der vor Veröffentlichung der Kind-PID endet; zwei Prozesstests prüfen Verzögerung und Timeout.
- `tests/runners/synchronized_upstream.py` und `tests/security_regression/test_synchronized_upstream_security_boundaries.py`: ein einziges begrenztes Freigabefenster beim tatsächlich pausierten ersten Byte starten; drei Verhaltenstests prüfen eine verzögerte Anfrage, fehlende Freigabe und wiederholtes Polling.
- `connector_suite/adapters/envoy/harness/envoy_h1_phase2_lifecycle.py` und `connector_suite/modsecurity_connector_tests/test_envoy_h1_phase2_lifecycle.py`: im gewählten BUFFERED-Modus einen vollständigen Request-Body-Callback akzeptieren und weiterhin die zweiteilige Wire-Übertragung, 26 Bytes und den Phase-2-Deny prüfen; STREAMED verlangt weiterhin mehrere Callbacks. Fünf Regressionstests decken beide Modi und Fehlerpfade ab.
- `connector_suite/modsecurity_connector_tests/{test_ci_security_workflows,test_nginx_exact_head_gate_contract,framework_sha_fixture}.py` und `connector_suite/modsecurity_connector_tests/ci_security/test_update_workflow_tools.py`: CI-Vertrags-Fixtures an aktuelle Parent-Workflow-Pins und die eng begrenzte versiegelte Dokumentprojektion anpassen. Negativtests erhalten die Vertrauensgrenze.
- Dieses EN/DE-Change-Record-Paar.

## Befehle und Ergebnisse

Der gezielte Aufruf `python3 -P -m unittest -v modsecurity_connector_tests.test_nginx_header_iteration_contract` lief mit Python 3.15.3, expliziten Parent-/Framework-Wurzeln, `ON_DEMAND_TESTS=1`, externem `RUNNER_TEMP` und Framework-`PYTHONPATH`. GCC/cc bestand 6/6 in 0,228 s; derselbe Aufruf mit `CC=clang` bestand 6/6 in 0,530 s. Beide endeten mit Exit-Code 0. Der Archivgenerator lief in diesem Framework-Worktree; `update-test-archive.py --check` endete mit Exit-Code 0 und bestätigte die Übereinstimmung mit Inventar und Quelldefinitionen.

Gezielte Nachprüfungen bestanden: 57/57 Berichtshelfer- und Darstellungstests, 11/11 Apache-Header-Wire-Methoden (ein separater nativer Setup-Skip), 46/46 Apache-Kontroll-/Paketmethoden und 20/20 Methoden für optionale Voraussetzungen (ein deklarierter Skip). `update-inventory-bindings.py --apply` erneuerte den geprüften Digest des geänderten Helfers. Die breite Triage des gepinnten Frameworks ging diesen Reparaturen voraus und wird nicht als grüne Gesamtsuite dargestellt.

Framework `make lint` bestand vor der zusätzlichen Apache-Adapter-Reparatur mit 762 unittest-Methoden in 19 Gruppen. Das reparierte Apache-Adapter-Testmodul bestand danach 23/23 Methoden, darunter vier neue Methoden für die Quellgrenze. Der reine Quellhash-Einstieg lässt nun die genaue Framework-Wurzel zu; deskriptorrelative No-Follow-Öffnungen, reguläre Dateien mit genau einem Link und Identitätsprüfungen vor/nach dem Hashing bleiben erhalten. Artefaktschreibzugriffe erfordern weiterhin die externe Speicherwurzel. Der anschließende vollständige Lint und Apache-H2-Host-Nachlauf sind unten beschrieben.

Das gezielte Readiness-Vertragsmodul bestand 13/13 Methoden. Es lehnt fehlende EN/DE-Geltungssätze, frei stehendes PASS bei fehlgeschlagenem ausgewähltem Kern, eine zusätzliche Ergebnisspalte für den erweiterten Katalog, doppelte Connector-Zeilen, unvollständige Acht-PASS-Kernzeilen, abweichende Run-IDs sowie fehlende oder fehlgeschlagene Aggregat-Evidence ab. Für Berichte ohne Kernlauf bleibt der bisherige Vertrag erhalten. Das Spezialistenarchiv wurde nach dieser Änderung erneuert und geprüft.

Nach den Harness-Fehlern des Parent-Sechs-Routen-Versuchs bestanden gezielte Nachprüfungen: Apache-Supervisor-Start 2/2, Sicherheitsgrenze des synchronisierten Upstreams 11/11 und Envoy-Phase-2-Lifecycle 12/12. Die zehn betroffenen CI-Vertragsmethoden bestanden 10/10 und das reparierte CI-Workflow-Modul 48/48, als die Framework-Testquellen über den tatsächlich gepinnten Parent-Framework-Kontext gelegt wurden. Der erste Parent-Kernversuch schlug selbst fehl und gilt nicht als Readiness-Nachweis. Beide Generatorprüfungen für Inventarbindungen und Spezialistenarchiv bestanden nach den Fixture-Änderungen. Der vollständige Framework-Lauf `make lint` bestand anschließend mit 771 unittest-Methoden in 19 Gruppen sowie seinen eingecheckten Workflow-, Sicherheitsdatenfluss-, Katalog- und Dokumentationsprüfungen. Ein korrigierter Apache-H2-Komponentenbau und neun native TLS-Wire-Fälle bestanden 9/9 mit `tls_alpn=h2` gegen die Parent-Produktquellen und den sauberen Framework-Snapshot `0c863037`. Das qualifiziert nicht die weiterhin im Parent gepinnte Revision `0bf377f8`. Ein erfolgreicher Parent-Kernnachlauf steht noch aus.

Der erste entfernte CI-Lauf für Draft-PR #305 meldete drei Kompatibilitätsexporte in `focused_analysis_utils.py` als neue ungenutzte Importe. Die Exporte verwenden jetzt ausdrückliche Modul-Attributzuweisungen und behalten dieselben Funktionsidentitäten. Die genaue repositoryweite Ruff-Prüfung `F821,F823` bestand, die Prüfung ungenutzter Importe meldete null neue Importe, und alle drei Exportidentitäten bestanden einen direkten Test. Inventarbindungen und generiertes Spezialistenarchiv wurden erneuert; beide Generatorprüfungen bestanden. Auf dem reparierten Head `71c0f5f9` bestanden alle acht aktuellen CI-Workflows: Python-Qualität, OSV, Secret-Scanning, Scorecard, gemeinsame Tests, CodeQL, Lint und SonarQube. Der vollständige lokale CI-Vertrag mit vierzehn Modulen gegen das Framework-Kandidatenpaar erfasste 354 Tests: 332 bestanden, fünf deklarierte Skips und 17 Workflow-Ladefehler wegen des noch alten unveränderlichen Framework-Aktionspins im Parent. Dieser lokale Vertrag ist kein vollständiger PASS.

Im getrennten zweiten Sechs-Routen-Kandidatenlauf ergaben die saubere Framework-Revision `24b1af6e` und Parent-Produktrevision `506f8e06` für den ausgewählten Apache-Kern PASS 21/21. Die übrigen Routen liefen oder blockierten zu diesem Berichtsstand noch. Dieses Kandidatenergebnis qualifiziert die weiterhin gepinnte Parent-Suite `0bf377f8` nicht. Routenresultate, Builds und Testbestand stehen in [Parent-Draft-PR #564](https://github.com/Easton97-Jens/ModSecurity-conector/pull/564).

## Sicherheitsauswirkung

Das WAF-Sicherheitsverhalten wurde nicht verändert. Die wiederhergestellten Helfernamen sind Aliase der vorhandenen pfadsicheren Lese- und Schreibfunktionen. Apache-Quellhashes bleiben reine Lesezugriffe innerhalb der genauen Framework-Wurzel; Artefaktschreibzugriffe bleiben extern. Der kompakte Readiness-Vertrag weist unbelegte Ergebnisse für den erweiterten Katalog zurück und erhält alle Akzeptanzprüfungen des ausgewählten Kerns.

Die neuen Timeouts begrenzen Supervisor-Start und Freigabe des ersten Bytes, ohne einen Deny zu umgehen oder nach einem fehlgeschlagenen Gate eine Anfrage an das Backend zu liefern. Der Envoy-Validator prüft weiterhin modusspezifisch die versiegelte Hostkonfiguration, bevor er einen einzelnen BUFFERED-Callback akzeptiert. Die CI-Fixture-Reparaturen erhalten negative Fälle der Vertrauensgrenze.

## Dokumentation und Runtime-Evidenz

Dieser Change Record hat eine gleichwertige englische Begleitdatei. Die NGINX-Fixture belegt ausschließlich das Verhalten des produktiven Helfers. Der getrennte Apache-H2-Kandidatenlauf liefert neun echte TLS-/ALPN- und Stream-Beobachtungen, jedoch kein H2-Ergebnis des aktuellen Parent-Pins, keinen Phase-2-Fall mit quellgebautem libcurl und keine kanonische Sechs-Routen-Lifecycle-Akzeptanz.

## Nicht ausgeführte Prüfungen

Die entfernte Framework-CI ist auf dem aktuellen Head `71c0f5f9` vollständig grün. Der vollständige lokale Parent-CI-Sicherheitsvertrag und Sechs-Routen-Kernlauf bestanden auf dem aktuellen Parent-Pin noch nicht. Die Parent-Bestandsaufnahme besitzt ihre getrennten Build-/Runtime-Prüfungen.

## Einschränkungen und Restrisiko

Die Fixture bildet das NGINX-Listenlayout mit minimalen Typen ab und beweist nicht, dass jeder Aufrufer den Helfer korrekt verwendet. Die früheren Prüfungen der Aufrufer-Schreibweise entfallen bewusst; bestehende Aufrufer-/Adoptionsprüfungen und echte Hosttests bleiben getrennte Evidenz. Der Parent kann die kompakte Readiness erst nach Integration dieser Framework-Revision und bestandenem Sechs-Routen-Kernlauf nutzen. Der Apache-H2-Kandidat deckt neun Wire-Fälle ab, aber nicht das libcurl-abhängige Request-Body-Phase-2-Szenario.

## Finaler Diff- und Review-Status

Der erste Framework-Reparatursatz wurde als `bc3ca294` committet; Apache-Adapter und kompakter Readiness-Vertrag als `0c863037`; der Lifecycle-/CI-Fixture-Satz als `24b1af6e`; die Kompatibilitätsexport-Reparatur als `71c0f5f9`. Draft-PR #305 ist veröffentlicht. Geänderte Quellen, Tests, EN/DE-Change-Record und generiertes Archiv bestanden explizite Secrets-Scans des Hauptagenten. Der vollständige lokale Lint und neun Apache-H2-Wire-Fälle bestanden auf den dokumentierten Revisionen; alle acht entfernten CI-Workflows bestanden auf `71c0f5f9`. Die Parent-Integration braucht weiterhin den vorgesehenen Submodule-Update-Workflow und einen erfolgreichen Sechs-Routen-Kern. Kein Framework-Merge durchgeführt.
