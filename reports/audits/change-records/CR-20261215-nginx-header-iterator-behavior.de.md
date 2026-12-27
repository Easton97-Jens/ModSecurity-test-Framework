# NGINX-Header-Verhalten und Framework-Testreparaturen

**Sprache:** [English](CR-20261215-nginx-header-iterator-behavior.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-nginx-header-iterator-behavior |
| UTC-Datum | 2026-12-15 |
| Framework-Basisrevision | `0bf377f873acc405d290f980dbb99421777a33d5` |
| Issue oder Pull Request | Framework-PR #305 für Parent-PR #564 |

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
- `ci/checks/catalog/no_crs_baseline.py` und `tests/no_crs/test_no_crs_baseline.py`: ausschließlich das feste Traefik-Native-Phase-2-Streaming-Rejection-Receipt-Schema zulassen und prüfen; Backendkontakt bleibt diagnostisch und kann keine Capability hochstufen.
- `connector_suite/modsecurity_connector_tests/test_collect_no_crs_source_helpers.py`: Traefik-Hostruntime-Feldmengen aus ihrem aktuellen Eigentümermodul lesen, nachdem ein veralteter Collector-Alias den breiten Modullauf störte.
- `connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/build-target.py`: den geprüften Stock-lighttpd-Producerhash nach Parent #563 aktualisieren und die Runtime-Objekte wie der Produkt-Shellglob alphabetisch linken; Hash-Gate und Binärvergleich bleiben erhalten.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-nginx-p2-limit-cases.py` und `tests/runners/nginx_native_limit_evidence.py`: den tatsächlich begrenzten 16-Byte-Engine-Präfix für eine abgewiesene Anfrage mit 17 Bytes bei Limit 16 akzeptieren; HTTP 403, Backend-Ausschluss, Native-Events und Cleanup bleiben Pflicht.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/chat07_closure.py` und `tests/no_crs/test_chat07_closure.py`: beim Cleanup-Replay nur eigentümerprivate Unix-Sockets mit Modus `0600`/`0700` akzeptieren und den inzwischen gültigen NGINX-plus-Envoy-Katalogvertrag für `unsafe_event_path` ohne Traefik-Aufruf wiedergeben. Echte Socket- und 18-Zeilen-Admission-Tests decken beide Änderungen ab.
- `connector_suite/adapters/traefik/harness/i12/native/{acceptance_packet,acceptance_prepare}.py` und `connector_suite/modsecurity_connector_tests/test_traefik_i12_native_acceptance.py`: den physischen Datei-Parser über den geprüften Paketlader importieren, die aktuelle Trusted-Run-ID-Verzweigung beim Native-Begin exakt instrumentieren und isolierte Fixture-Wurzeln korrekt setzen. Die Go-Probe ruft den Compiler direkt auf. Das komplette Modul bestand 62/62; Quellbindungen und generiertes Archiv wurden angepasst.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/stock_link_variant.py` und `connector_suite/modsecurity_connector_tests/test_i12_metadata_recipe_boundaries.py`: Relative Common-Runtime-Quellpfade genau einmal auflösen und die historische Quelle als private inerte Fixture bereitstellen. Sieben vorher blockierte Negativtests und die neue genaue Pfadprüfung sind im vollständigen 22/22-Modullauf bestanden.
- Dieses EN/DE-Change-Record-Paar und der getrennte EN/DE-Testbericht unter `reports/testing/`.

## Befehle und Ergebnisse

Die ausgeführten Prüfungen, Testzahlen, Fehlversuche und Geltungsgrenzen stehen im [Framework-Testbericht](../../testing/2026-12-15-framework-test-results.de.md).

## Sicherheitsauswirkung

Das WAF-Sicherheitsverhalten wurde nicht verändert. Die wiederhergestellten Helfernamen sind Aliase der vorhandenen pfadsicheren Lese- und Schreibfunktionen. Apache-Quellhashes bleiben reine Lesezugriffe innerhalb der genauen Framework-Wurzel; Artefaktschreibzugriffe bleiben extern. Der kompakte Readiness-Vertrag weist unbelegte Ergebnisse für den erweiterten Katalog zurück und erhält alle Akzeptanzprüfungen des ausgewählten Kerns.

Die neuen Timeouts begrenzen Supervisor-Start und Freigabe des ersten Bytes, ohne einen Deny zu umgehen oder nach einem fehlgeschlagenen Gate eine Anfrage an das Backend zu liefern. Der Envoy-Validator prüft weiterhin modusspezifisch die versiegelte Hostkonfiguration, bevor er einen einzelnen BUFFERED-Callback akzeptiert. Die CI-Fixture-Reparaturen erhalten negative Fälle der Vertrauensgrenze.

Der Traefik-Receipt-Validator bleibt für alle anderen Streaming-Fälle geschlossen. Er prüft die feste Phase-2-Identität, den begrenzten Body-Präfix-Digest, die 403-Deny-Bestätigung, das Fehlen einer Upstream-Antwort sowie Ereignis-, Verbindungs- und Cleanup-Integrität. Die Streaming-Beobachtung des Produzenten protokolliert Backendkontakt und eine nicht attestierte Deny-Reihenfolge; sie ist kein Beleg für null Backendempfang oder eine Hold-Abnahme.

Die NGINX-Phase-2-Korrektur ändert nur die erwartete Anzahl gespeicherter Bytes. Ein echter Host-Nachlauf antwortete mit 403, hielt die gesperrte Zielanfrage vom Backend fern und bestätigte das Cleanup; der Validator weist einen fehlenden Deny oder zusätzliche Backendzustellung weiter zurück.

Die Traefik-Cleanup-Reparatur weist Gruppen- und Fremdzugriff auf den Socket weiter zurück; der gespeicherte echte Quellbeleg und ein sauberer Hostlauf bestanden die finale Validierung. Die Katalogadmission prüft weiter den genauen eingecheckten Fall und Konfigurationsvertrag, verbietet einen Traefik-Aufruf und kann keine Host-Capability hochstufen. Das fokussierte H1-PASS des Framework-Kandidaten zertifiziert weder den Parent-Kern aller sechs Routen noch den fehlenden Chunked-Hold-Receipt.

## Dokumentation und Runtime-Evidenz

Dieser Change Record hat eine gleichwertige englische Begleitdatei. Die NGINX-Fixture belegt ausschließlich das Verhalten des produktiven Helfers. Der getrennte Apache-H2-Kandidatenlauf liefert neun echte TLS-/ALPN- und Stream-Beobachtungen, jedoch kein H2-Ergebnis des aktuellen Parent-Pins, keinen Phase-2-Fall mit quellgebautem libcurl und keine kanonische Sechs-Routen-Lifecycle-Akzeptanz.

## Nicht ausgeführte Prüfungen

Der saubere Framework-Head `cfccc7f5` und der reparierte Head `ca8026c6` bestanden jeweils alle 8/8 entfernten CI-Workflows; Einzelheiten zum aktuellen Head stehen im verlinkten Framework-Testbericht. Der vollständige lokale Parent-CI-Sicherheitsvertrag und Sechs-Routen-Kernlauf bestanden auf dem aktuellen Parent-Pin noch nicht. Die Parent-Bestandsaufnahme besitzt ihre getrennten Build-/Runtime-Prüfungen.

## Einschränkungen und Restrisiko

Die Fixture bildet das NGINX-Listenlayout mit minimalen Typen ab und beweist nicht, dass jeder Aufrufer den Helfer korrekt verwendet. Die früheren Prüfungen der Aufrufer-Schreibweise entfallen bewusst; bestehende Aufrufer-/Adoptionsprüfungen und echte Hosttests bleiben getrennte Evidenz. Der Parent kann die kompakte Readiness erst nach Integration dieser Framework-Revision und bestandenem Sechs-Routen-Kernlauf nutzen. Der Apache-H2-Kandidat deckt neun Wire-Fälle ab, aber nicht das libcurl-abhängige Request-Body-Phase-2-Szenario.

## Finaler Diff- und Review-Status

Der erste Framework-Reparatursatz wurde als `bc3ca294` committet; Apache-Adapter und kompakter Readiness-Vertrag als `0c863037`; der Lifecycle-/CI-Fixture-Satz als `24b1af6e`; die Kompatibilitätsexport-Reparatur als `71c0f5f9`. Spätere Reparaturen landeten als `cfccc7f5` und `ca8026c6`. PR #305 ist veröffentlicht. Geänderte Quellen, Tests, EN/DE-Change-Record und generiertes Archiv bestanden explizite Secrets-Scans des Hauptagenten. Der Lint-, Host- und CI-Stand ist im verlinkten Framework-Testbericht mit Revisionen und Geltungsgrenzen dokumentiert. Die Parent-Integration braucht weiterhin den vorgesehenen Submodule-Update-Workflow und einen erfolgreichen Sechs-Routen-Kern. Kein Framework-Merge durchgeführt.
