# Change Record: CR-20261211-apache-precommit-terminal-regression

**Sprache:** [English](CR-20261211-apache-precommit-terminal-regression.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-apache-precommit-terminal-regression |
| UTC-Datum | 2026-12-11; Validierung läuft |
| Framework-Basisrevision | `2dd0f9498c9bcd31431f84bd4a6e7d180d317527` |
| Issue oder Pull Request | [PR #256](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/256) |

## Motivation und Problemstellung

Die Apache-Phase-4-Terminalregression benötigt einen Producer, der den Connector erreicht, bevor Antwortbytes committed wurden. Der ursprüngliche progressive Producer sendet Präfix und Flush vor dem terminalen Marker und belegt damit nicht die Precommit-Voraussetzung des HTTP-403-Prüfkriteriums. Die bekannte HTTP/2-ErrorDocument-Regression bleibt Bestandteil der vorgeschriebenen Hostabnahme.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt den Apache-Rogue-Producer, Smoke-Harness, Lifecycle-Regressionsauswahl, Source-Wiring-Tests, Konfigurationsreferenzgenerator und Inventarmetadaten. Geprüft wird die Connector-Entscheidung vor der Hostausgabe einschließlich ErrorDocument-Verarbeitung, verworfener Rogue-Bytes und Folgeanfragen. Connector-Implementierungsänderungen gehören in das separate Parent-Repository. MRTS liegt außerhalb dieser Änderung.

## Akzeptanzkriterien

Die Precommit-Variante muss Phase 3 mit einer leeren Brigade aufrufen und danach Präfix, blockierenden Marker und EOS gemeinsam in der terminalen Brigade liefern. Ihre Trace muss die gewählte Variante ausweisen. Die H1- und H2-ErrorDocument-Regressionen müssen ihre Prüfungen zu HTTP-Status, Byteoffenlegung, Eventidentität und Verbindungswiederverwendung erhalten. Die bestehende progressive Abdeckung muss verfügbar bleiben. Sourcetests, Inventarbindungen, Dokumentationsgenerierung und vorgeschriebene Hostabnahme müssen auf der ausgelieferten Revision bestehen; CI- und SonarQube-Cloud-Ergebnisse müssen diese Revision binden.

## Untersuchte Alternativen

Die Wiederverwendung des progressiven Producers würde eine bereits committete Antwort beibehalten und zugleich eine Precommit-Ablehnung behaupten. Die benannte Precommit-Variante macht diese Voraussetzung beobachtbar. Framework-Fixtures und Validatoren bleiben in ihrem zuständigen Repository; der Parent liefert die zugehörige Apache-Output-Filter-Änderung.

## Implementierungsentscheidung

`phase4-terminal-rogue-precommit` wird über `APACHE_PHASE4_ROGUE_PRECOMMIT` gewählt. Ein NULL-Payload erzeugt den leeren ersten Callback. Die spätere Brigade enthält Präfix, Marker und EOS, gefolgt vom Rogue-Suffix für die Terminal-Verwerfungsprüfungen. Der ursprüngliche Producer bedient weiterhin progressive Szenarien. Der Lifecycle-Runner wählt den Precommit-Modus für die H1/H2-Deny- und ErrorDocument-Fälle. Die Validatoren behalten die ursprünglichen Prüfungen auf Ablehnung, fehlende Offenlegung, Regelidentität, Precommit-Event und Folgeanfrage.

Native Test-Fixtures werden an das aktuelle Parent-Wiring angepasst: Die Event-Sink-Fixture erhält sofort abbrechende Stubs für Apache-Transportsymbole ohne Host; die Response-Limit-Fixture behält die echte APR-Bucket-Auswertung; der effektive Phase4-Modus-Prädikat wird lokalisiert; und die Parent-Make-Delegation sowie Framework-Target und Lint-Wiring werden geprüft. Das isolierte Autotools-Kontrollverzeichnis für Transaktions-IDs wird für seinen Apache-Worker durchquerbar. Die Runtime-Prüfkriterien bleiben erhalten.

Der EN/DE-Konfigurationsreferenzgenerator wird aktualisiert; Inventarbindungen und Testauswahlarchiv werden aus ihren Quellverträgen neu erzeugt.

Die Auditprüfung des Smoke-Harness bindet die Rogue-Anfrage an den tatsächlichen Fixture-Pfad `/__phase4_rogue`. Der offizielle Generator für die Unused-Import-Baseline entfernt genau zwei veraltete F401-Einträge für `test_root` aus den Cleanup-Fixtures. Prüfkriterien und Validatoren bleiben erhalten.

Die von der vorgeschriebenen Suite aufgedeckten gemeinsamen nativen Fixtures werden korrigiert: Transportpfade verwenden eine kurze private externe Speicherwurzel und weisen Pfadabschneidung ausdrücklich zurück. Die Envoy-Profil-Fixture wird an die aktuelle Fähigkeitsdeklaration angepasst: Sie prüft erfolgreiche Zulassung für das unterstützte Profil und behält die Ablehnung bei deaktivierter Postcommit-Fähigkeit.

## Geänderte Dateien und Tests

- `connector_suite/adapters/apache/harness/mod_phase4_terminal_rogue.c` und `run_apache_smoke.sh`: benannte Producer-Variante, ausdrückliche Auswahl und Trace-Validierung.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-apache-phase4-response-regression.sh`: Precommit-Deny- und ErrorDocument-Auswahl.
- `connector_suite/modsecurity_connector_tests/test_apache_phase4_response_regression_wiring.py`: Producer-, Filterreihenfolge- und zweisprachige Dokumentationsprüfungen.
- `connector_suite/modsecurity_connector_tests/test_apache_event_sink_failures.py`, `test_apache_native_response_limit.py`, `test_apache_intervention_cleanup.py` und `test_apache_rules_set_cleanup.py`: native Fixtures und Prüfungen delegierter Targets.
- `connector_suite/modsecurity_connector_ci/checks/connectors/apache/check-apache-autotools-bootstrap.sh`: isolierter Workerzugriff auf die Allow-Kontrolle für Transaktions-IDs.
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`: aktuelle EN/DE-Semantik terminaler Brigaden.
- `connector_suite/config/testing/active-cases.json` und `connector_suite/reports/testing/test-selection-archive.generated.json`: Aktualisierung generierter Metadaten.
- `connector_suite/modsecurity_connector_tests/response_companion_transport_test.c` und `transaction_phase_runtime_companion_test.c`: kurze Transportpfade mit Zurückweisung abgeschnittener Pfade, aktuelle positive Envoy-Zulassung und negative Prüfungen bei deaktivierter Fähigkeit.
- `ci/checks/analysis/unused-imports.baseline.json`: genau zwei veraltete F401-Einträge durch den offiziellen Generator entfernt.
- Dieses EN/DE-Change-Record-Paar.

## Befehle und Ergebnisse

Dies sind vom koordinierenden Agenten gemeldete beobachtete Ergebnisse. Die Nachweise liegen unter `candidate-de557/` in der externen Laufwurzel des Auftrags. Aktuelle Prüfungen gehören zu Parent `2547a4f5` und Framework `de557e2a`; die aktuelle Apache-Autotools-Bootstrap-Prüfung bestand. Ergebnisse früherer Revisionen werden weder auf dieses Paar noch auf spätere Heads übertragen.

| Befehl oder Prüfung | Exit-Code | Kurzes Ergebnis | Evidenzreferenz |
| --- | --- | --- | --- |
| Unittest-Modul für Phase-4-Response-Regressions-Wiring | 0 | 23/23 Tests bestanden | `apache-closeout-20261211` |
| `update-inventory-bindings.py --check` nach nativem `--apply` | 0 | Aktuelle Bindungen stimmen überein | `apache-closeout-20261211` |
| `update-test-archive.py --check` nach Neugenerierung | 0 | Aktuelles Archiv stimmt überein | `apache-closeout-20261211` |
| Aktive-Testinventar-Prüfung / Parent `make check-active-inventory` | 0 | Inventar gültig | `apache-closeout-20261211` |
| Framework `make check-documentation` | 0 | Dokumentationsprüfungen bestanden | `apache-closeout-20261211` |
| Parent `make check-connector-config-reference` und `make check-bilingual-docs` | 0 | Generierte Referenzen und Sprachparität bestanden | `apache-closeout-20261211` |
| Apache-C-Standard-Wiring, C-Standards und Common-Adoption-Prüfungen | 0 | Gezielte Prüfungen bestanden | `apache-closeout-20261211` |
| Apache-Intervention-, Response-Limit-, Event-Sink-, Request-Transaction- und RulesSet-Cleanup-Prüfungen | 0 | Gezielte Suiten und native Harnesses nach Fixture-Reparaturen bestanden | `apache-closeout-20261211` |
| Parent `make check-apache-autotools-bootstrap` im Hostkontext | 0 | Aktuelles Kandidatenmodul kompiliert, geladen und bestanden | `candidate-de557/logs/autotools-bootstrap-final-retry.log` |
| Common-SDK-, Security-, Flow-Integrity- und Helper-Prüfungen | 0 | Gezielte Prüfungen bestanden | `apache-closeout-20261211` |
| `make check-native-engine-body-inspection` (früherer Diagnoseversuch) | 2 | 17 Tests ausgeführt; Transportstart- und Strict-Envoy-Profil-Prüfungen deckten später behobene Fixture-Fehler auf | `apache-closeout-20261211`, `logs/check-native-engine-body-inspection.log` |
| `make check-native-engine-body-inspection` mit `TEST_STORAGE_ROOT` auf der privaten kurzen externen Wurzel | 0 | Vollständige Suite nach Fixture-Reparaturen auf den ausgewählten Worktrees bestanden, 17/17 | `apache-closeout-20261211` |
| `make build-apache`, `make check-config-apache`, `make start-smoke-apache` | 0 | Aktueller Kandidaten-Build, Konfigurationsladung und Start bestanden | `candidate-de557/logs/` |
| `make smoke-apache` | 0 | Alle 54 Apache-Smoke-Fälle bestanden | `candidate-de557/logs/smoke-apache.log` |
| Registrierte H2-Wire-Suite | 0 | Alle 15 Fälle mit ursprünglichen Bundle-Validatoren bestanden | `candidate-de557/h2-final/h2-final-summary.json` |
| H1-Config-, Current-Response- und SDK-Append-Fehlerkontrollen | 0 | 5/5 Config, fünf Current-Modi und ursprüngliches SDK-Fehlerorakel bestanden | `candidate-de557/controls/` |
| Ursprüngliche H1- und H2-ErrorDocument-Regressionsmodi | 0 | Beide bestanden; H2 403 und H2-200-Folgeaufruf auf derselben Verbindung | `candidate-de557/controls/error-document-h1/`, `error-document-h2/` |

## Sicherheitsauswirkung

Diese Änderung liefert ausdrückliche adversariale Precommit- und Terminalbyte-Fixtures für die separate Parent-Korrektur. Die ursprünglichen H1-/H2-ErrorDocument-Hostregressionen bestanden auf dem aktuellen Kandidaten ohne Änderung ihrer Ablehnungskriterien. Vollständiger H1-Lifecycle, H2-SDK-Append-Fehler und die Abnahme auf finalem Head und integriertem Master bleiben offen. Kein Validator und kein Ablehnungskriterium wurde abgeschwächt.

## Dokumentation und Runtime-Evidenz

Der Generator aktualisiert den englischen und deutschen Apache-Konfigurationsreferenztext gemeinsam. Dieser Bericht besitzt ein abgestimmtes englisches Gegenstück. Aktueller Apache-Build, Konfiguration, Start, Smoke 54/54, registrierte H2 15/15, H1-Config 5/5, fünf H1-Current-Modi, H1-SDK-Fehlerorakel, beide ErrorDocument-Regressionen, Autotools und Native-Engine-Body 17/17 bestanden auf Parent `2547a4f5` / Framework `de557e2a`. Der H2-ErrorDocument-Trace zeigt Stream 1 mit 403 und Stream 3 mit 200 auf derselben Verbindung. Der vollständige H1-Lifecycle mit 21 Fällen, die H2-SDK-Fehlergruppe, vollständige Suiten und der unabhängige Audit bleiben auf dem Kandidaten offen. Ein späterer Head und der integrierte Master brauchen passende Nachweise.

## Nicht ausgeführte Prüfungen

Die Validierung läuft. Der Koordinator muss die verbleibenden vollständigen Suiten, den H1-Lifecycle mit 21 Fällen, die H2-SDK-Fehlergruppe und den unabhängigen Schlussaudit abschließen, Fehler beheben sowie CI und die abgeschlossene SonarQube-Cloud-Analyse mit null neuen PR-Issues und grünem Quality Gate für den ausgelieferten Head nachweisen. Dies sind offene Abschlussanforderungen.

## Einschränkungen und Restrisiko

Statische Wiring-Prüfungen belegen Fixture-Struktur und Quellverträge, nicht das tatsächliche HTTP/2-Transportverhalten oder die Byteunterdrückung. Die früheren Native-Engine-Fehler bleiben als Diagnosehistorie erhalten; die korrigierten Fixtures haben die vollständige Wiederholung mit 17 Tests bestanden. Ein erfolgreicher Build allein belegt keine Konfigurations-, Traffic- oder Lifecycle-Abnahme. Dieser Bericht behauptet weder Auslieferung, Merge, finale Hostabnahme noch ein Cloud-Qualitätsergebnis.

## Finaler Diff- und Review-Status

Der Koordinator hat die abgegrenzten Arbeitsbaumänderungen geprüft und vor dem Hinzufügen dieses Berichts erfolgreiche Whitespace-Prüfungen beobachtet. Die Framework-Änderung liegt in PR #256 mit Kandidatenstand `de557e2a`. Die Python-CI meldete zwei veraltete F401-Baseline-Einträge; der offizielle Generator hat diese entfernt, und die lokale Prüfung meldet keine neuen Einträge. Nach Übernahme dieser Korrektur müssen CI und SonarQube Cloud für den neuen PR-Head erneut abgeschlossen werden. Dieses Berichtspaar wird für Secrets-Scan, finalen Diff-Review und weitere Validierungsnachweise zurückgegeben; Integration ist noch offen.
