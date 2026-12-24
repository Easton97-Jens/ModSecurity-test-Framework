# Eingestellte Connector-Wege entfernen und alte Berichte archivieren

**Sprache:** [English](20261224-01-remove-retired-paths.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261224-01-remove-retired-paths |
| Datum (UTC) | 2026-12-24 |
| Basisrevision | c8a56db5ead33bf7e00fdef61e46c768286ab8b9 |

## Motivation und Problemstellung

Der Connector-`master` enthält nur noch die nativen C/C++-Connectoren für Apache, NGINX, HAProxy HTX und das gepatchte lighttpd. Das Framework enthielt weiterhin Tests und Werkzeuge für Produkte, die es dort nicht mehr gibt. Sie schlugen bei jedem Lauf fehl oder hielten ungenutzte Connector-Dateien am Leben. Der Eigentümer hat am 24.12.2026 eine geprüfte Löschliste freigegeben.

## Betroffene Komponenten und Sicherheitsgrenzen

Connector-Testsuite, HAProxy-Adapter, aktives Testinventar, Source-Map, Testkatalog, Common- und HAProxy-Prüfungen, Sonar-Quellenliste, Make-Ziele, Berichte und ihr Index. MRTS bleibt unverändert. Produktcode gehört nicht zu diesem Repository.

## Akzeptanzkriterien

- Ein Test entfällt nur, wenn sein Produkt auf dem Connector-`master` fehlt oder durch die zugehörige Connector-Änderung entfällt.
- Gemischte Tests behalten jeden Teil, der ein bestehendes Produkt prüft.
- Die Prüfungen bestehen mit dem aktuellen Connector-`master` und mit dem verkleinerten Connector.
- Archivierte Berichte bleiben in einer festen Revision lesbar.

## Untersuchte Alternativen

- Betroffene Tests überspringen: verworfen, ein übersprungener Test verdeckt fehlende Abdeckung.
- Die Liste vollständig wie freigegeben umsetzen: verworfen für die Einträge, deren Beleg sich als falsch erwies. Siehe „Einschränkungen und Restrisiko“.

## Implementierungsentscheidung

Dateien, Registereinträge und Make-Ziele werden gemeinsam entfernt. Die Prüfungen für ungenutzte Common-Quellen entfallen zuerst, damit die Connector-Änderung nach der Pin-Aktualisierung folgen kann. Berichte, deren letzte Änderung auf `master` älter als sieben Tage ist, liegen in der Archiv-Revision `c8a56db5`. Der Branch `master_archiv_20261224` hält sie ebenfalls fest.

Pull Request 314 wurde gemergt, während dieser offen war. Danach wurde `master` in diesen Branch übernommen. Pull Request 314 änderte im aktiven Inventar drei Quell-Prüfsummen und keinen Eintrag, deshalb wurden Prüfsummen und Archivdatei neu erzeugt.

## Geänderte Dateien und Tests

Entfernte Tests und ihr Grund:

| Dateien | Entfallenes Produkt |
| --- | --- |
| `test_haproxy_spop_{config_security_contract,event_sink_failures,owned_decision,peer_isolation_contract,request_target,resource_limits_contract,response_timeout_contract,selftest_cleanup_contract,sigpipe_peer_isolation_contract,transaction_cache_contract,sink_capture}.py`, `test_haproxy_i12_spop_samples.py`, ihr Hilfsmodul, ihr C-Fixture und drei Harness-Werkzeuge | HAProxy-SPOP-Agent `haproxy_spop_diagnostic_runtime.c`, fehlt auf dem Connector-`master` |
| `test_http_authorization_service_{runtime,security_contract,worker_contract}.py`, fünf C-Treiber, die Timeout-Prüfung mit ihren zwei aktiven Fällen | Common-HTTP-Autorisierungsdienst für Envoy `ext_authz` und Traefik `forwardAuth`. Kein Connector erreicht ihn. Die zugehörige Connector-Änderung entfernt ihn |
| `check-connector-parser-fuzz.sh`, zwei Fuzz-Ziele und ihre Startwerte | Dieselben zwei Produkte. Der tägliche Fuzz-Job im Connector schlägt seit dem 21.12.2026 fehl, weil die SPOP-Quellen fehlen |
| `connector_native_tests/rust_invoke.py`, Ziel `rust-test` | Rust-Workspace, nicht auf `master` |
| `nginx_phase4_minimal_log_only.yaml` | NGINX-Modus `modsecurity_phase4_mode minimal`. NGINX lehnt ihn beim Start ab, dadurch brach der gesamte NGINX-Fall-Lauf ab |

Gekürzte Tests:

- `test_i10_service_callers`: Fälle des Autorisierungsdienstes entfernt. Die drei Tests des Companion-Transports bleiben und bestehen wieder, weil sie die fehlenden Envoy- und Traefik-Mapper nicht mehr brauchen.
- `test_engine_response_limits`, `test_reported_security_regressions`, `test_sonar_reliability_contract`, `test_remote_rules_disabled`: nur die Teile zum Autorisierungsdienst und zu `rule_merge.c` entfernt.
- `test_haproxy_i12_spop_wire`: Vergleich mit der fehlenden SPOP-Quelle entfernt, Frame-Prüfung behalten.

Angepasste Prüfungen: Die Common-Prüfungen für Helfer, SDK, Adapter, Build und Herkunft sowie die HAProxy-Quellenlisten verlangen die 15 Common-Module nicht mehr, die kein Connector nutzt. Das aktive Inventar verliert zwei Ausführungen, 49 ungenutzte Quellenverweise und die 15 Header dieser Module. Der Vertragstest erwartet 353 statt 354 Fälle und weist die entfernte Kennung zurück.

Berichte: 242 Record-Paare und die sieben Dateien aus `reports/audits/findings/` archiviert. Keine Prüfung, kein Workflow und kein Generator liest sie. Der MRTS-Record bleibt, weil `build-migration-map.py` ihn nennt.

## Befehle und Ergebnisse

| Befehl | Ergebnis |
| --- | --- |
| 12 Common-, HAProxy- und Connector-Prüfungen, mit Connector `1f76da80` und mit dem verkleinerten Connector | exit 0 für alle 12 in beiden Fällen |
| 46 Teile von `make lint` im Connector, mit dem verkleinerten Connector und diesem Framework als Pin | exit 0 für alle 46 |
| `check-python-version-contract.py`, nur mit der Pin-Aktualisierung und mit dem verkleinerten Connector | in beiden Fällen gültig |
| Alle 412 verbliebenen Connector-Testmodule, verglichen mit 427 Modulen auf `c8a56db5` | kein neuer fehlschlagender Test. Zwei vorher fehlschlagende Module bestehen jetzt, weil ihre eingestellten Teile weg sind. Ein Modul überschritt unter Last sein Limit von 30 Sekunden und besteht allein |
| `run-active-tests.py --check`, `update-inventory-bindings.py --check`, `update-test-archive.py --check` | verifiziert |
| `make test-contract-api` | exit 0, 24 Tests |
| 36 Teile von `make lint` in diesem Repository | 30 Teile mit exit 0. Fünf Teile überschritten im parallelen Lauf Zeitlimits und bestehen, wenn ihre Tests allein laufen. `test_sonar_analysis_contract` schlägt fehl wie auf `master` |
| Nach dem Merge mit `master` (314) und mit dem Connector-Branch, der Pull Request 595 enthält: alle 413 Connector-Testmodule | kein neuer fehlschlagender Test. 258 Module bestehen, 155 nicht, und diese 155 bestanden auch vorher nicht. Drei weitere Module in Unterpaketen, die in den früheren Läufen fehlten, zeigen nur Fehlschläge, die es auch auf `master` gibt |
| Nach dem Merge: 46 Teile von `make lint` im Connector | exit 0 für alle 46 |

## Sicherheitsauswirkung

Keine Validierung, Berechtigung, kein Pin und kein Gate wird abgeschwächt. Die entfernten Prüfungen betreffen Code, den kein Connector baut. Die Common-Prüfungen für Sicherheit, Speichersicherheit und Header-Fuzzing bleiben unverändert.

## Dokumentation und Runtime-Evidenz

Der Record-Index und acht Dokumentationslinks zeigen auf die Archiv-Revision. Generierte Abdeckungsseiten behalten ihren Inhalt vom 14.12.2026 und ihre sichtbare Markierung `stale`. Diese Änderung macht keine Aussage zur Host-Laufzeit.

## Nicht ausgeführte Prüfungen

- Kein Host-Verkehr allein für diese Änderung. Die zugehörige Connector-Änderung baut und prüft die vier Hosts.
- `make generate-test-matrix` lief nicht. Es braucht verifizierte Host-Ergebnisse.

## Einschränkungen und Restrisiko

Diese Dateien standen auf der Löschliste und bleiben, weil ihr Produkt noch besteht:

- `test_haproxy_spop_h1_{admission,dispatch,observer,retention}` und `test_haproxy_spop_h2_acceptance` scheitern nur am entfernten Import `connector_suite.adapters.envoy`. Sie prüfen weiterhin genutzten Framework-Code.
- `transaction_phase_runtime_companion_test.c` und seine zwei Aufrufer prüfen auch bestehenden Common-Runtime-Code. Der Companion-Transport ist die einzige Gegenstelle für den Client hinter der HAProxy-Option `response-companion-socket`.

Der Connector-Workflow `fuzz-common.yml` ruft das entfernte Ziel `check-connector-parser-fuzz` noch auf, bis die zugehörige Connector-Änderung diesen Job entfernt. Der Job schlägt schon heute fehl. `check-python-version-contract.py` akzeptiert, dass genau dieser Job fehlt, damit sowohl die Pin-Aktualisierung als auch die Connector-Änderung bestehen können. Ein vorhandener Job wird weiter vollständig geprüft, und ein neuer Test deckt beide Zustände ab. Nach der Connector-Änderung kann die Ausnahme entfallen.

## Finaler Diff- und Review-Status

Draft-Pull-Request. Der Merge braucht eine eigene Freigabe des Eigentümers.
