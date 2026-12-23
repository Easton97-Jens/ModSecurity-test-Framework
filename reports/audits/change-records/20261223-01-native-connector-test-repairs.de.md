# Reparatur nativer Connector-Tests

**Sprache:** Deutsch | [English](20261223-01-native-connector-test-repairs.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261223-01-native-connector-test-repairs |
| UTC-Datum | 2026-12-23 |
| Framework-Basisrevision | `c8a56db5ead33bf7e00fdef61e46c768286ab8b9` |
| Issue oder Pull Request | Befunde 2, 3, 11, 12 und 13 der Connector-Prüfung; separate Framework-Lieferung |

## Motivation und Problemstellung

Die Registry des Connectors enthält nur noch die vier nativen C/C++-Hosts,
seit die Envoy- und Traefik-Pfade entfallen sind. Mehrere native Tests wählten
weiterhin Profile, die es nicht mehr gibt. Sie schlugen fehl oder brachen ab,
ohne etwas zu prüfen. Vier Apache-Fixtures werteten `MODSECURITY_INCLUDE_DIR`
nicht aus und ließen sich nur mit Systemheadern oder `CPATH` kompilieren. Der
PyYAML-Pin für die Entwicklung war vom geprüften Lock abgewichen. Außerdem
braucht der Connector einen Host-Regressionstest für Request-Bodys, die der
Apache-Content-Handler nie liest.

## Betroffene Komponenten und Sicherheitsgrenzen

On-Demand-Connector-Tests, zwei Entwicklungs-Requirements, ein Vertragstest des
Frameworks, die Inventarbindungen und das generierte Spezialistenarchiv.
Produktquellen, Workflows, Runner, Rechte und die aktive Fallauswahl bleiben
unverändert. MRTS ist unverändert.

## Akzeptanzkriterien

Die drei veralteten Vertragstests kompilieren und bestehen, auch mit Address-
und Undefined-Behaviour-Sanitizer. Die Apache-Fixtures nutzen die ausgewählte
libModSecurity, wenn Systemheader fehlen. Beide Entwicklungsdateien nennen das
kanonische PyYAML-Release, und eine Abweichung lässt einen aktiven Test
fehlschlagen. Der neue Hosttest schlägt mit dem Connector-Stand vor der
Korrektur fehl und besteht danach.

## Untersuchte Alternativen

Das Löschen der veralteten Tests würde Abdeckung für Companion-Code in Common
entfernen, den der Connector noch ausliefert. Die entfallenen Profile wieder in
die Produkt-Registry aufzunehmen, brächte entfernte Routen zurück. Das Lock auf
PyYAML 6.0.5 anzuheben, erfordert eine eigene Lieferkettenprüfung von Archivhash
und Build-Werkzeugen. Die Entwicklungsdateien folgen deshalb dem geprüften 6.0.3.

## Implementierungsentscheidung

`companion_test_profiles.h` stellt Companion- und Headers-only-Profile nur für
die Tests bereit. Geprüft wird, dass die Produkt-Registry vier direkte Routen
enthält. Der frühere Block zum Sidecar `lighttpd-stock` in
`transaction_phase_contract_test.c` entfällt, weil es dieses Produkt nicht mehr
gibt. Der Zählertest folgt dem dokumentierten Vertrag: Der Antwortzähler
sättigt, ein Überlauf des Anfragezählers schlägt fehl.

Die Fixtures für Antwort- und Anfragelimits wählen `lighttpd-patched`, den
einzigen Host mit Common Runtime. libModSecurity v3.0.18 füllt einen
abgewiesenen Body bis zur Grenze auf und speichert ohne Body-Zugriff nichts;
v3.0.14 verhält sich anders. Die zwei betroffenen Erwartungen hängen deshalb
von der Engine-Version ab und bleiben für beide exakt.

`c_source_contract.py` liefert die Include- und Link-Flags der ausgewählten
Engine. Der Apache-Test für zu große Events nutzt jetzt eine überlange Methode,
weil der Connector eine lange URI kürzt, statt das Event zu verwerfen.

## Geänderte Dateien und Tests

- Portiert: `transaction_phase_contract_test.c`,
  `haproxy_request_authorization_contract_test.c`,
  `response_companion_transport_test.c`, `engine_response_limit_test.c`,
  `request_body_telemetry_test.c`.
- Repariert: `test_apache_native_lifecycle.py`,
  `test_apache_event_sink_failures.py`, `test_apache_i09_filter_events.py`,
  `test_apache_native_response_limit.py`, `test_engine_response_limits.py`.
- Neu: `test_apache_unread_request_body_host.py` (On-Demand, benötigt
  `APACHE_HTTPD` und `APACHE_SECURITY_MODULE`).
- PyYAML: `requirements-dev.txt`, `connector_suite/requirements-dev.txt`,
  `test_sync_canonical_python_pins.py`, `test_ci_security_workflows.py`.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| Drei portierte Vertragstests, normal und mit `-fsanitize=address,undefined -Werror` | 0 | Vor der Änderung: 98 fehlgeschlagene Assertions und 2 Abbrüche | Externer Run-Root `master-c-findings-20261223/stale` |
| `test_engine_response_limits`, ein Prozess je Test | 1 | 14 von 17 bestehen, zuvor 185 fehlgeschlagene Subtests; siehe „Nicht ausgeführte Prüfungen“ | Externer Run-Root `master-c-findings-20261223/f12` |
| Vier Apache-Fixture-Module mit ausgeblendeten Systemheadern und ausgewähltem v3.0.18 | 0 | 67 Tests bestehen; zuvor kompilierte keines der vier | Externer Run-Root `master-c-findings-20261223/f12` |
| `test_apache_unread_request_body_host` mit httpd 2.4.72 | 0 | 4 Tests bestehen mit dem korrigierten Modul; 14 Subtests schlagen mit dem Modul aus Connector `87d2ba32` fehl | Externer Run-Root `master-c-findings-20261223/f12` |
| `python -m unittest tests.ci_security.test_sync_canonical_python_pins` | 0 | 16 Tests; der neue Test schlägt mit der vorherigen Datei fehl | Lokaler Lauf |
| `make lint`, übrige Schritte einzeln wiederholt | 0 | Der erste Lauf endete am Zeitlimit von `test_pathological_platform_is_rejected_in_linear_time` (1,10 s statt 1,0 s), während andere Builds liefen. Der wiederholte Test braucht rund 0,25 s, auch auf der Basisrevision; alle übrigen Schritte bestehen | Externer Run-Root `master-c-findings-20261223/logs` |

## Sicherheitsauswirkung

Keine Sicherheitsgrenze ändert sich. Die PyYAML-Dateien kehren zu dem Release
zurück, dessen Archivhash und Build-Werkzeuge geprüft sind. OSV meldet dafür
keinen Hinweis.

## Dokumentation und Runtime-Evidenz

Der Hosttest steuert einen realen httpd-Prozess mit rohen Anfragen. Er belegt
nur die Statuscodes der aufgeführten Anfragen an statische Dateien, keine
vollständige H1-Matrix.

## Nicht ausgeführte Prüfungen

Drei Tests in `test_engine_response_limits` schlagen weiterhin fehl wie zuvor.
Zwei kompilieren `connectors/traefik/src/traefik_provenance.c`, einer deckt den
`http_authorization_service` ab. Ihre Entfernung gehört in eine eigene, separat
freizugebende Löschänderung. Weitere On-Demand-Module zu entfallenen Envoy-,
Traefik-, SPOP- und Go-Pfaden bleiben aus demselben Grund unverändert.

`build-migration-map.py --check` schlägt auch auf der unveränderten
Basisrevision fehl, weil ein entfallener Go-Fall fehlt.

## Einschränkungen und Restrisiko

Der geschützte Exact-Head-Workflow für NGINX behält seine Grenzen: manueller
Start durch den Eigentümer auf geschütztem `master`, eigenes Environment, nur
Leserechte. Derzeit ist kein selbst gehosteter Runner registriert. Er wurde
daher geprüft, aber nicht gestartet.

## Finaler Diff- und Review-Status

Lieferung als Draft-Pull-Request. Merge und Pin-Aktualisierung im Connector
brauchen eine eigene Entscheidung des Maintainers.
