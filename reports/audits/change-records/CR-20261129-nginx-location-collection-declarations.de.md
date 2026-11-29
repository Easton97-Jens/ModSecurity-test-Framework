# Change Record: CR-20261129-nginx-location-collection-declarations

**Sprache:** [English](CR-20261129-nginx-location-collection-declarations.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261129-nginx-location-collection-declarations |
| Datum (UTC) | 2026-11-29 |
| Basis-Revision | `ee3ae6ed09b164c933c5c93546b0c06954da444a` |

## Motivation und Problemstellung

SonarCloud meldet in der Parent-NGINX-Änderung von Parent-PR #464 zwei
MINOR-Code-Smells `c:S1659` („Define each identifier in a dedicated
statement“): `ngx_uint_t port, https;` in `ngx_http_modsecurity_location()`
und `ngx_str_t key, value;` in `ngx_http_modsecurity_add_response_headers()`.
Die zweite Deklaration gehört zum geprüften #423-Sammlungsvertrag, den
Framework-PR #189 in `check-nginx-common-adoption.py` ergänzt hat
(Change Record `CR-20261128-nginx-location-collection-contract`). Der Parent
kann sie daher erst aufteilen, wenn der Vertrag diese Form akzeptiert.

## Betroffene Komponenten und Sicherheitsgrenzen

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/reports/testing/test-selection-archive.generated.json`

Grenze: unverändert. Die validierte Common-Senke für Response-Header erhält
jeden verketteten Header weiterhin genau einmal, und die Location-Hilfsfunktion
bleibt nur lesend.

## Akzeptanzkriterien

- Der Prolog der Location-spiegelnden Form akzeptiert
  `ngx_str_t key; ngx_str_t value;` ebenso wie `ngx_str_t key, value;`; sonst
  ändert sich am Vertrag nichts.
- Eine dritte deklarierte Kopie wird abgewiesen.
- Die Sammlung vor #423 wird weiter akzeptiert.

## Untersuchte Alternativen

- Nur die aufgeteilte Form akzeptieren: verworfen, weil ein Parent-Baum mit
  der gemergten #423-Form nach einem Framework-Pin-Update scheitern würde;
  werden beide akzeptiert, bleibt die Merge-Reihenfolge frei.
- Die Sonar-Regel unterdrücken: verworfen; stattdessen wird der Code geändert.

## Implementierungsentscheidung

Der reguläre Ausdruck des Prologs erhält eine Alternative zwischen der
aufgeteilten und der kombinierten Deklaration. Die Testkonstanten verwenden
die aufgeteilte Form; die kombinierte bleibt als akzeptierte Variante, und die
Fixture-Umwandlungen erkennen beide. Der neue Test
`test_location_collection_declaration_forms` deckt beide Formen ab und weist
eine zusätzliche deklarierte Kopie ab. Das Spezialarchiv wird für die neue
Testdefinition mit `update-test-archive.py` neu erzeugt.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py`
- `connector_suite/reports/testing/test-selection-archive.generated.json`
- dieses Change-Record-Paar

## Befehle und Ergebnisse

Verwendet wurde die vom Parent bereitgestellte Framework-Lock-Umgebung
`venvs/framework` unterhalb des externen Codex-State-Roots (Python 3.15.2).

| Befehl | Parent-Baum | Ergebnis |
| --- | --- | --- |
| `check-nginx-common-adoption.py` | Parent-Branch `claude/nginx-upstream-sync-20261128` mit beiden Deklarationen aufgeteilt | 77 PASS, 0 FAIL |
| `check-nginx-common-adoption.py` | Parent-`master` `0c2698a2f75993510be85403827524f3d1958b77` (Form vor #423) | 77 PASS, 0 FAIL |
| `python -m unittest` mit den vier Sammlungstests | beide Bäume | OK; ein früherer Lauf auf dem `master`-Baum endete bei einer Host-Last von etwa 25 auf 8 Kernen mit einem Fehler, die Wiederholung bestand ohne Timeout |
| `update-test-archive.py --check`, `update-inventory-bindings.py --check`, `py_compile` | n/a | bestanden |
| `make check-documentation` | n/a | bestanden |

## Sicherheitsauswirkung

Keine über die akzeptierte Deklarationsform hinaus: Der Vertrag verlangt
weiterhin dieselbe bewachte Location-Ersetzung, den validierten Wrapper und
die nur lesende Hilfsfunktion.

## Dokumentation und Runtime-Evidenz

Keine leserorientierte Dokumentation beschreibt diese Vertragsmuster. Es wird
keine Runtime-Evidenz beansprucht; die Parent-NGINX-Runtime-Evidenz steht im
Parent-Change-Record `CR-20261128-nginx-upstream-access-and-response-headers`.

## Nicht ausgeführte Prüfungen

- Das vollständige archivierte Modul `test_nginx_common_adoption.py` (etwa
  27 Minuten pro Baum); die vier Sammlungstests und der Checker liefen auf
  beiden Bäumen.
- Framework-Runtime- oder Matrix-Läufe: nur statische Vertragsänderung.

## Einschränkungen und Restrisiko

Die kombinierte Deklaration bleibt akzeptiert, bis eine spätere Änderung sie
zurückzieht.

## Finaler Diff- und Review-Status

Der Diff umfasst den Checker, sein Testmodul, das neu erzeugte Spezialarchiv
und dieses Change-Record-Paar und wurde vor dem Commit geprüft. Die Prüfungen
oben haben bestanden. Pull-Request-CI und SonarCloud-Quality-Gate werden am
PR-Head bewertet und im Pull Request festgehalten. Ein Framework-Merge
aktualisiert den Parent-Gitlink nicht; das ist ein separater Parent-Schritt.
