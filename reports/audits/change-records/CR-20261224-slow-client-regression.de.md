# Regressionstest für langsame Sidecar-Clients

**Sprache:** [English](CR-20261224-slow-client-regression.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261224-slow-client-regression |
| Datum (UTC) | 2026-12-24 |
| Basis-Revision | 4c1612a02fc3b30543fe15741eaa09f75f4ac7b2 |

## Motivation und Problemstellung

Die Connector-Änderung `CR-20261224-slow-clients` begrenzt, wie lange langsame Clients
andere im Sidecar für ungepatchtes lighttpd blockieren. Das prüfte bisher kein
Framework-Test. Außerdem kannte das Rezept, das Sidecar-Funktionen für die native Analyse
extrahiert, die Hilfsfunktionen von `sidecar_wait` nicht. Ein archivierter lighttpd-Test
kompilierte deshalb nicht, auch schon vor der Connector-Änderung.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft das Extraktionsrezept, eine C-Fixture, zwei archivierte
Python-Tests und das generierte Testinventar. Produktcode, Berechtigungen und
Vertrauensgrenzen ändern sich nicht.

## Akzeptanzkriterien

- Der neue Sidecar-Test scheitert auf einem Connector-Stand ohne die Änderung und besteht
  mit ihr.
- Der archivierte lighttpd-Test kompiliert und besteht auf beiden Ständen.
- Eine verwendete, aber nicht definierte Hilfsfunktion bricht die Extraktion weiterhin ab.

## Untersuchte Alternativen

Eine Kopie der fehlenden Hilfsfunktionen in der Fixture würde ebenfalls kompilieren, aber
nicht den Produktquelltext prüfen. Das wurde verworfen.

## Implementierungsentscheidung

- Das Rezept nennt die Hilfsfunktionen von `sidecar_wait` und extrahiert jede, die das
  Produkt definiert.
- `sidecar_exchange()` hat nach der Connector-Änderung einen Parameter mehr. Das Rezept
  erkennt das, und die Fixture ruft die passende Form auf.
- `test_a_slow_client_yields_its_worker_only_at_capacity` belegt erst 15, dann 16 Worker
  mit unvollständigen Requests. Bei 15 wird kein Client getrennt. Bei 16 wird genau einer
  getrennt, und ein gewöhnlicher Request gelingt.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/modsecurity_connector_tests/fixtures/lighttpd_i10_sidecar.c`
- `connector_suite/modsecurity_connector_tests/test_lighttpd_i10_adapter_errors.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- Generiert: `active-cases.json` mit zwei neuen Digests und
  `test-selection-archive.generated.json`

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| Neuer Sidecar-Test ohne die Connector-Änderung | 1 | Der Fall mit 16 Workern scheitert wie beabsichtigt |
| Sidecar-Vertragsmodul (79 Tests) mit der Connector-Änderung | 1 | Der neue Test besteht. Vier Fälle eines älteren Tests scheitern wie auf der Basisrevision |
| `test_lighttpd_i10_adapter_errors` (15 Tests) ohne und mit der Connector-Änderung | 0 | Besteht auf beiden, ein Test übersprungen. Auf der Basisrevision scheiterte ein Test |
| `test_tech_delivery_commit` mit der Connector-Änderung | 0 | Besteht |
| Prüfung des aktiven Inventars und Gruppe lighttpd ohne und mit der Connector-Änderung | 0 | Bestehen |
| Suiten `ci_security` (459 Tests) und `contract_api` (35 Tests) | 0 | Bestehen |
| `test_sonar_analysis_contract` auf der Basisrevision und dieser Änderung | 1 | Auf beiden scheitern dieselben Fälle |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Der Test macht eine Rückkehr des korrigierten Verhaltens sichtbar. Keine Prüfung wird
schwächer.

## Dokumentation und Runtime-Evidenz

Die Dokumentation für Leser ändert sich nicht. Der Sidecar lief nur auf 127.0.0.1, und es
wird keine Runtime-Evidenz beansprucht.

## Nicht ausgeführte Prüfungen

Host- und Runtime-Kampagnen liefen nicht. `gitleaks` hat den Commit anstelle des lokalen
Sonar-Secrets-Scans geprüft.

## Einschränkungen und Restrisiko

Der neue Test ist archiviert und läuft auf Abruf, weil er libModSecurity braucht. Auf
einer Connector-Revision ohne die Änderung schlägt er fehl.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
