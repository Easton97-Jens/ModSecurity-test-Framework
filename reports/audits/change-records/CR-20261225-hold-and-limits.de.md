# Nächsten Rückhalttext und höhere Verbindungsgrenzen annehmen

**Sprache:** [English](CR-20261225-hold-and-limits.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261225-hold-and-limits |
| Datum (UTC) | 2026-12-25 |
| Basis-Revision | a91e1bcb4744e4f5f9f289d21a73c4a3e1c1780a |

## Motivation und Problemstellung

Die Apache-Prüfung vergleicht den Antwort-Rückhalt des Connectors mit einem geprüften
Funktionstext. Die nächste Connector-Revision entfernt daraus eine Typumwandlung: Der
Antwortzähler hat bereits den Typ `uint64_t`, die Umwandlung bewirkte also nichts, und
SonarCloud hat sie gemeldet. Die Prüfung lehnte dadurch einen Quelltext ab, der sich gleich
verhält.

Dieselbe Revision hebt zwei Verbindungsgrenzen an: im Traefik-Engine-Dienst von 64 Workern
(höchstens 256) auf 128 (höchstens 1024), im HTTP-Autorisierungsdienst von 8 Verbindungen
(höchstens 64) auf 128 (höchstens 1024). Mehrere Tests enthielten die alten Werte.

Außerdem ließ sich `check-http-authorization-service-timeout.sh` nicht mehr kompilieren.
Zwei der Programme verwendeten Callback-Signaturen, die der Connector früher ersetzt hat.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft einen erwarteten Funktionstext, seinen Mutationstest, den
angehefteten Prüfwert der Prüfung, die erwarteten Verbindungsgrenzen, drei Smoke-Programme
und das generierte Testinventar. Produktcode, Berechtigungen und Vertrauensgrenzen ändern
sich nicht.

## Akzeptanzkriterien

- Die Prüfung nimmt die Connector-Revision ohne die Typumwandlung an.
- Sie nimmt weiterhin den aktuellen Connector an, der keinen Rückhalt hat.
- Alle acht Mutationen des Rückhalts werden weiterhin abgelehnt.
- Die Grenztests nehmen genau die alten und die neuen Werte an, sonst nichts.
- Die Prüfung des Autorisierungsdienstes kompiliert und besteht auf beiden Connector-Ständen.

## Untersuchte Alternativen

Mit der Typumwandlung bliebe ein SonarCloud-Befund bestehen. Beide Texte anzunehmen würde
eine Form erlauben, die keine Connector-Revision braucht. Ein lockerer Vergleich würde die
Prüfung des Rückhalts schwächen.

## Implementierungsentscheidung

- `PHASE4_HOLD_BODIES` enthält den Vergleich ohne die Typumwandlung.
- Die Mutation `strict end` verwendet denselben Text.
- Der angeheftete Prüfwert der Prüfung ändert sich, und der Kommentar nennt den Grund.
- Die Grenztests nennen beide erlaubten Werte. Die Programme, die eine Ablehnung erwarten,
  verwenden 1025. Das liegt über der alten und der neuen Obergrenze.
- Die Prüfung liest die Standardgrenze aus dem Quelltext des Dienstes und übergibt sie dem
  Smoke-Programm. Es belegt genau so viele Verbindungen und erwartet, dass die nächste
  abgewiesen wird.
- Die beiden veralteten Programme erhalten einen kurzen Adapter für die aktuellen
  Callback-Strukturen. Der Adapter wird nur für Connectoren mit diesen Strukturen übersetzt,
  weil der SonarCloud-Job gegen einen älteren, festen Stand übersetzt. Ihre Callbacks und
  Prüfbedingungen sind unverändert.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/apache/apache_common_adoption_base.py`
- `connector_suite/modsecurity_connector_tests/test_apache_common_adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-http-authorization-service-timeout.sh`
- `connector_suite/modsecurity_connector_ci/checks/common/http_authorization_service_timeout_smoke.c`
- `connector_suite/modsecurity_connector_tests/http_authorization_service_response_companion_lifecycle_smoke.c`
- `connector_suite/modsecurity_connector_tests/http_authorization_service_trusted_binding_smoke.c`
- `connector_suite/modsecurity_connector_tests/test_http_authorization_service_worker_contract.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_engine_service_shutdown_contract.py`
- `connector_suite/modsecurity_connector_tests/test_traefik_native_local_plugin.py`
- `connector_suite/modsecurity_connector_tests/traefik_engine_worker_lifecycle_test.c`
- Generiert: `active-cases.json` und `test-selection-archive.generated.json`

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| Apache-Prüfung und `test_apache_common_adoption` (28 Tests) mit der nächsten Connector-Revision | 0 | Bestehen, einschließlich der acht Mutationen |
| Dasselbe mit dem aktuellen Connector | 0 | Bestehen; der Mutationstest wird übersprungen, weil der Connector keinen Rückhalt hat |
| `check-http-authorization-service-timeout.sh` auf beiden Connector-Ständen | 0 | Besteht; auf der Basisrevision ließ sie sich nicht kompilieren |
| Native Analyse (89 Programme) gegen den festen Connector-Stand des SonarCloud-Jobs | 0 | Alle Programme lassen sich übersetzen |
| Drei Module mit Grenztests auf beiden Connector-Ständen | 0 | Bestehen |
| `test_traefik_native_local_plugin` (68 Tests) auf beiden Connector-Ständen | 1 | Der Grenztest besteht. Dieselben zwei Tests scheitern wie auf der Basisrevision |
| Prüfung des aktiven Inventars und die Gruppen `apache`, `common`, `envoy` und `traefik` auf beiden Connector-Ständen | 0 | Bestehen |
| Suiten `ci_security`, `contract_api` und `makefile_contract` | 0 | Bestehen |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die Prüfung bleibt exakt. Jede andere Änderung am Rückhalt schlägt weiterhin fehl.

## Dokumentation und Runtime-Evidenz

Keine Leserdokumentation beschreibt diesen Text. Die Prüfungen lesen nur Quelltext und sind
keine Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Es wurde kein Host gestartet, weil sich kein Laufzeitverhalten ändert. `gitleaks` hat den
Commit anstelle des lokalen Sonar-Secrets-Scans geprüft. `build-migration-map.py` braucht
eine historische Connector-Revision, die nicht mehr verfügbar ist, wie bei früheren
Änderungen.

## Einschränkungen und Restrisiko

Eine Connector-Revision mit Rückhalt, die die Typumwandlung noch enthält, wird abgelehnt.
Keine gemergte Revision hat diese Form. Die Grenztests behalten die alten Werte, bis die
Connector-Änderung gemergt ist, und können danach auf die neuen reduziert werden.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
