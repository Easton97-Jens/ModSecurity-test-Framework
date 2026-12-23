# Testverträge für die offenen Connector-Korrekturen

**Sprache:** [English](CR-20261223-connector-correction-contracts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261223-connector-correction-contracts |
| Datum (UTC) | 2026-12-23 |
| Basis-Revision | 1b08077a06af1ef75c7a125f8f82f2631c1536d2 |

## Motivation und Problemstellung

Die Connector-Änderung `CR-20261222-common-c-findings` ließ mehrere Befunde offen, weil
Framework-Tests genau das heutige Verhalten verlangen. Der Connector kann sie erst
beheben, wenn das Framework das korrigierte Verhalten annimmt. Außerdem erwarten zwei
archivierte Apache-Fälle, ein archivierter Engine-Test und ein lighttpd-Diagnosewerkzeug
noch ein Verhalten, das der Connector bereits geändert hat.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Quelltextprüfungen des Connectors, C- und Python-Tests, das aktive
Testinventar und ein archiviertes Diagnosewerkzeug. Produktcode, Berechtigungen und
Vertrauensgrenzen ändern sich nicht.

## Akzeptanzkriterien

- Jeder geänderte Test besteht gegen die aktuelle Connector-Revision `1bd565ea` und
  gegen einen Connector-Stand mit den Korrekturen.
- Jeder Test nimmt genau das ältere und das korrigierte Ergebnis an. Jedes andere
  Ergebnis schlägt fehl.
- Kein Test meldet einen Fehler, den die Basisrevision nicht meldet.

## Untersuchte Alternativen

Nur das korrigierte Verhalten zu erwarten, würde den Connector-Branch brechen, sobald er
diese Revision pinnt. Die Prüfungen zu entfernen, würde ihre Abdeckung kosten. Beides
wurde verworfen.

## Implementierungsentscheidung

| Befund | Zulässig, bis der Connector korrigiert ist |
| --- | --- |
| S1: Regel-ID eines mehrdeutigen Engine-Datensatzes, NGINX und HAProxy | Nur der Textparser oder der Common-Helfer, der auch die native Transaktion erhält. HAProxy muss im ganzen Pfad dieselbe Form nutzen. |
| S3: ungültiges UTF-8-Byte im Event-JSON | `\u00HH` oder der sichtbare Text `\\xHH`. Ein Lauf muss in jedem Feld dieselbe Form nutzen. |
| K1: Weiterleitung mit Status 399 | 399 oder 302. Die Status 301, 302, 303, 307 und 308 müssen erhalten bleiben; 300, 304, 305 und 306 müssen zu 302 werden. |
| K23: Registry-Aufruf für einen Eintrag eines anderen Connectors oder Hosts | `CORRELATION_MISMATCH` oder `CORRELATION_MISSING`. Die Ausgabe muss leer bleiben. |
| W1: ungenutztes Makro für einen Logtext | Der Test nutzt einen eigenen Text, damit das Makro entfallen kann. |
| W10: ungenutztes Modul `rule_event` | Header und Quelldatei sind beide vorhanden und werden geprüft, oder beide fehlen. Die Build-Liste muss dazu passen. |

Drei Teile übernehmen Verhalten, das der Connector bereits hat:

- Die Apache-Fälle für eine übergroße URI erwarten ein Event mit `truncated: true` und
  gekürzter URI statt eines verworfenen Events.
- `transaction_phase_runtime_companion_test.c` erwartete, dass eine Client-Adresse mit
  vielen maskierten Bytes das Event verwirft. Der Connector kürzt die Adresse inzwischen
  und kennzeichnet das Event. Ein zweiter Fall prüft über `max_event_json_bytes`, dass ein
  Event über dem Limit weder geschrieben noch verkettet wird. Der Change Record der
  Connector-Änderung nennt diesen Fall nicht, weil seine Testauswahl das ausführende
  Modul ausgelassen hat.
- `diagnostic_configuration.py` erwartet die konstante Meldung
  `unknown configuration key`, die den Schlüssel nicht mehr wiederholt.

W19 braucht keine Änderung. Der Connector dokumentiert `body_bytes_inspected: 0` bei
Request-Bodies als „unbekannt“, weil die Schnittstelle der Engine nicht meldet, wie viel
sie geprüft hat. Die Tests, die 0 erwarten, bestätigen diesen Vertrag.

## Geänderte Dateien und Tests

- Prüfungen: `check-common-helpers.sh`, `check-common-sdk-contract.py`,
  `check-haproxy-c-standard-wiring.py`, `check-haproxy-common-adoption.py`,
  `check-nginx-common-adoption.py`
- C-Tests: `intervention_normalization_test.c`, `event_json_utf8_smoke.c`,
  `transaction_phase_contract_test.c`, `transaction_phase_runtime_companion_test.c`
- Python-Tests: `test_haproxy_adoption_rule_id.py`, `test_haproxy_binding_refactor.py`,
  `test_nginx_common_adoption.py`, `test_nginx_upstream_security_contract.py`,
  `test_native_result_event_protocol.py`, `test_runtime_event_sink_failures.py`,
  `test_apache_event_sink_failures.py`
- Werkzeug: `i12/lighttpd/diagnostic_configuration.py`
- Generiert: `active-cases.json` ohne die zwei `rule_event`-Pfade und mit zwei neuen
  Digests sowie `test-selection-archive.generated.json`

Die neuen Fälle überführen die NGINX- und HAProxy-Quellen in die jeweils andere geprüfte
Form. Sie weisen auch Mischformen und Aufrufe ohne die echte Transaktion ab.

## Befehle und Ergebnisse

„Beide Stände“ meint die aktuelle Connector-Revision und den korrigierten Connector-Stand.

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| Die vier geänderten C-Tests mit `-Wall -Wextra -Werror` für beide Stände bauen und ausführen | 0 | Drei bestehen. `transaction_phase_contract_test.c` meldet dieselben zwei älteren Fehler wie die Basisrevision; seine Registry-Fälle bestehen. |
| Companion-C-Test mit ASan und UBSan auf dem korrigierten Stand | 0 | Keine Meldung |
| Elf Quelltextänderungen, die je eine der neuen Regeln verletzen | 1 | Die Tests erkennen jede Änderung |
| Geänderte Python-Module für beide Stände | 0 | Bestehen, außer `test_nginx_upstream_security_contract`: Dieselben neun Fälle scheitern auf der Basisrevision |
| `test_nginx_common_adoption`, jeder der 134 Tests einzeln, für beide Stände | 1 | 132 bestehen je Stand. Zwei scheitern auch auf der Basisrevision, weil sie Quelltext suchen, den der Connector nicht mehr enthält. Unter Last überschritten bis zu sechs Fälle das 30-Sekunden-Limit des Checker-Aufrufs; mit längerem lokalem Limit bestehen sie. |
| 519 archivierte Testmodule (6884 Tests) für beide Stände | 1 | Kein Fehlfall mehr als mit dem Basis-Framework und dem Connector `cf46509a`. Zwei Fälle scheiterten unter Last und bestehen einzeln. `test_nginx_no_crs_event_sink` verlangt einen Connector, der diese Revision verwendet; seine vier Fälle bestehen, wenn nur dieser Vergleich lokal übersprungen wird. |
| 44 Prüfskripte des Repositorys für beide Stände | 1 | Dieselben Exit-Codes wie auf der Basisrevision: 37 bestehen |
| Prüfung des aktiven Inventars, Gruppen Envoy, Traefik und lighttpd, vier Go-Module für beide Stände | 0 | Bestehen |
| Sieben native Selbsttests für beide Stände | 0 | Bestehen mit libModSecurity 3.0.19 |
| Suiten `ci_security` (459 Tests) und `contract_api` (35 Tests) | 0 | Bestehen |
| Suiten `no_crs` (710 Tests) und `security_regression` (593 Tests) | 1 | Kein Fehlfall mehr als auf der Basisrevision |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die zulässigen Alternativen sind exakt, die Quelltextprüfungen behalten also ihren
Schutz. Die Framework-Änderung allein korrigiert kein Verhalten des Connectors.

## Dokumentation und Runtime-Evidenz

Die Dokumentation für Leser ändert sich nicht. Es wurde keine Host-Runtime gestartet und
keine Runtime-Evidenz beansprucht.

## Nicht ausgeführte Prüfungen

Host- und Runtime-Kampagnen liefen nicht, weil sie eine eigene Freigabe brauchen. Der
lokale Sonar-Secrets-Scan erreichte seinen Host nicht; stattdessen hat `gitleaks` die
Commits geprüft.

## Einschränkungen und Restrisiko

Die Befunde bleiben im Connector offen, bis er diese Revision pinnt und die Korrekturen
übernimmt. Danach sollte eine spätere Framework-Änderung die älteren Alternativen
entfernen. Bis dahin fiele eine Rückkehr des Connectors zum älteren Verhalten nicht auf.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
