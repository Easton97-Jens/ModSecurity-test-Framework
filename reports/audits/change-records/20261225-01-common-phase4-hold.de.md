# Change Record

**Sprache:** [English](20261225-01-common-phase4-hold.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-01-common-phase4-hold |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `bac21fddebc221122329cc44045fd6dc8d918058` |
| Issue oder Pull Request | Der Pull Request, der diesen Nachweis enthält |

## Motivation und Problemstellung

Apache, NGINX, HAProxy und lighttpd sollen im Connector dasselbe Verhalten in
Phase 4 bekommen: Eine Antwort bis 64 KiB wartet, bis Phase 4 entschieden ist.
Eine Sperre ersetzt sie dann in jedem Modus vollständig. Außerdem sehen die
Regeln eine Anfrage auf jedem Server in derselben Form. Die Prüfungen und Tests
des Frameworks beschreiben das frühere Verhalten und lehnen den neuen Connector
ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Connector-Prüfungen, native Testhilfen, Host-Harnesse und die Testfälle für
späte Entscheidungen in Phase 4. Das Framework enthält keinen Produktcode.

## Akzeptanzkriterien

- Jede Prüfung und jeder Test akzeptiert den Connector vor und nach seiner
  Änderung.
- Kein Test, der mit dem aktuellen Connector besteht, schlägt nach dieser
  Änderung fehl.
- Eine späte Entscheidung wird weiterhin getestet, und zwar mit einer Antwort,
  die größer als die zurückgehaltene Menge ist.

## Untersuchte Alternativen

Den Connector zuerst zu ändern, geht nicht, weil sein Pull Request mit dem
gepinnten Framework bestehen muss. Die Prüfungen für das frühere Verhalten
jetzt zu entfernen, würde den aktuellen `master` des Connectors brechen, bis der
Pin umgestellt ist.

## Implementierungsentscheidung

- `c_source_contract.py` enthält die Funktion `holds_responses()`. Sie sucht
  `common/include/msconnector/response_hold.h` und sagt den Tests, welcher
  Connector eingebunden ist. C-Testhilfen nutzen `__has_include` für denselben
  Header.
- Die Prüfungen für Apache und NGINX akzeptieren die Haltefunktionen des neuen
  Connectors neben den früheren Funktionen.
- Der Runner kennt die Option `fill_bytes`. Zehn Fälle für eine späte
  Entscheidung setzen 70000 Byte vor die Markierung. So verlassen die ersten
  Bytes den Server, bevor die Regel greift. Die Upstream-Hilfen können den
  ersten Teil ebenso auffüllen.
- Die lighttpd-Testhilfen und die Übergabe der Artefakte akzeptieren Version 3
  der Stream-Hook-Schnittstelle neben Version 2.
- Das HAProxy-Harness setzt `tune.bufsize 81920`, akzeptiert Transaktions-IDs
  mit der Startzeit des Prozesses und erwartet im Modus `off` eine abgebrochene
  Verbindung.
- Die Konfigurationsreferenz beschreibt das Zurückhalten für den neuen
  Connector.
- Zwei Apache-Prüfungen übersetzen auch `msc_request_hold.c`, wenn der Connector
  die Datei hat. Eine spätere Connector-Änderung fügt sie hinzu.
- `test_request_view_contract.py` ist neu. Der Test prüft, dass Regeln den Pfad
  einer absoluten URI, die annehmende Adresse und eine einheitliche Schreibweise
  des Antwortprotokolls bekommen und dass HAProxy die Regeln bei der
  Konfigurationsprüfung lädt. `test_apache_i12_mapper.py` prüft dasselbe mit der
  echten APR-Bibliothek.

Die Zweige für den früheren Connector entfernt ein späterer Pull Request.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/` für alle vier Server
- `connector_suite/modsecurity_connector_ci/`: Prüfungen, `lib/` und `runtime/`
- `connector_suite/modsecurity_connector_tests/`
- `connector_suite/config/testing/active-cases.json`, nur die Prüfsummen
  geänderter Quellen
- `modsecurity_test_framework/data/framework-contract-catalog.json`, erzeugt
- `tests/cases/`, `tests/runners/` und `tests/security_regression/`

Kein Test wurde entfernt. Erwartungen, die vom Connector abhängen, behalten für
den früheren Connector ihre frühere Form.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder Artefaktpfad |
| --- | --- | --- | --- |
| On-Demand-Suite, 436 Module, gegen den neuen Connector | 1 | 275 bestehen, 161 bestehen nicht | lokale Entwicklungsprüfung |
| Dieselben 436 Module gegen den aktuellen `master` des Connectors | 1 | 275 bestehen, 161 bestehen nicht | lokale Entwicklungsprüfung |
| `test_nginx_common_adoption`, 134 Tests, gegen den neuen Connector | 1 | 131 bestehen, 2 scheitern wie mit dem aktuellen Connector, 1 erreichte das Zeitlimit und besteht einzeln | lokale Entwicklungsprüfung |
| `check-apache-c-standards.sh` für C17, C23 und C2y | 0 | Bestanden | lokale Entwicklungsprüfung |
| `make lint` | 0 | Bestanden | lokale Entwicklungsprüfung |
| `generate-framework-contract-catalog.py --check` | 0 | Bestanden | nicht anwendbar |
| `update-inventory-bindings.py --apply` | 0 | Prüfsummen aktualisiert | nicht anwendbar |
| `check-change-records.py`, `check-bilingual-docs`, `check-doc-links` | 0 | Bestanden | nicht anwendbar |

Gegenüber der Basisrevision wurde kein Modul schlechter, und fünf weitere
bestehen. Die beiden Connector-Läufe unterscheiden sich in einem Modul:
`test_response_handle_contract` besteht nur mit dem neuen Connector. Ein Modul
scheiterte im ersten Lauf gegen den neuen Connector, weil es den früheren
Wortlaut der Apache-Beispielanleitung erwartete. Es wurde korrigiert und besteht
mit beiden Connectoren.

## Sicherheitsauswirkung

Kein Produktcode ändert sich. Die neuen Prüfungen schlagen fehl, wenn sich eine
Pfadregel mit einer absoluten URI umgehen ließe oder wenn die Serveradresse aus
dem `Host`-Header stammt.

## Dokumentation und Runtime-Evidenz

Dieser Nachweis liegt auf Englisch und Deutsch vor. Die Host-Läufe waren lokale
Entwicklungsprüfungen. Kanonische Laufzeitnachweise wurden weder erhoben noch
behauptet.

## Nicht ausgeführte Prüfungen

- Der optionale HTTP/2-Abnahmelauf für HAProxy. Er startet nicht, weil er ein
  Modul des entfernten Envoy-Adapters importiert. Das war schon auf der
  Basisrevision so und wird getrennt repariert.

## Einschränkungen und Restrisiko

Etwa 160 Module der On-Demand-Suite bestehen auch auf der Basisrevision nicht.
Sie nennen noch entfernte Produkte oder brauchen Werkzeuge, die lokal nicht
installiert sind, und werden getrennt repariert.

## Finaler Diff- und Review-Status

Diff, Leerzeichen und vorgemerkte Dateien wurden vor dem Commit geprüft.
