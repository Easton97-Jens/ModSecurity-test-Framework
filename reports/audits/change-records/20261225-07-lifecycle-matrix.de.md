# Change Record

**Sprache:** [English](20261225-07-lifecycle-matrix.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-07-lifecycle-matrix |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `7202352be0e3e287150689eba77d4f0e17c273e2` |
| Issue oder Pull Request | Framework-Pull-Request des Branches `claude/project-thread-39mw3h`; Parent-Pull-Request 618 |

## Motivation und Problemstellung

Der Owner will, dass jeder Connector Phase 1 bis 4 mit erlauben, ablehnen und
umleiten in jedem Phase-4-Modus `off`, `safe` und `strict` über HTTP/1.1,
HTTP/2 und HTTP/3 beherrscht und sein eigenes Phase-4-Log schreibt, dessen Ziel
der Betreiber wählt. ADR-006 im Parent nennt das Kriterium R1. Das Framework
hatte einzelne Fälle für Teile davon, aber keinen Runner, der alles gegen einen
Host kreuzt.

## Betroffene Komponenten und Sicherheitsgrenzen

- `tests/runners/live_matrix.py`, `live_matrix_hosts.py`, `live_matrix_run.py`:
  neuer Runner. Er startet ein Loopback-Backend und den Host nur auf
  Loopback-Ports, schreibt Host-Dateien nur unter das angegebene
  Ausgabeverzeichnis, lehnt ein Ausgabeverzeichnis im Framework-Checkout ab und
  speichert Status, Byte-Zahlen und Regel-IDs, nie einen Body.
- Zwei On-Demand-Tests für NGINX erwarten jetzt das Phase-4-Log-Ereignis im
  Modus `off`. Das folgt der Parent-Änderung in Pull Request 618.

## Akzeptanzkriterien

- Die Matrix deckt jede Phase, Aktion, jeden Modus und jedes Protokoll ab,
  dazu den zurückgehaltenen und den größeren Phase-4-Body.
- Die erwarteten Ergebnisse entsprechen dem Parent-Dokument zu den
  Phase-4-Ergebnissen.
- Die Log-Ziele `own`, `general`, `both` und `none` werden jeweils auf das Log
  geprüft, das es geben muss, und auf das Log, das es nicht geben darf.
- Ein Lauf gegen NGINX, gebaut mit `h1-h2-h3-quic`, besteht.
- Die Unit-Tests laufen ohne Host.

## Untersuchte Alternativen

- Neue YAML-Fälle für die bestehenden Smoke-Harnesses: Jedes Harness deckt
  einen Host ab und kreuzt Modi, Protokolle und Log-Ziele nicht in einem Lauf.
  Die Harnesses für HAProxy und lighttpd haben keinen Phase-4-Modus.
- Ein Test pro Kombination im Fallkatalog: 189 Einträge pro Connector, die sich
  nur in ihren Parametern unterscheiden.

## Implementierungsentscheidung

Die Matrix ist Daten: Regeln, Anfragen und erwartete Ergebnisse stehen in
`live_matrix.py`. Ein Renderer pro Host schreibt dessen Konfiguration; NGINX
und Apache sind die ersten. Apache läuft nur über HTTP/1.1, h2c und HTTP/2,
weil es kein veröffentlichtes HTTP/3 hat. Der Client ist curl; HTTP/3 braucht ein curl mit HTTP/3, das mit
`--h3-curl` übergeben wird. Jeder Modus läuft mit dem Log-Ziel `both`, und drei
Anfragen im Modus `safe` prüfen die anderen Ziele.

## Geänderte Dateien und Tests

- Neue Runner-Dateien und `tests/runners/test_live_matrix.py` (25 Unit-Tests,
  darunter Grenzfälle an der 64-KiB-Grenze, leere Eingaben, fehlende Logs und
  fehlerhafte Log-Zeilen).
- `Makefile`: Targets `test-live-matrix-contract`, Teil von `lint`, und
  `live-matrix`.
- `connector_suite/modsecurity_connector_tests/test_nginx_late_error_results.py`
  und `test_nginx_native_intervention_chain.py`: Der Modus `off` schreibt jetzt
  das Phase-4-Ereignis.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `make test-live-matrix-contract` | 0 | 25 Tests bestanden | Keine |
| `live_matrix_run --connector apache`, HTTP/1.1, h2c, HTTP/2, alle Modi und Log-Ziele, Parent-Revision mit Pull Request 618 | 0 | 144 von 144 Anfragen bestanden; 48 von 144 vor dem Parent-Fix | Keine, lokaler Lauf |
| `live_matrix_run --connector nginx`, alle Modi, Protokolle und Log-Ziele, Parent-Revision mit Pull Request 618 | 0 | 189 von 189 Anfragen bestanden | Keine, lokaler Lauf |
| Derselbe Lauf gegen das NGINX-Modul ohne den Parent-Fix | 1 | 181 von 189; im Modus `off` fehlt die Phase-4-Regel im eigenen Log | Keine, lokaler Lauf |
| `test_nginx_late_error_results`, `test_nginx_native_intervention_chain` mit `ON_DEMAND_TESTS=1` gegen den Parent-Fix | 0 | 16 und 14 Tests bestanden | Keine |
| `make check-bilingual-docs check-doc-links check-repository-path-references` | 0 | Dokumentationsprüfungen bestanden | Keine |

## Sicherheitsauswirkung

Keine Security-Behebung. Der Runner lauscht nur auf Loopback und speichert
keinen Body-Inhalt. Testschlüssel und Zertifikat für HTTP/2 und HTTP/3 werden
pro Lauf im Ausgabeverzeichnis erzeugt.

## Dokumentation und Runtime-Evidenz

`docs/testing/lifecycle-matrix.de.md` und das englische Gegenstück, Links in
`docs/README.md` und `docs/README.de.md` und `LIVE_MATRIX_ARGS` in der
Variablenreferenz. Der NGINX-Lauf ist lokale Runtime-Evidenz, kein
aufgezeichneter Nachweislauf, und hebt keine Fähigkeit an.

## Nicht ausgeführte Prüfungen

- HAProxy und lighttpd: noch kein Renderer.
- Die vollständige Kette `make lint`: Das neue Target lief einzeln.
- Noch kein CI-Job ruft `live-matrix` auf; er braucht gebaute Hosts und ein
  curl mit HTTP/3.

## Einschränkungen und Restrisiko

- Die zwei angepassten NGINX-Tests schlagen gegen eine Parent-Revision ohne
  Pull Request 618 fehl. Beide sind On-Demand-Tests.
- Freie Ports werden gewählt, bevor der Host sie bindet; ein paralleler Prozess
  kann einen dazwischen belegen. Der Lauf meldet den Hoststart dann als
  blockiert.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde gelesen, Leerzeichen wurden geprüft, und kein
Geheimnis oder privater Pfad ist enthalten.
