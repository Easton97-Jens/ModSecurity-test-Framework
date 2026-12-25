# Connectoren mit einem Verhaltensvertrag vergleichen

**Sprache:** [English](CR-20261225-connector-parity.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261225-connector-parity |
| Datum (UTC) | 2026-12-25 |
| Basis-Revision | 6e59c96982bc70762449f26f5a32d9731c0d2843 |

## Motivation und Problemstellung

Alle Connectoren sollen dieselbe Anfrage gleich beantworten. Unterschiede wurden bisher mit
lokalen Skripten gemessen, die nicht im Repository liegen. Deshalb konnte niemand den
Vergleich wiederholen oder erkennen, wann ein Connector das Ziel erreicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung ergänzt einen Vertrag, ein Kommandozeilenwerkzeug, dessen Tests, ein
Make-Target und Dokumentation. Das Werkzeug nimmt nur Loopback-Adressen an, startet sein
Backend auf 127.0.0.1 und schreibt keine Request- oder Response-Bodys in sein Ergebnis.
Keine Vertrauensgrenze ändert sich.

## Akzeptanzkriterien

- Ein Befehl führt dieselben Fälle gegen jeden Connector aus.
- Eine gesperrte Anfrage, die die Anwendung erreicht, ist ein Fehler.
- Eine verkürzte Antwort gilt nur als Abbruch, wenn der Client sie erkennen kann.
- Ein eingeschränktes Profil erscheint als `LIMITED` und nie als `PASS`.
- Das Phase-4-Log des Connectors lässt sich im selben Lauf prüfen.

## Untersuchte Alternativen

Neue YAML-Fälle für die vorhandenen Runner bräuchten je Host ein eigenes Harness und würden
parallele Anfragen und abgebrochene Übertragungen nicht abdecken. Eine Erweiterung von
`protocol_client.py` würde dessen Evidenzvertrag mit einer Entwicklungsprüfung vermischen.

## Implementierungsentscheidung

- `connector-parity-contract.json` enthält 19 Fälle für `off`, `safe` und `strict` sowie die
  Ausnahmen von `envoy-ext-authz` und `traefik-forwardauth`.
- `connector_parity.py` startet ein kleines Backend, sendet die Anfragen mit Curl und
  vergleicht Status, Redirect-Ziel, Vollständigkeit und die Zahl der Anfragen am Backend.
- Die Regeln sind die vorhandenen aus `tests/rules/no-crs-baseline.conf`.
- Das Ergebnis weist aus, dass es kein kanonischer Nachweis ist.

## Geänderte Dateien und Tests

- `ci/checks/protocol/connector-parity-contract.json`
- `ci/checks/protocol/connector_parity.py`
- `tests/protocol_client/test_connector_parity.py`
- `Makefile`
- `docs/testing-and-evidence.md`, `docs/reference/variables.md` und ihre deutschen Fassungen

## Befehle und Ergebnisse

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| `test_connector_parity` (16 Tests) | 0 | Bestanden; ein Modell-Host erfüllt den Vertrag, und ein Host ohne Zurückhalten scheitert genau an den drei zugehörigen Fällen |
| `make check-documentation` | 0 | Bestanden |
| Die Make-Targets, die `make lint` aufruft, einzeln | siehe unten | Bestanden außer `test-runtime-component-download` |
| `test-runtime-component-download` | 2 | Fünf von 20 Tests scheitern; dieselben fünf scheitern in dieser Umgebung auf der Basis-Revision |
| NGINX 1.31.11, Connector vor dem Zurückhalten (`d7bfe023`), HTTP/1.1 und HTTP/2 | 1 | Findet die bekannten Abweichungen in allen drei Modi |
| NGINX 1.31.11, Connector mit Zurückhalten, `safe` und `strict`, HTTP/1.1 und HTTP/2 | 0 | In jedem Lauf bestehen 19 von 19 Fällen |
| Apache 2.4.58, Connector mit Zurückhalten, `safe` und `strict`, HTTP/1.1 und HTTP/2 | 0 | In jedem Lauf bestehen 19 von 19 Fällen |
| Beide Hosts mit Zurückhalten in `off` | 1 | NGINX weicht in sechs Fällen ab, Apache in vier |

Der Connector mit Zurückhalten wurde aus Pull Request 606 gebaut. Dessen Inhalt ist mit der
gemergten Revision `5136ac33` identisch.

## Sicherheitsauswirkung

Keine auf ein Produkt. Die Prüfung macht sichtbar, wenn eine Anfrage trotz sperrender Regel
die Anwendung erreicht.

## Dokumentation und Runtime-Evidenz

Die englische und die deutsche Dokumentation beschreiben das Target und seine Variablen. Die
Host-Läufe sind Entwicklungsprüfungen und kein kanonischer Nachweis.

## Nicht ausgeführte Prüfungen

HAProxy, Envoy, Traefik und lighttpd wurden nicht gestartet. HTTP/3 lief nicht, weil das
installierte Curl es nicht unterstützt.

## Einschränkungen und Restrisiko

Die Prüfung des Logs braucht eine separate Logdatei mit JSON-Zeilen. Einen Treffer im
allgemeinen Log des Hosts prüft sie nicht. Der Status für eine Anfrage über einer
Größengrenze gehört nicht zum Vertrag.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
