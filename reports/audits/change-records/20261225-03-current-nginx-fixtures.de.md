# Change Record

**Sprache:** [English](20261225-03-current-nginx-fixtures.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-03-current-nginx-fixtures |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `dfb33f43815ffb22cdd609bf10a7c8d66f62f40a` |
| Issue oder Pull Request | Der Pull Request, der diesen Record enthält |

## Motivation und Problemstellung

Zwanzig On-Demand-Testmodule übersetzen echte Connector-Funktionen in kleine
C-Programme oder vergleichen den Connector-Quelltext mit festem Text. Der
Connector hat sich seitdem geändert. Die Module ließen sich nicht mehr
übersetzen oder verglichen mit Text, den es nicht mehr gibt. Sie prüften also
nichts mehr.

## Betroffene Komponenten und Sicherheitsgrenzen

Connector-Tests und ihre C-Testprogramme: 16 Module für NGINX und vier für die
gemeinsame Runtime. Kein Runner, kein Workflow und kein Produktcode ändert
sich.

## Akzeptanzkriterien

- Alle 20 Module bestehen mit dem aktuellen `master` des Connectors und mit
  einem Connector ohne Response-Companion.
- Keine Prüfung entfällt ohne einen mindestens gleich strengen Ersatz.
- `quick-check` besteht.

## Untersuchte Alternativen

Würden die Module gelöscht, gäbe es für mehrere NGINX-Fehlerpfade keine
übersetzten Tests mehr.

## Implementierungsentscheidung

- Die Testprogramme kennen jetzt die aktuellen Felder und Host-Funktionen. Sie
  übersetzen weiterhin die echten Connector-Funktionen.
- Wo sich das Verhalten des Connectors absichtlich geändert hat, folgt die
  Erwartung dem dokumentierten Verhalten:
  - Die Byte-Zähler der Antwort bleiben am Höchstwert stehen, statt einen
    Fehler auszulösen.
  - Ein Log-Ereignis, das sich nicht schreiben lässt, hält die Antwort nicht
    auf.
  - Eine ungültige Redirect-URL ist ein Engine-Fehler mit Status 500 und kein
    Client-Fehler mit Status 400.
  - `off` blockiert eine zurückgehaltene Antwort mit 403, schreibt aber kein
    Entscheidungsereignis.
- `nginx_source_fixtures.py` enthält die Hilfsfunktionen, die mehrere
  Testprogramme brauchen.

## Geänderte Dateien und Tests

Die Module enthielten 177 Testmethoden, jetzt sind es 209. Neue oder strengere
Prüfungen:

| Modul | Neue Prüfung |
| --- | --- |
| `test_nginx_native_logging` | Audit einer vorzeitig beendeten Antwort: einmal geprüft, nie angewendet, Zeitbudget, Engine- und Uhrfehler |
| `test_nginx_phase4_mode_budget` | Antwort aus einer Datei: begrenzte Lesevorgänge, zu kurzes und fehlgeschlagenes Lesen, fehlende Datei, kein Speicher. Ersetzt einen Textvergleich |
| `test_nginx_phase4_native_body_source` | Die bekannte Backend-Länge beendet die Antwort; über eine zurückgehaltene Antwort wird vor dem Senden der Header entschieden |
| `test_nginx_late_error_results` | Zurückgehaltene, begonnene und kodierte Antworten in allen drei Modi |
| `test_nginx_error_page_intervention` | Fehlertext der Engine-Regeln, Vererbung von zwei Einstellungen, keine Transaktion für Subrequests |
| `test_nginx_request_error_events` | `satisfy any`, Header-Grenzen, fehlgeschlagene Location-Vorbereitung |
| `test_nginx_p3_technical_source` | Zurückhalten von Antworten bis 64 KiB |
| `test_i09_body_phase` | Alle vier Profile; ein Überlauf des Request-Body-Zählers ist ein Fehler, der Zähler des Response-Bodys bleibt am Höchstwert stehen |

`test_nginx_p1_completion_source`, `test_nginx_native_technical_events`,
`test_nginx_redirect_location`, `test_nginx_replaced_body`,
`test_nginx_request_mapper_status` und `test_nginx_request_phase_completion`
haben je einen Test mehr. Die übrigen geänderten Module behalten ihre
Testanzahl.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Lauf-ID oder freigegebener Nachweispfad |
| --- | --- | --- | --- |
| Die 20 Module mit Connector-`master` `377ce5c7` | 0 | Bestanden | lokal |
| Die 20 Module mit einem Connector ohne Companion | 0 | Bestanden | lokal |
| `make quick-check` | 0 | Bestanden | lokal |

## Sicherheitsauswirkung

Keine auf das Produkt. Mehrere Pfade des NGINX-Connectors, die im Fehlerfall
sperren müssen, werden wieder getestet.

## Dokumentation und Runtime-Evidenz

Dieser Record liegt auf Englisch und Deutsch vor. Die Testprogramme ersetzen
den NGINX-Host durch kleine Funktionen und sind daher keine Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

- Kein Live-Lauf mit NGINX. Die Live-Ergebnisse stehen im
  Connector-Pull-Request #607.

## Einschränkungen und Restrisiko

- Weitere On-Demand-Module schlagen noch fehl. Sie prüfen entfernte Produkte,
  brauchen eine besondere Testumgebung oder sind ebenfalls veraltet. Dafür
  folgen eigene Pull Requests.

## Finaler Diff- und Review-Status

Diff, Leerraum und vorgemerkte Dateien wurden vor dem Commit geprüft.
