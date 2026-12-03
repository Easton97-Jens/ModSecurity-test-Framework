# NGINX-HTTP/1-Headergrenze mit 431 und native P2-Evidenz zulassen

**Sprache** | [English](CR-20261203-nginx-h1-header-limit-contract.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-nginx-h1-header-limit-contract |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `5963900cf3a89c66253dc7c9a79e6f6cbd7be70a` |

## Motivation und Problemstellung

Parent-Pull-Request #502 ändert den NGINX-Request-Pfad an zwei Stellen:

- `ngx_http_modsecurity_initialize_request` antwortet mit HTTP 431, wenn ein HTTP/1.0- oder HTTP/1.1-Request die Gesamtgrenze für Header-Anzahl oder Header-Bytes überschreitet. Die Prüfung läuft, bevor der Common-Request-Mapper die Headerliste kopiert.
- Der Request-Body-Pfad hält native P2-Evidenz in `ctx->request_body_evidence` fest: Append-Aufrufe, eine Append-Rückgabe von null und die Länge des Präfixes, das die Engine behält. Ein optionales Abschlussereignis meldet diese Evidenz.

Zwei Framework-Prüfungen lehnen diesen Parent ab:

- `check-nginx-common-adoption.py` lässt vor dem Mapper genau eine Rückgabe zu, nämlich `500` bei fehlendem Kontext.
- `test_nginx_request_native_results.py` kompiliert die echten Request-Body-Funktionen gegen eigene Typen. Die Fixture kennt die neuen Member und die zwei neuen Aufrufe nicht und lässt sich deshalb nicht übersetzen.
- `test_nginx_p1_completion_source.py` und die B09-Regression in `test_nginx_error_page_intervention.py` kompilieren ebenfalls Request-Funktionen. Ihnen fehlen das Evidenzfeld, das 431-Makro und die Abschluss-Nahtstelle.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die NGINX-Common-Adoptionsprüfung, ihre Checker-Tests und die Request-Body-Fixture. Sie ändert keinen Produktcode, kein Compiler-Flag und keinen Runtime-Harness.

## Akzeptanzkriterien

- Die Adoptionsprüfung akzeptiert den aktuellen Parent ohne 431-Block. Sie akzeptiert außerdem genau einen festen HTTP/1-Block für die Gesamtgrenze zwischen der `500`-Rückgabe für den Kontext und der Mapper-Weitergabe.
- Der Block muss:
  - auf HTTP/1.0 oder HTTP/1.1 prüfen;
  - `ngx_http_modsecurity_header_metrics_checked` auf `r->headers_in.headers` aufrufen;
  - das Ergebnis mit `NGX_MODSECURITY_HEADER_METRICS_LIMIT` vergleichen;
  - den Fehler protokollieren;
  - `ctx->intervention_triggered` setzen;
  - das Makro `NGX_HTTP_MODSECURITY_REQUEST_HEADER_FIELDS_TOO_LARGE` zurückgeben.

  Das Makro ist genau einmal definiert, als `431`.
- Die Prüfung lehnt jede dieser Varianten ab:
  - eine Erfolgsrückgabe;
  - fehlerhafte Einträge, die als 431 eingestuft werden;
  - eine fehlende Terminalmarke;
  - ein fehlender HTTP/1-Guard;
  - ein anderer Statuswert;
  - ein zweiter Block;
  - ein Block nach dem Mapper.
- Die Fixtures übersetzen mit beiden Parent-Ständen. Die Evidenzfälle laufen nur, wenn der Parent die Evidenz erfasst.

## Untersuchte Alternativen

- Eine Grenzprüfung nach dem Mapper würde die alte Form erhalten. Der Mapper antwortet bei zu vielen Headern aber schon mit `400`, sodass 431 nie erreicht würde.
- Ein geänderter Mapper-Status würde den separat geprüften Statusvertrag des Mappers schwächen.
- Ohne die Bedingung „genau eine Rückgabe“ wären beliebige frühe Rückgaben zulässig. Der feste Block lässt nur die geprüfte Rückgabe zu.

## Implementierungsentscheidung

- `check-nginx-common-adoption.py` erhält `request_header_limit_rejection_pattern` und `request_header_limit_classification_is_bounded`. Die bisherige Bedingung vor dem Mapper verlangt jetzt dieses Prädikat statt einer festen Anzahl von eins. Die erste Rückgabe muss weiterhin `NGX_HTTP_INTERNAL_SERVER_ERROR` sein.
- `test_nginx_common_adoption.py` nimmt den Block des Parents oder fügt ihn in einen älteren Parent ein. Der Test prüft einen akzeptierten Fall und sieben abgelehnte Abweichungen.
- Die Fixture deklariert `request_body_evidence` und stellt externe Nahtstellen für `msc_get_request_body_length` und `ngx_http_modsecurity_request_body_completion_log_event` bereit. Ein Parent ohne Evidenz ruft sie nicht auf. Weil sie extern sind, erzeugt eine unbenutzte Nahtstelle keinen `-Werror`-Fehler. Drei neue Fälle prüfen:
  - den Append-Zähler;
  - die Markierung für eine Append-Rückgabe von null;
  - das behaltene Präfix;
  - genau ein Abschlussereignis bei Erfolg und keines nach einer fehlgeschlagenen Body-Phase.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/connectors/nginx/check-nginx-common-adoption.py`
- `connector_suite/modsecurity_connector_tests/test_nginx_common_adoption.py` (2 neue Tests, 7 Ablehnungs-Subtests)
- `connector_suite/modsecurity_connector_tests/test_nginx_request_native_results.py` (3 neue Tests)
- `connector_suite/modsecurity_connector_tests/test_nginx_p1_completion_source.py`: Evidenzfeld; das 431-Makro wird aus `access.c` des Parents übernommen, falls vorhanden
- `connector_suite/modsecurity_connector_tests/test_nginx_error_page_intervention.py`: externe Abschluss-Nahtstelle für die B09-Regression
- `connector_suite/config/testing/active-cases.json`: Quell-Digest des Fixture-Tests; `test-selection-archive.generated.json` neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| `python -P -m unittest test_nginx_request_native_results`, Parent #502 mit Sonar-Nacharbeit | 0 | OK, einschließlich der 3 Evidenzfälle | `p502fc` |
| Dasselbe Modul, Parent `master` | 0 | OK, 3 Evidenzfälle übersprungen | `p502fm` |
| `check-nginx-common-adoption.py`, Parent #502 und Parent `master` | 0 | je 77 PASS | `p502chk` |
| `python -P -m unittest test_nginx_common_adoption`, Parent #502 | 0 | 125 Tests OK, einschließlich der 2 neuen Tests | `p502a` |
| `make check-change-records`, `check-bilingual-docs`, `check-doc-links` (Letzteres mit befülltem Parent-Submodul) | 0 | PASS | n/a |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; Archiv stimmt | n/a |

## Sicherheitsauswirkung

Die frühe 431-Rückgabe bleibt fail-closed: Sie markiert die Transaktion als Intervention und beendet den Request vor dem Common-Mapper und der Request-Header-Phase. Fehlerhafte Header-Einträge behalten den Fehlerpfad des Mappers. Die Prüfung lehnt weiterhin jede andere frühe Rückgabe vor dem Mapper ab.

## Dokumentation und Runtime-Evidenz

Dieser Record deckt Quellverträge und eine kompilierte Fixture ab. Live-NGINX-Evidenz für die sieben H1- und P2-Grenzfälle bleibt beim Parent-Pull-Request und bei der Framework-Arbeit an den H1-Runnern.

## Nicht ausgeführte Prüfungen

- Live-NGINX-Hosts: Die Framework-Änderung berührt keinen Runtime-Harness.
- SonarQube Cloud läuft am Pull Request.

## Einschränkungen und Restrisiko

Der zugelassene Block hat eine feste Form. Eine andere Formulierung derselben Grenze im Parent scheitert sichtbar und braucht eine geprüfte Vertragsänderung.

## Finaler Diff- und Review-Status

Die Prüfungserweiterung, ihre Tests, die Fixture-Nahtstellen und den Digest zusammen mit Parent #502 prüfen.
