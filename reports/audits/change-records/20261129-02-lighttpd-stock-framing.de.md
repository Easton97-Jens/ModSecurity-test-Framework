# Lighttpd-Stock-Framing-Regressionen

**Sprache:** [English](20261129-02-lighttpd-stock-framing.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-02-lighttpd-stock-framing |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `ed2de63098effb27933506a043cc7c55b7620568` |
| Issue oder Pull Request | Review vor Veröffentlichung auf `codex/lighttpd-h1-framing-strict-20261129` |

## Motivation und Problemstellung

Der externe Parent-Sidecar akzeptierte Content-Length mit Vorzeichen und lehnte Close-delimited-Backendantworten ab. Die Framework-Abdeckung muss sauberes EOF von Timeout/Reset unterscheiden und den Stock-Strict-P4-Vertrag prüfen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Stock-Sidecar-Tests und Echt-Backend-Katalog. Externe Abhängigkeit: Parent-Parser-/EOF-Korrektur. Unabhängige Betreiber-Artefaktattestierung, echte Hostherkunft, Transaktions-/Ereignisbindung und privater Dienstkontext bleiben erhalten. Parent-Gitlink unverändert; MRTS read-only.

## Akzeptanzkriterien

Vorzeichen/Überlauf vor Weiterleitung ablehnen, optionalen HTTP-Whitespace akzeptieren, Close-delimited-P4 nur bei sauberem EOF abschließen, No-Body-/Framingverhalten erhalten und Deadline-/Resetfehler beibehalten. Der offizielle Stock-Strict-Fall muss beobachteten Abbruch und gesunde Folgeanfrage prüfen, ohne nach Content-Length-Abschluss zurückgehaltene Bytes zu behaupten.

## Untersuchte Alternativen

Alle fehlenden Längen als Fehler zu behandeln verwirft gültige Close-delimited-Antworten. Chunked-Unterstützung würde den Transportvertrag erweitern; der Nutzer wählte zuerst Close-delimited. Ein selbst ausgestellter Ersatz für externe Attestierung wurde verworfen.

## Implementierungsentscheidung

Echten C-Sidecar gegen begrenzte synthetische HTTP-Backends prüfen. Vorzeichen/Überlauf, Whitespace, sauberes/leeres Close-delimited, stehende/fortlaufend lesbare Deadline und synchronisierten Reset abdecken. Standalone-C-Harnesses mit der echten Common-Headers-Implementierung linken. Den offiziellen Stock-Katalog bei erhaltenen Zulassungsgates um `p4_strict_abort` erweitern: volle deklarierte Bytes, korreliertes abort_connection/connection_aborted mit connection_aborted=true und Folgeanfrage prüfen.

## Geänderte Dateien und Tests

`connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`: acht Verhaltensregressionen und Common-Linkage. `connector_suite/adapters/lighttpd/harness/run_stock_sidecar_real_backend.py` und neue `connector_suite/adapters/lighttpd/tests/test_stock_strict_real_backend_catalog.py`: Strict-Katalog, Abbruchevidenz und Folgeanfrage.

## Befehle und Ergebnisse

Framework-Python wurde aus der aktiven Projektkonfiguration gewählt; alle Befehle liefen durch RTK.

| Befehl oder Verfahren | Exit-Code | Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Fokussierte echte C-Sidecar-Unittest-Auswahl | 0 | 11/11 bestanden | `stock-framing-final.log`, `stock-close-reset-test-v3.log` |
| `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.tests.test_stock_sidecar_contract.StockSidecarLoopbackContractTest` | 0 | 31 bestanden, ein Dienst-UID-Namespace-Skip | Externer Parent-Lauf `stock-loopback-full-v2.log` |
| Launcher- und Source-Contract-Unittest-Klassen | 0 | 35/35 nach Common-Harness-Linkage-Korrektur bestanden | `stock-source-linkage-final.log` |

`rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.tests.test_stock_strict_real_backend_catalog`: Exit 0, 4/4 in 0,639 Sekunden bestanden; `stock-official-strict-tests-v2.log`. AST- und Diffprüfungen bestanden. `rtk make check-change-records check-bilingual-docs check-doc-links PYTHON="${PYTHON}" PYTHON_ENV_AUTO=0`: Exit 0; Recordstruktur, Sprachpaare/Variablendokumentation und Links bestanden (`framework-strict-docs-check.log`).

Finaler kombinierter Lauf `rtk bypass "${PYTHON}" -m unittest -v adapters.lighttpd.tests.test_stock_sidecar_contract adapters.lighttpd.tests.test_stock_strict_real_backend_catalog`: Exit 0, 71 Tests insgesamt, 70 bestanden und ein lokaler Dienst-UID-Namespace-Skip in 90,090 Sekunden. Log: `stock-all-final.log`.

## Sicherheitsauswirkung

Tests erzwingen numerische/Framing-Konsistenz und verhindern erfolgreiches EOS bei Timeout/Reset. Transferkodierungsablehnung und Zulassungsgates bleiben erhalten. Kein Request-Smuggling-Exploit oder neuer Sonar-Scan-Pass wird behauptet; lokales Sonar ist auf aktuelle Nutzeranweisung ausgesetzt.

## Dokumentation und Runtime-Evidenz

Dieses EN/DE-Paar dokumentiert Framework-Änderungen. Komponententests führen den echten C-Sidecar aus. Externe Connector-Evidenz: Der begrenzte echte Stock-Lighttpd-Lauf unter UID/GID 33 bestand P1–P3, P4 Safe/Strict und Folgeanfrage mit dem neuen Binary; P4 lieferte die vollen 15/15 deklarierten Bytes. Geprüfter Bericht: `stock-fixed1-regression4/review.json`. Das echte Staticfile-Backend liefert Content-Length; Close-delimited ist daher nur durch Komponentenevidenz belegt.

## Nicht ausgeführte Prüfungen

Offizielle Stock-Qualifikation bleibt ohne unabhängige Betreiberattestierung aus. Vollständige CI und Current-Head-Quality-Gate liefen nicht. `rtk make check-change-records check-bilingual-docs check-doc-links PYTHON="${PYTHON}" PYTHON_ENV_AUTO=0`: Exit 0; Recordstruktur, Sprachpaare/Variablendokumentation und Links bestanden (`framework-strict-docs-check.log`).

## Einschränkungen und Restrisiko

Chunked, H2 und Connection-Reuse liegen außerhalb dieser Änderung. Sauberes Close-delimited-EOF beweist nicht die beabsichtigte Origin-Bytemenge. Strict bei EOS kann gesendete Bytes nicht zurücknehmen. Komponenten- und begrenzte Hostresultate promoten die offizielle Stock-Route nicht.

## Finaler Diff- und Review-Status

Reviewstand vor Veröffentlichung: Der Kandidat besitzt einen lokalen Commit auf dem vertrauenswürdigen Framework-Master `ed2de63098effb27933506a043cc7c55b7620568`; die Integrationsfolgekorrektur ist lokal validiert. Veröffentlichung, aktuelle PR-Prüfungen und Merge sind durch diesen Record nicht belegt. Faktenparität, Struktur, Sprachpaare, Links und Whitespace bestanden. Parent-Gitlink und MRTS sind unverändert. Keine rohen Payloads, Zugangsdaten oder sensiblen Logs sind aufgenommen.

Historische Prüfung vor dem Rebase auf Framework-Basis `e69e60b3` und dem neuen Parent-Kandidaten: 71 Tests, 70 bestanden, ein Service-UID-Namespace-Skip in 94,113 Sekunden (`framework-stock.log`). Die reale C-Loopback-Suite wurde mit vorhandenen SDK-Headern und -Bibliotheken ausgeführt.

Beim erneuten Gesamtlauf änderte ein koordinierter Parent-Commit den HEAD während des Tests. Fünf Unterprozess-Provenienzprüfungen lehnten daraufhin die veraltete `CONNECTOR_REVISION` ab; diese fünf Prüfungen bestanden nach Wiederholung am stabilen Parent `75a1e550c3b19f3960f46c26e3705a4b8d14dc94` (5/5; `framework-stock-race.log`). Die übrigen 65 Prüfungen bestanden bereits, ein Service-UID-Namespace-Fall blieb Skip. Der unterbrochene Gesamtlauf wird nicht als einheitlicher PASS dargestellt.
