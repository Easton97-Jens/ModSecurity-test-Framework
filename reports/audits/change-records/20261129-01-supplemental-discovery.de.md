# Ergänzende Discovery für HAProxy-Parserverträge

**Sprache** | [English](20261129-01-supplemental-discovery.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-01-supplemental-discovery |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `ee3ae6ed09b164c933c5c93546b0c06954da444a` |

## Motivation und Problemstellung

Verschobene Quellpfade und ein pytest-Fixture-Argument verhinderten, dass der gepflegte Python-Runner die HAProxy-SPOP-Verträge für Request-Targets fand. Die Ubuntu-NGINX-Workflow-Assertion las Schema-5-Quellindizes als Pfade.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Test-Fixtures, die explizite Freigabeliste des Supplemental-Runners und generierte Archivmetadaten. Offline-Runner, Pfadprüfungen und Quell-Digest-Prüfungen des Inventars behalten ihr Verhalten.

## Akzeptanzkriterien

Alle fünf HAProxy-Python-Leaves entdecken und ausführen. Jede der zwölf nativen Fall-IDs beobachten. Den bisherigen Aufruf des C-Harness erhalten und den exakten NGINX-Workflow-Quellsatz prüfen.

## Untersuchte Alternativen

Der vorhandene unittest-Runner kann ein privates temporäres Verzeichnis nutzen und Subtests erfassen. Für die Tests gilt der bestehende Python-Abhängigkeitslock.

## Implementierungsentscheidung

Fixture-Quellen über die Connector-Quellzuordnung auflösen. Im Klassen-Setup kompilieren, das native Fallregister prüfen und jedes native Szenario als eigenen Subtest per ID auswählen. Der eigenständige Harness-Aufruf bleibt möglich. Der Workflow-Test löst Schema-5-Quellindizes auf und prüft die beiden erforderlichen Host-Preflight-Quellen.

Der Broker-Vertrag prüft die exakte Delegation und liest eine inerte, SHA-256-gebundene Kopie des letzten historischen Workflows an der gepinnten Parent-Revision. Der Vertrag zum Request-Body-Modus none verfolgt den vorhandenen Engine-Helfer bis zur nativen P2-Finalisierung und prüft die nachgelagerte Abschlussmarkierung.

Der erweiterte NGINX-TLS-H2-Collector erfasst das empfangene RST_STREAM-Frame für den tatsächlichen Transferstream und seine Verbindung. Ein libcurl-Hinweis zum Streamende belegt einen Serverreset nur zusammen mit diesem empfangenen Frame und übereinstimmendem Fehlercode, Verbindungsidentität und Lebensdauer. Die Prüfungen des Nachbar- und Folgestreams gelten weiter.

Der Apache-H2-Collector bindet einen abgelösten libcurl-Abschluss über die ursprüngliche Öffnung desselben Streams. Er nutzt die gemeinsame Lebensdauerprüfung für alle drei Anfragen und erhält den rohen Abschlussdatensatz. Apache-Session, Cleanup und Response bleiben Bestandteil der Abnahme.

## Geänderte Dateien und Tests

Geändert sind die HAProxy-C-Fixtures und ihre Python-Tests, die Supplemental-Freigabeliste und der NGINX-Exact-Head-Workflow-Test. Die nativen Werkzeuge haben die Quellbindung und das Archiv aktualisiert.

Die bisherigen freien Funktions-IDs entsprechen den klassenqualifizierten Leaves in denselben Modulen.

- `test_production_parser_harness_executes_lossless_and_reject_paths` → `ProductionParserHarnessTest.test_production_parser_harness_executes_lossless_and_reject_paths`
- `test_spop_delayed_owner_lifetime_harness_is_asan_ubsan_clean` → `DelayedOwnerLifetimeTest.test_spop_delayed_owner_lifetime_harness_is_asan_ubsan_clean`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Ergebnis |
| --- | --- | --- |
| `rtk make check-active-inventory` mit explizitem Kandidaten | 0 | 100 Standard- und 2.600 On-demand-Fälle, Archivprüfung bestanden |
| Connector-CLI mit `--keep-going --strict-skips` | 0 | Zehn ausgewählte Standard- und acht ausgewählte On-demand-Ausführungen bestanden |
| Supplemental-Python-CLI mit dem SPOP-Modul | 0 | Fünf Leaves erreichten die Methode und bestanden, darunter zwölf einzeln beobachtete native Szenarien |
| Supplemental-Python-CLI mit dem SPOP-Binding-Modul | 0 | Alle 26 Leaves bestanden, einschließlich zweier einzeln beobachteter ASan/UBSan-Lifetime-Szenarien |
| Erster Connector-CLI-Lauf für beide Ubuntu-Auditselektoren | 2 | Die NGINX-Assertion bestand. Die alte Broker-Assertion scheiterte an der Delegation. |
| Connector-CLI mit dem vorhandenen Broker-On-demand-Selektor | 0 | Delegation und Ubuntu-Runner des gepinnten Workflows bestanden. |
| Supplemental-Python-CLI des Frameworks | 0 | Alle 57 entdeckten und gestarteten Leaves bestanden. |
| Erweiterte NGINX-TLS-H2-Abnahme auf der isolierten Kombination | 0 | Alle zwölf Fälle bestanden. Die Basis hatte acht bestandene Fälle und vier fehlgeschlagene Reset-Nachweise. |
| Supplemental-Vertragssuite für Protokollbelege | 0 | 20 Methoden und 138 beobachtete Subtests bestanden, einschließlich fehlender oder widersprüchlicher Reset-Frames. |
| Apache-H2-Collector-Vertragssuite | 0 | 11 Methoden bestanden, darunter 12 Änderungen am Verbindungsnachweis oder an der Peer-Antwort. |

## Sicherheitsauswirkung

Die Parserprüfungen laufen lokal mit synthetischen Zeichenfolgen und ohne Hostverkehr. Produktcode und geschützte Workflow-Quellen behalten ihren Stand.

## Dokumentation und Runtime-Evidenz

Diese zweisprachige Aufzeichnung dokumentiert Quell-, Unit- und Workflow-Verträge. Die vollständige Hostabnahme pro Profil wird separat verfolgt.

## Nicht ausgeführte Prüfungen

Der vollständige erweiterte Lauf, die historische I12-Qualifikation und die vollständige Hostmatrix sind von diesen gezielten Ergebnissen nicht erfasst.

## Einschränkungen und Restrisiko

Die fünf HAProxy-Python-Leaves stehen für vier statische Verträge und zwölf unabhängige native Fälle. Sie sind explizit im Supplemental-Runner auswählbar.

## Finaler Diff- und Review-Status

Der Framework-Diff wurde einschließlich der generierten Änderungen geprüft. Der Parent-Gitlink behält seine aktuelle Revision.
