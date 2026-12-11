# Stock-Lighttpd-Spool-Cleanup nach fehlgeschlagenem Wachstum prüfen

**Sprache:** [English](20261211-01-lighttpd-spool-failure-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-01-lighttpd-spool-failure-contract |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `8ecfbf2a29608c8d28cf772dcf42b103e36a91b3` |
| Issue oder Pull Request | Framework-PR #252; Parent-Produktfix PR #521 |

## Motivation und Problemstellung

Der Stock-Sidecar im Parent konnte Spool-Blöcke außerhalb seines Plattenbudgets zurücklassen, wenn das Wachstum einer vorhandenen Spool-Datei gelang, die folgende Freiraumprüfung aber scheiterte. Der Parent-Fix braucht einen dauerhaften Framework-Regressionstest. Dieser Record betrifft nur den Framework-Test und seine Inventarbindungen.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Stock-Sidecar-Quellvertragstest prüft die Freigabe eines privaten Spool-Deskriptors und des gemeinsamen Budgets. Das Framework ändert kein Connector-Laufzeitverhalten und behauptet keine Host-Abnahme.

## Akzeptanzkriterien

- Der neue Test scheitert auf Parent-Basis `b18ce3d185855ceac8e3848bed4550822034f95e` und besteht auf Parent-PR #521 `d7edd49c85f423bb259e3a4ae0bd39f1fe697374`.
- Nach fehlgeschlagenem Wachstum ist der betroffene Deskriptor geschlossen und seine Reservierung freigegeben; ein zweiter Austausch behält Deskriptor und Reservierung; späteres Cleanup zieht dessen Budget nicht doppelt ab.
- Der Quell-Digest im Inventar und das generierte Selektionsarchiv stimmen mit dem geänderten Test überein.

## Untersuchte Alternativen

Ein C-Harness nur im Laufverzeichnis fand den Fehler, schützt aber spätere Revisionen nicht. Ein Hosttest würde eine unabhängige Stock-Attestierung verlangen und die Host-Abnahme mit diesem lokalen Cleanup-Pfad vermischen. Der vorhandene Quellvertrag-Harness kompiliert die echte Sidecar-Funktion und isoliert den Fehler deterministisch.

## Implementierungsentscheidung

Der Test erzeugt zwei Spool-Dateien, vergrößert eine von 4096 auf 4097 Bytes und injiziert `ENOSPC` bei der Freiraumprüfung nach der Allokation. Er prüft den 503-Fehler, die Lebensdauer des Dateideskriptors, die Budgetzuordnung und erneutes Cleanup. Wie der bestehende Quellvertrag ist der Test an die Chunked-Implementierung im Parent gebunden.

## Geänderte Dateien und Tests

- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`: ein Quellvertrag-Regressionstest.
- `connector_suite/config/testing/active-cases.json`: Quell-Digest aktualisiert, Aktivierung unverändert.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: mit dem Quellwerkzeug neu erzeugt.
- Dieses englische/deutsche Record-Paar und seine Indexeinträge.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID |
| --- | --- | --- | --- |
| Gezielt ausgeführter Stock-Quelltest, Parent-Basis `b18ce3d1` | 1 | Erwarteter Fehler: Deskriptor der gewachsenen Spool-Datei bleibt offen | `lighttpd-spool-regression-20261211/red-final.log` |
| Gezielt ausgeführter Stock-Quelltest, Parent-PR #521 `d7edd49c` | 0 | Bestanden: Deskriptor- und Budget-Cleanup geprüft | `lighttpd-spool-regression-20261211/green.log` |
| Vollständiges Stock-Sidecar-Testmodul, Parent-PR #521 `d7edd49c` | 1 | 76 Methoden: 75 bestanden; eine Service-UID-Methode scheiterte in vier Profilen, weil die private Testwurzel für UID 65534 nicht traversierbar war | `lighttpd-spool-regression-20261211/full-fixed.log` |
| Gezielter Regressionstest, gemergter Parent `5e9d8589`, Framework-Kandidat `660863f` | 0 | Ohne Skip gegen den integrierten Produktfix bestanden | `lighttpd-h1-20261211/tests/framework-pr252-on-parent-master/test.log` |
| Stock-Modul ohne Service-UID, gemergter Parent `5e9d8589`, Framework-Kandidat `660863f` | 0 | 75/75 unter privater Projekt-Testwurzel bestanden, null Skips | `lighttpd-h1-20261211/tests/framework-pr252-on-parent-master/full-stock-except-uid.log` |
| Service-UID-Methode, gleiches Revisionspaar | 0 | 1/1 in allen vier Profilen unter kurzlebigem root-eigenem nicht-sticky `/run`-Fixture bestanden, null Skips | `lighttpd-h1-20261211/tests/framework-pr252-on-parent-master/service-uid.log` |
| `update-inventory-bindings.py --apply` | 0 | Ein Quell-Digest aktualisiert | lokaler Generator |
| `update-test-archive.py` | 0 | Selektionsarchiv neu erzeugt | lokaler Generator |
| Beide Generatoren mit `--check` und `check-change-records.py` | 0 | Inventar, Archiv und zweisprachiger Record gültig | lokale Prüfungen |

## Sicherheitsauswirkung

Im Framework wurde kein Laufzeitfix umgesetzt. Dieser Test schützt die Spool-Ressourcengrenze des Parents und wurde gegen den ursprünglichen Fehlerpfad und den korrigierten Pfad ausgeführt. Er ersetzt keine unabhängige Host-Evidenz.

## Dokumentation und Runtime-Evidenz

Dieses zweisprachige Record-Paar dokumentiert den Framework-Test. Diese Framework-Änderung hat keine Host-Runtime- oder Lifecycle-Evidenz erhoben.

## Nicht ausgeführte Prüfungen

Der erste kombinierte Modullauf scheiterte, weil seine private `0700`-Testwurzel für die Service-UID nicht traversierbar war. Ein späterer geteilter Lauf führte auf dem gemergten Parent-Commit alle 76 Methoden ohne Skip aus und bestand; die beiden Fixture-Wurzeln behalten ihren unterschiedlichen Pfadschutz. Aktuelle PR-CI- und SonarCloud-Ergebnisse müssen vor dem Merge geprüft werden. Die kanonische Stock-Host-Abnahme bleibt separat und benötigt eine unabhängige Attestierung.

## Einschränkungen und Restrisiko

Der C-Test benötigt Compiler, ModSecurity-Header und OpenSSL-Bibliotheken. Er deckt einen Fehlerpfad nach der Allokation ab, nicht jedes Dateisystem-Rennen. Die Service-UID-Methode bestand in einer getrennt traversierbaren Fixture-Wurzel nach UID-/GID-Wechsel; dieser Komponententest ist kein unabhängig attestierter Stock-Hostlauf.

## Finaler Diff- und Review-Status

Das gezielte Rot/Grün-Ergebnis, der Retest auf Parent-master, Generatorprüfungen, das zweisprachige Record-Paar und der Whitespace-Check wurden geprüft. Aktuelle CI-, SonarCloud- und PR-Review-Zustände werden vor dem Merge geprüft.
