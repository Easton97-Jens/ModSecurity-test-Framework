# Stock-Lighttpd-Vertrag für Client-Abbruch während der Response

**Sprache:** [English](CR-20261211-lighttpd-response-client-abort-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-lighttpd-response-client-abort-contract |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `8ad86a0fab8890de02e3b8811035834fe8314143` |
| Basis des Produktkandidaten | Parent `d77b6d3abfb7c36e5467f210f5c0339af02bad2b` |

## Motivation und Problemstellung

Der Stock-Sidecar bemerkte einen Client-Reset nicht, solange er auf eine
Upstream-Response wartete. Die Backend-Verbindung blieb dadurch bis zur
Austauschfrist offen. Diese Framework-Änderung ergänzt On-Demand-Loopback-
Regressionstests für einen Reset nach Request-Replay, einen Reset nach einem
Response-Präfix und einen Client, der nur seine Senderichtung schließt. Sie
ändert keinen Produkt-Runtime-Code und nimmt keinen echten Stock-Lighttpd-Host
ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt den Test, seine Quellbindung und das generierte
Selektionsarchiv. Der Parent besitzt den Sidecar-Produktfix. Der
Komponententest überschreitet nicht die Grenze der unabhängigen Stock-
Hostattestierung.

## Akzeptanzkriterien

- Das Backend sieht in beiden stillstehenden Response-Stadien innerhalb von
  zwei Sekunden nach einem echten Client-Reset EOF; eine gesunde Folgeanfrage
  gelingt.
- Das terminale Ereignis stimmt mit der Backend-Request-ID überein, meldet
  Client-Cancel mit `eos_seen=false` und enthält weder Timeout noch
  P4-Regelentscheidung für diese Transaktion.
- Bei einseitigem Schluss der Request-Richtung empfängt der Client die
  vollständige Backend-Response ohne Client-Cancel-Ereignis.
- Bestehende C-Quell-Harnesses kompilieren mit der erweiterten Deadline-
  Struktur. Quell-Digest im aktiven Inventar und generiertes On-Demand-Archiv
  stimmen mit dem Test überein.

## Untersuchte Alternativen

Ein laufprivater Probe fand das Verhalten, würde spätere Revisionen aber nicht
schützen. Ein kanonischer Hostlauf braucht eine unabhängige
Artefaktattestierung und prüft eine andere Grenze. Die Loopback-Methode prüft
das tatsächliche Sidecar-Binary.

## Implementierungsentscheidung

Der Test verwendet ein echtes Loopback-Backend und einen `SO_LINGER`-Reset,
erfasst den EOF-Zeitpunkt im Backend-Thread und verknüpft das terminale
Ereignis mit einer expliziten `X-Request-ID`. Die Zeitgrenze nutzt den
beobachteten EOF-Zeitpunkt und hängt so nicht von einer zweiten Scheduling-
Verzögerung im Hauptthread ab. Zwei bestehende C-Harnesses initialisieren die
vergrößerte Deadline-Struktur explizit mit null.

## Geänderte Dateien und Tests

- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- `connector_suite/config/testing/active-cases.json`: Quell-Digest erneuert,
  keine neue aktive Auswahl.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  Digest und beide On-Demand-Definitionen neu erzeugt.
- Dieser englisch/deutsche Record und seine Indexeinträge.

## Befehle und Ergebnisse

- Mit einem älteren unveränderten Stock-Binary aus Parent `5e9d8589` scheiterte
  der neue Reset-Fall in beiden Response-Stadien, weil das Backend über zwei
  Sekunden offen blieb. Mit dem geänderten Parent-Kandidaten bestanden die
  gezielten Methoden für Reset und einseitigen Schluss (2/2).
- Das vollständige Stock-Modul bestand unter privater externer Testwurzel
  77/77 in 83,815 Sekunden ohne Skips. Die Service-UID-Methode bestand
  getrennt (1/1) in einem kurzlebigen, root-eigenen, nicht-sticky Runtime-
  Fixture. Damit bestanden alle 78 Methoden. Das Fixture wurde entfernt.
- Ein früher breiter Versuch fand eine C-Harness-Initialisierung, die mit
  `-Werror=missing-field-initializers` scheiterte. Beide betroffenen
  C-Harness-Methoden bestanden nach der Korrektur; danach bestand auch der
  vollständige Lauf mit 77 Methoden.
- Inventar-Updater und Selektionsarchiv-Generator liefen erfolgreich. Beide
  Generatoren bestanden im `--check`-Modus.

## Sicherheitsauswirkung

Die Regression prüft zeitnahes Upstream-Cleanup und die technische
Cancel-Klassifikation ohne erfundenes Response-EOS oder einen P4-Block. Die
Methoden bleiben On-Demand.

## Dokumentation und Runtime-Evidenz

Dieser zweisprachige Record dokumentiert den Test und seine Generatorbindung.
Beobachtetes Backend-EOF und Sidecar-Ereignisse sind Loopback-
Komponentennachweise, kein qualifizierter Stock-Hostlauf.

## Nicht ausgeführte Prüfungen

Der kanonische Stock-Hostlauf braucht weiterhin eine unabhängige
Betreiberattestierung seiner genauen Artefakte. Die gepatchte Host-Abnahme
hat eine eigene Voraussetzung für eine geschützte Runtime. PR-CI für den
aktuellen Head und SonarQube Cloud folgen nach dem Push.

## Einschränkungen und Restrisiko

Der Test deckt einen Reset beim Warten auf Header oder Body sowie einen
einseitigen Schluss ab. Er beweist nicht jedes Socket-Rennen oder jeden
echten Stock-Host-Einsatz.

## Finaler Diff- und Review-Status

Ein lesender Test-Review verbesserte die Zuordnung des Zeitstempels und die
Transaktionskorrelation. PR-CI für den aktuellen Head und SonarQube Cloud
werden vor dem Merge geprüft.
