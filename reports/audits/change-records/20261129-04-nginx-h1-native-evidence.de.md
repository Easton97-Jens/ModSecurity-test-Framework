# Change Record

**Sprache:** [English](20261129-04-nginx-h1-native-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-04-nginx-h1-native-evidence |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e25df0d9b7f22a310ffb097b9ccdaf4a931158d6` |
| Issue oder Pull Request | Folgeänderung zu [Framework-PR #197](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/197) |

## Motivation und Problemstellung

Der NGINX-H1-Lauf erreichte die HTTP-, Configtest- und First-Byte-Prüfungen. PR #197 korrigiert den privaten Ergebnisstream. Der Launcher musste außerdem den neuen Arbeitsordner für den Worker durchquerbar machen. Der erfolgreiche Producer für `valid_rules_file` belegte beide nativen Prozesse, die der kanonische Receipt-Vertrag noch nicht unterstützte.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den No-CRS-Lifecycle-Entrypoint, den Collector, das Startbelegschema und die kanonische Bundle-Prüfung. Worker-Traversierung, private Ergebnisstreams und erhaltene Prozessbelege haben jeweils eigene Zugriffskontrollen.

## Akzeptanzkriterien

- Der frische H1-Arbeitsordner ist für den Worker durchquerbar und nicht auflistbar.
- Der erfolgreiche Startbeleg bindet beide nativen Aufrufe an Konfiguration, Captures und Master-PID. Historische Belege ohne die beiden optionalen Objekte bleiben gültig.

## Untersuchte Alternativen

Eine nachträgliche Verzeichnisvorbereitung hing vom jeweiligen Launcher ab. Das Framework setzt die nötigen Modi bei der Anlage und behält den Schutz des nativen Dispatchers bei.

## Implementierungsentscheidung

Der Arbeitsordner entsteht mit `0711`. PR #197 legt den privaten Ergebnisstream atomar an. `valid_rules_file` erhält die gekoppelte Parser- und Startup-Evidenz samt begrenzten Captures. Der kanonische Leser prüft Prozessdaten, genaue Argumente und die beobachtete Master-Identität. PR #197 liefert die P3-Identitätsbindung im Producer.

## Geänderte Dateien und Tests

Die Runner- und Collector-Änderungen enthalten Regressionen für die Anlage des Laufbaums und den gekoppelten Configtest-Beleg. Die Aktualisierung des aktiven Inventars ändert drei Quelldigests. Die Testauswahl bleibt identisch. Das neu erzeugte Spezialarchiv besteht seine native Prüfung.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Gezielte `unittest`-Auswahl | 0 | 83 Tests bestanden | Fortsetzung von n12-receipt-h1 |
| Configtest- und Startup-Regression nach Aufteilung der Validatoren | 0 | 89 Tests bestanden | Fortsetzung von n12-receipt-h1 |
| `make test-makefile-contract check-no-crs-catalog` | 0 | Makefile-Vertrag und 166 Katalogfälle bestanden | Fortsetzung von n12-receipt-h1 |
| `make test-contract-api` | 0 | Katalog und 30 API-Tests bestanden | Fortsetzung von n12-receipt-h1 |
| `make check-documentation` | 0 | Links, zweisprachige Doku, Referenzen und Change Records bestanden | Fortsetzung von n12-receipt-h1 |
| Inventarbindung und Spezialarchiv | 0 | Drei Digests aktualisiert, Auswahl identisch | Fortsetzung von n12-receipt-h1 |

## Sicherheitsauswirkung

Die Zugriffskontrollen für Worker-Zustand und private Diagnosen bleiben wirksam. Der native Dispatcher weist weiterhin einen nicht privaten Ergebnisstream ab. Die Prüfung verwirft verfälschte Startup-Argumente, Master-PID und Capture-Digests.

## Dokumentation und Runtime-Evidenz

Der Originallauf `n12-receipt-h1` erfasste 16 erfolgreiche HTTP-Fälle, zehn Configtests und eine echte First-Byte-Beobachtung mit 17 Bytes vor Upstream-EOS. Der private Kandidat übernahm aus den erhaltenen Quellen zwölf erneut gehashte Startup-Artefakte. Der Lauf endete vor der kanonischen Finalisierung.

## Nicht ausgeführte Prüfungen

Ein neuer vollständiger nativer Lifecycle braucht einen sauberen Framework-Commit und den passenden Parent-Pin. Die lokale Sonar-Vorprüfung ist für den Auftrag ausgesetzt. Die gehosteten Prüfungen verwenden die Repository-Workflows.

## Einschränkungen und Restrisiko

Die betroffenen Hosttests und der Beleg-Replay decken einen Teil der H1-Abnahme ab. Ein vollständiger verwalteter Lauf auf einem passenden Quellstand steht aus.

## Finaler Diff- und Review-Status

Der geprüfte Diff umfasst Framework-NGINX, die zugehörigen Tests, Inventarbindungen und diesen zweisprachigen Nachweis. Whitespace-Prüfung und lokale Vertragsprüfungen bestanden.
