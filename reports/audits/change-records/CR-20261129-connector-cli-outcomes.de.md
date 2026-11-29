# Pflicht-Skips und Go-Setupfehler in der Connector-CLI erfassen

**Sprache** | [English](CR-20261129-connector-cli-outcomes.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261129-connector-cli-outcomes |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `314dc0099cb1bffc550a7aff320b9e2a96d88a8b` |

## Motivation und Problemstellung

Ein übersprungener Pflichtfall konnte in der öffentlichen Connector-CLI ohne `--strict-skips` den Exitstatus 0 liefern. Der Ergebnisbeleg meldete bereits `blocked`. Auch der Exitstatus muss die unvollständige Standardauswahl anzeigen. Eine Exception in der Python-Discovery konnte den Kindprozess ohne Setup-Beleg beenden. Ein Go-Abhängigkeitsfehler vor Testbeginn erschien bisher als gewöhnlicher Testfehler.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die Inventar-CLI sowie ihre Test- und Archivmetadaten. Die Quell-Digests, die Offline-Prozessgrenzen und die Pfadprüfung gelten weiterhin.

## Akzeptanzkriterien

Ein übersprungener Pflichtfall lässt den CLI-Standardlauf scheitern. Das gilt auch, wenn die Ausführungs-ID des Standardfalls gezielt angegeben wurde. Der Ergebnisbeleg erfasst den Skip und hält fest, dass die Testmethode nicht gestartet ist. Meldet Go einen Buildfehler vor dem ersten Testereignis, hält der Beleg `setup_failed`, die leere Leaf-Liste und die betroffenen Imports fest.

## Untersuchte Alternativen

Die Make-Ziele verwenden bereits `--strict-skips`. Die öffentliche CLI erzwingt dieselbe Prüfung auch bei Aufrufen, die den Checkout direkt auswählen.

## Implementierungsentscheidung

Für die Standardauswahl der CLI gilt die strenge Skip-Prüfung. Explizite On-demand-Aufrufe können dieselbe Prüfung mit `--strict-skips` wählen. Ihr bisheriges Verhalten bei optionalen Skips bleibt erhalten. Go-Setupfehler werden anhand strukturierter Buildereignisse erkannt. Python-Discovery-Exceptions erzeugen einen leeren Beleg ohne Methodenstart und behalten ihren Traceback. Beide liefern weiterhin einen Fehlerstatus.

## Geänderte Dateien und Tests

Der Inventar-Runner setzt die strenge Prüfung am CLI-Einstieg. Eine Regression prüft vier benannte Szenarien mit einem deterministischen Skip-Beleg am Kindprozess-Einstieg. Sie ist als On-demand-Ausführung `offline.inventory.standard-cli-required-skip` auswählbar. Die ergänzenden Ergebnistests prüfen acht Go-Fixtures, darunter Buildfehler, Testfehler und ungültige Ausgabe. Die vorhandene Lighttpd-Fixture zur Chunked-Dekodierung nutzt den exakten Eintrag der Framework-Quellzuordnung und lädt ihr erzeugtes Modul aus dem privaten Testverzeichnis. Die bisherigen Framing-Assertions werden weiter ausgeführt. Die Standardauswahl bleibt bei 100 expandierten Fällen.

## Befehle und Ergebnisse

| Befehl | Exitstatus | Ergebnis |
| --- | --- | --- |
| Connector-CLI mit `--on-demand --strict-skips --execution offline.inventory.standard-cli-required-skip` | 0 | Eine gestartete Methode und alle vier erwarteten Subcase-IDs beobachtet, keine übersprungenen Subcases |
| Ergänzendes Ergebnistestmodul | 0 | Sechs Methoden bestanden, darunter acht Go-Belegszenarien und vier Python-Discovery- oder Signalszenarien |
| Explizite Lighttpd-Selektoren für Decoder und Grenzen des Quellpfads | 0 | Drei Methoden gestartet und bestanden ohne Skips |
| Aktualisierung der Inventarbindung und Archivgenerierung mit anschließenden `--check`-Läufen | 0 | Bestehende Bindungen aktualisiert, das Spezialarchiv stimmt mit seinen Quellen überein |

## Sicherheitsauswirkung

Die Änderung macht den Pflicht-Skip für Aufrufer erkennbar und vergibt keine zusätzlichen Prozess- oder Netzwerkrechte.

## Dokumentation und Runtime-Evidenz

Dieser Change Record dokumentiert den CLI-Vertrag auf Deutsch und Englisch. Er belegt das Verhalten mit Testfixtures. Hostbelege bleiben an ihre nativen Läufe und Revisionspaare gebunden.

## Nicht ausgeführte Prüfungen

Die vollständige Hostmatrix gehört zur gesonderten Connector-Abnahme.

## Einschränkungen und Restrisiko

Ein Spezialfall-Skip kann einen Blocker im Ergebnisbeleg und gleichzeitig einen erfolgreichen CLI-Exit liefern, wenn der Aufrufer ausdrücklich `--on-demand` ohne `--strict-skips` wählt.

## Finaler Diff- und Review-Status

CLI und beide Regressionsmodule werden zusammen mit den zwei abgeleiteten Inventardateien geprüft. Der neue Spezialselektor enthält vier expandierte Fälle und belegt keinen Platz in der Standardauswahl.
