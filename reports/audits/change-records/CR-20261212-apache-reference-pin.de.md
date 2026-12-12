# Apache-Konfigurationsreferenzen am aktiven Parent-Quellcode ausrichten

**Sprache** | [English](CR-20261212-apache-reference-pin.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-apache-reference-pin |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation und Problemstellung

Der Kandidaten-Renderer beschreibt den geplanten Apache-Precommit-Pfad für die gesamte EOS enthaltende Brigade. Parent `dae4edf` trennt weiterhin das terminale EOS-Fragment ab, leitet den Prefix weiter und schließt anschließend P4 ab. Dadurch weichen drei Referenzdateien bei der offiziellen schreibgeschützten Framework-Pin-Prüfung ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind die Apache-P4-Referenzeingaben im Framework-Renderer und ihre deutschen Übersetzungen.

## Akzeptanzkriterien

Der Parent-Referenzgenerator bestätigt alle 21 Ausgaben mit dem bisherigen Pin und dem korrigierten Kandidaten. Der offizielle Updater behält seinen isolierten Quick-Check und die Prüfung des Quellinventars bei.

## Untersuchte Alternativen

Eine kandidatenspezifische Generierung im Prüfcheckout würde den Vertrag des Quellinventars verletzen.

## Implementierungsentscheidung

Die Referenztexte beschreiben das aktive Apache-Verhalten. Die Texte für den geplanten Precommit-Pfad gehören zu dessen Produktumstellung.

## Geänderte Dateien und Tests

Die drei betroffenen Renderer-Texte aus der Precommit-Teständerung werden wieder an den aktiven Quellcode angepasst. Ihre Testfälle und der Produktcode sind von dieser Dokumentationskorrektur unabhängig.

## Befehle und Ergebnisse

Auf Parent `dae4edf` bestand `make check-connector-config-reference` mit Framework `b24dbe7`, scheiterte mit dem ursprünglichen `6a0e403` und bestand mit der Korrektur. Alle 21 eingecheckten generierten Dateien stimmten exakt überein.

## Sicherheitsauswirkung

Die schreibgeschützte Kandidatenprüfung und die Veröffentlichungsschutzregeln des Updaters bleiben wirksam.

## Dokumentation und Runtime-Evidenz

Die englischen und deutschen Referenzen und das JSON-Inventar stimmen mit dem aktiven Apache-Code überein.

## Nicht ausgeführte Prüfungen

Der offizielle Updater prüft die korrigierte Revision, sobald sie der Framework-Master-Kandidat ist.

## Einschränkungen und Restrisiko

Die Envoy-Abnahme benötigt eigene native Nachweise und bleibt offen.

## Finaler Diff- und Review-Status

Die gezielte Framework-Änderung ist für den regulären Review- und CI-Ablauf vorbereitet.
