# Kanonischer Staging-Test für Python-Maintenance

**Sprache** | [English](20261129-02-offline-maintenance-staging.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-02-offline-maintenance-staging |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `71423a5ba1a7a6ec27e939ab2cf9debbdd370e52` |

## Motivation und Problemstellung

Der kanonische Selektor fand eine Python-Methode mit vier AWK-Szenarien. Der Offline-Prozessguard wies alle vier Starts ab. Das Inventar deklarierte einen expandierten Fall und null Subtests.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind das aktive Inventar, sein Python-Child und der Workflow-Vertragstest. Quell-Digest und Checkout-Pfade werden vor der Ausführung geprüft. Der Test übergibt synthetische Git-Staging-Datensätze über die Standardeingabe.

## Akzeptanzkriterien

Das geprüfte AWK-Programm des Workflows für alle vier Staging-Eingaben ausführen. Die Fall-IDs im kanonischen Laufbeleg erfassen. Fehlendes oder unsicheres AWK vor dem Methodenstart erkennen. Die Standardgrenze von 100 Fällen einhalten.

## Untersuchte Alternativen

Der vorhandene Offline-Child erfasst bereits Methodeneintritt und Subtests. Die Zulassung für das exakte Target erhält die Ausführung der Workflow-Bytes in einem privaten Child mit Zeitlimit.

## Implementierungsentscheidung

Das exakte Staging-Target kann das System-AWK mit einem Programmargument starten, dessen SHA-256 zum geprüften Workflow-Block passt. Der Aufruf nutzt die C-Locale, das festgelegte Arbeitsverzeichnis und die Standardeingabe. Der Prozess bleibt in der eigenen Prozessgruppe des Runners. Der Guard lässt in diesem Staging-Child höchstens vier Starts zu.

## Geänderte Dateien und Tests

Die bisherige ID `.case` behält das zulässige Szenario mit zwei Dateien. Die erstmals einzeln ausgewiesenen Fälle heißen `.retired-companion`, `.executable-primary` und `.missing-primary`. Die fünf gezielten Guard- und Laufbelegmethoden sind kanonisch als On-demand-Selektoren verfügbar. Die nativen Werkzeuge erzeugen Quellbindungen und Archiv.

## Befehle und Ergebnisse

Die kanonische Basis auf Framework `71423a5` endete mit Exit 2. Eine Testmethode startete und meldete vier Subtestfehler vom Prozessguard. Der korrigierte kanonische On-demand-Lauf endete mit Exit 0 und meldete acht Methoden, 29 expandierte Fälle und 27 Subtests. Die vorhandenen Prozess- und Netzwerkguard-Prüfungen bestanden mit. Die nativen Prüfungen der Quellbindungen und des Archivs bestanden. Die Standardauswahl enthält weiterhin 100 Fälle. Die On-demand-Auswahl umfasst 1.150 Ausführungs-IDs und 2.626 expandierte Fälle.

## Sicherheitsauswirkung

Die Staging-Zulassung ist auf die vertrauenswürdige Systemdatei und den geprüften Byte-Digest begrenzt. Der Child weist andere Prozess- und Netzwerkereignisse ab. Bei Änderungen des Workflow-Programms muss der zugehörige Digest erneut geprüft werden.

## Dokumentation und Runtime-Evidenz

Der Lauf belegt einen Workflow-Vertrag und die Testauswahl. Die Connector-Host- und Transportabnahme wird separat geführt.

## Nicht ausgeführte Prüfungen

Das vollständige On-demand-Inventar und die Connector-Hostmatrix liegen außerhalb der gezielten Prüfung.

## Einschränkungen und Restrisiko

Der ausgewählte Test benötigt ein ausführbares System-AWK unter `/usr/bin` mit root als Eigentümer und vertrauenswürdigen Berechtigungen.

## Finaler Diff- und Review-Status

Die erste gehostete SonarQube-Cloud-Analyse meldete vier Wartbarkeitsissues. Der Test bereitet den Audit-Hook vor der einzelnen Exception-Assertion vor. Die Subcase-Validierung liegt in einer eigenen Funktion mit denselben Prüfungen und derselben Fehlerreihenfolge. Die Änderung gehört zum Framework. Der Parent-Gitlink und die MRTS-Revision liegen außerhalb des Patches.
