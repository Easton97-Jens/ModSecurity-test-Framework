# Änderungsnachweis für die Apache-First-Byte-Korrelation

[English](20261129-05-apache-first-byte-correlation.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-05-apache-first-byte-correlation |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | e25df0d9b7f22a310ffb097b9ccdaf4a931158d6 |

## Motivation und Problemstellung

Apache erreichte nach einem echten synchronisierten Request den kanonischen Finalizer. Drei P4-Quellenzeilen enthielten keine Transaktionsidentität. Der Collector wies deshalb ihre Hostevent-Zuordnung ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Framework-Apache-Harness und der First-Byte-Quellenwriter binden die Zeilen an das Fenster der eigenen realen Anfrage. Der kanonische Collector prüft weiter Identitäten, Phase und Regel.

## Akzeptanzkriterien

Übertrage die beobachtete Anfrage und Transaktion in die drei abgeleiteten Apache-First-Byte-Zeilen. Weise ein unvollständiges oder widersprüchliches Fenster, Clientstatus oder Hostevent ab.

## Untersuchte Alternativen

Die Auswahl einer Transaktion aus dem gesamten Hostlog könnte fremde Events in das Fallresultat übernehmen.

## Implementierungsentscheidung

Verwende den regulären Anfragefenster-Leser für den synchronisierten Request. Der First-Byte-Writer prüft Lauf, Quellrevision, Fall, beobachteten Clientstatus und Regel der erneut geöffneten Transaktion.

## Geänderte Dateien und Tests

Apache-Harness, First-Byte-Wrapper und gemeinsamer Quellenwriter übertragen die beobachtete Anfrageidentität. Die gezielte Regression prüft die Korrelation bis zum Collector und die Ablehnung widersprüchlicher Evidenz.

## Befehle und Ergebnisse

Der ursprüngliche Lauf erreichte den Finalizer mit drei ungebundenen P4-Fehlern. Das revisionsgebundene Resultat hält den erfolgreichen Client-Zeitbeleg fest. 29 fokussierte Tests bestanden, darunter Ablehnungen fehlerhafter Fenster und Transaktionen. Beide Shell-Syntaxprüfungen und die Diff-Prüfung bestanden.

## Sicherheitsauswirkung

Der Collector akzeptiert nur ein Hostevent der in dieser Anfrage beobachteten Transaktion. NGINX verwendet seine bestehende Pre-EOS-Bindung für das native Append-Event.

## Dokumentation und Runtime-Evidenz

Apache beobachtet den Client vor der Upstream-Freigabe und protokolliert die Intervention nach EOS. Die abschließenden Zähler beschreiben die vollständige Antwort.

## Nicht ausgeführte Prüfungen

Der native Hostlauf liefert eigene Evidenz für die korrigierte Revision.

## Einschränkungen und Restrisiko

Das native Pre-EOS-Append-Event aus dem NGINX-Pfad fehlt in diesem Apache-Pfad.

## Finaler Diff- und Review-Status

Eigener Framework-Pull-Request auf Basis der gemeinsamen Lifecycle-Arbeit aus PR #197.
