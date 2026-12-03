# Ursprüngliche H1-Terminalantworten begrenzt erfassen

**Sprache:** Deutsch | [English](20261203-05-spop-h1-terminal-client.md)

## Identität

| Field | Value |
| --- | --- |
| Change ID | 20261203-05-spop-h1-terminal-client |
| UTC date | 2026-12-03 |
| Framework base revision | `e2113171633b44568756b9fc7dd40cfa85fd5ca6` |
| Issue or pull request | Framework PR #220 followup |

## Motivation und Problemstellung

Der begrenzte Parser benötigt ursprüngliche empfangsseitige Terminalbeobachtungen, bevor Strict/Reject native Antworten erfassen können.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-H1-Client, Transporttests und zweisprachige Anleitung. Parent-Produkt und Gitlink bleiben unverändert; MRTS bleibt lesend.

## Akzeptanzkriterien

Ausdrückliches Strict-/Reject-Ziel, begrenzte Originalantwort und getrenntes empfangsseitiges EOF/Reset. Sendefehler, lokale Frist, Timeout, ungültiges Framing und vollständige Antworten scheitern. Die Zielverbindung wird geschlossen; die Folgeanfrage nutzt einen neuen Client für vollständige Antworten. Es folgt kein Interventions-PASS.

## Untersuchte Alternativen

Ein Sende-Reset oder Timeout würde als Antwortterminal eine Hostbeobachtung erfinden. Die ausdrückliche Operation fängt Reset nur beim Empfang ab.

## Implementierungsentscheidung

H1Client.request_incomplete ruft den vorhandenen Parser auf und liefert ursprüngliche Wirehashes sowie Run/Fall/Rolle/Pfad/Clientidentität mit intervention_verified=false. Die Verbindung wird immer geschlossen. Vorhandene Fallauswahl und Validatoren bleiben erhalten.

## Geänderte Dateien und Tests

Observer-Client, sieben gezielte Terminal-Clienttests, Anleitung und Änderungsnachweis, generiertes Auswahlarchiv.

## Befehle und Ergebnisse

Die abschließende H1-Prüfung mit vier Modulen bestand47/47 in27.138s, Exit0, darunter sieben neue Terminal-Clienttests. Inventarprüfung, Archiverzeugung/-prüfung, Vertragskatalog, vollständige Dokumentation402 EN/DE-Paare und Diffcheck bestanden. Das aktive Inventar ist bytegleich80/100. Zwei erste unittest-Aufrufe ließen ausdrücklichen Quellkontext aus und scheiterten beim Modulimport; korrigierte Aufrufe bestanden.

## Sicherheitsauswirkung

Nur empfangsseitiges EOF/Reset bei nichtleerer unvollständiger HTTP-200-Antwort mit Content-Length liefert eine Beobachtung. Identitätsprüfungen erfolgen vor dem Senden. Lokale Fehler belegen kein Terminalereignis und keine Intervention; ungewisse Verbindungen werden geschlossen.

## Dokumentation und Runtime-Evidenz

Die Anleitung beschreibt die begrenzte Clientvoraussetzung und ausstehende native Integration. Es gibt keine neuen nativen Laufzeitbelege.

## Nicht ausgeführte Prüfungen

Native Builds/Hosts, aktive Suite, Push, Merge sowie lokale Sonar-Analyse und Hook wurden nicht ausgeführt.

## Einschränkungen und Restrisiko

Der native Dispatcher mit fünf Fällen ruft die Operation noch nicht auf. Modusspezifische transaktionsgebundene Aktion, frische legitime Folgekontrolle und ursprüngliche Strict-/Reject-Receipt-Fälle bleiben offen. Kanonischer Status bleibt NOT_EXECUTED bei null PASS.

## Finaler Diff- und Review-Status

Finaler Diff und Tests werden lokal geprüft; unabhängiger Quellreview und native Qualifikation bleiben Koordinatoraufgaben.
