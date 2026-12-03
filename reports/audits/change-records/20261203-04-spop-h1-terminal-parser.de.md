# Unvollständige ursprüngliche H1-Antworten begrenzt parsen

**Sprache:** Deutsch | [English](20261203-04-spop-h1-terminal-parser.md)

## Identität

| Field | Value |
| --- | --- |
| Change ID | 20261203-04-spop-h1-terminal-parser |
| UTC date | 2026-12-03 |
| Framework base revision | `b2646469cbadd0b228d7b5a446c548a8f6e9df02` |
| Issue or pull request | Framework PR #220 followup |

## Motivation und Problemstellung

Der bestehende Client verlangt vollständige Antworten und verwirft die nach Strict oder Reject erwarteten Teilantworten. Begrenztes Parsing ist eine Voraussetzung für diese Erfassung.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind der Framework-H1-Parser, Korruptionstests und die zweisprachige Anleitung. Parent-Produkt und Gitlink bleiben unverändert; MRTS bleibt lesend.

## Akzeptanzkriterien

Ein nichtleerer Teil einer HTTP-200-Antwort mit Content-Length und ausdrücklich beobachtetem Peer-EOF oder Reset wird geparst. Mehrdeutiges Framing, fehlerhafte Header, Größenüberschreitungen, vollständige Antworten und lokale Abbrüche werden abgewiesen. Daraus folgt keine Intervention.

## Untersuchte Alternativen

Ein beliebiger Clientfehler könnte auch einen Timeout oder eine fehlerhafte Antwort bedeuten. Das bestehende Parsing vollständiger Nachrichten bleibt streng.

## Implementierungsentscheidung

Ein ausdrücklicher Helfer parse_incomplete_response bewahrt Terminaltyp und Bytezahlen mit intervention_verified=false. Fallauswahl und vorhandener Client bleiben unverändert.

## Geänderte Dateien und Tests

Parser, positiver EOF-/Reset-Test und Korruptionstest für Framing, Header, Größen und unbestätigte Terminalbedingungen; Anleitung, generiertes Archiv und Änderungsnachweis.

## Befehle und Ergebnisse

Abschließende H1-Prüfung mit vier Modulen40/40 PASS19.484s, Exit0. Archiverzeugung und Prüfung Exit0; aktives Inventar bytegleich80/100. Der erste Aufruf nannte ein nicht vorhandenes Dispatchmodul und scheiterte vor dessen Ausführung; die korrigierte vollständige Wiederholung bestand. Dokumentations- und Diffprüfungen stehen im externen Validierungsbericht.

## Sicherheitsauswirkung

Teilbytes belegen keine Intervention. Doppelte Content-Length, Transfer-Encoding, ungültige Header, vollständige Antworten und lokale Abbrüche werden abgewiesen.

## Dokumentation und Runtime-Evidenz

Die Anleitung beschreibt die reine Parsing-Voraussetzung. Es gibt keine neuen nativen Laufzeitbelege.

## Nicht ausgeführte Prüfungen

Native Builds/Hosts, aktive Suite, Push, Merge sowie lokale Sonar-Analyse und Hook wurden nicht ausgeführt.

## Einschränkungen und Restrisiko

Strict/Reject benötigen weiterhin Socket-Terminalerfassung, die ursprüngliche transaktionsgebundene Hostaktion und legitime Folgekontrollen. Beide kanonischen Pflichten bleiben NOT_EXECUTED bei null PASS.

## Finaler Diff- und Review-Status

Unabhängiger Quellreview und spätere native Qualifikation bleiben Koordinatoraufgaben.
