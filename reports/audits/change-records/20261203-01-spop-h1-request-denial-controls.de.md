# Originale H1-SPOP-Request-Deny-Kontrollen bewahren

**Sprache:** Deutsch | [English](20261203-01-spop-h1-request-denial-controls.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-01-spop-h1-request-denial-controls |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `be3f05a38c2babe730e3f5d9571257d63778648f` |
| Issue oder Pull Request | Folgearbeit zu Framework-PR #220 |

## Motivation und Problemstellung

Der benannte H1-Observer bewahrte originale P3- und P4-Safe-Companion-Joins, hatte aber keine getrennten Request-Deny-Kontrollen. Eine erlaubte Requestauswertung kann P1/P2-Deny oder Upstream-Isolation nicht nachweisen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-H1-Observer, Receiptaufnahme, bestehende Originalaufbewahrung, fokussierte Tests und gepaarter Leserleitfaden. Parent-Quelle/Gitlink und MRTS bleiben unverändert. Native Build- und Runtimebelege bleiben getrennte Qualifikationen.

## Akzeptanzkriterien

Vier ausdrückliche Originalfälle sind erforderlich. P1-Header-Deny und P2-Body-Deny müssen genaue Markereingabe, nativen H1-Wirestatus und originale SPOP-Phase/Regel/Transaktion binden. Das abgewiesene Ziel darf keine Upstreamoperation oder Response-Owner-Lease haben. Eine getrennte legitime Folgeanfrage muss ihren originalen Companion-Join samt Cleanup abschließen. Neu versiegelte semantische Verfälschungen werden abgewiesen. Das kanonische Resultat bleibt NOT_EXECUTED mit null PASS.

## Untersuchte Alternativen

Eine erlaubte P2-Auswertung als Request-Deny-Beleg wiederzuverwenden würde Deny und Kontrolle auslassen. Eine Response-Owner-Lease für das Ziel zu erfinden widerspräche einem frühen SPOP-Deny. Kanonischen Lifecycle vor Originalbelegen der übrigen Verpflichtungen freizugeben würde diesen Observer überbewerten.

## Implementierungsentscheidung

Der vorhandene revisionsgenaue Observer wird um P1/P2-Kontrollen erweitert; der bisherige Responsevalidator bleibt erhalten. Eigene Requestvalidierung verlangt ein originales Deny plus erlaubte Folgeanfrage, zwei verschiedene native Transaktionen und Clientverbindungen, einen unbeanspruchten Ziel-Kontextabbau, eine Folgeanfrage-Response-Lease/Claim/EOS sowie genaue native/SPOP-Cleanupmengen. Die Receiptaufnahme speichert Requestkontrollen getrennt von Response-Joins. Der bestehende Collector-/Finalizertransport leitet seine geschlossene Originalmenge vom Observer ab und öffnet deshalb alle vier Fälle erneut, ohne projizierte PASS-Records anzunehmen.

## Geänderte Dateien und Tests

Observer-Requestgenerierung, Requestbelegvalidatoren und begrenzte Projektion werden aktualisiert. Tests prüfen genaue Eingaben, Phasen-/Regeländerungen, Verarbeitungsflags, erfundene Zielübergabe, Upstreamleck, fremde/doppelte Zeugen, unvollständigen Kontrollwire und Cleanup einschließlich neu versiegelter Originalverfälschung über die Aufnahme. Generiertes Archiv und Quellbindungen werden ausschließlich durch ihre Generatoren erneuert.

## Befehle und Ergebnisse

`rtk bypass` mit dem Framework-Interpreter führte die gewählten H1-Observer-/Aufnahme-/Aufbewahrungs-/Dispatch-Unittestmodule aus: **29/29 PASS**, Exit0 in22.220s. Inventarbindungsanwendung/-prüfung, Archivgenerierung/-prüfung, Vertragskataloggenerierung/-prüfung, `make check-documentation` (394 EN/DE-Paare) und `git diff --check` endeten jeweils mit0. Das aktive Inventar bleibt bytegleich bei80 Ausführungen/100 Fällen; das Archiv ergänzt genau fünf On-demand-Testdefinitionen (8897→8902).

## Sicherheitsauswirkung

Requestevidenz kann keine Engineentscheidung oder Response-Owner-Lease einer fremden Transaktion übernehmen. Unbekannte Originalmengen, Upstreamrequests des Ziels, veränderte Markerregeln, fremde Transaktionen und fehlender Cleanup schließen den Pfad. Keine kanonische Lifecycle-Freigabe wird ergänzt.

## Dokumentation und Runtime-Evidenz

Der EN/DE-Leitfaden beschreibt den Vierfallbeleg und die übrigen Strict-/Off-/Reject-/First-Byte-Verpflichtungen. Unit-Fixtures prüfen den Evidenzvertrag; auf dieser Quellrevision lief kein nativer Host.

## Nicht ausgeführte Prüfungen

Kein nativer Build, Host, gemeinsamer Cache-Schreibzugriff, aktiver Satz, Push, Merge oder lokale Sonar-Analyse/Hook. Frische revisionsgenaue native Builds und ein neues originales Vierfallreceipt bleiben erforderlich. CI- und Cloud-Gates gelten für jeden später veröffentlichten Head.

## Einschränkungen und Restrisiko

Kanonische H1-Verpflichtungen bleiben unerfüllt und das Gesamtergebnis bleibt NOT_EXECUTED/null PASS. Strict, Off, Reject und First Byte fehlen weiterhin. Quellbasierte Vertragstests beweisen keine native Unterstützung. Das aktive Standardinventar bleibt bei 80 Ausführungen/100 Fällen.

## Finaler Diff- und Review-Status

Der finale Quell-/Testdiff wurde geprüft; fokussierte Regression, generierte Verträge und Dokumentationsprüfungen bestanden. Unabhängiger Review und native Qualifikation bleiben getrennte Koordinatorschritte.
