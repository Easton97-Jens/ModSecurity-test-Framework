# Originales First Byte vor EOS für SPOP H1 bewahren

**Sprache:** Deutsch | [English](20261203-02-spop-h1-first-byte-barrier.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-02-spop-h1-first-byte-barrier |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `d245765477e72ba9179df2a02ad89766ef1a9b6e` |
| Issue oder Pull Request | Framework PR #220 Nacharbeit |

## Motivation und Problemstellung

Eine vollständige originale H1-Antwort beweist nicht, ob ihr erstes Bodybyte vor Upstream-EOS ankam. Der vorhandene originale P4-Safe-Response-Join verlangte vollständige Entity und Ownerentscheidung, hatte jedoch keine Freigabebarriere.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-SPOP-H1-Testobserver, begrenzte Receiptaufnahme, Originalbelegtests und zweisprachiger Leserleitfaden. Parentquellen/-gitlink und MRTS bleiben unverändert. Die Quelländerung kann native Belege einer früheren Frameworkrevision nicht übernehmen.

## Akzeptanzkriterien

Der Safe-Zielupstream sendet einen festen Präfix, hält die restlichen Entitybytes bis zur Clientbeobachtung dieses Präfixes zurück und bewahrt unabhängige Originalbeobachtungs-/Freigabe-/EOS-Daten. Die Prüfung verlangt exakten Zielpfad/Clientport, feste Präfixlänge/-hash und monotone Sende-/Beobachtungs-/Freigabe-/EOS-Reihenfolge zusammen mit dem vorhandenen originalen Companion-, Wire-, Engine- und Cleanupbeleg derselben Transaktion. Neu versiegelte Verfälschungen und projizierte PASS-Booleans scheitern. Kanonischer Status bleibt NOT_EXECUTED mit null PASS.

## Untersuchte Alternativen

Ein positiver Zeitstempel oder eine vollständige Clientantwort allein belegen die Freigabereihenfolge nicht. Ein projiziertes First-Byte-Boolean lässt die Originalzeugen aus. Strict, Off und Reject benötigen eigene Verträge für unvollständige Antworten und modusspezifische Ereignisse und bleiben in diesem begrenzten Schnitt offen.

## Implementierungsentscheidung

Nur der originale Safe-Fall wird erweitert. Sein Upstream schreibt den festen Präfix und blockiert die Restübertragung an einem Event, das erst nach Aufzeichnung der ersten nichtleeren Bodybeobachtung des H1-Clients freigegeben wird. Der originale Clientrecord bleibt auch in der Upstreambarriere erhalten. Beide werden aus aufbewahrten Dateien neu geöffnet; strenge Felder, numerische Typen und Reihenfolge verhindern fremde oder unvollständige Beobachtungen. Die partielle Safe-Messung vermerkt First Byte erst nach Prüfung aller vier Originalfälle. Die kanonische Hülle bleibt ohne Promotion.

## Geänderte Dateien und Tests

Observerstreaming und -prüfung, Admissionprojektion, Originalfixture und semantische Negativtests werden erweitert. Tests verwerfen fehlende/fremde Beobachtungen, geänderten Präfix-/Bodyhash, Port-/Pfadabweichung, Booleanzeitstempel, Beobachtung ab Freigabe, vertauschtes EOS und ein neu versiegeltes Projektionsboolean. Ein Clienttest prüft den Callback vor dem Empfang des Rests. Das generierte Archiv wird durch seinen Generator aktualisiert.

## Befehle und Ergebnisse

Der Frameworkinterpreter führte über `rtk bypass` die abschließend ausgewählten Originalobserver-/Admission-/Retention-/Dispatchmodule aus: **34/34 PASS** in19.058s, Exit0, einschließlich isoliertem HTTP-Präfixbarrieren-Toytest und Regression für TCP-fragmentierte Präfixe. Der Toytest schloss seinen Socket und vereinte seinen Thread. Inventar-/Archiv-/Vertragsgenerierung und alle drei Checkbefehle endeten0. Die aktive Auswahl bleibt bytegleich80 Ausführungen/100 Fälle; das Archiv ergänzt genau fünf On-demand-Testdefinitionen (8902→8907). Vollständiges `make check-documentation` bestand mit396 EN/DE-Paaren, und `git diff --check` endete0. Der erste Dokumentationslauf verwarf ausschließlich deutsche Templateüberschriften; der Fehler blieb erhalten und die Überschriften wurden vor dem endgültigen Erfolg korrigiert.

## Sicherheitsauswirkung

Der Beleg kann First Byte einer fremden Anfrage oder vollständige Pufferung nicht stillschweigend anerkennen. Die Barriere läuft ins Timeout, wenn der Client den Präfix vor Restfreigabe nicht beobachten kann. Die bisherigen Originalanforderungen an Transaktion, Quellen, Cleanup und Claims bleiben verpflichtend.

## Dokumentation und Runtime-Evidenz

Der EN/DE-Leitfaden erklärt die partielle Safe-Barriere und offene Strict-/Off-/Rejectpflichten. Für diese Quellrevision wurde kein nativer Build oder Hostlauf ausgeführt; Unit-Fixtures prüfen ausschließlich den Validierungsvertrag.

## Nicht ausgeführte Prüfungen

Native Builds/Hosts, aktive Suite, Push, Merge und lokale Sonar-Analyse/-Hooks wurden nicht ausgeführt. Vor Runtimeabnahme sind frische quellgebundene Builds und originale Vierfall-Hostbelege erforderlich.

## Einschränkungen und Restrisiko

Der kanonische Lifecyclestatus bleibt NOT_EXECUTED mit null PASS. Strict, Off und Reject benötigen weiterhin Implementierung und native Abnahme. Dieser reine Quellschnitt belegt keine First-Byte-Runtimeunterstützung. Aktives Inventar bleibt80 Ausführungen/100 Fälle.

## Finaler Diff- und Review-Status

Der abschließende Quell-/Testdiff wurde geprüft; alle fokussierten Regressionen und Generatorchecks bestanden. Unabhängiger Review, quellgenaue native Builds und Hostabnahme bleiben Koordinatorschritte.
