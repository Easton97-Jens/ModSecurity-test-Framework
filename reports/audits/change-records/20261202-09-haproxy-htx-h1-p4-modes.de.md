# Native HTX-H1-P4-Modi und wirksame Limits prüfen

**Sprache:** Deutsch | [English](20261202-09-haproxy-htx-h1-p4-modes.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-09-haproxy-htx-h1-p4-modes |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `53498a1eabb2772313900976c21a97984b8e6be3` |
| Issue oder Pull Request | Lokale Fortsetzung; kein eigener PR für dieses Slice |

## Motivation und Problemstellung

Der native H1-Lifecycle-Runner maß Safe mit einer echten Client-First-Byte-Barriere, stellte aber jede erzeugte Konfiguration fest auf Safe. Seine Antwort lag unter dem wirksamen Engine-Limit. Eine konfigurierte Reject-Direktive belegt weder einen nativen Überlauf noch dessen Clientwirkung nach Commit; eine erfolgreiche Körperübertragung identifiziert keine ursprüngliche Engine-Transaktion.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Helfer für natives HTX H1, ausdrücklicher Runtime-Dispatch und fokussierte Tests. Parent-Implementierung, zugelassenes Binärartefakt und MRTS sind externe nur lesbare Abhängigkeiten. Parent-Gitlink-Disposition: unverändert. Kein kompakter aktiver Fall kommt hinzu.

## Akzeptanzkriterien

Ein ausdrücklicher Opt-in-Lauf muss Strict, Off, markerfreies Reject32 sowie gleich große High-Limit64- und MIME-ausgeschlossene Kontrollen messen. Jede Operation verlangt wirksame Regeln/Konfiguration, First Byte vor Upstream-EOS, begrenzte Client-Entity und Terminalzustand, ursprüngliche native Transaktion/Entscheidung/Hostaktion sowie gesunde Folgeanfrage auf neuer H1-Verbindung. Fehlende, fremde, doppelte oder widersprüchliche Belege müssen scheitern.

## Untersuchte Alternativen

Ein größerer Puffer oder eine konfigurierte Direktive führt Reject nicht aus. Der Regelmarker beim Überlauf würde Engine-Bodylimitfehler und Regel1100301 vermischen. Off aus einem als Safe markierten Ereignis abzuleiten würde einen Parent-Metadatenfehler verbergen. Die Probes halten diese Fakten getrennt und bewahren fehlgeschlagene Beobachtungen auf.

## Implementierungsentscheidung

HAPROXY_HTX_P4_MODE_PROBES=1 aktiviert fünf zusätzliche Operationen nach der vorhandenen Safe-Barriere. Defaults und kanonische Summary-Aliase bleiben erhalten. Der vorhandene synchronisierte Upstream liefert17 Präfixbytes und27 spätere Bytes; Reject nutzt einen markerfreien Rest. Für ausdrückliche MIME-Opt-in-Fixtures ersetzt genau ein ausgewählter Typ die MIME-Direktive in der kopierten Baseline. Es wird keine Clear-Direktive erzeugt: libmodsecurity v3.0.17 leert beim Zusammenführen einer geparsten Datei mit Clear-Flag sowohl die Zielmenge als auch die geparste Quellmenge; Clear mit nachfolgender MIME-Direktive in derselben Datei stellt daher nicht die gewünschte Auswahl her. Common-Originalereignisse, native Access-/Hostdiagnostik und begrenzte payloadfreie Client-/Upstream-/Barriere-/Cleanup-Dateien bleiben pro Fall erhalten; ein Validator öffnet sie erneut und erfasst ihre Hashes. Er vergleicht vollständige Regeln und HAProxy-Konfiguration mit den geschlossenen Renderern, bindet die Reject-Aktion in einer nativen Zeile an die Zieltransaktion, verwirft explizite technische Fehler dieser Transaktion und öffnet beide ursprünglichen First-Byte-Beobachtungen erneut, um die abgeleitete Barriere neu zu berechnen. Terminalzustände von Ziel und Folgeanfrage müssen zur Vollständigkeit passen; Cleanup verlangt den beabsichtigten SIGTERM-Returncode -15 ohne erzwungenes Kill und mit geschlossenem Listener/Upstream. Zusatzbelege führen keine kanonische Promotion durch.

## Geänderte Dateien und Tests

Helfer für Konfiguration, Regeln, begrenzten Transferclient, Opt-in-Treiber und Belegvalidator; Shell-Opt-in-Dispatch; fokussierte Helfertests; generiertes Inventar/Archiv und dieses EN/DE-Paar. Positive Fixtures prüfen alle fünf Verträge. Negativtests verwerfen falschen wirksamen Modus, den vorhandenen Off-Labeldefekt, fehlende/fremde Barrieren und Transaktionen, doppelte Entscheidungen, erfundene Bodylimits/Regeln, abgeschnittene Kontrollen und ungültige Cleanup-Identitäten. Der Clienttest unterscheidet unvollständiges Chunkframing von EOS.

## Befehle und Ergebnisse

Fokussierter Helfer-Unittest: 30 Tests PASS ohne Skip. Native Inventar-/Archivgeneratoren und Checks, Shellsyntax, Dokumentation und Diffchecks stehen im externen Lauf chat05-htx-h1-p4-modes-20261202. Das erste Quellslice bestand diese Prüfungen vor der Koordinatorzulassung. Die gehärtete Fortsetzung bestand35 fokussierte Tests und ergänzt neu versiegelte Negativbelege für alle fünf unabhängig reproduzierten Integritätslücken; terminale Ergebnisse stehen im externen Bericht.

## Sicherheitsauswirkung

Geschlossene Moduswahl und ursprüngliche Transaktionsbindung verhindern Promotion nur aus Status oder fremden Ereignissen. Bodylimit-Intervention verlangt die native Fehlerklasse ohne erfundene Regel-ID. Teiltransfer beim Client und native Hostabschaltung bleiben unabhängige Beobachtungen. Cleanupfehler verhindern einen bestandenen Beleg.

## Dokumentation und Runtime-Evidenz

Opt-in-Ausgaben liegen unter runtime-root/p4-modes mit getrennten Fallbelegen und result.json. Das gewöhnliche kanonische Safe-Summary erhält keine Strict-, Off- oder Reject-Behauptung. Aktuelle Parent-Quellen schreiben ein Off-Regelereignis vor dem Off-Return, markieren in prepare_event aber alle Nicht-Strict-Modi als Safe; ein tatsächliches Off-Ereignis mit diesem Label scheitert am Modusvalidator und muss vom Parent-Owner korrigiert werden.

## Nicht ausgeführte Prüfungen

Nativer Build oder echter Hostlauf auf der gehärteten Fortsetzung, vollständiges test-active, Sonar, Push, PR-Aktualisierung, Cloud-Ergebnis oder Merge werden nicht behauptet. Lokaler manueller Sonar und Hooks wurden vom Nutzer für die Implementierung ausgenommen; bestehende CI- und Cloud-Gates bleiben beim Koordinator.

## Einschränkungen und Restrisiko

Der Koordinator führte das erste Framework `cd350da` mit Parent `d056959` vor dieser Härtung aus. Alle fünf Opt-in-Belege scheiterten. Strict und Off lieferten jeweils44 Bytes/EOS ohne Regelereignis; markerfreies Reject lieferte17 Bytes mit unvollständigem Transfer und nativem Bodylimitereignis; High-Limit64 lieferte44 Bytes/EOS; auch der beabsichtigte MIME-Ausschluss lieferte17 Bytes/unvollständig mit Bodylimitereignis. Der alte Validator verwarf zusätzlich beabsichtigtes SIGTERM-Cleanup als ungleich null. Das sind aufbewahrte fehlgeschlagene Beobachtungen. Die Clear-/MIME-Merge-Wechselwirkung in derselben Datei erklärt fehlende P4-Regelauswertung und ungewolltes MIME-Verhalten; daraus folgt kein belegter Parent-Produktfehler. Die korrigierte MIME-Fixture benötigt einen neuen revisionsgebundenen Hostlauf.

Echtes Strict-Terminalframing, Reject-Teiltransfer, Off-Metadaten und jede Kontrolle benötigen Messung auf dem final zugelassenen Quellpaar. Die Folgeanfrage verwendet eine neue H1-Verbindung und belegt kein Keepalive-Reuse. Die Probes beweisen weder P4-Statusersetzung vor Commit noch SPOP-Companion-Verhalten. Parent-Metadatenfehler bleiben Fehler statt umgeschriebener Evidenz.

## Finaler Diff- und Review-Status

Isolierter Framework-Taskzweig auf unveränderlichem53498a1; exakter finaler Commit und terminale Validierung stehen im externen Bericht. Aggregate-Arbeitsbaum und Parent-/MRTS-Quellen bleiben erhalten. Remoteintegration und Hostausführung bleiben beim Koordinator.

Der unabhängige Review fand fünf False-PASS-Fälle in Originalbelegen auf cd350da. Die Fortsetzung korrigiert sie mit neu versiegelten Negativtests; die unabhängige Wiederprüfung des unveränderlichen Folgecommits bleibt beim Koordinator.
