# Originale SPOP-Companion-Zeugen über HTTP/1.1 verbinden

**Sprache:** Deutsch | [English](20261202-08-haproxy-spop-h1-observer.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-08-haproxy-spop-h1-observer |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `53498a1eabb2772313900976c21a97984b8e6be3` |
| Issue oder Pull Request | Lokale Fortsetzung; kein PR erstellt |

## Motivation und Problemstellung

Der gewöhnliche Combined-H1-Harness bewahrt Request- und Response-Beobachtungen auf, aber keine ursprünglichen erfolgreichen Handoff-/Lease-/Claim-Zeugen. Sein begrenztes Summary kann deshalb nicht beweisen, dass SPOP-Requestauswertung und HTX-Responseintervention derselben Transaktion gehören. Die vorhandenen H2-Testbeobachter zeigen diese nativen Identitäten ohne Entscheidungsänderung; ihre getrennten Manifeste benötigen vor H1-Wiederverwendung eine ausdrückliche Zulassung.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Combined-Artefaktzulassung, ein eigener On-demand-H1-Observer-Treiber/-Validator und fokussierte Belegtests. Parent-Produktquellen, Parent-Gitlink, MRTS und die aktive Auswahl mit100 Fällen sind externe Grenzen. Observer-Binaries behalten ihre ursprüngliche Identität `test_only_observer`.

## Akzeptanzkriterien

Ausgewählte aktuelle Parent-/Framework-Checkouts, Builder-Transformationen, Binary und native Bibliothek müssen beiden originalen Observer-Manifesten entsprechen. Zwei H1-Fälle verbinden unabhängig begrenzte POST-Requestbytes, native Requestauswertung, Serverrequest-/HTX-IDs, SPOP-Handoff, passenden Handlehash/Lease, Owner-Claim, HTX-Claim und P3- oder P4-Intervention. Clientresponsebytes und legitime Folgeanfrage, wirksame Regeln/Konfiguration, Prozessidentität und Cleanup sind Pflicht. Fremde/fehlende/doppelte Identitäten und reiner Summarystatus müssen scheitern.

## Untersuchte Alternativen

Gewöhnlicher Combined-Status kann fehlende Identitäten nicht herstellen. Das Umbenennen von H2-Observer-Manifesten in Produktionsprovenienz würde ihren Produzentenvertrag verdecken. H2-ALPN-, Stream- oder Wire-Assertions würden einen anderen Transport behaupten. Der getrennte H1-Einstieg verwendet native Owner-/Zulassungsprüfungen und parst aufbewahrte originale HTTP/1.1-Nachrichten.

## Implementierungsentscheidung

`observer_h1.py` lässt das originale Manifestpaar über `prepared_artifacts.validate_observer_pair` zu, bindet exakte aktuelle Quellidentitäten und schreibt ein geschlossenes Receipt. Er führt P3-Deny- und P4-Safe-Zielrequests mit legitimer Folgeanfrage aus. Der Validator öffnet begrenzte eigene reguläre Originale erneut, prüft Hashes, wiederholt die Zulassung und leitet Resultate aus nativen Ereignissen und Request-/Responsebytes ab. Die normale Combined-Shell bleibt auf Hostmessungen begrenzt. Der Einstieg ist ausdrücklich on-demand und promotet keinen generischen Katalogfall.

## Geänderte Dateien und Tests

Combined `prepared_artifacts.py`, neues `observer_h1.py`, neues `test_haproxy_spop_h1_observer.py`, generiertes Testarchiv und dieses EN/DE-Paar. Die fokussierten Tests prüfen echte Vertragsfixtures, vertauschte Handles/Leases/Transaktionen, fehlende oder doppelte Claims, falsche Run-IDs, fremde P2-Ereignisse, wirksame Regeln, Client-/Upstream-Widersprüche, Cleanup und unmögliche Prozessidentitäten. Retained-Run-Tests versiegeln abgeschnittene Antworten, widersprüchliche native Claims, ungültige Leases, fremde Upstreamoperationen, ungültige Ports und technische Enginefehler vollständig neu und verlangen weiterhin semantische Ablehnung.

## Befehle und Ergebnisse

Die zehn neuen Belegmethoden und24 vorhandenen Combined-Vertragsmethoden bestanden gemeinsam:34 Tests ohne Skip. Die Tests verwenden den Framework-eigenen Interpreter und expliziten Quellkontext mit kurzer externer Tempwurzel. Native Generatoren/Prüfungen, Dokumentation, Syntax und finaler Diff werden nach Abschluss im externen Ausführungsplan festgehalten.

## Sicherheitsauswirkung

Originale Request-/Responseartefakte enthalten nur begrenzte synthetische Fixturedaten in einer privaten externen Wurzel. Der Handle selbst wird nicht gespeichert: Observerlogs tragen SHA256-Handles und native Leases. Die Wiederprüfung verwendet begrenzte No-follow-Dateiprüfungen, geschlossene Leafmengen, aktuelle saubere Quellidentitäten, exakte wirksame Eingaben und unabhängige Prozess-/Client-/Upstream-/Cleanup-Fakten. Kein Sicherheitsgate, Protokollassertion oder Produktkontrollpunkt wird abgeschwächt.

## Dokumentation und Runtime-Evidenz

Ein vollständiger englischer Begleiter beschreibt denselben Vertrag. Der ausdrückliche Einstieg ist `connector_suite/adapters/haproxy/harness/combined_spop_htx/observer_h1.py`; seine Pflichtflags wählen Connector-/Frameworkwurzeln, frische Runtime-/Socketwurzeln, beide originalen Observer-Manifestpfade und Run-ID. `--validate` öffnet Originale erneut und `--receipt-sha256` bindet einen unabhängig festgehaltenen Receipthash. Frische native Observer-Builds und ein echter H1-Hostlauf müssen den endgültigen unveränderlichen Framework-Commit verwenden; Testfixtures belegen nur Validatorverhalten.

## Nicht ausgeführte Prüfungen

Vor dem lokalen Commit lief für diesen Slice kein nativer Build oder Hostabnahmelauf; die Koordination plant ihn gegen aktuell zugelassene Artefakte. Lokale manuelle Sonar-Prüfung und Hooks wurden vom Nutzer ausgenommen. Remote-Push, PR, CI, Cloud-Quality-Gate, Merge oder Parent-Pin werden nicht behauptet.

## Einschränkungen und Restrisiko

Dieser begrenzte H1-Beleg umfasst nach Hostausführung P3-Deny und P4-Safe mit legitimer Folgeanfrage. Strict, Off, übergroßes Reject, First Byte vor EOS, H2-Streamisolation, CRS, vollständiger kanonischer SPOP-Lifecycle und integriertes test-active bleiben unbelegt. Das normale Combined-Summary meldet den fehlenden Join weiter als NOT_EXECUTED. Echte Hostausführung kann weitere Produzenten- oder Framingabweichungen zeigen, die Unitfixtures nicht beweisen.

## Finaler Diff- und Review-Status

Änderungen liegen in einem getrennten Framework-Arbeitsbaum auf der genannten Revision. Parent und MRTS sind nur lesend. Unabhängiger Review, exakter lokaler Commit und Prüfergebnisse gehen im externen Bericht an die Koordination; finale Integration und Hostevidenz bleiben getrennte Meilensteine.


**Folgekorrektur des Bereitschaftsvertrags.**

Der erste echte H1-Lauf mit Framework `ac47fe3159168ede0deca8e0344fcfd97cce0435` scheiterte bei der P3-Validierung. Ziel403 und legitime Folgeanfrage200 wurden beobachtet, aber der TCP-Verbindungsaufbau mit anschließendem Schließen für die Bereitschaftsprobe erzeugte eine dritte native Zugriffszeile: `<BADREQ>`400 ohne SPOP-Identität. Der alte Validator erwartete nur zwei Zeilen und brach ab; P4 und die Wiederprüfung des aufbewahrten Receipts wurden nicht ausgeführt. Dies ist Diagnose-Evidence und kein vollständiger Host-PASS.

Der Treiber bewahrt nun Host-/lokalen Port und die Tatsache einer Übertragung von null Bytes für die eine erfolgreiche Bereitschaftsverbindung im originalen Client-Artefakt auf. Der Validator verlangt genau diese native Bereitschaftszeile, gefolgt von den beiden gebundenen POST-Zeilen. Er verwirft fehlende, doppelte, portfremde, anfragetragende und SPOP-tragende Zeilen, falsche Transport-/Host-/Byte-Fakten sowie eine Wiederverwendung der Bereitschaftsverbindung für eine Anfrage. Auch vollständig neu versiegelte Negativkontrollen des aufbewahrten Laufs scheitern weiter an der semantischen Validierung. Es wird keine allgemeine `<BADREQ>`-Zeile ausgefiltert. Der endgültige Folgecommit benötigt frische native Manifeste und einen neuen vollständigen Hostlauf; frühere Laufzeitbeobachtungen qualifizieren die neue Quellrevision nicht.

**Wartbarkeitskorrektur für PR #220.**

Der Observer verwendet gemeinsame Konstanten für Artefaktnamen und getrennte Validatoren für originale Prozessidentität, wirksame Eingaben, einzelne Operationen, Companion-Verbindungen und Interventionen. Nativer Start, Erfassung der Prozessidentität, Requestaustausch und begrenzte Prozessbeendigung haben eigene Helfer; bei Requestfehlern wird der Client weiterhin vor dem Host-Cleanup geschlossen. Dezimale reguläre Ausdrücke behalten trotz kürzerer Ziffernsyntax ihre ASCII-Beschränkung. Exceptiontests berechnen Fixturekodierungen und Receipthashes außerhalb des erwarteten Fehlerbereichs, damit kein Fixturehelfer die erwartete Validatorexception erfüllen kann. Unicode-Lease-Kontrollen und eine Regression für das Clientschließen bei fehlerhafter Antwort sichern diese Grenzen. Der Quellrefactor benötigt eigene CI-/Cloud-Analyse und frische quellgebundene native Manifeste; frühere Hostresultate werden nicht auf die geänderte Revision übertragen.
