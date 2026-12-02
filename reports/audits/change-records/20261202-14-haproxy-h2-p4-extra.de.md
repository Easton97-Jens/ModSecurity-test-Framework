# Explizite HAProxy-H2-Belege für Off und nativen Reject

**Sprache:** Deutsch | [English](20261202-14-haproxy-h2-p4-extra.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-14-haproxy-h2-p4-extra |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `74b440e2b06d8553b498a210b7d4a713fed8d8b9` |
| Issue oder Pull Request | Isolierte Fortsetzung; keine Lieferung durch diesen Bericht |

## Motivation und Problemstellung

Die beiden nativen HAProxy-H2-Treiber decken Safe und Strict ab. Off und der native Reject für Antwortkörper benötigen eigene Messungen. Off muss trotz vollständiger Weiterleitung einen Engine-Regelbeleg erhalten. Reject muss einen Engine-Limitfehler belegen; ein Regel-Downgrade oder ein anderer Transportfehler genügt nicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-H2-Treiber für HTX/SPOP, ihr pausierter synthetischer Upstream, Validator und Schema für Originalbündel sowie gezielte Tests. Parent-Produktquellen, MRTS und die aktive Auswahl aus80Ausführungen/100Fällen bleiben unverändert. Der gemeinsame Upstream ändert Antwortfixtures nur für vier explizite neue Szenarien.

## Akzeptanzkriterien

Die Zusatzfälle werden ausdrücklich mit `--case phase4_off`, `--case limit_reject`, `--case limit_high_control` oder `--case limit_mime_control` gewählt. Ohne `--case` laufen weiterhin die bisherigen acht Fälle. Erneut geöffnete Originalbelege müssen exakte wirksame Konfiguration/Regeln, relevante native Entscheidung und Hostaktion, vollständige oder begrenzt unvollständige Entitäten, echte Terminalframes, die pausierte First-Byte/EOS-Reihenfolge, Owner-/Handle-/Lease-Identitäten sowie vollständige erfolgreiche Nachbar- und Folgeanfragen binden.

## Untersuchte Alternativen

Eine unvollständige H1-Antwort beweist keine H2-Multiplex-Isolation. Eine RuleID als Engine-Limit zu behandeln, geänderte Hashes ohne semantische Prüfung zu akzeptieren oder einen Resetcode anzunehmen würde die notwendige Beleggrenze aufheben.

## Implementierungsentscheidung

Beide Treiber verwenden geschlossene Fall-/Modus-/Regelerzeugung. Off behält die Markerregel und die vollständige45-Byte-Antwort. Die Limitfälle verwenden eine markerfreie45-Byte-Antwort mit Engine-Reject bei32Byte, einer64-Byte-Kontrolle und einer32-Byte-Kontrolle mit ausgeschlossener MIME-Art. Die MIME-Art wird genau einmal ohne `SecResponseBodyMimeTypesClear` gesetzt. Reject benötigt das tatsächliche unvollständige Präfix mit höchstens32Byte, einen originalen Ziel-RST_STREAM-Frame und dessen protokollierten definierten HTTP/2-Code; Code8 wird nicht vorgegeben. Die bisherigen Safe-/Strict-Erwartungen bleiben bestehen.

Nativer HTX-Reject behält sein detailliertes Body-Limit-Ereignis. Der vorhandene SPOP-Fehlerwriter liefert ein typisiertes Owner-Ereignis mit BODY_LIMIT/Phase/blocked/deny, aber ohne Grund, HTTP-Status und Commit-Flags. Der Validator bindet die tatsächlich gelieferten Felder über originale Übergabe/Claim an die getrennte HTX-Postcommit-Aktion und externe DATA-/Reset-Reihenfolge; Owner403 oder EOS werden nicht erfunden. Fehlende Originalbelege werden zurückgewiesen. Technische native Fehler, vertauschte Owner, widersprüchliche Antwortenden, geänderte Regeln oder beschädigte Nachbar-/Folgeentitäten können keinen dieser Fälle qualifizieren.

Die Fortsetzung nach unabhängigem Review protokolliert `first_chunk_write_started_monotonic` unmittelbar vor dem ersten Socket-Schreibvorgang und behält `first_chunk_written_monotonic` als getrennten Abschlusszeitpunkt für Schreiben/Flush. Die H2-Reihenfolge verwendet die Untergrenze des Schreibbeginns: Client-DATA kann eintreffen, während der Writer noch aus Flush zurückkehrt. Der originale Client-DATA-Snapshot muss weiterhin vor der Freigabe des pausierten Upstreams liegen; ein Schreibbeginn nach diesem DATA wird zurückgewiesen. Ein deterministischer Regressionstest verschachtelt Flush und Clientbeobachtung im Speicher für beide Reader ohne native Ausführung.

## Geänderte Dateien und Tests

Die beiden HAProxy-H2-Treiber, `run-protocol-acceptance.py`, `haproxy_h2_bundle.py`, dessen Schema, das gemeinsame synthetische Wire-Testfixture, das Zusatzfall-Testmodul, erzeugtes Inventar/Archiv und dieses EN/DE-Paar. Tests prüfen jeden Zusatzfall in beiden Profilen, den tatsächlichen synthetischen Upstream-Writer, Schemazulassung, verfälschte Owner-/Aktions-/Body-/Barrierebelege und geänderte wirksame Regeln/Modi nach vollständiger Neuberechnung aller abgeleiteten Hashes.

## Befehle und Ergebnisse

Die gezielte Unittest-Auswahl aus vier Modulen bestand46/46 (Exit0,51,889s), einschließlich zehn neuer Zusatzfall-Testmethoden. Eine vorhandene ResourceWarning aus dem SPOP-Fixture für fehlgeschlagene Portreservierung bleibt im Log erhalten. Inventarbindungs- und Archiverzeugung endeten mit Exit0. Exakte Befehle und Logs stehen im Ausführungsplan. Native Abnahme bleibt NOT_EXECUTED. Inventar-/Archivprüfung und vollständige Dokumentationsprüfung endeten mit Exit0; Whitespace-Review bestanden. Das Archiv ergänzt zehn Definitionen auf Abruf ohne ausgewählte Definitionen. Der deterministische Flush-Race-Test bestand zusätzlich einzeln (Exit0, ein Test).

## Sicherheitsauswirkung

Erweiterung der Belegprüfung ohne behauptete Produktsicherheitskorrektur. Quell-/Artefaktzulassung, private Laufzeitpfade, Prozess-/UDS-/Preflight-/Cleanup-Prüfungen und vorhandene Transaktionsbindungen bleiben erforderlich. Lokale Sonar-Prüfungen/Hooks entfallen gemäß ausdrücklicher Nutzeranweisung; spätere CI-Cloud-Gates bleiben für die Lieferung bindend.

## Dokumentation und Runtime-Evidenz

Vollständiger englischer Begleiter vorhanden. Die Hostabnahme der Zusatzfälle ist **NOT_EXECUTED**: Dieser Umsetzungsschritt autorisiert keine nativen Builds, Hosts oder Cachearbeit. Ein synthetischer Fixture-PASS ist keine Laufzeitunterstützung. Neue revisionsgebundene native Läufe und unabhängige Original-CLI-/Cleanup-Prüfungen bleiben erforderlich.

## Nicht ausgeführte Prüfungen

Native Hostabnahme, vollständiges `test-active`, kanonischer Lifecycle/CRS, aktuelle CI und Cloud-Analyse. Der Hauptagent koordiniert native Ausführung, Cache und Lieferung gesondert.

## Einschränkungen und Restrisiko

Der tatsächliche Reject-Resetcode und die genaue Präfixlänge sind in diesen zusätzlichen H2-Routen noch ungemessen. SPOP-Anfragen bleiben hostgepuffert; die Owner-Bridge überträgt weiterhin keine RuleID. Bündel behalten `catalog_promotion=not_performed`; weder aktives Inventar noch generische NoCRS-/H2-Fähigkeiten werden dadurch hochgestuft.

## Finaler Diff- und Review-Status

Die gezielte Umsetzung bleibt in einem separaten Zweig direkt vom veröffentlichten Ausgangsstand. Nach lokalen Prüfungen wird unabhängiger Review eines unveränderlichen Commits angefordert; Push, Merge und Parent-Pin sind nicht enthalten.
