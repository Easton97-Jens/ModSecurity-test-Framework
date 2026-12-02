# Ursprüngliche HAProxy-H2-Evidenzbundles

**Sprache:** Deutsch | [English](20261202-03-haproxy-h2-original-bundle.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-03-haproxy-h2-original-bundle |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `36af61b0ae1b3e151f077ec9de08a7bbdb736c84` (NoCRS-Hostruntime-Receipt-Änderung) |
| Auslieferung | Lokaler Framework-Schritt; kein PR oder Merge |

## Motivation und Problemstellung

Die beiden optionalen HAProxy-H2-Harnesses prüfen reales natives und Wire-Verhalten, hatten jedoch bisher keinen geschlossenen, erneut lesbaren Bundle-Vertrag. SPOP fehlten außerdem Run-ID und fallbezogene Evidenzhashes. Ein Report-PASS oder Registry-Ergebniszähler allein kann nicht als kanonische Lifecycle-Evidenz importiert werden.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene native HTX- und SPOP+HTX-H2-Harnesses, neuer Bundle-Producer/-Validator, Schema und optionale Korruptionstests. Parent-Produkt und MRTS sind externe Grenzen, die nur gelesen werden. Hostruntime-Receipt-Funktionen, H1-Producer, gemeinsamer Collector und NoCRS-Finalizer werden nicht geändert.

## Akzeptanzkriterien

Eine terminale ausgewählte H2-Route versiegelt nach Cleanup ihre ursprüngliche begrenzte Evidenz. Die Validierung bindet exakten Run, logisches Profil, Parent-/Framework-/MRTS-/Gitlink-Tupel, Quellen-/Build-/Binär-/Library-Identität, wirksame Regeln/Konfiguration und fallbezogene Wire-/Access-/Native-/Upstream-/Prozess-/Cleanup-Belege. Erneutes Öffnen muss die bestehenden Routensemantik-Validatoren wiederholen. Fehlende, fremde, veränderte, doppelte oder unsichere Evidenz scheitert. Keine generische Katalogbehauptung wird promoviert. Vollständige feste Antwortentities verlangen exakte Bytezahlen/SHA256, passende ursprüngliche DATA-Frame-Bytebilanzen und übereinstimmende END_STREAM-/RST-Terminals für Ziel, Nachbar und Folgeanfrage. Cleanup verlangt geschlossene Fakten und erfolgreiche tatsächliche Prozessrückgaben, nicht nur verified=true.

## Untersuchte Alternativen

Der Import von Ergebnislabels oder Registry-Zählern ließe Semantikbelege aus. Das generische verwaltete Clientbundle belegt Aushandlung; seine Streamkontroll-Gates bleiben wirksam. Bestehende NGINX-Protokollbundles behalten ihre eigene Autorität. Ein eigener HAProxy-Originalbundle-Vertrag schließt die Producer-/Validator-Schnittstelle ohne Änderung gemeinsamer Katalogsemantik.

## Implementierungsentscheidung

Das optionale h2-bundle.json-Receipt hat ein explizites geschlossenes Schema und eine Quellenliste. Beide Treiber akzeptieren eine optionale explizite Run-ID und erzeugen sonst eine frische native ID. SPOP-Anfragepfade enthalten jetzt diese ID; tatsächliche Owner-PID/UID/Startzeit und Fallhashes werden aufgezeichnet. Native HTX-Rollen enthalten reale Prozessstartzeiten. Der Validator liest begrenzte reguläre Dateien ohne Symlink-Folgen, verwirft doppelte/nichtfinite JSON-Werte und unsichere Pfade, prüft Artefaktzulassung und wirksame feste Konfiguration und berechnet jeden Fallbeleg aus ursprünglichen Dateien erneut. Ein Aufrufer kann den erwarteten Receipt-Hash binden. Ergebnisse nennen explizit catalog_promotion=not_performed und request_body_contract=host_buffered.

## Geänderte Dateien und Tests

Beide HAProxy-H2-Python-Treiber, modsecurity_test_framework/haproxy_h2_bundle.py, tests/schemas/haproxy-h2-bundle.schema.json, fokussierte H2-Bundle-/Adaptertests, generierte Quellbindungen/Archiv und dieses EN/DE-Paar. Die aktive Standardauswahl bleibt gleich; neue Tests sind optional.

## Befehle und Ergebnisse

Die RTK-geführte fokussierte Unittest-Auswahl bestand34 Tests (9neue Bundle- und25bestehende Adaptertests) mit Exit0. Sie prüft Bundlemodul und bestehende native HTX-/SPOP-H2-Adapter mit bestehendem Framework-Interpreter sowie externen temporären und Ausgabewurzeln. Korruptionskontrollen prüfen Quellen-/Run-/Profil-/Receipt-Austausch, neu versiegelte falsche Wire-/Cleanup-/Rollen-/Konfigurationsbelege, veränderte Artefakte, fehlende/Symlink-/übergroße Evidenz, fremde Fälle und doppelte/nichtfinite JSON-Werte. Native Bindungs-/Archiv- und Dokumentationskommandos werden mit tatsächlichen terminalen Ergebnissen im externen Taskbericht unter chat05-h2-bundle-20261202 festgehalten. Lokaler Sonar-Scan/Hook entfällt gemäß ausdrücklicher Nutzerausnahme.

## Sicherheitsauswirkung

Keine Entscheidung, Lebensdauer, Hostaktion oder Abbruchbehandlung wird ersetzt. Ursprüngliche native Bytes und unabhängig abgeleitete Hostfakten bleiben getrennt. SPOP-P4-Strict verwendet beobachteten nativen Owner-EOS samt Handle/Lease und tatsächlichem Wire-Reset; keine fehlende weitergeleitete RuleID oder Common-OUTCOME wird erfunden. Evidenz- und Prozessidentitätsgates werden verstärkt. Native und SPOP-Rollen verlangen verschiedene PIDs größer als1 und positive kanonische dezimale Prozessstartzeiten. Vollständig neu versiegelte unmögliche PID-/Nullstartzeit-Metadaten werden unabhängig von ihren Hashes verworfen. Die unabhängige Prüfung reproduzierte nach Neuversiegelung akzeptierte gekürzte/nicht beendete Allow-Entities und widersprüchliche Cleanup-Fakten. Der Folgefix lehnt beides für beide Profile ab; Fixturehashes und vollständige ursprüngliche Terminalframes sind Pflicht, und Master-/Worker-/Upstream-/Listener-/Socket-Ende, kein erzwungenes Kill und exakte erfolgreiche Owner-Rückgaben müssen übereinstimmen.

## Dokumentation und Runtime-Evidenz

Dieser gepaarte Record dokumentiert den Producer-/Validator-Vertrag. Frische echte Hostvalidierung nach der Verdrahtung wird getrennt im externen Taskbericht mit exakten Quellen-/Build-/Run-Identitäten festgehalten. Ältere Hostläufe belegen diesen neuen Producer-/Validator-Pfad nicht. Dieser Record beansprucht keine vollständige Lifecycle- oder Capability-Promotion.

## Nicht ausgeführte Prüfungen

Vollständiger Lifecycle-Katalog, generische H2-Promotion, CRS, vollständiges test-active, Reject/Off und GitHub-CI-/Cloud-Auslieferungsgates liegen außerhalb dieses lokalen Producer-/Validator-Schritts und werden nicht beansprucht. Lokales Sonar entfällt auf ausdrückliche Nutzeranweisung. Frische Hostreceipts werden an die externe Taskevidenz gebunden und dort berichtet.

## Einschränkungen und Restrisiko

Eine spätere kanonische Integration muss das begrenzte Bundle ins kanonische Inventar kopieren, Prüfsummen erhalten, Run-/Revisionsautorität binden und die erhaltenen Bytes vor der Zuordnung explizit passender Katalogfälle erneut prüfen. Die acht optionalen Registry-Szenarien sind keine acht automatischen generischen Katalog-PASS-Behauptungen. Insbesondere erfüllt hostgepuffertes P2 nicht das generische h2_phase2_deny mit seiner inkrementellen Eingabeanforderung. Reject/Off, weitere Katalogfälle und vollständige Profilqualifikation liegen außerhalb dieses Schritts. CI-/Cloud-Auslieferungsgates bleiben getrennt.

## Finaler Diff- und Review-Status

Der lokale Umfang ist unabhängig prüfbar; Parent-Pin, MRTS, Push, PR oder Master-Aktion sind nicht enthalten. Finale Validierung und Aufbewahrungs-/Prozessstatus stehen im externen Taskbericht.
