# HAProxy-Receipts, begrenzte H1-/H2-Abnahme und aufbewahrte Observer

**Sprache:** Deutsch | [English](20261202-01-haproxy-no-crs-hostruntime-receipt.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-01-haproxy-no-crs-hostruntime-receipt |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Issue oder Pull Request | [Framework PR #220](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/220) |

## Motivation und Problemstellung

Dem No-CRS-Finalizer fehlten beobachtete Hostruntime-Receipts; mehreren HAProxy-H1-/H2-Probes fehlten die Aufnahme von Originalartefakten, eine ausdrückliche Geltungsgrenze oder erneute Validierung aufbewahrter Daten. Ein Clientstatus, eine Fähigkeitsdeklaration oder ein projiziertes PASS belegt weder Host-Lifecycle noch native Intervention. Dieser Record deckt den endgültigen Framework-PR einschließlich späterer Quell- und Validierungsnachträge ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene HAProxy-SPOE-/SPOP- und native HTX-Harnesses; No-CRS-Collector, Finalizer, Schemata und Writer-Aufnahme; originale H2-Bundles; kombinierter SPOP-/HTX-H1-Observer; Katalog und generierte Quellbindungen. Parent-Produktcode, dessen Framework-Gitlink und MRTS sind getrennte externe Grenzen. Der Vorwärts-Merge erhält den master-eigenen B11-Runtime-Reader und dessen Change Record.

## Akzeptanzkriterien

Die Hostruntime-Aufnahme verlangt ausgewählten lebenden Host/Konfiguration, native Konfigurationsprüfung, eigenen bereiten Listener, erfolgreichen Kernfall und Cleanup derselben erfassten Prozessidentitäten. Receipts binden eingeschlossene Originalartefakte, Quellrevisionen, Lauf, Modus und Fall; fehlende, veränderte, gekreuzte oder mehrdeutige Evidenz scheitert an der Aufnahme. Optionale H1-/H2-Beobachtungen müssen gemessenen Umfang, originale Wire-/Event-Joins und unabhängige Kontrollen erhalten. Kanonische Promotion ist auf die benannte H1-Route begrenzt, nachdem alle acht Pflichten aus einem vollständigen erneut geöffneten Siebenfall-Originalreceipt abgeleitet wurden. Andere optionale Beobachtungen bewahren ihren jeweiligen Umfang; die Standardauswahl bleibt unverändert.

## Untersuchte Alternativen

Das Kopieren von Stage-Flags, Aliasnamen für CRS-Receipts oder Vertrauen auf projizierte Summaries würde Beobachtung und Quellidentität umgehen. Breite Lifecycle-Aliasse würden partielle SPOP-Owner-/HTX-Joins überbewerten. Die Implementierung nutzt deshalb geschlossene Receipts, aufbewahrte Originale und ausdrückliche offene Pflichten. Der PR aktualisiert ein EN/DE-Change-Record-Paar statt je Implementierungsschritt einen weiteren Bericht zu behalten.

## Implementierungsentscheidung

- No-CRS-Hostruntime-Receipts beobachten Executable/PID/Startzeit, Konfigurationsladen/-prüfung, Listener-Eigentum/-Bereitschaft, echte Kernfallergebnisse und Cleanup. Collector-/Finalizer-Transport öffnet eingeschlossene Artefakte erneut, validiert Hashes und Identitäten und prüft die aufbewahrte Projektion. Der Helper wird nur bei Receipt-Finalisierung importiert; reine Katalogverbraucher bleiben erhalten.
- Der ausgewählte HTX-Fall für kleingeschriebene Header bindet den tatsächlichen Clientrequest-Fingerprint an eine getrennte native Transaktion. P4 Safe Exact Reuse und die fünf optionalen HTX-H1-P4-Probes validieren eigene originale Client-, Upstream-, Folge-, Cleanup- und native Entscheidungsevidenz. MIME-Kontrollen wählen die beabsichtigte MIME einmal; frühere fehlgeschlagene Fixtures bleiben Fehler in externer Evidenz.
- H2-Treiber erzeugen geschlossene Originalbundles mit festen Revisionsselektoren, Source Maps und Lauf-/Fallhashes. Zusätzliche Off-, Reject-, High-Limit- und MIME-Kontrollen bleiben begrenzte optionale Routen. Reject verlangt unvollständiges Präfix, Zielreset und die tatsächlich vom ausgewählten Adapter erzeugte native Aktion; Peer-/Folgeintegrität und Chronologie bleiben Pflicht. Ein Zeitstempel vor Veröffentlichungsbeginn behandelt verschachteltes Writer-Flush/Client-DATA ohne Lockerung der gehaltenen Tail-Barriere.
- Die benannte Route `on-demand-haproxy-spop-htx-h1` führt jetzt sieben Originalfälle aus: P1-Deny, P2-Deny, P3-Deny, Safe, Off, Strict und natives Body-Limit-Reject. Das geschlossene Receipt bildet acht kanonische Pflichten ab. Safe-/Off-First-Byte-Evidenz bindet Client-Präfixankunft vor Freigabe des gehaltenen Upstream-Tails. Strict/Reject verlangen unvollständige Originalantworten, eindeutige native Policyaktion, dieselbe Ownertransaktion und eine frische legitime Folgeanfrage; widersprüchliche Limitfelder oder Hostaktionen scheitern. Reine Socketbeobachtungen behalten `intervention_verified=false`.
- Die Aufnahme bewahrt getrennte Herkunft für native Eventfelder, Ownerfakten, Hostaktionen und Clientbeobachtungen. Der Runner nimmt das Originalhostreceipt vor kanonischer Initialisierung auf, erwirbt nur drei laufbezogene Fähigkeiten und liest Versionen aus hashgeprüften nativen Artefakten. Danach versiegelt er die Capability-Datei, sammelt und finalisiert acht originalvalidierte Fälle und öffnet sie mit `validate --check all` erneut. Alte Fünffall- oder beschädigte Receipts können kanonisches PASS nicht hochstufen. Das globale Parent-Manifest bleibt konservativ. Sauberes Strict/Reject verlangt die externe Parent-MRC1-v3-Produktimplementierung und passende native Builds; die aktuelle native Hostqualifikation ist noch offen.
- Zusätzliche H2-Quellfälle prüfen legitimen P2-POST und nichtdisruptiven P4-Off-Sentinel 1100399; HTX-P1 verwendet den Headermarker. Ursprüngliche acht Szenarien und vier Zusatzfälle bleiben verfügbar. Native Sentinelevidenz und beide vollständigen H2-Hostläufe auf aktueller Quelle bleiben erforderlich; Quellfallregistrierung liefert dafür kein PASS.
- Generierte Inventar-/Archiv-/Katalogbindungen bilden die endgültigen Quellen ab. Die bestehende Standardauswahl bleibt 80 Ausführungen/100 Fälle. Der SPOP-Cleanup-Selbsttest prüft den Framework-eigenen aufbewahrten Selbsttest; Produktionsprüfungen verwenden den B11-Runtime-Include-Reader.

## Geänderte Dateien und Tests

Wesentliche Implementierungsgruppen sind `modsecurity_test_framework/{hostruntime_receipt,haproxy_h2_bundle,haproxy_spop_h1_admission}.py`; HAProxy-Harnesses einschließlich `combined_spop_htx/observer_h1.py`; No-CRS-Lifecycle-Collection/-Dispatch/-Finalisierung; geschlossene H2- und Observerschemata; No-CRS-Katalog; gepaarte Observerdokumentation; generierte Quellbindungen/Archiv/Katalog. Fokussierte Tests prüfen lebende Prozess-/Socketbeobachtungen, fremde oder beschädigte Receipts, Original-/Retention-Joins, Exact Reuse, First-Byte-Barrieren, vollständiges und unvollständiges H1-Framing, native H2-Aktionen und Dispatch-/Aufnahmegrenzen. Synthetische/Prozess-/Sockettests belegen nur ihre jeweiligen Verträge.

## Befehle und Ergebnisse

Auf Framework `d342fcf3bc7688608277dc016cff48b8a6272b32` führte der Framework-eigene Interpreter die Elfmodulauswahl für H1/H2/B11/Current-Capture/Selbsttest aus: **126/126 PASS**, Exit 0. Exakte `rtk bypass ... -m unittest ... -v`-Argumente und Ergebnisse liegen im externen Lauf `chat05-framework-master-forward-20261203/b11-focused-tests.json` und dessen Log. Native Inventarbindung `--check`, Archiv `--check`, Vertragskatalog `--check`, `make check-documentation` und `git diff --check` endeten auf dieser Quelle mit Exit 0. Erhaltungsprüfungen bewahrten die master-Ausführungs-/Fall-/Selektorsemantik bei 80/100 und die ausschließlich eingehenden master-Quellen.

Der breitere Lauf mit 244 master-betroffenen Tests bewahrte 14 Failures, fünf Errors und zwei Skips. Elf Traefik-Fehler bestanden mit kurzem externem `RUNNER_TEMP`; fünf I12-Pfadfehler reproduzierten mit sauberer master-Quelle; drei NGINX-/Python-Fehler reproduzierten mit aktuellem Parent `7c498c19`. Diese Fehler werden nicht als Full-Suite-PASS gemeldet. Für diese Dokumentationskonsolidierung bestand `rtk bypass make check-documentation PYTHON="$PYTHON"` (376 EN/DE-Paare), `rtk bypass make test-change-record-contract PYTHON="$PYTHON"` bestand 4/4 Tests und `rtk bypass git diff --check` endete mit Exit 0. Dabei bezeichnet `$PYTHON` den ausgewählten Framework-eigenen Interpreter; exakte ausgeführte Befehle/Ergebnisse liegen im externen Lauf `chat05-framework-cr-consolidation-20261203`.

Der spätere H1-Quellnachtrag bestand **41/41 Observertests** und **21/21 Aufnahme-/Retention-/Dispatchtests**; nach letzter Herkunfts-/Constraintkorrektur bestand Dispatch erneut **7/7**. Diese berichteten fokussierten Läufe verwendeten ausdrücklich synthetische Build-/Versionsaufnahme und belegen keinen nativen Host-PASS. Der frühere veröffentlichte Integrationshead `648dcabe` bestand alle sieben CI-Workflows, sein Cloud Gate OK enthielt jedoch noch ein neues OPEN-Issue `python:S7500`; der lokale Aufnahmenachtrag ersetzt die Comprehension durch `dict(...)`. Eine neue Cloud-Analyse bleibt nach Veröffentlichung erforderlich.

Der Sechsdokumente-EN/DE-Nachtrag bestand `rtk bypass make check-documentation test-change-record-contract PYTHON="$PYTHON"` mit dem ausgewählten Framework-eigenen Interpreter: gültige Links, **408 EN/DE-Paare**, **2369 Pfadreferenzdateien**, gültiger Change-Record-Vertrag und **4/4 Vertragstests PASS**, Exit 0. Der externe Lauf `chat05-framework-docs-20261203/checks.log` bewahrt die exakte Befehlsausgabe; dies prüft ausschließlich Dokumentation.

## Sicherheitsauswirkung

Einschlussgrenzen, No-Follow-Lesezugriffe, begrenzte geschlossene Metadaten, Quell-/Lauf-/Profilidentität und Writer-Gates bleiben erhalten. Records enthalten keine Konfigurationsinhalte, Request-/Responsebodies, Credentials oder rohen sensiblen Diagnosen. Cleanup-Ungewissheit darf nicht zu erfolgreicher Abwesenheit werden. Quellqualitätsrefactorings erhalten Validierungsprädikate; statische Prüfungen allein belegen weder Produktlückenbehebung noch native Unterstützung.

## Dokumentation und Runtime-Evidenz

EN/DE-Observeranleitung und dieses Paar beschreiben denselben Umfang. Frühere quellgebundene Hostevidenz bleibt extern: No-CRS-Kern-Allow/-Deny und der benannte Observer-Roundtrip wurden an früheren Paaren gemessen; der Observer behielt kanonisch `NOT_EXECUTED`/null PASS. H2-Attempt 2 auf früherem Framework `27ca` beobachtete vier zusätzliche HTX-Fälle PASS; anschließend scheiterte der äußere Hostwrapper, weil seinem Kind-PATH `rtk` fehlte. SPOP-Zusatzfälle und aggregiertes Bundle wurden nicht erzeugt. Diese Originalfehler bleiben erhalten. Für die vorwärts gemergte Quelle `d342fcf3` oder dieses Dokumentationsupdate gibt es keine frische native Hostqualifizierung.

## Nicht ausgeführte Prüfungen

Dieses Dokumentationsupdate führt keinen Hostbuild/-Runtime oder vollständiges `test-active` aus. Frische H1-/H2-/SPOP-Abnahme am gemergten Paar und vollständige Active-Suite-Qualifizierung bleiben offen. Der Nutzer hat vorgeschriebene Secrets-Scans durch den Hauptagenten wieder aktiviert; Unteragenten verwenden dessen geprüftes Material und starten keine Sonar-Anfragen. Frühere veröffentlichte PR-Heads besitzen eigene CI-/Cloud-Evidenz; CI und anwendbare Cloud-Gates mit null neuen OPEN-/CONFIRMED-Issues müssen für den später veröffentlichten Head erneut geprüft werden.

## Einschränkungen und Restrisiko

Hostruntime-Receipts decken den No-CRS-Kern-Allow-/-Deny-Vertrag. Andere Connectors, CRS und breitere Lifecycle-Abnahme behalten eigene Verträge. Hostgepuffertes SPOP-P2-Sampling erfüllt kein generisches inkrementelles `h2_phase2_deny`. H2-Bundles behalten `catalog_promotion=not_performed`. Die benannte H1-Route bleibt `test_only_observer` und kann acht kanonische PASS nur aus einem neuen vollständigen nativen Originalreceipt erwerben; ihr aktueller Quellvertrag und synthetische Tests sind dieses Receipt nicht. Frischer nativer Strict-/Reject-Hostbeleg und historische Fixturefragen bleiben offen. Frühere PASS-Beobachtungen qualifizieren keine neuen Quellpaare.

## Finaler Diff- und Review-Status

Die Konsolidierung behält dieses einzelne task-eigene EN/DE-Paar und entfernt 22 redundante task-hinzugefügte Paare; master-eigene Berichte einschließlich B11 bleiben erhalten. Der Record umfasst spätere Implementierungs-/Validierungsnachträge sowie die Dokumentationskonsolidierung. Parent-Produktänderungen bleiben ein getrennter externer PR; diese Framework-Änderung aktualisiert weder Parent-Gitlink noch MRTS. Frühere unabhängige Quellprüfung fand keinen neuen semantischen Blocker; finale Veröffentlichungsprüfung, CI/Cloud des aktuellen Heads und Integrationsverifikation bleiben erforderlich. Dieser Record behauptet keinen Merge.
