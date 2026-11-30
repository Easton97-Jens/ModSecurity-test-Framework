# Change Record

**Sprache:** [English](20261129-03-traefik-mrc1-h1-native-h2-modes.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-03-traefik-mrc1-h1-native-h2-modes |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue oder Pull Request | [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) |


Die Liefervorbereitung verwendet Framework-master `e69e60b36fd754f64388b8c631f6492853a19dbe`. Die hier genannten Host-Receipts entstanden auf der früheren Entwicklungsbasis `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` mit den protokollierten lokalen Änderungen. Ihre ursprüngliche Quell-/Revisionsbindung bleibt erhalten; sie sind historische Diagnosebelege und qualifizieren keinen neuen sauberen Liefercommit. Der aktuelle Liefercheckout wiederholt fokussierte lokale Vertrags-, Inventar- und Dokumentationsprüfungen.


## Motivation und Problemstellung

Der klassische Traefik-ForwardAuth-MRC1-Smoke qualifizierte Requestbody-Sperre und späte P4-Modi noch nicht gemeinsam. Der native H2-Runner benötigte außerdem eine explizite Off-Auswahl und übereinstimmende Plugin-/Dienstmodi, nachdem der native Smoke-Generator ein eigenes Modusfeld erhielt.

## Betroffene Komponenten und Sicherheitsgrenzen

MRC1-H1-Diagnoserunner und Tests im Framework; nativer H2-Runner, Vertragstests und gepaarte Runnerdokumentation; bestehende Inventardigests und generiertes Spezialarchiv. Parent-Produktcode ist eine externe Abhängigkeit. Parent-Gitlink unverändert. MRTS bleibt lesend.

## Akzeptanzkriterien

Die optionale MRC1-Diagnostik korreliert P1 bis P4 mit nativen Regel-/Transaktionsbelegen, belegt keine geschützte Upstream-Anfrage bei P1-/P2-Sperre, prüft P3-Sperre vor der Originalentity sowie spätes P4 und eine gesunde Folgeanfrage derselben Verbindung. Natives H2 bindet genau einen gewählten Modus in Plugin und Dienst, wählt Off explizit aus und trennt Host-/Wire-Evidenz von Unitprüfungen. Ein nicht disruptiver P4-Allow-Fall verlangt Regel 1100399 auf der Zieltransaktion und eine vollständige H2-Entity in jedem Modus.

## Untersuchte Alternativen

Task-lokale Skripte wären nicht dauerhaft wiederverwendbar. Die Safe-Fixture liefert für Off denselben späten Regelreiz; eigene Ergebnis-ID und Modus kennzeichnen den Off-Lauf. Ein weiterer YAML-Modusschlüssel wäre mehrdeutig, daher wird der bestehende Schlüssel mit Kardinalitätsprüfung ersetzt.

## Implementierungsentscheidung

Optionale MRC1-Diagnostik ergänzen, ohne ihr Receipt als kanonische Qualifikation einzustufen. Ein begrenztes harmloses Antwortpräfix überwindet ReverseProxy-Pufferung vor Upstream-EOS. Native Deny- und nicht disruptive Sentinel-Audittreffer werden an die jeweilige Transaktion gebunden. H2-Dienst-/Pluginmodus explizit binden und reale Ereignisformen prüfen: Off/Safe bestätigen spätes Log-only, Strict kombiniert wirksame Konfiguration, native Entscheidung, Reset und Cleanup. Eine Traefik-lokale Fixture ergänzt den ausschließlich im Responsebody vorkommenden Sentinel, ohne die gemeinsame Envoy-Fixture zu ändern. Native Auditdaten werden über den bestehenden auf 16 MiB begrenzten Leser mit Prüfung auf reguläre Datei, Eigentümer, einen Hardlink und O_NOFOLLOW gelesen. Das private Audit startet mit Modus 0600; die Validierung behält nur ausdrücklich abgeleitete Regel-/Transaktions-/Anzahl-/Hashbelege und entfernt das Rohaudit vor PASS, weil Auditteil H einen synthetischen Body-Matchwert enthalten kann. Ein Lifetime-Guard entfernt das Rohaudit auch bei Runtime-, Event-Writer- und Validierungsfehlern; drei fokussierte Negativkontrollen prüfen diese Pfade.

## Geänderte Dateien und Tests

- connector_suite/adapters/traefik/scripts/runtime_smoke.py
- connector_suite/modsecurity_connector_tests/test_traefik_mrc1_diagnostic.py
- connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
- connector_suite/adapters/traefik/harness/traefik_native_h2_acceptance.py
- connector_suite/adapters/traefik/harness/native-h2-rules.conf
- connector_suite/modsecurity_connector_tests/test_traefik_native_h2_acceptance.py
- connector_suite/adapters/traefik/harness/README.native-h2.md und README.native-h2.de.md
- connector_suite/config/testing/active-cases.json und generiertes Spezialarchiv

## Befehle und Ergebnisse

| Befehl oder Verfahren | Exitcode | Ergebnis |
| --- | --- | --- |
| Optionale MRC1-Diagnostik mit echtem Traefik H1, Off | 0 | Acht P1-P4-Fälle und Kontrollen bestanden; Coordinator-Beleg |
| Optionale MRC1-Diagnostik mit echtem Traefik H1, Safe | 0 | Acht P1-P4-Fälle und Kontrollen bestanden; Coordinator-Beleg |
| Fokussierte MRC1-Diagnostik-Pythontests | 0 | Zwei Tests bestanden; Coordinator-Beleg |
| Kompilierte MRC1-Admission und Konfigurationsfehler-Diagnoseregression | 0 | Zwölf vorhandene Modus-/Start-/Provenance-Kombinationen plus CR/LF/ESC-Fehlerpufferfall bestehen mit C17 -Wall -Wextra -Werror; die stderr-Assertion scheiterte vor dem Fix erwartungsgemäß |
| Native H2-Vertragstests in Python | 0 | 32 Tests nach Audit-Cleanup für Fehlerpfade bestanden; Coordinator-Beleg |
| Nativer H2-Hostlauf mit echtem Traefik, Off | 0 | Zwei Fälle einschließlich nativem P4-Allow-Sentinel bestanden; passende Plugin-/Dienstmodi und Cleanup |
| Nativer H2-Hostlauf mit echtem Traefik, Safe | 0 | Acht ausgewählte Szenarien einschließlich nativem P4-Allow-Sentinel bestanden; passende Plugin-/Dienstmodi und Cleanup |
| Nativer H2-Hostlauf mit echtem Traefik, Strict | 0 | Zwei Fälle einschließlich nativem P4-Allow-Sentinel bestanden; später Zielreset Code 2, gesunder Peer/Folgestream und Cleanup |
| MSC2 TLS-H2 nach No-write-Abschlusskorrektur | 0 | Acht echte Hostfälle bestanden; 182 stabile Quellhashes und Cleanup bestätigt |
| Kanonischer Native-Launcher-Wiederanlauf | 124 | 600-Sekunden-Zeitlimit vor Hoststart; Manifest NOT_EXECUTED |
| update-inventory-bindings.py --apply | 0 | Frühere Integration erneuerte runtime_smoke.py und composite middleware_test.go; die Aktualisierung für die Konfigurationsfehlerregression fand keinen veralteten vorhandenen Digestslot und erhielt die Standardauswahl |
| update-test-archive.py | 0 | Spezialdefinitionen über den Generator erneuert |
| update-inventory-bindings.py --check | 0 | Bestehende Bindings bestätigt |
| update-test-archive.py --check | 0 | Archiv entspricht Inventar und erhaltenen Definitionen |
| Gemeinsame native H2- und MRC1-Diagnostik-Pythontests | 0 | 34 Tests mit explizitem Parent-Kontext bestanden |
| Change-Record-, Bilingualitäts-, Repositorypfad- und Dokumentationslinkprüfung | 0 | Alle vier Prüfungen bestanden |
| git diff --check | 0 | Keine Whitespacefehler |

## Sicherheitsauswirkung

Der kompilierte Admissionvertrag lässt die Runtime-Erzeugung nun mit synthetischen CR/LF/ESC-Bytes bei Serve und aktiver Provenance scheitern. Er prüft die Routenabweisung vor Listenern oder Profilsetup und genau eine feste stderr-Zeile `traefik config/start failed` mit anschließendem LF. Die Parent-Diagnosekorrektur ist eine externe Produktabhängigkeit; dieser aus Produktionsquellen extrahierte C-Vertrag ist keine echte Hostqualifikation.

Synthetische Marker, private lokale Laufpfade, native Transaktionskorrelation, Cleanup und Evidenzprüfung bleiben erhalten. Keine automatische Standardfallauswahl oder Connector-Hochstufung ergänzt. Lokale Sonar-Prüfungen sind durch ausdrückliche Nutzeranweisung ausgesetzt.

## Dokumentation und Runtime-Evidenz

MRC1-Off-/Safe-Receipts sind diagnostische Hostbelege mit Prozess-, Socket- und Upstream-Cleanup. Nach der Audit-Cleanup-Korrektur für Fehlerpfade bestanden frische native H2-Receipts unter `native-h2-audit-cleanup-final` mit Off zwei Fällen, Safe acht Fällen und Strict zwei Fällen, jeweils Exit 0, passenden Plugin-/Dienstmodi, verifiziertem TLS 1.3/ALPN h2, First Byte vor Upstream-EOS und Cleanup eigener Ressourcen. Regel 1100399 traf in jedem Modus genau einmal auf der Zieltransaktion; der erhaltene Datensatz ist ausdrücklich aus nativem libmodsecurity-Auditteil H abgeleitet und enthält keinen Matchwert. Rohaudits wurden vor PASS entfernt. Die unabhängige Nachprüfung in `native-h2-audit-cleanup-final/verification.json` bestätigte alle 171 aktuellen Quellhashes je Modus und jeden erhaltenen Rohartefakthash. Off/Safe schließen mit END_STREAM ab. Strict-Zielstream 3 liefert beim späten Treffer HTTP 200 und 33 Bodybytes vor RST_STREAM Code 2; Peer und Folgestream enden mit HTTP 200 und END_STREAM auf derselben Verbindung. Die frische MSC2-H2-Wiederholung nach der No-write-Abschlusskorrektur bestand separat alle acht Fälle mit frisch gebautem Dienst und 182 stabilen Quellhashes. Der Beleg `msc2-h2-no-write-final/final-verification.json` bestätigt Binärhash `eb7a4eb76a843554afc7a1c81b6ea1b2cbaf1c2aff28de5386a4a77c2695f1d4`, Strict-Zielreset Code 2, gesunden Peer/Folgestream und vollständig geprüftes Cleanup. Diese Adaptervarianten behalten getrennte Receipts. Die Quellidentitäten erfassen ausdrücklich Änderungen ohne Commit in Parent und Framework; eine saubere endgültige Auslieferungsqualifikation des Revisionspaars bleibt offen. Frühere Receipts behalten ihre ursprüngliche Quellenbindung; der frische native Wiederholungslauf deckt den finalen Audit-Cleanup-Harness ab.

## Nicht ausgeführte Prüfungen

Framework-Head `14fc2e02448647ab7737dc18126d6ae0c49bb0ba` hatte vor diesem Folgepatch neun erfolgreiche gehostete Workflows und Quality Gate OK. Seine 18 offenen neuen Code-Smells und unvollständigen bereinigten Analysediagnosen bleiben im PR ausgewiesen. Separat scheiterte das native Traefik-ForwardAuth-Target-Gate des Parents auf externem Parent-Head `111e99100fd3af89d31bc20cd8a2a2db2d3e61e6` an `csecurity:S5145`: Roher Konfigurationsfehlertext erreichte die neue Preflight-stderr-Ausgabe. Der fokussierte kompilierte Test reproduzierte die Steuerzeichenausgabe vor der Parent-Korrektur und bestand nach deren fester Diagnose. Der Beleg `s5145-remediation/result.json` bindet die für diese Regression verwendeten Dirty-Quellbytes von Parent und Framework. Neue Framework- und Parent-Folgeheads benötigen frische gehostete Prüfungen; ein behobenes Target-Gate oder eine aktuelle Qualifikation des sauberen Paars werden nicht behauptet. Lokales Sonar wurde nach ausdrücklicher Nutzeranweisung nicht ausgeführt. Der kanonische Native-Launcher wurde versucht, erreichte jedoch innerhalb von 600 Sekunden keinen Hoststart: `canonical-native-resume/result.json` meldet Exit 124 und Manifest NOT_EXECUTED. Beide Entwicklungsarbeitsbäume enthielten bei diesem Lauf Änderungen ohne Commit. Kanonische Native-Full-Lifecycle- und MRC1-Abschlusskettenabnahme bleiben offen.

## Einschränkungen und Restrisiko

Wegen der späteren Parent-Preflight-Parser- und Diagnoseänderungen weicht die erhaltene Native-H2-Quellclosure in `connectors/traefik/src/traefik_forwardauth_service_main.c` ab; frühere MRC1- und Native-H2-Hostreceipts bleiben historisch. Die kompilierte Diagnoseregression ersetzt diese Hosts nicht.

Der Streaming-ReverseProxy legt die Header vor der P4-Auswertung von libmodsecurity am EOS fest. Ein echter P4-Body-Deny vor Commit ist auf dieser Route nicht belegt; die synthetische Writer-Kontrolle prüft nur ihre Seam. Kanonische MRC1-Abschlusskettenqualifikation und technische Hostfehlerfälle bleiben offen. Diese Framework-Änderungen liefern weder einen neuen Parent-Gitlink noch alle Transportprofile.

**SonarCloud-Refactoring-Fortschreibung.**

Der MRC1-Runner trennt Bereitschaft, einzelnen HTTP-Fall, Entity-/Folgeanfrage- und Audit-/Outcomeprüfung unter Erhalt von Lifecycle-Cleanup und fehlgeschlagenen Fallreceipts. Konstanten ersetzen wiederholte MIME-/Pfadliterale, explizite Zweige wählen den Antwortsuffix, und absichtliche Accesslog-Unterdrückung ist dokumentiert. Fünf fokussierte MRC1-Tests bestanden, einschließlich vier echter lokaler HTTP-Kombinationen für Off/Safe und Deny/Allow mit Digest, erstem Byte vor EOS und Folgeanfrage derselben Verbindung sowie Cleanup- und späten Keepalive-Fehlerreceipt-Kontrollen. Der breitere Lauf mit drei Modulen führte 40 Tests mit Exit 0 und zwei bestehenden bedingten Skips aus. `mrc1-sonar-fixes/result.json` bindet die finalen Runner-/Testhashes. Der H2-Harness verwendet einen benannten Modusfehler, dokumentiert exklusive leere Auditerzeugung, und seine Fehlertests isolieren den auslösenden Aufruf bei erhaltener Writer-Stopp-vor-Löschung-Assertion. Alle 32 H2-Verträge, Syntax- und Diffprüfungen bestanden; normalisierte Harness-AST-Gleichheit nach Konstantenauflösung steht in `h2-sonar-fixes/result.json`. Daraus folgt kein neuer Traefik-Hostlauf.

Der Lieferbranch enthält einen normalen Merge von Framework-master `ed2de63098effb27933506a043cc7c55b7620568` als `8b4d860c2a0a1a9bf68fbf6612a85be7dd57a2be`. Generierte JSON-Konflikte wurden mit aktuellen Generatoren unter Erhalt der neuen Master-Auswahl aufgelöst. Ein anschließendes Refactoring bearbeitet die 18 neuen gehosteten SonarCloud-Hinweise des früheren Heads `14fc2e02448647ab7737dc18126d6ae0c49bb0ba`. Der Nutzer verlangt nun null neue offene SonarCloud-Issues vor der Integration. Regelauflösung und dieses Null-Ergebnis stehen auf dem finalen committeten Head noch aus; unter der fortgeltenden Nutzeraussetzung liefen weder lokales Sonar noch Hook. Lokale Tests allein markieren keinen Befund als behoben.

Ein unabhängiger lesender Vergleich fand keine konkrete Regression oder abgeschwächte Assertion in den refaktorierten Protokoll-, Barriere-, Entity-, Folgeanfrage- und Cleanup-Pfaden. Lokale Python-/Go-Prüfungen bleiben Vertrags- oder lokale HTTP-Belege. Geänderte Runner-, Harness- und Testquellhashes erhalten die ursprüngliche historische Quellidentität früherer H1-/H2-/MRC1-Hostreceipts. Diese qualifizieren die refaktorierte Quelle nicht; die kanonische Hostabnahme bleibt offen. Inventarbindungen und Spezialarchiv wurden aus aktuellen Quellen ohne Erweiterung der Standardauswahl neu generiert. Parent-Produktänderungen und dessen gehostete Target-Gates bleiben externe Abhängigkeiten; Parent-Gitlink unverändert, MRTS nur lesend.

**Sentinel-Overlay-Korrektur und Quellabhängigkeit.** Die aktuellen Basisregeln definieren bereits die P4-Sentinel-ID `1100399`. Die bisherigen H1-/MRC1-Wrapper hängten dieselbe ID erneut an und scheiterten vor Hoststart beim Laden der libmodsecurity-Konfiguration. Ein geteilter Framework-Helfer verwendet nun eine kompatible direkte Basisregel wieder und fordert `log,auditlog` über `SecRuleUpdateActionById`; nur bei fehlender ID hängt er den Sentinel an, inkompatible oder doppelte IDs weist er ab. Die erste Korrektur bestand 14 fokussierte Tests und echte Konfigurationsladungen der gepinnten libmodsecurity für vorhandene/fehlende Regeln. Die abschließende quote-bewusste Aktionsauswertung erhält auch gültige Kommas in zitierten Meldungen; ihre 15 fokussierten Tests und gepinnten libmodsecurity-Ladungen für Komma-, Zitat- und Backslashvarianten bestanden. Finale Belege: `sentinel-rule-fix/quoted-action-result.json` und `sentinel-rule-fix/quoted-libmodsecurity-load.json`; der frühere `result.json`-Beleg bleibt historisch. Der Helfer hatte an diesem Zwischenstand SHA-256 `020dc278a9df11a79f1347505746d9d0aaf1a27c26957c1bd293227f24d8c3ee`. Diese Konfigurationsprüfungen belegen weder Host-PASS, native Transaktionskorrelation noch einen vollständigen transitiven Include-Abschluss.

Der neu importierte Helfer `modsecurity_test_framework/phase4_sentinel_rules.py` muss Teil jeder betroffenen Quellidentität sein. Native-H1- und MRC1-Receipts hashen den Helfer nun ausdrücklich; die Native-H2-Quellidentitätsliste erfasst den Helfer neben ihrer Runnerabhängigkeit. Inventar-/Archivausgaben werden nach finalen Quelländerungen über ihre Generatoren aktualisiert. Frühere H1-/H2-/MRC1-Receipts einschließlich der Stände vor dieser Korrektur bleiben historisch. Die letzte Komplexitätskorrektur im nativen Runner bestand 14 fokussierte Tests mit zwei ausdrücklich durch den Parent-Gitlink bedingten Skips sowie Syntax- und Diffprüfung; ihr finaler Quellhash ist `2c26db4d1b4536daa3e468222461e78d10553d5e56a59641224fca7eb83a50ed`. Finale Hostwiederholungen auf aktueller Quelle und die gehostete SonarCloud-Nullprüfung bleiben erforderliche Coordinator-Arbeit. Lokales Sonar und Hooks bleiben ausgesetzt.

**Inventar-Zulassungsclosure und finale Parserkorrektur.** Der Sentinel-Helfer ist nun als Framework-Quelle mit festem SHA-256 in den fünf bestehenden Traefik-Ausführungsclosures für Config, No-CRS, CRS, Offline-Provenance und nativen Host gebunden. Schema-5-Produktordinale werden unter Erhalt ihrer logischen Pfade verschoben; Ausführungs-IDs, Fälle und Auswahlpartitionen bleiben erhalten. Eine Regression lädt das echte Inventar und weist geänderte Helferbytes vor dem Start eines ausgewählten Childs ab. Der finale Helferparser akzeptiert Apostrophe und doppelte Anführungszeichen in unzitierten Operatoren anderer SecRule-ARGS-Regeln; fokussierte Parserchecks und echte Ladebelege mit gepinntem libmodsecurity stehen in `sentinel-parser-fix/result.json`. Sein finaler SHA-256 ist `e8958f8a6424e7e3f1db5622cf866f6778a91e701c05aa316fb6d618d9889897`. Inventar/Archiv werden nach den letzten Quelländerungen generiert. Aktuelle gehostete Gates und Hostqualifikation bleiben Koordinatorarbeit.

## Finaler Diff- und Review-Status

Der erste Liefercommit `f95e68970e82166e765bb6b395ba3472570379f7` wurde auf `codex/chat07-traefik-phase4-20261129` gepusht und als [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) geöffnet. Der GitHub-Readback für diesen SHA zeigte den PR offen, als Draft und mergeable. Der Liefercheckout war vor dem Admissiontest-/Archiv-/Record-Folgepatch committet und sauber; die früheren Entwicklungsarbeitsbäume und genannten Host-Receipts behalten ihre ursprüngliche Dirty-Source-Identität. Fokussierte lokale Vertrags-, Inventar-, Archiv- und Dokumentationsprüfungen bestanden. Der vorige Framework-Head bestand seine gehosteten Workflows und das Quality Gate mit den ausgewiesenen Grenzen; der Admissiontest-/Archiv-/Record-Folgepatch benötigt neue aktuelle Head-Prüfungen, ebenso die externe Parent-Diagnosekorrektur. Kein Merge, Parent-Gitlinkwechsel oder MRTS-Eingriff erfolgte. Die kanonische Runtime-Qualifikation des aktuellen Heads bleibt offen.
