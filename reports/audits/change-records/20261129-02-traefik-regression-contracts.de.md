# Change Record

**Sprache:** [English](20261129-02-traefik-regression-contracts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-02-traefik-regression-contracts |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | e69e60b36fd754f64388b8c631f6492853a19dbe |
| Issue oder Pull Request | [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) |


Die Liefervorbereitung verwendet Framework-master `e69e60b36fd754f64388b8c631f6492853a19dbe`. Die hier genannten Host-Receipts entstanden auf der früheren Entwicklungsbasis `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` mit den protokollierten lokalen Änderungen. Ihre ursprüngliche Quell-/Revisionsbindung bleibt erhalten; sie sind historische Diagnosebelege und qualifizieren keinen neuen sauberen Liefercommit. Der aktuelle Liefercheckout wiederholt fokussierte lokale Vertrags-, Inventar- und Dokumentationsprüfungen.


## Motivation und Problemstellung

Externe Parent-Änderungen ergänzen natives P4 Off, technischen MSC2-Antwortabbruch und die Ablehnung von nicht unterstütztem MRC1 Strict. Die Regressionstests gehören dem Framework.

## Betroffene Komponenten und Sicherheitsgrenzen

Native und Composite-Go-Overlays, kompilierter MRC1-Admissiontest und Quellvertragsprüfungen des nativen Runners. Parent-Produktcode ist eine externe Abhängigkeit. Parent-Gitlink unverändert, MRTS lesend.

## Akzeptanzkriterien

Native Off prüft weiter und erhält den historischen Interventionspfad. Technische MSC2-Abschlussfehler erzeugen keinen erfolgreichen Entityabschluss. MRC1 Strict scheitert vor Listenern. Bestehende Runnertests verwenden aktuelle Produktionsseams.

## Untersuchte Alternativen

Task-lokale Tests wären nicht dauerhaft reproduzierbar. Tests im Produkt verletzten die Framework-Zuständigkeit. Quellassertionen behalten die Cleanup-Invariante mit aktuellen Funktionsgrenzen.

## Implementierungsentscheidung

Native Modus-/Standardtests und echte HTTP-/private UDS-Fehlerkontrollen ergänzen bestehende Overlays. Tatsächliche MRC1-Produktionsfunktionen werden gegen kontrollierte Seams kompiliert. AF_UNIX-Tests verwenden ein kurzes privates externes Tempverzeichnis. Der RequestTerminal-Pfad erhält echte HTTP-/private-MSC2-UDS-Kontrollen für erfolgreiche, verlorene, abgelehnte und einem falschen Opcode zugeordnete Finish-Bestätigungen. Die Fehlerkontrollen reproduzierten vor dem Parent-Fix eine vollständige Entity und verlangen danach einen unvollständigen Abschluss. Weitere echte HTTP-/UDS-Kontrollen prüfen Handler ohne Ausgabe: Claim-, Responseheader- und Commit-Fehler müssen vor impliziter 200-/Headerausgabe in den geschlossenen Fehlerpfad führen.

## Geänderte Dateien und Tests

- connector_suite/adapters/traefik/native_middleware/middleware_test.go
- connector_suite/adapters/traefik/composite_middleware/middleware_test.go
- connector_suite/adapters/traefik/tests/test_mrc1_strict_admission.py
- connector_suite/modsecurity_connector_tests/test_traefik_native_local_plugin.py
- Geprüfte Inventar-Quelldigests und generiertes Spezialarchiv.

## Befehle und Ergebnisse

| Befehl | Exitcode | Ergebnis |
| --- | --- | --- |
| Native-Go-Overlay nach externer Off-Änderung | 0 | Gesamtes Paket besteht laut Coordinator-Beleg |
| Composite-Go-Overlay nach finalen Abschlusskorrekturen | 0 | Gesamtes Overlay: 49 bestandene Testknoten, kein Skip; Coordinator-Beleg |
| RequestTerminal-Finish-Bestätigungsregression vor Parent-Fix | 1 | Erfolgskontrolle besteht; verlorene, abgelehnte und falschen Opcodes zugeordnete Bestätigungen zeigen den Fehler |
| RequestTerminal-Finish-Bestätigungsregression nach Parent-Fix | 0 | Vier Szenarien bestehen (fünf bestandene Testknoten einschließlich Elterntest); Coordinator-Beleg |
| No-write-Abschlussregression vor Parent-Fix | 1 | Drei Disconnectfälle zeigen implizite 200-/Headerausgabe; Allow-Kontrolle besteht |
| No-write-Abschlussregression nach Parent-Fix | 0 | Alle vier Szenarien bestehen; gesamtes Composite-Overlay 49 Passknoten ohne Skip |
| Kompilierte MRC1-Admissionregression | 0 | Zwölf Modus-/Startkombinationen bestehen laut Coordinator-Beleg |
| unittest modsecurity_connector_tests.test_traefik_native_local_plugin | 0 | 52 Tests mit kurzem privatem TMPDIR bestanden |

## Sicherheitsauswirkung

Tests erhalten Cleanup-Zuständigkeit und Fail-closed-Fehlerverträge. Kein Gate wird geschwächt. Quellkorrekturen verwenden aktuelle Listener-Makros und die aktuelle Serve-Funktion.

## Dokumentation und Runtime-Evidenz

Dieses Nachweispaar dokumentiert Framework-Validierung. Go-HTTP/UDS- und kompilierte Seamtests belegen keine Traefik-Hostfähigkeit. Separate Hostevidenz gehört zum Parent-Auftrag. Der aktuelle Parent-MSC2-Lauf nach der No-write-Korrektur bestand acht echte TLS-H2-Hostfälle mit 182 stabilen Quellhashes, Strict-Zielreset Code 2, gesundem Peer/Folgestream und Cleanup; sein Beleg liegt in `msc2-h2-no-write-final/final-verification.json`. Die Fehler-ACK- und No-write-Injektionen werden durch die Go-Regressionen belegt, nicht durch diese acht Hostfälle.

## Nicht ausgeführte Prüfungen

Gehostetes CI und Sonar Quality Gate starteten nach Veröffentlichung des ersten Liefercommits und standen beim letzten Readback noch aus; ihre Ergebnisse müssen für den Folgecommit erneut gelesen werden. Lokale Sonar-Prüfungen wurden nach ausdrücklicher Nutzeranweisung nicht ausgeführt. Der versuchte kanonische Native-Launcher endete vor Hoststart am 600-Sekunden-Zeitlimit mit Exit 124 und Manifest NOT_EXECUTED; beide Entwicklungsarbeitsbäume enthielten bei diesem Lauf Änderungen ohne Commit.

## Einschränkungen und Restrisiko

Die unveränderte native Body-Policy-Integration wurde separat mit echten Common/libmodsecurity-UDS-Fixtures für Reject und ProcessPartial ausgeführt: Beide fokussierten Läufe bestanden mit zehn Testknoten und ohne Skip. Das sind Engine-Integrationsergebnisse. Kanonische Traefik-Hostqualifikation liegt außerhalb dieser Tests. Der Parent muss eine gelieferte Framework-Revision auswählen, damit sein Gitlink diese Tests enthält.

**SonarCloud-Refactoring-Fortschreibung.**

Das Composite-Overlay trennt RequestTerminal-, No-write- und Postcommit-Protokollstufen in kleine Helfer und erhält alle 17 Szenarionamen samt Assertions. Das vollständige On-demand-Composite-Go-Overlay bestand; die drei fokussierten Tests lieferten 20 bestandene Knoten einschließlich der 17 Blattszenarien. Der Native-Off-Test erhält beide frühen/späten Fälle, Bodyinspektion, genau ein Close, spätes vollständiges `log_only` und erwartete 403/200-Ergebnisse mit kleinen Entscheidungs-/Antwort-/Summaryhelfern. Sein vollständiges On-demand-Overlay und die drei fokussierten Knoten bestanden. `gofmt` und Diffprüfungen bestanden für beide Dateien. Belege: `go-composite-sonar/result.json` und `go-native-sonar/result.json`; der Native-Overlaybeleg behauptet keinen skipfreien optionalen Real-UDS-Body-Policy-Vertrag.

Der Lieferbranch enthält einen normalen Merge von Framework-master `ed2de63098effb27933506a043cc7c55b7620568` als `8b4d860c2a0a1a9bf68fbf6612a85be7dd57a2be`. Generierte JSON-Konflikte wurden mit aktuellen Generatoren unter Erhalt der neuen Master-Auswahl aufgelöst. Ein anschließendes Refactoring bearbeitet die 18 neuen gehosteten SonarCloud-Hinweise des früheren Heads `14fc2e02448647ab7737dc18126d6ae0c49bb0ba`. Der Nutzer verlangt nun null neue offene SonarCloud-Issues vor der Integration. Regelauflösung und dieses Null-Ergebnis stehen auf dem finalen committeten Head noch aus; unter der fortgeltenden Nutzeraussetzung liefen weder lokales Sonar noch Hook. Lokale Tests allein markieren keinen Befund als behoben.

Ein unabhängiger lesender Vergleich fand keine konkrete Regression oder abgeschwächte Assertion in den refaktorierten Protokoll-, Barriere-, Entity-, Folgeanfrage- und Cleanup-Pfaden. Lokale Python-/Go-Prüfungen bleiben Vertrags- oder lokale HTTP-Belege. Geänderte Runner-, Harness- und Testquellhashes erhalten die ursprüngliche historische Quellidentität früherer H1-/H2-/MRC1-Hostreceipts. Diese qualifizieren die refaktorierte Quelle nicht; die kanonische Hostabnahme bleibt offen. Inventarbindungen und Spezialarchiv wurden aus aktuellen Quellen ohne Erweiterung der Standardauswahl neu generiert. Parent-Produktänderungen und dessen gehostete Target-Gates bleiben externe Abhängigkeiten; Parent-Gitlink unverändert, MRTS nur lesend.

**Sentinel-Overlay-Korrektur und Quellabhängigkeit.** Die aktuellen Basisregeln definieren bereits die P4-Sentinel-ID `1100399`. Die bisherigen H1-/MRC1-Wrapper hängten dieselbe ID erneut an und scheiterten vor Hoststart beim Laden der libmodsecurity-Konfiguration. Ein geteilter Framework-Helfer verwendet nun eine kompatible direkte Basisregel wieder und fordert `log,auditlog` über `SecRuleUpdateActionById`; nur bei fehlender ID hängt er den Sentinel an, inkompatible oder doppelte IDs weist er ab. Die erste Korrektur bestand 14 fokussierte Tests und echte Konfigurationsladungen der gepinnten libmodsecurity für vorhandene/fehlende Regeln. Die abschließende quote-bewusste Aktionsauswertung erhält auch gültige Kommas in zitierten Meldungen; ihre 15 fokussierten Tests und gepinnten libmodsecurity-Ladungen für Komma-, Zitat- und Backslashvarianten bestanden. Finale Belege: `sentinel-rule-fix/quoted-action-result.json` und `sentinel-rule-fix/quoted-libmodsecurity-load.json`; der frühere `result.json`-Beleg bleibt historisch. Der Helfer hatte an diesem Zwischenstand SHA-256 `020dc278a9df11a79f1347505746d9d0aaf1a27c26957c1bd293227f24d8c3ee`. Diese Konfigurationsprüfungen belegen weder Host-PASS, native Transaktionskorrelation noch einen vollständigen transitiven Include-Abschluss.

Der neu importierte Helfer `modsecurity_test_framework/phase4_sentinel_rules.py` muss Teil jeder betroffenen Quellidentität sein. Native-H1- und MRC1-Receipts hashen den Helfer nun ausdrücklich; die Native-H2-Quellidentitätsliste erfasst den Helfer neben ihrer Runnerabhängigkeit. Inventar-/Archivausgaben werden nach finalen Quelländerungen über ihre Generatoren aktualisiert. Frühere H1-/H2-/MRC1-Receipts einschließlich der Stände vor dieser Korrektur bleiben historisch. Die letzte Komplexitätskorrektur im nativen Runner bestand 14 fokussierte Tests mit zwei ausdrücklich durch den Parent-Gitlink bedingten Skips sowie Syntax- und Diffprüfung; ihr finaler Quellhash ist `2c26db4d1b4536daa3e468222461e78d10553d5e56a59641224fca7eb83a50ed`. Finale Hostwiederholungen auf aktueller Quelle und die gehostete SonarCloud-Nullprüfung bleiben erforderliche Coordinator-Arbeit. Lokales Sonar und Hooks bleiben ausgesetzt.

**Inventar-Zulassungsclosure und finale Parserkorrektur.** Der Sentinel-Helfer ist nun als Framework-Quelle mit festem SHA-256 in den fünf bestehenden Traefik-Ausführungsclosures für Config, No-CRS, CRS, Offline-Provenance und nativen Host gebunden. Schema-5-Produktordinale werden unter Erhalt ihrer logischen Pfade verschoben; Ausführungs-IDs, Fälle und Auswahlpartitionen bleiben erhalten. Eine Regression lädt das echte Inventar und weist geänderte Helferbytes vor dem Start eines ausgewählten Childs ab. Der finale Helferparser akzeptiert Apostrophe und doppelte Anführungszeichen in unzitierten Operatoren anderer SecRule-ARGS-Regeln; fokussierte Parserchecks und echte Ladebelege mit gepinntem libmodsecurity stehen in `sentinel-parser-fix/result.json`. Sein finaler SHA-256 ist `e8958f8a6424e7e3f1db5622cf866f6778a91e701c05aa316fb6d618d9889897`. Inventar/Archiv werden nach den letzten Quelländerungen generiert. Aktuelle gehostete Gates und Hostqualifikation bleiben Koordinatorarbeit.

## Finaler Diff- und Review-Status

Der erste Liefercommit `f95e68970e82166e765bb6b395ba3472570379f7` wurde auf `codex/chat07-traefik-phase4-20261129` gepusht und als [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) geöffnet. Der GitHub-Readback für diesen SHA zeigte den PR offen, als Draft und mergeable. Der Liefercheckout war vor dieser reinen Record-Fortschreibung committet und sauber; die früheren Entwicklungsarbeitsbäume und genannten Host-Receipts behalten ihre ursprüngliche Dirty-Source-Identität. Fokussierte lokale Vertrags-, Inventar-, Archiv- und Dokumentationsprüfungen bestanden. Gehostetes CI und Sonar Quality Gate standen noch aus und müssen für den Folgecommit erneut gelesen werden. Kein Merge, Parent-Gitlinkwechsel oder MRTS-Eingriff erfolgte. Die kanonische Runtime-Qualifikation des aktuellen Heads bleibt offen.
