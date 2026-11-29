# Änderungsnachweis

**Sprache:** Deutsch | [English](20261129-01-traefik-native-h1-phase4-modes.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | `20261129-01-traefik-native-h1-phase4-modes` |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue oder Pull Request | [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) |


Die Liefervorbereitung verwendet Framework-master `e69e60b36fd754f64388b8c631f6492853a19dbe`. Die hier genannten Host-Receipts entstanden auf der früheren Entwicklungsbasis `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` mit den protokollierten lokalen Änderungen. Ihre ursprüngliche Quell-/Revisionsbindung bleibt erhalten; sie sind historische Diagnosebelege und qualifizieren keinen neuen sauberen Liefercommit. Der aktuelle Liefercheckout wiederholt fokussierte lokale Vertrags-, Inventar- und Dokumentationsprüfungen.


## Motivation und Problemstellung

Der native H1-Smoke wählt Safe und führt Strict nicht aus. Seine Ergebnisse qualifizieren Off oder Strict nicht. Ein expliziter Modus benötigt übereinstimmende Dienst-/Plugin-Konfiguration, einen nativen Body-Regeltreffer, den Drahtabschluss und eine gesunde Kontrollanfrage.

## Betroffene Komponenten und Sicherheitsgrenzen

Der native Traefik-Runtime-Runner und seine gezielten Python-Tests gehören dem Framework. Das native Middlewareverhalten ist eine externe Parent-Abhängigkeit. Der Parent-Gitlink bleibt unverändert und MRTS bleibt lesend.

## Akzeptanzkriterien

- Ein explizites `TRAEFIK_NATIVE_PHASE4_MODE` akzeptiert genau `off`, `safe` oder `strict` und konfiguriert Engine und Plugin.
- Ein nicht disruptiver P4-Body-Sentinel und die späte Deny-Regel treffen nativ auf ihren eigenen Transaktions-IDs.
- Clientframing, Bytezahl, Digest, erstes Byte vor Upstream-EOS und Folgeergebnis werden unabhängig beobachtet.
- Off/Safe erhalten die vollständige Entity und eine Folgeanfrage derselben Verbindung. Strict verlangt unvollständiges Chunkframing und Erholung auf einer frischen Verbindung.
- Explizite Receipts bleiben diagnostisch. Ohne Variable bleibt der bestehende Safe-Lifecycle ausgewählt.

## Untersuchte Alternativen

Die synthetische Safe-Finalisierung würde Strict falsch beschreiben. Eine vollständige Content-Length-Entity mit anschließendem Close als Truncation auszulegen würde die Clientwirkung übertreiben. Die explizite Probe verwendet deshalb ein eigenes Receipt und eine gechunkte Strict-Antwort.

## Implementierungsentscheidung

Der explizite Modus ergänzt einen privaten Regelwrapper mit nativem Serial/H-Audit und Regel `1100399`. Die Auditprüfung verlangt Regel-ID und Unique-ID der Transaktion in derselben Zeile. Die reale Antwortfixture hält EOS zurück, bis der Client sein erstes Bodybyte erhält. Strict verwendet eine durch Close begrenzte Upstreamantwort, damit Traefik den Chunkabschluss besitzt. Payloads werden gezählt und gehasht, ohne Bodyartefakte abzulegen. Das Receipt erfasst Modus, Quell-/Artefakthashes und Cleanup. CRS und kanonische Safe-Evidenzausgabe werden für diesen Diagnosepfad abgewiesen.

## Geänderte Dateien und Tests

- `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py` ergänzt explizite Modusdiagnostik.
- `connector_suite/modsecurity_connector_tests/test_traefik_native_phase4_modes.py` prüft Modusbindung, Auditidentität, reale HTTP-Barrieren/Keepalive und positive/negative Strict-Abschlüsse.
- Dieses EN/DE-Nachweispaar dokumentiert die Framework-Änderung.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| Gezieltes `python -B -m unittest ...test_traefik_native_phase4_modes.TraefikNativePhase4ModesTest` mit expliziten Connector-/Testroots | 0 | Fünf Tests bestanden. Lokale HTTP-Fixtures prüfen die Probe, keine Traefik-Fähigkeit. | `t07.AgO4VxCY/framework-h1-tests` |
| Bestehende native Local-Plugin-Testklasse direkt mit `unittest` ausgewählt | 1 | 50 bestanden, zwei veraltete Parent-Quellassertionen fehlgeschlagen: zehn erwartete statt elf Konfigurationsfelder und ein fehlender alter Listenerhookname. | lokale Taskvalidierung |
| Native Local-Plugin-Auswahl auf Modulebene | 1 | Der geprüfte Runnerdigest weist den geänderten Runner zurück. Der Coordinator erzeugte anschließend die geprüften Bindings und das Spezialarchiv neu; beide Prüfungen bestehen. | lokale Taskvalidierung |
| Explizite reale Hostdiagnostik für `off`, `safe`, `strict` | jeweils 0 | Native Audittreffer für Deny `1100301` und Sentinel `1100399`, Drahtwirkung, Folgeanfragen und gestoppte Prozesse. | `t07.AgO4VxCY/native-h1-mode-{off,safe,strict}` |

## Sicherheitsauswirkung

Die neue Prüfung weist einen Regeltreffer einer fremden Transaktion und eine vollständige Entity als Strict-Erfolg ab. Ein Strict-Reset kann nach allen Nutzbytes erfolgen. Die beobachteten 55/55 Bytes belegen weder Zurückhalten noch Vertraulichkeitsschutz.

## Dokumentation und Runtime-Evidenz

Das Nachweispaar dokumentiert die Opt-in-Variable und Evidenzgrenzen. Die realen Hostdiagnosen verwenden gepinntes Traefik 3.7.17 und einen echten Common/libmodsecurity-UDS-Dienst gegen task-eigene Parent-Quellen. Dies ist explizite externe Runtimevalidierung, keine Framework-Promotion und kein kanonisches P1–P4-Receipt.

## Nicht ausgeführte Prüfungen

Der ursprüngliche fokussierte H1-Lauf umfasste kein repositoryweites Lint, kanonischen Abschluss, H2, CRS, Engine-Limit-/MIME-Varianten oder P4 vor Commit. Bei der Liefervorbereitung bestanden 39 fokussierte Python-Verträge sowie Inventar-, Archiv- und Dokumentationsprüfungen mit dem vorhandenen externen Framework-Interpreter. Gehostetes CI und Sonar Quality Gate starteten nach Veröffentlichung und standen beim letzten Readback noch aus; sie müssen für den Folgecommit erneut gelesen werden. Lokales Sonar blieb nach ausdrücklicher Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Der Regelwrapper hasht Basisdatei und Wrapper, keinen transitiven Includeabschluss. Die Diagnose erwartet natives Serial/H-Auditformat. Die geprüften Quellbindungen und das Spezialarchiv wurden neu erzeugt; beide Prüfungen bestehen. Kanonische Lifecycleintegration und die verbleibenden Modus-/Transportfälle bleiben offen. Off erfordert die Parent-Korrektur des nativen Parsers.

**SonarCloud-Refactoring-Fortschreibung.**

Der native Runner benennt wiederholte Engine-/Regelliterale und trennt begrenztes Requestlesen, barrieregerechtes Schreiben, Entityhash/Abschluss und Folgeanfrageprüfung in kleine Helfer. Der erste Flush liegt weiterhin vor der Barrierefreigabe; EOS wird nach dem letzten Flush markiert. `IncompleteRead.partial`, Folgeprüfung desselben Sockets und bedingungsloses Release/Close bleiben erhalten. Der fokussierte Python-Lauf mit vier Modulen führte 96 Tests mit Exit 0 und zwei ausdrücklich wegen des Parent-Gitlinks übersprungenen Transport-Quellverträgen aus. Diese Skips bleiben fehlende Evidenz und werden nicht als bestanden gezählt. Syntax- und Diffprüfungen bestanden; Quelldetails und erhaltene Vorbereitungsfehler stehen in `python-native-sonar/result.json`.

Der Lieferbranch enthält einen normalen Merge von Framework-master `ed2de63098effb27933506a043cc7c55b7620568` als `8b4d860c2a0a1a9bf68fbf6612a85be7dd57a2be`. Generierte JSON-Konflikte wurden mit aktuellen Generatoren unter Erhalt der neuen Master-Auswahl aufgelöst. Ein anschließendes Refactoring bearbeitet die 18 neuen gehosteten SonarCloud-Hinweise des früheren Heads `14fc2e02448647ab7737dc18126d6ae0c49bb0ba`. Der Nutzer verlangt nun null neue offene SonarCloud-Issues vor der Integration. Regelauflösung und dieses Null-Ergebnis stehen auf dem finalen committeten Head noch aus; unter der fortgeltenden Nutzeraussetzung liefen weder lokales Sonar noch Hook. Lokale Tests allein markieren keinen Befund als behoben.

Ein unabhängiger lesender Vergleich fand keine konkrete Regression oder abgeschwächte Assertion in den refaktorierten Protokoll-, Barriere-, Entity-, Folgeanfrage- und Cleanup-Pfaden. Lokale Python-/Go-Prüfungen bleiben Vertrags- oder lokale HTTP-Belege. Geänderte Runner-, Harness- und Testquellhashes erhalten die ursprüngliche historische Quellidentität früherer H1-/H2-/MRC1-Hostreceipts. Diese qualifizieren die refaktorierte Quelle nicht; die kanonische Hostabnahme bleibt offen. Inventarbindungen und Spezialarchiv wurden aus aktuellen Quellen ohne Erweiterung der Standardauswahl neu generiert. Parent-Produktänderungen und dessen gehostete Target-Gates bleiben externe Abhängigkeiten; Parent-Gitlink unverändert, MRTS nur lesend.

**Sentinel-Overlay-Korrektur und Quellabhängigkeit.** Die aktuellen Basisregeln definieren bereits die P4-Sentinel-ID `1100399`. Die bisherigen H1-/MRC1-Wrapper hängten dieselbe ID erneut an und scheiterten vor Hoststart beim Laden der libmodsecurity-Konfiguration. Ein geteilter Framework-Helfer verwendet nun eine kompatible direkte Basisregel wieder und fordert `log,auditlog` über `SecRuleUpdateActionById`; nur bei fehlender ID hängt er den Sentinel an, inkompatible oder doppelte IDs weist er ab. Die erste Korrektur bestand 14 fokussierte Tests und echte Konfigurationsladungen der gepinnten libmodsecurity für vorhandene/fehlende Regeln. Die abschließende quote-bewusste Aktionsauswertung erhält auch gültige Kommas in zitierten Meldungen; ihre 15 fokussierten Tests und gepinnten libmodsecurity-Ladungen für Komma-, Zitat- und Backslashvarianten bestanden. Finale Belege: `sentinel-rule-fix/quoted-action-result.json` und `sentinel-rule-fix/quoted-libmodsecurity-load.json`; der frühere `result.json`-Beleg bleibt historisch. Der Helfer hatte an diesem Zwischenstand SHA-256 `020dc278a9df11a79f1347505746d9d0aaf1a27c26957c1bd293227f24d8c3ee`. Diese Konfigurationsprüfungen belegen weder Host-PASS, native Transaktionskorrelation noch einen vollständigen transitiven Include-Abschluss.

Der neu importierte Helfer `modsecurity_test_framework/phase4_sentinel_rules.py` muss Teil jeder betroffenen Quellidentität sein. Native-H1- und MRC1-Receipts hashen den Helfer nun ausdrücklich; die Native-H2-Quellidentitätsliste erfasst den Helfer neben ihrer Runnerabhängigkeit. Inventar-/Archivausgaben werden nach finalen Quelländerungen über ihre Generatoren aktualisiert. Frühere H1-/H2-/MRC1-Receipts einschließlich der Stände vor dieser Korrektur bleiben historisch. Die letzte Komplexitätskorrektur im nativen Runner bestand 14 fokussierte Tests mit zwei ausdrücklich durch den Parent-Gitlink bedingten Skips sowie Syntax- und Diffprüfung; ihr finaler Quellhash ist `2c26db4d1b4536daa3e468222461e78d10553d5e56a59641224fca7eb83a50ed`. Finale Hostwiederholungen auf aktueller Quelle und die gehostete SonarCloud-Nullprüfung bleiben erforderliche Coordinator-Arbeit. Lokales Sonar und Hooks bleiben ausgesetzt.

**Inventar-Zulassungsclosure und finale Parserkorrektur.** Der Sentinel-Helfer ist nun als Framework-Quelle mit festem SHA-256 in den fünf bestehenden Traefik-Ausführungsclosures für Config, No-CRS, CRS, Offline-Provenance und nativen Host gebunden. Schema-5-Produktordinale werden unter Erhalt ihrer logischen Pfade verschoben; Ausführungs-IDs, Fälle und Auswahlpartitionen bleiben erhalten. Eine Regression lädt das echte Inventar und weist geänderte Helferbytes vor dem Start eines ausgewählten Childs ab. Der finale Helferparser akzeptiert Apostrophe und doppelte Anführungszeichen in unzitierten Operatoren anderer SecRule-ARGS-Regeln; fokussierte Parserchecks und echte Ladebelege mit gepinntem libmodsecurity stehen in `sentinel-parser-fix/result.json`. Sein finaler SHA-256 ist `e8958f8a6424e7e3f1db5622cf866f6778a91e701c05aa316fb6d618d9889897`. Inventar/Archiv werden nach den letzten Quelländerungen generiert. Aktuelle gehostete Gates und Hostqualifikation bleiben Koordinatorarbeit.

## Finaler Diff- und Review-Status

Der erste Liefercommit `f95e68970e82166e765bb6b395ba3472570379f7` wurde auf `codex/chat07-traefik-phase4-20261129` gepusht und als [Framework Draft PR #200](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/200) geöffnet. Der GitHub-Readback für diesen SHA zeigte den PR offen, als Draft und mergeable. Der Liefercheckout war vor dieser reinen Record-Fortschreibung committet und sauber; die früheren Entwicklungsarbeitsbäume und genannten Host-Receipts behalten ihre ursprüngliche Dirty-Source-Identität. Fokussierte lokale Vertrags-, Inventar-, Archiv- und Dokumentationsprüfungen bestanden. Gehostetes CI und Sonar Quality Gate standen noch aus und müssen für den Folgecommit erneut gelesen werden. Kein Merge, Parent-Gitlinkwechsel oder MRTS-Eingriff erfolgte. Die kanonische Runtime-Qualifikation des aktuellen Heads bleibt offen.
