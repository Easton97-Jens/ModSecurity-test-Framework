# Traefik-H1-Auswahl zulassen sowie Modus- und Abschlussbelege prüfen

**Sprache:** Deutsch | [English](20261211-01-traefik-h1-runner-selection.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-01-traefik-h1-runner-selection |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue oder Pull Request | Framework-PR #246; der aktuelle Lieferstand steht in GitHub und der Aufgabenübergabe |

## Motivation und Problemstellung

Der No-CRS-Katalog und spätere Shell-Zweige kannten `traefik_native_h1_v1` und `traefik_mrc1_h1_v1` bereits. Zwei frühe geschlossene Auswahlprüfungen im äußeren Runner und der inneren Host-Stage wiesen beide vor Beginn eines kanonischen Hostlaufs zurück. Dadurch konnten aktuelle Native- und klassische MRC1-H1-Safe-Hostläufe nicht starten.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Framework-Änderung betrifft den No-CRS-Shell-Runner und die innere Host-Stage, archivierte Regression-Fixtures, Inventarbindungen, das generierte Archiv, generierte Korrekturen der Baseline unbenutzter Imports, Native- und MRC1-Modusdiagnosen, Prozessendbelege, begrenzte Native-Konfigurationssnapshots sowie Leser und Adapter für Abschlussbelege. Die geschlossene Auswahlgrenze weist unbekannte Namen weiter zurück. Parent-Connectoränderungen und Framework-Gitlink haben eigene Liefergrenzen; MRTS bleibt read-only.

## Akzeptanzkriterien

- Beide geprüften Traefik-H1-Selektoren passieren den echten äußeren Shell-Einstieg und die Auswahlprüfung der inneren Host-Stage.
- Unbekannte Selektoren und falsche Kombinationen aus Connector, Artefaktprofil oder Stage stoppen vor der Runtime-Einrichtung.
- Katalog, Inventarbindung, generiertes Archiv, Shell-Syntax, gezielte Regressionstests und das vollständige archivierte Runner-Modul bestehen.
- Modusdiagnosen weisen fehlende, doppelte oder widersprüchliche Hostaktionen ab und erhalten die Trennung zwischen Diagnoseergebnis und kanonischem Beleg.
- Prozessend- und Konfigurationsbelege behalten ihren tatsächlichen Geltungsbereich; ungeprüfte Buildherkunft oder Konfigurationsladung schließen keinen erforderlichen Beleg.
- Die Verdrahtung allein promoviert keinen Fall und keinen Hostnachweis.

## Untersuchte Alternativen

Ein allgemeines Auswahlmuster würde ungeprüfte Profile zulassen. Ein direkter Python-Katalogaufruf würde den fehlerhaften Shell-Einstieg umgehen. Deshalb erweitert die Änderung die geschlossene Liste um genau zwei bereits geprüfte Namen und testet den Einstieg.

## Implementierungsentscheidung

Beide frühen `NO_CRS_SELECTION_PROFILE`-Fallunterscheidungen enthalten jetzt die beiden Traefik-H1-Namen. Die vorhandene Folgeprüfung bindet sie weiter an `traefik:full_lifecycle:no_crs_baseline` und HTTP/1. Diese ursprüngliche Auswahlkorrektur änderte weder Modus noch Capability oder Ergebnismapping. Die später ergänzten Modusproducer sind unten beschrieben und benötigen eigene Host- und Evidenzprüfungen. Der Repositorygenerator aktualisierte den Shell-Quellhash im Inventar und das daraus sowie aus den erhaltenen Testdefinitionen erzeugte Archiv.

## Geänderte Dateien und Tests

`run-no-crs-baseline.sh` und `run-connector-stage.sh` enthalten die beiden Auswahlkorrekturen. `test_no_crs_selected_runner_wiring.py` ergänzt hermetische Tests für den äußeren und inneren Shell-Einstieg, beide erlaubten Selektoren und die abgewiesenen Kombinationen. `active-cases.json` und `test-selection-archive.generated.json` wurden mit den eingecheckten Generatoren aktualisiert. Die Tests bleiben on demand; das aktive Standardauswahlbudget ändert sich nicht. Bestehende archivierte Fixtures setzen nun `TEST_ROOT` explizit, verwenden den aktuellen Framework-Dispatchpfad und einen privaten Socket-Parent und prüfen das kanonische Manifest gegen den tatsächlich ausgewählten Checkout. Native-/Engine-Rezepterwartungen folgen den aktuellen Framework-Launchern; die Lighttpd-Prüfung verifiziert den Fehlerpfad für die explizite Connector-Wurzel. Alle Assertions für feindliche Make-/Python-/Socket-Eingaben bleiben erhalten.

Die Root-Make-Regression führt zusätzlich beide Framework-Startziele mit einer echten Interpreter-Fixture aus, deren Pfad Command-Substitution, Backticks, Anführungszeichen und ein Semikolon enthält. Eingaben aus Umgebung und Befehlszeile müssen die exakten Launcherargumente erhalten und dürfen keinen Shell-Seiteneffekt erzeugen; ein vom Aufrufer gesetzter Ausführungssnapshot darf den gewählten Interpreter nicht überschreiben. Der Hauptagent führte die neue Regression erfolgreich aus (Exit 0); anschließend bestanden alle 14 Tests des vollständigen archivierten Moduls (Exit 0). Archiverzeugung und nachfolgende Prüfung bestanden (Exit 0), ebenso der Katalog mit 169 Fällen und die Framework-Dokumentationsprüfung. Im Aufgabenlauf `t07-resume-20261211` lauten die artefaktrelativen Logs `framework-tests/root-recipe/targeted.log`, `framework-tests/root-recipe/selected-full.log`, `framework-tests/root-recipe/archive-generate.log` und `final-local-current/archive-check.log`. Das waren frühere lokale Prüfungen; ein integrierter Selected-Runner-Retest auf Framework `04887d37` bestand anschließend alle 14 Tests (Exit 0).

Framework-master `6da25bf4` wurde gemergt; Konflikte betrafen nur das generierte Inventar und Archiv. Beide wurden aus den vereinten Quellen neu erzeugt. Inventar- und Archivprüfungen endeten mit Exit 0; der Katalog bestand alle 169 Fälle. Nach Integration der Closure-Tests wurde das Archiv erneut erzeugt und erfolgreich geprüft.

Die Closure-Vorarbeit aus lokalem Commit `81b64e20` wurde als `04887d370dfe5b1673d0100e4fccbac546c99602` integriert. `chat07_closure.py` liest Originalbytes unter der begrenzten Artefaktwurzel ohne Symlink-Verfolgung und prüft vor dem Parsen deren SHA-256. JSON-Reader verlangen UTF-8 ohne BOM, weisen doppelte Schlüssel und nichtendliche Konstanten ab und begrenzen die Verschachtelung auf 64 Container. Parser-Ressourcenfehler werden zu `ClosureError`. Der enge Native-H1-Helfer für normales Cleanup verlangt exakte Phase- und Message-Identitäten, P1–P4 in Reihenfolge und terminales normales Cleanup mit ausdrücklich falschen Fehlerflags. Er attestiert weder Prozessende noch Socket-Eigentum, Abbrüche oder ACKs. Ein enger Native-H1-Safe-Allow-Clientbeleg wird nun gegen hashgebundene Producer-Artefakte geprüft; alle anderen Belegtypen bleiben abgewiesen.

Auf dem integrierten lokalen Framework-Stand `04887d37` bestanden das vollständige archivierte Runner-Modul 14/14 und das Closure-Modul 34/34 (je Exit 0). Das gepinnte Ruff und Whitespace-Prüfungen bestanden auf den identischen Closure-Quellbytes vor Integration. Testlogs und Receipts liegen unter `t07-resume-20261211` in `framework-final-048/selected-runner.*` und `framework-final-048/test_chat07_closure.*`. Ein früherer Selected-Runner-Versuch vor dem Merge-Commit endete mit Exit 1, weil `CONNECTOR_REVISION` im Aufruf fehlte; er stoppte beim Kontextaufbau vor der Testauswahl. Der abschließende Aufruf setzte beide exakten Revisionen und bestand.

Framework-master `526f5ed8` und danach `2dd0f949` wurden in den isolierten PR-Branch gemergt. Beide Konflikte betrafen nur das generierte Inventar und Archiv. Beide Generatoren wurden angewandt; ihre Prüfungen, der Katalog mit 169 Fällen, Shell-Syntax und der Staged-Diffcheck bestanden. Der zweite Merge ist `68e24f3f`.

Ein separater Closure-Commit `7e6c88d4` wurde als `12edd73b` integriert. Sein Schema-v2-Adapter akzeptiert nur den Native-H1-Safe-Clientbeleg `allow_without_marker`, nachdem Manifest-, Quellergebnis-, Regel- und Ereignisbytes, Revisionen, saubere Herkunft, HTTP-Ergebnis, eindeutige Transaktion und normale P1–P4-Folge geprüft wurden. Die übrigen 13 Belegtypen, anderen Fälle und alle 456 ungelösten Producer-Zuordnungen bleiben blockiert. Im separaten Implementierungs-Worktree bestanden 44/44 Closure-Tests, das gepinnte Ruff 0.17.4 und eine isolierte McCabe-Grenze von 15 (Exit 0). Eine Probe mit echten Kandidat-f-Artefakten bestand; unabhängige Neuberechnung der Hashes wies die gemeldeten Widersprüche und 36 einzelne Phasenfeld-Mutationen ab. Diese Prüfungen liegen vor dem Retest und der Cloud-Analyse auf dem endgültigen integrierten Head. Logs und Receipts liegen unter `t07-resume-20261211/closure-client-adapter/` mit Präfix `phase-`.

Der später integrierte Quellstand erweitert `runtime_native_smoke.py` um explizite Off-/Safe-/Strict-P1–P4-Diagnosen und modusgebundene Prüfungen terminaler Hostaktionen. Strict akzeptiert den tatsächlichen Common-Hostausgang: `MSCONN_EVENT_RESPONSE_BLOCKED`, angefordertes `deny`, tatsächliches `abort_connection` sowie passende Lauf-, Transaktions-, Regel-, Modus-, Commit- und unvollständige Clientframingbelege. Off verlangt den tatsächlichen Off-/Log-only-Ausgang; doppelte oder widersprüchliche Ausgänge scheitern. Diese expliziten Modusproben bleiben bis zur Zulassung durch die gemeinsamen Auswahl- und Evidenzverträge nichtkanonisch.

Native-Prozessbelege halten Prozessidentität, Startbeobachtungen, angeforderte Beendigung, Waitstatus und terminales Cleanup fest. Abstürze, Timeouts, erzwungenes Kill, Identitätswechsel und fehlende Childbelege werden nicht als erfolgreiches Cleanup bewertet. Das begrenzte Modul `traefik_native_config_snapshot.py` rendert feste Konfigurationsrollen, erfasst deren exakte Bytes vor Prozessstart und prüft sie nach der Interaktion. Der Artefakt-Stager erhält und relocatet den Snapshot. Dessen Feld `config_loaded_attested=false` bleibt ausdrücklich gesetzt. Der feste Snapshot steht nun im kanonischen Manifest; die tatsächliche Konfigurationsladung benötigt weiterhin eine unabhängige Prüfung.

Der MRC1-Runner ergänzt eine Off-Diagnose und eine getrennte Strict-Zulassungsprobe mit tatsächlich ausgeführten Safe-/Strict-/Safe-Konfigurationsprüfungen. Die Materialisierung weist doppelte oder verschleierte Autoritätsschlüssel, alternative Regelquellen und umgebundene Ereignispfade ab. Die P4-Prüfung korreliert zuerst alle Ereignisse nach Transaktion und Regel und verlangt danach genau eine widerspruchsfreie terminale Hostaktion. Das Strict-Zulassungsreceipt behält `admission_attested=false` und `build_provenance_verified=false`, bis ein unabhängiger Buildbeleg das geprüfte Binary an seine Quellen bindet.

Der Abschlussvalidator ergänzt Source-/Admissionprüfungen für genau vier Apache-spezifische Safe-H1-No-CRS-Katalogidentitäten. Er bindet die aktuellen Katalogbytes und wiederholt das feste benannte Profil, Hostprofil und die tatsächliche Fallauswahl; fremde oder neu gehashte Widersprüche bleiben abgewiesen. Die drei gemeldeten S3776-Funktionen wurden in kleinere Helfer aufgeteilt. Diese Quellrefaktorierung benötigt eine neue Cloudanalyse. Vier Apache-spezifische Registerzuordnungen sind nun geprüft, 452 bleiben ungelöst; die neuen Prüfungen promovieren keine anderen Fälle oder Belegtypen. Der Generator der Importbaseline entfernte insgesamt drei veraltete Einträge; die letzte Prüfung meldete 1.587 erfasste Imports ohne neue Befunde.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzes Ergebnis | Lauf-ID oder geprüfter Belegpfad |
| --- | --- | --- | --- |
| Gezielte Traefik-H1-Shell-Einstiegstests | 0 | 2 Tests bestanden | `t07-resume-20261211` |
| `sh -n` für beide No-CRS-Shell-Runner | 0 | Shell-Syntax bestanden | Dieselbe Aufgabenwurzel |
| `make check-no-crs-catalog` | 0 | 169 Fälle bestanden | Dieselbe Aufgabenwurzel |
| `update-inventory-bindings.py --check` nach Generator | 0 | Bindungen verifiziert | Dieselbe Aufgabenwurzel |
| `update-test-archive.py --check` nach Generator | 0 | Archiv entspricht Quellen | Dieselbe Aufgabenwurzel |
| Historisches vollständiges archiviertes Selected-Runner-Testmodul nach Fixture- und Parent-Make-Korrekturen | 0 | Alle 13 Tests bestanden; Assertions für feindliche Eingaben erhalten | Lauf `t07-resume-20261211`; artefaktrelativ `framework-tests/selected-runner-after-root-make-fix.log` und zugehörige `.exit.json` |
| Aktuelle Root-Make-Interpreterregression und vollständiges archiviertes Modul | 0 | Gezielte Regression und alle 14 Modultests auf lokalen Änderungen bestanden | Aufgabenlauf `t07-resume-20261211`; `framework-tests/root-recipe/targeted.log` und `framework-tests/root-recipe/selected-full.log` |
| Aktuelle Archiverzeugung und Prüfung | 0 | Generiertes Archiv entspricht den Quelldefinitionen | Derselbe Lauf; `framework-tests/root-recipe/archive-generate.log` und `final-local-current/archive-check.log` |
| Integrierter Unittest über sieben Module mit bereitgestelltem Traefik-Host | 0 | 224/224 Tests bestanden, null Skips; uncommitteter Zwischenstand vor der letzten Common-Ereignisanpassung | `framework-integrated-host-unittest.log` und `.exit.json` unter Aufgabe `t07-resume-20261211` |
| Native-Modus-, Canonical-Collection- und LocalPlugin-Retest nach Common-Ereignisanpassung | 0 | 99/99 Tests bestanden, null Skips; Zwischenbeleg mit Quellhashbindung | `native-common-event99-short-tmp-tests.log` unter derselben Aufgabe |
| MRC1-Modus- und Zulassungsregressionsmodule | 0 | 49/49 Tests bestanden, null Skips | `mrc1-h1-variants-tests/outcome-final-unittest.log` |
| Strukturelles Closure-Modul auf seinem geprüften Implementierungsstand | 0 | 60/60 Tests bestanden | `structural-proof-tests/final-unittest.log` |
| Nichthost-Regressionssuite für Konfigurationssnapshots | 0 | 53/53 Tests bestanden, null Skips | `config-snapshot-tests/nonhost-short.log` |

## Sicherheitsauswirkung

Die geschlossene Auswahlgrenze weist unbekannte Profile ab. Begrenzte Closure-Reader, Modus- und Aktionskorrelation, Konfigurationsautoritätsprüfungen sowie terminale Prozessbelege weisen unvollständige oder widersprüchliche Evidenz ab. Die Native-H1-Safe-Allow-Client-/Collector-Adapter und vier Apache-spezifische Strukturprüfungen besitzen ausdrücklich enge Geltungsbereiche; andere Belegpflichten bleiben blockiert. Validierung, Authentifizierung und Evidenzgates wurden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Native-H1-Safe-Kandidat `t07nativeh1safe20261211f` lief von 20:27:25 bis 20:57:04 UTC auf Parent `3f7f0b6993d5734b75b40fab01e028ab114e3b58` und Framework `3b13d4b21c42cad7127bc120fb781df51a64b65a`. Beide Worktrees waren bei Start und Finalisierung sauber. Äußerer Befehl und kanonisches Ergebnis endeten mit Exit 0 ohne Timeout: 11/11 PASS, keine FAIL-, BLOCKED-, NOT_EXECUTED- oder UNSUPPORTED-Fälle, Traefik 3.7.17 und keine Pass-Gate-Fehler. Hostruntime process, readiness, interaction, config, result und cleanup waren PASS. Der private Socket-Parent war anschließend leer und der Hostlauf-Lock freigegeben.

Unter `t07-resume-20261211` lautet das äußere Receipt `host-native-safe-candidate-f/native-run-f.exit.json`; das kanonische Ergebnis ist `host-native-safe-candidate-f/evidence/no-crs-evidence/traefik/t07nativeh1safe20261211f/result.json`. Kandidat f belegt genau diese Revisionen. Master-Integration und Closure-Änderungen folgten danach; deshalb ist ein Retake auf der endgültigen Integrationsrevision erforderlich. Der frühere Kandidat d bleibt FAIL/Exit 2, weil sein Framework-Worktree während der Ausführung geändert wurde; er wird nicht promoviert.

Klassischer MRC1-H1-Safe-Kandidat `t07mrc1h1safe20261211b` lief von 21:42:09 bis 21:53:12 UTC auf Parent `b2b6b40c6e34f2eee85079d8e97a059ba7c3cc75` und Framework `87d2940d467a0584436761f5ef00346381f69fdb`. Äußerer Befehl und kanonisches Ergebnis endeten mit Exit 0 ohne Timeout: 6/6 PASS, kein FAIL-, BLOCKED-, NOT_EXECUTED- oder UNSUPPORTED-Fall, saubere Worktrees bei Start/Finalisierung, Traefik 3.7.17 und keine Pass-Gate-Fehler. Prozess-, Readiness-, Interaktions-, Konfigurations-, Ergebnis- und Cleanup-Belege bestanden; der private Socket-Parent war danach leer und der Host-Lock frei. Das äußere Receipt ist `host-mrc1-safe-candidate-b/mrc1-run-b.exit.json`; das kanonische Ergebnis ist `host-mrc1-safe-candidate-b/evidence/no-crs-evidence/traefik/t07mrc1h1safe20261211b/result.json`. Kandidat a bleibt vor Ausführung BLOCKED/Exit 77, weil der Response-Observer-Build einen schreibgeschützten Go-Cache verwendete. Kandidat b nutzte einen externen Cache und bestand. Sein optionaler Security-Tool-Preflight meldete noch eine Abweichung vom Go-Pin; das exakte Go 1.27.4 steht für den Endstand-Retake bereit. Kandidat b belegt nur seine protokollierten Revisionen.

Auf PR #246 mit Head `65b4b551` scheiterte Python-Quality an einem veralteten Baseline-Eintrag für den unbenutzten Import `test_root`. Das gepinnte Ruff 0.17.4 mit verifizierter Prüfsumme und `check-unused-imports.py --update` entfernten genau diesen Eintrag. Diese Korrektur ist in Framework `3b13d4b2` enthalten; ihre historischen lokalen Prüfungen belegen keinen CI-Erfolg auf aktuellem Head.

**Früherer Integrationsstand (11.12.2026 UTC)**

Framework-master rückte erneut bis `c8730aaf` vor und wurde als `b82813f0` in den isolierten PR-Branch gemergt. Das generierte Inventar und Archiv wurden aus den vereinten Quellen neu erzeugt; die englischen und deutschen Change-Record-Indizes enthalten sowohl Traefik als auch Lighttpd. Inventarbindung, Archiv, Dokumentation und Staged-Diffcheck bestanden. Das vollständige Selected-Runner-Modul bestand danach 14/14 und der ausdrücklich auf das Framework gebundene Katalog 169/169 auf `b82813f0`.

Der eng begrenzte Native-H1-Safe-Allow-Collector-Adapter wurde unabhängig geprüft und aus lokal `16164fb9` als `ec73748f` integriert. Er gleicht die gebundenen Ereignisbytes mit der exakten bereinigten Producerprojektion, allen Quellfallidentitäten, sieben HTTP-Beobachtungen und vier abgeleiteten Ergebnissen, Transaktionsenden, Revisionen und Digests ab. Im separaten Implementierungs-Worktree bestanden 56/56 Closure-Tests, das gepinnte Ruff 0.17.4 und McCabe 15; echte Kandidat-f-Artefakte bestanden und 24 unabhängig neu gebundene Mutationen wurden abgewiesen. Das belegt nur einen Collector-Belegtyp für einen ausgewählten Fall. Die übrigen Belegtypen und alle 456 ungelösten Zuordnungen blockieren weiterhin den Gesamtabschluss.

Native-H1-Safe-Retake `t07nativeh1safe20261211g` auf Parent `b2b6b40c` und Framework `fc208643` endete äußerlich und kanonisch mit Exit 0: 11/11 PASS, kein fehlgeschlagener, blockierter, nicht ausgeführter oder nicht unterstützter Fall. Host-Cleanup, leerer Socket-Parent und freigegebener Host-Lock wurden beobachtet. Sein optionaler Security-Tool-Preflight scheiterte an gemischtem Go 1.27.5/1.27.4; der externe Wrapper bindet jetzt Go 1.27.4 einschließlich GOROOT und benötigt einen Retake auf dem endgültigen Head. Äußeres Receipt und kanonisches Ergebnis liegen unter `t07-resume-20261211/host-native-safe-candidate-g/`.

Auf Parent `b2b6b40c` und Framework `b82813f0` bestand die echte Native-TLS/H2-Abnahme Safe-Baseline 8/8, Off 2/2, Strict 2/2 und sieben Safe-Response-Policy-Läufe mit je 1/1, jeweils mit äußerem Exit 0 und sauberen Engine-, Traefik- und Socket-Endzuständen. Der erste H2-Aufruf scheiterte vor Anlage der Laufwurzel, weil die externe Speicherwurzel nicht gebunden war; der korrigierte Wrapper bestand danach. Receipts sowie Abnahme- und Cleanup-Artefakte liegen unter `t07-resume-20261211/native-h2-receipts/` und `native-h2-*`. Diese H2-Läufe liegen vor der Collector-Integration und benötigen Retakes auf dem Endstand. Composite H2, CRS, der vollständige Abschlussbund, aktuelle Framework-PR-CI/SonarCloud und master-Lieferung bleiben offen. Kein Ergebnis wurde über Revisionen hinweg hochgestuft.

**Zuletzt belegter Host- und Lieferkontext (11.12.2026 UTC)**

MRC1-H1-Safe-Retake `t07mrc1h1safe20261211c` lief von 22:45:35 bis 23:03:21 UTC auf Parent `b2b6b40c6e34f2eee85079d8e97a059ba7c3cc75` und Framework `a3802d73b1fb45cca9c93f11d42bc306510739b4`. Äußeres und kanonisches Ergebnis endeten mit Exit 0: 6/6 PASS, kein fehlgeschlagener, blockierter, nicht ausgeführter oder nicht unterstützter Fall. Die Worktrees waren sauber, die korrigierte Go-1.27.4-Umgebung war aktiv und der abschließende Socket-Parent leer bei freigegebenem Host-Lock. Äußeres Receipt und kanonisches Ergebnis liegen unter `t07-resume-20261211/host-mrc1-safe-candidate-c/`. Spätere Framework-Änderungen verlangen einen Retake auf der endgültigen Revision.

**Aktueller lokaler Integrationsstand (12.12.2026 UTC)**

Parent-PR #516 ist als 4a2a7872 gemergt. Die externe Parent-Abhängigkeit, PR #534, hat ihren aktuellen master gemergt und den sauberen Head a401f3b6 mit Framework-Gitlink b24dbe79 gepusht; sein Diff ändert den Gitlink nicht. Framework-PR #246 hat den gepushten Head cafef2d7 mit den folgenden noch uncommitteten lokalen Änderungen. Der Strict-H1-Go-Verhaltenstest gehört zum Framework-Overlay und besitzt eine explizite Source-Map- und aktive Inventarbindung.

Der Classic-H1-Off-Selektor mit eigenem Katalogfall erhöhte den Katalog auf 170 Fälle. Der vollständige integrierte 450er-Framework-Retake mit echtem Traefik-3.7.17-Binary bestand auf sauberem Parent 88467c87 und Framework cafef2d7 alle 450/450 Tests ohne Skips mit Exit 0; Log `framework-final-local/unittest-full-cafef2d7.log`. Die späteren Parent- und Framework-Änderungen verlangen erneut die unverkleinerte Gesamtsuite auf unverändertem Stand. Der unabhängige Native-Upstream-/Cleanup-Adapter mit kanonischer Prozess-/Dateisystem-Artefaktübergabe bestand 92/92 gezielte Tests ohne Skips mit Exit 0; ein getrennter MRC1-H1-CRS-Requestproducer bestand 16/16 gezielte Tests ohne Skips mit Exit 0. Ein Security-Nachreview fand keinen belegten False-PASS-Fehler im Upstream-/Cleanup-Adapter.

Die lokale Native-Ergänzung in `runtime_native_smoke.py` liest begrenzte `/proc/<pid>/cmdline`-Bytes beider lebenden Childprozesse und vergleicht die beobachteten Argumente mit den exakten Spawnvektoren unter Prüfung der Prozess- und Executableidentität. Eine zweite Liveprüfung der Executableidentität nach der Argumentbeobachtung weist einen Executablewechsel bei gleicher PID ab; eine echte `execve`-Regression prüft dieses Rennen. Ihr Loaded-Process-Receipt bindet Konfigurationssnapshotdigest und gewählte Pfade. Das neue `test_traefik_native_command_line.py` und die vollständigen Loaded-Process- und LocalPlugin-Module bestanden 80/80 Tests ohne Skips mit Exit 0 auf Parent 0d07cbb6 und Framework cafef2d7 mit lokalem Framework-Patch. Die CI-Ruff-Regeln F821/F823, zusätzliche lokale Hardrules und McCabe höchstens 15 bestanden. Die Testbelege liegen unter Aufgabe `t07-resume-20261211`; die früheren Logs mit 79 Tests liegen vor der Executable-Race-Korrektur. Diese Ergebnisse gelten nicht für Parent a401f3b6. Tatsächliche Traefik-Providerkonfiguration und Engine-Regelladung bleiben unbelegt; `config_loaded_attested=false` bleibt ausdrücklich gesetzt.

Ein getrennter Strukturadapter gilt nur für 18 Catalog-Admission-Zeilen: neun NGINX-spezifische Phase-0-Konfigurationsfälle für Native und Classic H1. Er prüft den aktuellen Katalogvertrag für Konfigurationsaufrufe und wiederholt unabhängig den Ausschluss aus den geschlossenen benannten Traefik-H1-Auswahlen. Er behauptet keine NOT_APPLICABLE-Entscheidung des generischen `select_catalog_case()`. Neu gehashte Widersprüche sowie fremde Profil- oder Variantenidentitäten werden abgewiesen. Die sieben gezielten Tests bestanden ohne Skips mit Exit 0. Der vollständige Closure-Modul-Retake bestand anschließend 82/82 Tests ohne Skips mit Exit 0 auf Parent 0d07cbb6 und Framework cafef2d7 mit lokalem Framework-Patch. Seine Logs sind `nginx-admission-structural/focused-v1.log` und `nginx-admission-structural/full-final.log`. Diese Ergebnisse gelten nicht für Parent a401f3b6. Das Register behält 458 Pflichten und 3.356 Beleginstanzen, davon 22 geprüfte Zuordnungen (vier Apache-Struktur- und 18 NGINX-Admission-Zuordnungen) und 436 ungelöste Zuordnungen. Der Gesamtbund bleibt BLOCKED.

Das Native-Cleanup-Bundle verlangt gebundene Client-, Collector-, Upstream-, Prozessend- und Dateisystembeobachtungen. Sein enger Adapter gilt nur für Safe-H1-Allow; vollständige Host-, Effektivkonfigurations- und Engine-Belege bleiben gesperrt. Der MRC1-CRS-Producer führt drei echte Requestkontrollen aus, setzt vollständige P4-CRS-Verifikation und kanonische Evidenz aber ausdrücklich auf false. Zwei Off-Katalogzuordnungen erhalten Native- und Classic-Verantwortung. Diese Teilbefunde belegen weder ein vollständiges Chat-07-Bundle-PASS noch NOT_EXECUTED=0.

Nach der Integration von Framework-master 6a0e4037 als lokalem Merge 103e33b0 führte der unverkleinerte 16-Modul-Kernlauf 464 Tests ohne Skips aus, endete aber mit Exit 1: Drei No-CRS-Assertions erwarteten für eine inzwischen als Safe definierte historische Katalogidentität noch Minimal, und zehn Umgebungstests fanden rtk nicht im Test-PATH. Die Fixture-Assertions binden jetzt beide Safe-Identitäten an Safe-Evidenz und weisen Minimal-, Off- und Strict-Evidenz ab. Drei gezielte Tests sowie das vollständige No-CRS-Modul mit 123/123 Tests bestanden ohne Skips mit Exit 0 auf Parent a401f3b6 / Framework 103e33b0 plus diesem Testpatch. Das generierte Testauswahlarchiv wurde aus der geänderten Quelle aktualisiert. Der vollständige 16-Modul-Retake auf den endgültigen integrierten Revisionen steht aus.

Inventarbindungen, generiertes Archiv, dieses Record-Paar und integrierte Tests benötigen nach den letzten lokalen Quelländerungen Aktualisierung und Prüfung. Die endgültige saubere Framework-Revision, aktuelle CI und neue SonarCloud-Analysen stehen aus. Historische Parent-Buildreceipts belegen nur ihre jeweiligen Builds und Revisionen; die Parent-Abhängigkeit benötigt ihre eigene abschließende Prüfung.

## Nicht ausgeführte Prüfungen

Eine vollständige Framework-Suite nach den letzten Adapter-/CRS-Ergänzungen, Native-/MRC1-H1- und H2-Off-/Safe-/Strict-/CRS-/Composite-Hostretakes auf sauberen finalen Heads, ein vollständiger Abschlussbund ohne unausgeführte Pflichten, Framework-/Parent-CI und Cloud-Nullbefunde auf exakten Heads, die geordneten Framework-/Parent-/Gitlink-Merges und master-Prüfungen stehen noch aus. Die frühere Framework-PR-#246-Cloudanalyse auf a3802d73 hatte Quality Gate OK und null Hotspots, aber drei neue OPEN-S3776-Issues; die geänderte Quelle wurde noch nicht neu analysiert. Für die externe Parent-Abhängigkeit fehlen ebenfalls noch abschließende CI- und Cloud-Nullbefunde auf ihrem endgültigen Head.

## Einschränkungen und Restrisiko

Erfolgreiche historische Native-H1-Safe-, MRC1-H1-Safe- und Native-TLS/H2-Receipts gelten nur für ihre aufgezeichneten Revisionen. Native- und Classic-CRS-Requestkontrollen belegen noch kein vollständiges P4-CRS-Verhalten. Ein Parent-Release mit dieser Framework-Änderung benötigt den separaten vorgeschriebenen Submodul-Update-Workflow. Die Mergebedingungen bleiben bis zu vollständigen Tests und aktuellen Cloud-Anforderungen unerfüllt.

## Finaler Diff- und Review-Status

Quellen, generierte Dateien und dieses EN/DE-Record-Paar benötigen abschließende integrierte Diff-, Secrets-, Dokumentations- und CI-Prüfung. Dieser Record behauptet keinen vollständigen Chat-07-Abschluss.
