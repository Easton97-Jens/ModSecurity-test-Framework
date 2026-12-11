# Kanonische Traefik-H1-Auswahl zulassen und Abschlussbelege sicher lesen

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

Die Framework-Änderung betrifft den No-CRS-Shell-Runner und die innere Host-Stage, archivierte Regression-Fixtures, Inventarbindungen, das generierte Archiv, eine generierte Korrektur der Baseline unbenutzter Imports sowie begrenzte Leser für Abschlussbelege, einen engen Native-H1-Safe-Clientbelegprüfer und deren Tests. Die geschlossene Auswahlgrenze weist unbekannte Namen weiter zurück. Parent-Connectoränderungen und Framework-Gitlink haben eigene Liefergrenzen; MRTS bleibt read-only.

## Akzeptanzkriterien

- Beide geprüften Traefik-H1-Selektoren passieren den echten äußeren Shell-Einstieg und die Auswahlprüfung der inneren Host-Stage.
- Unbekannte Selektoren und falsche Kombinationen aus Connector, Artefaktprofil oder Stage stoppen vor der Runtime-Einrichtung.
- Katalog, Inventarbindung, generiertes Archiv, Shell-Syntax, gezielte Regressionstests und das vollständige archivierte Runner-Modul bestehen.
- Die Verdrahtung allein promoviert keinen Fall und keinen Hostnachweis.

## Untersuchte Alternativen

Ein allgemeines Auswahlmuster würde ungeprüfte Profile zulassen. Ein direkter Python-Katalogaufruf würde den fehlerhaften Shell-Einstieg umgehen. Deshalb erweitert die Änderung die geschlossene Liste um genau zwei bereits geprüfte Namen und testet den Einstieg.

## Implementierungsentscheidung

Beide frühen `NO_CRS_SELECTION_PROFILE`-Fallunterscheidungen enthalten jetzt die beiden Traefik-H1-Namen. Die vorhandene Folgeprüfung bindet sie weiter an `traefik:full_lifecycle:no_crs_baseline` und HTTP/1. Modus, Capability und Ergebnismapping bleiben unverändert. Der Repositorygenerator aktualisierte den Shell-Quellhash im Inventar und das daraus sowie aus den erhaltenen Testdefinitionen erzeugte Archiv.

## Geänderte Dateien und Tests

`run-no-crs-baseline.sh` und `run-connector-stage.sh` enthalten die beiden Auswahlkorrekturen. `test_no_crs_selected_runner_wiring.py` ergänzt hermetische Tests für den äußeren und inneren Shell-Einstieg, beide erlaubten Selektoren und die abgewiesenen Kombinationen. `active-cases.json` und `test-selection-archive.generated.json` wurden mit den eingecheckten Generatoren aktualisiert. Die Tests bleiben on demand; das aktive Standardauswahlbudget ändert sich nicht. Bestehende archivierte Fixtures setzen nun `TEST_ROOT` explizit, verwenden den aktuellen Framework-Dispatchpfad und einen privaten Socket-Parent und prüfen das kanonische Manifest gegen den tatsächlich ausgewählten Checkout. Native-/Engine-Rezepterwartungen folgen den aktuellen Framework-Launchern; die Lighttpd-Prüfung verifiziert den Fehlerpfad für die explizite Connector-Wurzel. Alle Assertions für feindliche Make-/Python-/Socket-Eingaben bleiben erhalten.

Die Root-Make-Regression führt zusätzlich beide Framework-Startziele mit einer echten Interpreter-Fixture aus, deren Pfad Command-Substitution, Backticks, Anführungszeichen und ein Semikolon enthält. Eingaben aus Umgebung und Befehlszeile müssen die exakten Launcherargumente erhalten und dürfen keinen Shell-Seiteneffekt erzeugen; ein vom Aufrufer gesetzter Ausführungssnapshot darf den gewählten Interpreter nicht überschreiben. Der Hauptagent führte die neue Regression erfolgreich aus (Exit 0); anschließend bestanden alle 14 Tests des vollständigen archivierten Moduls (Exit 0). Archiverzeugung und nachfolgende Prüfung bestanden (Exit 0), ebenso der Katalog mit 169 Fällen und die Framework-Dokumentationsprüfung. Im Aufgabenlauf `t07-resume-20261211` lauten die artefaktrelativen Logs `framework-tests/root-recipe/targeted.log`, `framework-tests/root-recipe/selected-full.log`, `framework-tests/root-recipe/archive-generate.log` und `final-local-current/archive-check.log`. Das waren frühere lokale Prüfungen; ein integrierter Selected-Runner-Retest auf Framework `04887d37` bestand anschließend alle 14 Tests (Exit 0).

Framework-master `6da25bf4` wurde gemergt; Konflikte betrafen nur das generierte Inventar und Archiv. Beide wurden aus den vereinten Quellen neu erzeugt. Inventar- und Archivprüfungen endeten mit Exit 0; der Katalog bestand alle 169 Fälle. Nach Integration der Closure-Tests wurde das Archiv erneut erzeugt und erfolgreich geprüft.

Die Closure-Vorarbeit aus lokalem Commit `81b64e20` wurde als `04887d370dfe5b1673d0100e4fccbac546c99602` integriert. `chat07_closure.py` liest Originalbytes unter der begrenzten Artefaktwurzel ohne Symlink-Verfolgung und prüft vor dem Parsen deren SHA-256. JSON-Reader verlangen UTF-8 ohne BOM, weisen doppelte Schlüssel und nichtendliche Konstanten ab und begrenzen die Verschachtelung auf 64 Container. Parser-Ressourcenfehler werden zu `ClosureError`. Der enge Native-H1-Helfer für normales Cleanup verlangt exakte Phase- und Message-Identitäten, P1–P4 in Reihenfolge und terminales normales Cleanup mit ausdrücklich falschen Fehlerflags. Er attestiert weder Prozessende noch Socket-Eigentum, Abbrüche oder ACKs. Ein enger Native-H1-Safe-Allow-Clientbeleg wird nun gegen hashgebundene Producer-Artefakte geprüft; alle anderen Belegtypen bleiben abgewiesen.

Auf dem integrierten lokalen Framework-Stand `04887d37` bestanden das vollständige archivierte Runner-Modul 14/14 und das Closure-Modul 34/34 (je Exit 0). Das gepinnte Ruff und Whitespace-Prüfungen bestanden auf den identischen Closure-Quellbytes vor Integration. Testlogs und Receipts liegen unter `t07-resume-20261211` in `framework-final-048/selected-runner.*` und `framework-final-048/test_chat07_closure.*`. Ein früherer Selected-Runner-Versuch vor dem Merge-Commit endete mit Exit 1, weil `CONNECTOR_REVISION` im Aufruf fehlte; er stoppte beim Kontextaufbau vor der Testauswahl. Der abschließende Aufruf setzte beide exakten Revisionen und bestand.

Framework-master `526f5ed8` und danach `2dd0f949` wurden in den isolierten PR-Branch gemergt. Beide Konflikte betrafen nur das generierte Inventar und Archiv. Beide Generatoren wurden angewandt; ihre Prüfungen, der Katalog mit 169 Fällen, Shell-Syntax und der Staged-Diffcheck bestanden. Der zweite Merge ist `68e24f3f`.

Ein separater Closure-Commit `7e6c88d4` wurde als `12edd73b` integriert. Sein Schema-v2-Adapter akzeptiert nur den Native-H1-Safe-Clientbeleg `allow_without_marker`, nachdem Manifest-, Quellergebnis-, Regel- und Ereignisbytes, Revisionen, saubere Herkunft, HTTP-Ergebnis, eindeutige Transaktion und normale P1–P4-Folge geprüft wurden. Die übrigen 13 Belegtypen, anderen Fälle und alle 456 ungelösten Producer-Zuordnungen bleiben blockiert. Im separaten Implementierungs-Worktree bestanden 44/44 Closure-Tests, das gepinnte Ruff 0.17.4 und eine isolierte McCabe-Grenze von 15 (Exit 0). Eine Probe mit echten Kandidat-f-Artefakten bestand; unabhängige Neuberechnung der Hashes wies die gemeldeten Widersprüche und 36 einzelne Phasenfeld-Mutationen ab. Diese Prüfungen liegen vor dem Retest und der Cloud-Analyse auf dem endgültigen integrierten Head. Logs und Receipts liegen unter `t07-resume-20261211/closure-client-adapter/` mit Präfix `phase-`.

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

## Sicherheitsauswirkung

Die geschlossene Auswahlgrenze bleibt ausdrücklich und weist unbekannte Profile ab. Die Auswahlkorrektur erhält ihre geschlossene Grenze. Die Closure-Reader ergänzen begrenztes, hashgebundenes Parsen. Der einzige Native-H1-Safe-Allow-Clientadapter prüft Producer-Bytes vor der Annahme dieses Belegs; alle übrigen Belegtypen bleiben abgewiesen. Validierung, Authentifizierung und Evidenzgates wurden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Native-H1-Safe-Kandidat `t07nativeh1safe20261211f` lief von 20:27:25 bis 20:57:04 UTC auf Parent `3f7f0b6993d5734b75b40fab01e028ab114e3b58` und Framework `3b13d4b21c42cad7127bc120fb781df51a64b65a`. Beide Worktrees waren bei Start und Finalisierung sauber. Äußerer Befehl und kanonisches Ergebnis endeten mit Exit 0 ohne Timeout: 11/11 PASS, keine FAIL-, BLOCKED-, NOT_EXECUTED- oder UNSUPPORTED-Fälle, Traefik 3.7.17 und keine Pass-Gate-Fehler. Hostruntime process, readiness, interaction, config, result und cleanup waren PASS. Der private Socket-Parent war anschließend leer und der Hostlauf-Lock freigegeben.

Unter `t07-resume-20261211` lautet das äußere Receipt `host-native-safe-candidate-f/native-run-f.exit.json`; das kanonische Ergebnis ist `host-native-safe-candidate-f/evidence/no-crs-evidence/traefik/t07nativeh1safe20261211f/result.json`. Kandidat f belegt genau diese Revisionen. Master-Integration und Closure-Änderungen folgten danach; deshalb ist ein Retake auf der endgültigen Integrationsrevision erforderlich. Der frühere Kandidat d bleibt FAIL/Exit 2, weil sein Framework-Worktree während der Ausführung geändert wurde; er wird nicht promoviert.

Klassischer MRC1-H1-Safe-Kandidat `t07mrc1h1safe20261211b` lief von 21:42:09 bis 21:53:12 UTC auf Parent `b2b6b40c6e34f2eee85079d8e97a059ba7c3cc75` und Framework `87d2940d467a0584436761f5ef00346381f69fdb`. Äußerer Befehl und kanonisches Ergebnis endeten mit Exit 0 ohne Timeout: 6/6 PASS, kein FAIL-, BLOCKED-, NOT_EXECUTED- oder UNSUPPORTED-Fall, saubere Worktrees bei Start/Finalisierung, Traefik 3.7.17 und keine Pass-Gate-Fehler. Prozess-, Readiness-, Interaktions-, Konfigurations-, Ergebnis- und Cleanup-Belege bestanden; der private Socket-Parent war danach leer und der Host-Lock frei. Das äußere Receipt ist `host-mrc1-safe-candidate-b/mrc1-run-b.exit.json`; das kanonische Ergebnis ist `host-mrc1-safe-candidate-b/evidence/no-crs-evidence/traefik/t07mrc1h1safe20261211b/result.json`. Kandidat a bleibt vor Ausführung BLOCKED/Exit 77, weil der Response-Observer-Build einen schreibgeschützten Go-Cache verwendete. Kandidat b nutzte einen externen Cache und bestand. Sein optionaler Security-Tool-Preflight meldete noch eine Abweichung vom Go-Pin; das exakte Go 1.27.4 steht für den Endstand-Retake bereit. Kandidat b belegt nur seine protokollierten Revisionen.

Auf PR #246 mit Head `65b4b551` scheiterte Python-Quality an einem veralteten Baseline-Eintrag für den unbenutzten Import `test_root`. Das gepinnte Ruff 0.17.4 mit verifizierter Prüfsumme und `check-unused-imports.py --update` entfernten genau diesen Eintrag. Diese Korrektur ist in Framework `3b13d4b2` enthalten; ihre historischen lokalen Prüfungen belegen keinen CI-Erfolg auf aktuellem Head.

**Aktueller Integrationsstand (11.12.2026 UTC)**

Framework-master rückte erneut bis `c8730aaf` vor und wurde als `b82813f0` in den isolierten PR-Branch gemergt. Das generierte Inventar und Archiv wurden aus den vereinten Quellen neu erzeugt; die englischen und deutschen Change-Record-Indizes enthalten sowohl Traefik als auch Lighttpd. Inventarbindung, Archiv, Dokumentation und Staged-Diffcheck bestanden. Das vollständige Selected-Runner-Modul bestand danach 14/14 und der ausdrücklich auf das Framework gebundene Katalog 169/169 auf `b82813f0`.

Der eng begrenzte Native-H1-Safe-Allow-Collector-Adapter wurde unabhängig geprüft und aus lokal `16164fb9` als `ec73748f` integriert. Er gleicht die gebundenen Ereignisbytes mit der exakten bereinigten Producerprojektion, allen Quellfallidentitäten, sieben HTTP-Beobachtungen und vier abgeleiteten Ergebnissen, Transaktionsenden, Revisionen und Digests ab. Im separaten Implementierungs-Worktree bestanden 56/56 Closure-Tests, das gepinnte Ruff 0.17.4 und McCabe 15; echte Kandidat-f-Artefakte bestanden und 24 unabhängig neu gebundene Mutationen wurden abgewiesen. Das belegt nur einen Collector-Belegtyp für einen ausgewählten Fall. Die übrigen Belegtypen und alle 456 ungelösten Zuordnungen blockieren weiterhin den Gesamtabschluss.

Native-H1-Safe-Retake `t07nativeh1safe20261211g` auf Parent `b2b6b40c` und Framework `fc208643` endete äußerlich und kanonisch mit Exit 0: 11/11 PASS, kein fehlgeschlagener, blockierter, nicht ausgeführter oder nicht unterstützter Fall. Host-Cleanup, leerer Socket-Parent und freigegebener Host-Lock wurden beobachtet. Sein optionaler Security-Tool-Preflight scheiterte an gemischtem Go 1.27.5/1.27.4; der externe Wrapper bindet jetzt Go 1.27.4 einschließlich GOROOT und benötigt einen Retake auf dem endgültigen Head. Äußeres Receipt und kanonisches Ergebnis liegen unter `t07-resume-20261211/host-native-safe-candidate-g/`.

Auf Parent `b2b6b40c` und Framework `b82813f0` bestand die echte Native-TLS/H2-Abnahme Safe-Baseline 8/8, Off 2/2, Strict 2/2 und sieben Safe-Response-Policy-Läufe mit je 1/1, jeweils mit äußerem Exit 0 und sauberen Engine-, Traefik- und Socket-Endzuständen. Der erste H2-Aufruf scheiterte vor Anlage der Laufwurzel, weil die externe Speicherwurzel nicht gebunden war; der korrigierte Wrapper bestand danach. Receipts sowie Abnahme- und Cleanup-Artefakte liegen unter `t07-resume-20261211/native-h2-receipts/` und `native-h2-*`. Diese H2-Läufe liegen vor der Collector-Integration und benötigen Retakes auf dem Endstand. Composite H2, CRS, der vollständige Abschlussbund, aktuelle Framework-PR-CI/SonarCloud und master-Lieferung bleiben offen. Kein Ergebnis wurde über Revisionen hinweg hochgestuft.

## Nicht ausgeführte Prüfungen

Framework-PR #246 hatte auf `87d2940d` 8/8 erfolgreiche PR-Workflows. SonarCloud meldete Quality Gate OK, aber fünf neue OPEN/CONFIRMED-Issues in Closure-Code/Tests und null Hotspots. Die Korrekturen benötigen eine neue Analyse auf dem integrierten Head. Parent-PR #516 hatte auf `b2b6b40c` bei dieser Aktualisierung 21/22 erfolgreiche PR-Workflows; das Hauptprojekt hatte Quality Gate OK, null neue OPEN/CONFIRMED-Issues und null Hotspots. Die Native-Zielanalyse lief noch. Historische Head-Ergebnisse gelten nicht für spätere Revisionen.

Native- und MRC1-Retakes auf dem Endstand, übrige Hostprofile, vollständige Abschlussvalidierung, aktuelle Cloud-Nullbefunde und master-Lieferung bleiben offen. Das vollständige Abschlussregister enthält 456 ungelöste Pflichten und 3.342 erforderliche Beleginstanzen über 14 Belegtypen. Ein enger Clientbeleg-Adapter ist verfügbar; alle Zuordnungen bleiben ungelöst und das vollständige Abschlussergebnis bleibt blockiert.

## Einschränkungen und Restrisiko

Kandidat f ist ein erfolgreicher Native-H1-Safe-Hostbeleg für seine protokollierten Revisionen. Er deckt die vollständige H1/H2-, Modus-, CRS-, Wire-, Peer-, Folgeanfrage- und Cleanup-Matrix nicht ab. Ein Parent-Release mit dieser Framework-Änderung benötigt den separaten vorgeschriebenen Submodul-Update-Workflow. Die Merge-Bedingungen bleiben bis zum Bestehen aller Tests und Cloud-Anforderungen auf aktuellem Head unerfüllt.

## Finaler Diff- und Review-Status

Quellen, generierte Dateien und dieses EN/DE-Record-Paar benötigen die abschließende integrierte Diff-, Secrets-, Dokumentations- und CI-Prüfung, die in der Aufgabenübergabe festgehalten wird. Dieser Record behauptet keinen vollständigen Chat07-Abschluss.
