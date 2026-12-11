# Kanonische Traefik-H1-Auswahl im No-CRS-Runner zulassen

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

Die Änderung betrifft nur den Framework-No-CRS-Shell-Runner und die innere Host-Stage, ihre archivierten Regressionstests, die geprüften Inventarhashes und das daraus erzeugte Testarchiv. Die geschlossene Auswahlgrenze weist unbekannte Namen weiter zurück. Parent-Connectorcode und Framework-Gitlink bleiben getrennt und unverändert; MRTS bleibt read-only.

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

Die Root-Make-Regression führt zusätzlich beide Framework-Startziele mit einer echten Interpreter-Fixture aus, deren Pfad Command-Substitution, Backticks, Anführungszeichen und ein Semikolon enthält. Eingaben aus Umgebung und Befehlszeile müssen die exakten Launcherargumente erhalten und dürfen keinen Shell-Seiteneffekt erzeugen; ein vom Aufrufer gesetzter Ausführungssnapshot darf den gewählten Interpreter nicht überschreiben. Der Hauptagent führte die neue Regression erfolgreich aus (Exit 0); anschließend bestanden alle 14 Tests des vollständigen archivierten Moduls (Exit 0). Archiverzeugung und nachfolgende Prüfung bestanden (Exit 0), ebenso der Katalog mit 169 Fällen und die Framework-Dokumentationsprüfung. Im Aufgabenlauf `t07-resume-20261211` lauten die artefaktrelativen Logs `framework-tests/root-recipe/targeted.log`, `framework-tests/root-recipe/selected-full.log`, `framework-tests/root-recipe/archive-generate.log` und `final-local-current/archive-check.log`. Diese Prüfungen decken die aktuellen lokalen Änderungen ab; ein Retest auf finalen committeten Heads bleibt erforderlich.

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

Die geschlossene Auswahlgrenze bleibt ausdrücklich und weist unbekannte Profile ab. Dies ist eine Runner-Verdrahtungskorrektur, keine Behebung einer nachgewiesenen Sicherheitslücke. Validierung, Authentifizierung und Evidenzgates wurden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieses englisch/deutsche Record-Paar und beide Indexe dokumentieren die Änderung. Ein erster Hostkandidat stoppte vor Hoststart an der inneren Auswahlprüfung (Exit 2); dies begründete die zweite Auswahlkorrektur. Kandidat `t07nativeh1safe20261211d` lief anschließend auf Parent `149e9a6de88723594632e46566e46d94e4f07c34` und Framework `6367946c0a43d20f0a17172a87fa1c8102b71028`: Die Quellstage endete mit Exit 0, alle 11 ausgewählten Fälle bestanden und Hostprozess, Readiness, Clientinteraktion und Cleanup wurden verifiziert. Das kanonische Ergebnis bleibt FAIL und der umschließende Befehl endete mit Exit 2, weil diese Framework-Testdatei während des Laufs geändert wurde. Das Ergebnis wird nicht hochgestuft; ein sauberer Retake auf finalen Commits ist erforderlich. Im Aufgabenlauf `t07-resume-20261211` lautet die artefaktrelative Belegwurzel `host-native-safe-candidate/`; sie enthält `native-run-d.exit.json` und `evidence/no-crs-evidence/traefik/t07nativeh1safe20261211d/result.json`.

Auf PR #246 mit Head `65b4b551` scheiterte `CI security Python quality`, weil der archivierte Test `test_root` nun verwendet, `ci/checks/analysis/unused-imports.baseline.json` den Import aber weiterhin als unbenutzt aufführte. Der Hauptagent beschaffte das gepinnte Ruff 0.17.4 mit verifizierter Prüfsumme und führte `check-unused-imports.py --update` erfolgreich aus (Exit 0). Der generierte Diff entfernt genau diesen veralteten Eintrag. Im Aufgabenlauf `t07-resume-20261211` lauten die artefaktrelativen Logs `framework-ci-final/python-quality.log`, `framework-ci-final/fetch-ruff.log` und `framework-ci-final/unused-update.log`. Ein neuer Commit und erneuter CI-Lauf sind erforderlich; diese Ergebnisse belegen keinen CI-Erfolg auf dem finalen Head.

## Nicht ausgeführte Prüfungen

Der aktuelle 14-Test-PASS verwendet lokale Änderungen nach Framework `67b093e5` und Parent `a285df1b`; ein Retest auf finalen Commits sowie Framework-CI und SonarCloud auf aktuellem Head stehen aus. Saubere kanonische Native- und MRC1-Host-Retakes stehen weiter aus. Der vollständige Chat07-Abschlussbund bleibt durch ungelöste Pflichten und fehlende unabhängige Belegadapter blockiert.

## Einschränkungen und Restrisiko

Die Selektorfreigabe allein beweist keinen Hosterfolg; Kandidat e ist ein gesonderter erfolgreicher Native-H1-Safe-Hostbeleg für frühere saubere Revisionen. Das vollständige archivierte Modul besteht nun nach Fixturekorrekturen und der separat verantworteten Parent-Make-Härtung; dieses Ergebnis belegt keinen vollständigen Chat07-Host- oder Matrix-PASS. Ein Parent-Release mit dieser Framework-Änderung benötigt ein separates Gitlink-Update.

## Finaler Diff- und Review-Status

Die gezielten Quell- und generierten Diffs wurden geprüft. Secrets-, abschließende Whitespace- und Dokumentationsprüfungen, Commit, PR und CI auf exaktem Head werden bei Durchführung in der Aufgabenübergabe festgehalten. Dieser Record behauptet keinen vollständigen Chat07-Abschluss.
