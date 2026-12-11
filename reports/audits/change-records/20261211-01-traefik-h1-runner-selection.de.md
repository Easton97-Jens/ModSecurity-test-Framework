# Kanonische Traefik-H1-Auswahl im No-CRS-Runner zulassen

**Sprache:** Deutsch | [English](20261211-01-traefik-h1-runner-selection.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-01-traefik-h1-runner-selection |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue oder Pull Request | Framework-PR ausstehend; der aktuelle Lieferstand steht in GitHub und der Aufgabenübergabe |

## Motivation und Problemstellung

Der No-CRS-Katalog und spätere Shell-Zweige kannten `traefik_native_h1_v1` und `traefik_mrc1_h1_v1` bereits. Zwei frühe geschlossene Auswahlprüfungen im äußeren Runner und der inneren Host-Stage wiesen beide vor Beginn eines kanonischen Hostlaufs zurück. Dadurch konnten aktuelle Native- und klassische MRC1-H1-Safe-Hostläufe nicht starten.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft nur den Framework-No-CRS-Shell-Runner und die innere Host-Stage, ihre archivierten Regressionstests, die geprüften Inventarhashes und das daraus erzeugte Testarchiv. Die geschlossene Auswahlgrenze weist unbekannte Namen weiter zurück. Parent-Connectorcode und Framework-Gitlink bleiben getrennt und unverändert; MRTS bleibt read-only.

## Akzeptanzkriterien

- Beide geprüften Traefik-H1-Selektoren passieren den echten äußeren Shell-Einstieg und die Auswahlprüfung der inneren Host-Stage.
- Unbekannte Selektoren und falsche Kombinationen aus Connector, Artefaktprofil oder Stage stoppen vor der Runtime-Einrichtung.
- Katalog, Inventarbindung, generiertes Archiv, Shell-Syntax und der gezielte Regressionstest bestehen.
- Die Verdrahtung allein promoviert keinen Fall und keinen Hostnachweis.

## Untersuchte Alternativen

Ein allgemeines Auswahlmuster würde ungeprüfte Profile zulassen. Ein direkter Python-Katalogaufruf würde den fehlerhaften Shell-Einstieg umgehen. Deshalb erweitert die Änderung die geschlossene Liste um genau zwei bereits geprüfte Namen und testet den Einstieg.

## Implementierungsentscheidung

Beide frühen `NO_CRS_SELECTION_PROFILE`-Fallunterscheidungen enthalten jetzt die beiden Traefik-H1-Namen. Die vorhandene Folgeprüfung bindet sie weiter an `traefik:full_lifecycle:no_crs_baseline` und HTTP/1. Modus, Capability und Ergebnismapping bleiben unverändert. Der Repositorygenerator aktualisierte den Shell-Quellhash im Inventar und das daraus sowie aus den erhaltenen Testdefinitionen erzeugte Archiv.

## Geänderte Dateien und Tests

`run-no-crs-baseline.sh` und `run-connector-stage.sh` enthalten die beiden Auswahlkorrekturen. `test_no_crs_selected_runner_wiring.py` ergänzt hermetische Tests für den äußeren und inneren Shell-Einstieg, beide erlaubten Selektoren und die abgewiesenen Kombinationen. `active-cases.json` und `test-selection-archive.generated.json` wurden mit den eingecheckten Generatoren aktualisiert. Der neue Test bleibt on demand; das aktive Standardauswahlbudget ändert sich nicht.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzes Ergebnis | Lauf-ID oder geprüfter Belegpfad |
| --- | --- | --- | --- |
| Gezielte Traefik-H1-Shell-Einstiegstests | 0 | 2 Tests bestanden | `t07-resume-20261211` |
| `sh -n` für beide No-CRS-Shell-Runner | 0 | Shell-Syntax bestanden | Dieselbe Aufgabenwurzel |
| `make check-no-crs-catalog` | 0 | 169 Fälle bestanden | Dieselbe Aufgabenwurzel |
| `update-inventory-bindings.py --check` nach Generator | 0 | Bindungen verifiziert | Dieselbe Aufgabenwurzel |
| `update-test-archive.py --check` nach Generator | 0 | Archiv entspricht Quellen | Dieselbe Aufgabenwurzel |
| Vollständiges archiviertes Selected-Runner-Testmodul | 1 | 12 Tests liefen, 6 andere bestehende Fixture-Assertions schlugen fehl; kein Suite-PASS behauptet | Dieselbe Aufgabenwurzel |

## Sicherheitsauswirkung

Die geschlossene Auswahlgrenze bleibt ausdrücklich und weist unbekannte Profile ab. Dies ist eine Runner-Verdrahtungskorrektur, keine Behebung einer nachgewiesenen Sicherheitslücke. Validierung, Authentifizierung und Evidenzgates wurden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieses englisch/deutsche Record-Paar und beide Indexe dokumentieren die Änderung. Ein erster Hostkandidat stoppte vor Hoststart an der inneren Auswahlprüfung (Exit 2); dies begründete die zweite Auswahlkorrektur. Ein aktueller Traefik-Host-PASS wurde in diesem Schritt nicht erhoben.

## Nicht ausgeführte Prüfungen

Framework-CI und SonarCloud auf dem aktuellen Head warten auf die PR-Lieferung. Ein kanonischer Native- oder MRC1-Hostlauf wartet auf vorbereitete Runtime-Voraussetzungen. Der vollständige Chat07-Abschlussbund bleibt durch ungelöste Pflichten und fehlende unabhängige Belegadapter blockiert.

## Einschränkungen und Restrisiko

Die bisherige Schranke verhinderte Hostausführung; ihre Korrektur beweist keinen Hosterfolg. Andere Tests des archivierten Selected-Runner-Moduls scheitern noch in Fixture-Pfaden außerhalb des neuen Auswahlfalls; diese Ergebnisse müssen vor einem Suite-PASS getrennt untersucht werden. Ein Parent-Release mit dieser Framework-Änderung benötigt ein separates Gitlink-Update.

## Finaler Diff- und Review-Status

Die gezielten Quell- und generierten Diffs wurden geprüft. Secrets-, abschließende Whitespace- und Dokumentationsprüfungen, Commit, PR und CI auf exaktem Head werden bei Durchführung in der Aufgabenübergabe festgehalten. Dieser Record behauptet keinen vollständigen Chat07-Abschluss.
