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

Der No-CRS-Katalog und spätere Shell-Zweige kannten `traefik_native_h1_v1` und `traefik_mrc1_h1_v1` bereits. Eine frühe geschlossene Auswahlprüfung wies beide vor Beginn eines kanonischen Laufs zurück. Dadurch konnten aktuelle Native- und klassische MRC1-H1-Safe-Hostläufe nicht starten.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft nur den Framework-No-CRS-Shell-Runner, seinen archivierten Regressionstest, den geprüften Inventarhash und das daraus erzeugte Testarchiv. Die geschlossene Auswahlgrenze weist unbekannte Namen weiter zurück. Parent-Connectorcode und Framework-Gitlink bleiben getrennt und unverändert; MRTS bleibt read-only.

## Akzeptanzkriterien

- Beide geprüften Traefik-H1-Selektoren erreichen über den echten Shell-Einstieg die Runtime-Auflösung.
- Unbekannte Selektoren und falsche Kombinationen aus Connector, Artefaktprofil oder Stage stoppen vor der Runtime-Einrichtung.
- Katalog, Inventarbindung, generiertes Archiv, Shell-Syntax und der gezielte Regressionstest bestehen.
- Die Verdrahtung allein promoviert keinen Fall und keinen Hostnachweis.

## Untersuchte Alternativen

Ein allgemeines Auswahlmuster würde ungeprüfte Profile zulassen. Ein direkter Python-Katalogaufruf würde den fehlerhaften Shell-Einstieg umgehen. Deshalb erweitert die Änderung die geschlossene Liste um genau zwei bereits geprüfte Namen und testet den Einstieg.

## Implementierungsentscheidung

Die frühe `NO_CRS_SELECTION_PROFILE`-Fallunterscheidung enthält jetzt die beiden Traefik-H1-Namen. Die vorhandene Folgeprüfung bindet sie weiter an `traefik:full_lifecycle:no_crs_baseline` und HTTP/1. Modus, Capability und Ergebnismapping bleiben unverändert. Der Repositorygenerator aktualisierte den Shell-Quellhash im Inventar und das daraus sowie aus den erhaltenen Testdefinitionen erzeugte Archiv.

## Geänderte Dateien und Tests

`run-no-crs-baseline.sh` enthält die Auswahlkorrektur. `test_no_crs_selected_runner_wiring.py` ergänzt einen hermetischen Shell-Einstiegstest für beide erlaubten Selektoren und die abgewiesenen Kombinationen. `active-cases.json` und `test-selection-archive.generated.json` wurden mit den eingecheckten Generatoren aktualisiert. Der neue Test bleibt on demand; das aktive Standardauswahlbudget ändert sich nicht.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzes Ergebnis | Lauf-ID oder geprüfter Belegpfad |
| --- | --- | --- | --- |
| Gezielter Traefik-H1-Shell-Einstiegstest | 0 | 1 Test bestanden | `t07-resume-20261211` |
| `sh -n` für den No-CRS-Runner | 0 | Shell-Syntax bestanden | Dieselbe Aufgabenwurzel |
| `make check-no-crs-catalog` | 0 | 169 Fälle bestanden | Dieselbe Aufgabenwurzel |
| `update-inventory-bindings.py --check` nach Generator | 0 | Bindungen verifiziert | Dieselbe Aufgabenwurzel |
| `update-test-archive.py --check` nach Generator | 0 | Archiv entspricht Quellen | Dieselbe Aufgabenwurzel |
| Vollständiges archiviertes Selected-Runner-Testmodul | 1 | 12 Tests liefen, 6 andere bestehende Fixture-Assertions schlugen fehl; kein Suite-PASS behauptet | Dieselbe Aufgabenwurzel |

## Sicherheitsauswirkung

Die geschlossene Auswahlgrenze bleibt ausdrücklich und weist unbekannte Profile ab. Dies ist eine Runner-Verdrahtungskorrektur, keine Behebung einer nachgewiesenen Sicherheitslücke. Validierung, Authentifizierung und Evidenzgates wurden nicht abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieses englisch/deutsche Record-Paar und beide Indexe dokumentieren die Änderung. Für diese Framework-Revision wurde in diesem Schritt noch keine aktuelle Traefik-Hostevidenz erhoben.

## Nicht ausgeführte Prüfungen

Framework-CI und SonarCloud auf dem aktuellen Head warten auf die PR-Lieferung. Ein kanonischer Native- oder MRC1-Hostlauf wartet auf vorbereitete Runtime-Voraussetzungen. Der vollständige Chat07-Abschlussbund bleibt durch ungelöste Pflichten und fehlende unabhängige Belegadapter blockiert.

## Einschränkungen und Restrisiko

Die bisherige Schranke verhinderte Hostausführung; ihre Korrektur beweist keinen Hosterfolg. Andere Tests des archivierten Selected-Runner-Moduls scheitern noch in Fixture-Pfaden außerhalb des neuen Auswahlfalls; diese Ergebnisse müssen vor einem Suite-PASS getrennt untersucht werden. Ein Parent-Release mit dieser Framework-Änderung benötigt ein separates Gitlink-Update.

## Finaler Diff- und Review-Status

Die gezielten Quell- und generierten Diffs wurden geprüft. Secrets-, abschließende Whitespace- und Dokumentationsprüfungen, Commit, PR und CI auf exaktem Head werden bei Durchführung in der Aufgabenübergabe festgehalten. Dieser Record behauptet keinen vollständigen Chat07-Abschluss.
