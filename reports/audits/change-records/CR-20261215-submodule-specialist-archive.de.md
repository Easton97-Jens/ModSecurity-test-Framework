# Change Record: CR-20261215-submodule-specialist-archive

**Sprache:** [English](CR-20261215-submodule-specialist-archive.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-submodule-specialist-archive |
| UTC-Datum | 2026-12-15 |
| Framework-Basisrevision | `d243b1a6f596336117def6e95dd61ded1065f995` |
| Issue oder Pull Request | [Parent-Kandidatenvalidierung Job 152332619843](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49483482511/job/152332619843) |

## Motivation und Problemstellung

Der Parent-Workflow Update submodules löste die Framework-Revision `d243b1a6f596336117def6e95dd61ded1065f995` auf und verifizierte den Kandidatenvertrag, scheiterte danach bei `check-active-inventory` mit "Specialist archive differs from its inventory/source generator inputs". Der archivierte Digest und die Definitionsliste des NGINX-Common-Adoption-Tests waren nach der V105-Übernahme (Framework-Revision `c1c32a6a0f46bf09ffce22305edd63b46cad96d4`) veraltet.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt das Spezialtest-Auswahlarchiv und dessen Generator. Die schreibgeschützte Parent-Kandidatenvalidierung, Inventar-, Quellbindungs- und exakten Revisionsprüfungen werden nicht verändert.

## Akzeptanzkriterien

Das Archiv entspricht den exakten versionierten Testquellbytes und den zwei erhaltenen V105-Definitionen. Die Gesamtzahl stimmt mit den Quellzeilen überein. Aktive Ausführungsselektoren, native Quelleinträge, Fallkataloge und der bestehende Inventardigest bleiben unverändert. Die vorhandene Archivprüfung muss im integrierten Kandidaten erfolgreich sein.

## Untersuchte Alternativen

Die Archivprüfung zu überspringen, die Kandidatenvalidierung abzuschwächen oder Spezialdefinitionen in die aktive Auswahl aufzunehmen, würde den Vertrag verändern. Die Regenerierung des abgeleiteten Archivs aus dem bestehenden Generator und aktuellen Eingaben korrigiert die tatsächliche Inkonsistenz.

## Implementierungsentscheidung

Mit dem Generator-Helfer `_archive_sources` die drei seit dem gepinnten Parent-Ausgangspunkt geänderten Testquellen neu berechnen. Die ersten beiden stimmen bereits überein; nur der NGINX-Quelleintrag und die Gesamtzahl müssen korrigiert werden. Die zwei zusätzlichen Definitionen bleiben ausschließlich bedarfsweise auswählbar.

## Geänderte Dateien und Tests

`connector_suite/reports/testing/test-selection-archive.generated.json` und dieser zweisprachige Change Record. Keine Testquelle, kein Generator, keine Standardauswahl, kein Workflow, Parent-Gitlink oder MRTS-Datei wird geändert.

## Befehle und Ergebnisse

| Verfahren | Exit-Code | Kurzes Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Parent-Kandidatenvalidierung | 2 | Archivabweichung mit vorhandener Prüfung reproduziert | [Run 49483482511](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49483482511/job/152332619843) |
| Isolierte differenzielle Generatorprüfung | 0 | Alle drei geänderten Testdateien geprüft; NGINX-Bedarfsdefinitionen 131 auf 133; Gesamtzahl 9752 auf 9754; übrige Einträge, Auswahl und native/Fallpfade unverändert | Exakte Git-Bäume des Ausgangspunkts und Kandidaten sowie verifizierte Quellblobs |

## Sicherheitsauswirkung

Keine Security-Remediation und keine Abschwächung von Prüfungen. Der vorhandene Fail-Closed-Archivvergleich und die isolierte Parent-Kandidatenprüfung bleiben bestehen.

## Dokumentation und Runtime-Evidenz

Dieser zweisprachige Record dokumentiert ausschließlich Quell-/Katalogevidenz. Es wurde kein natives Connector-Runtime- oder Lifecycle-Ergebnis erhoben.

## Nicht ausgeführte Prüfungen

Der vollständige native Framework-Checkout, die RTK-/Projektumgebung und der vollständige Parent-Quick-Check standen in der isolierten Scratch-Umgebung nicht zur Verfügung. Die differenzielle Generatorprüfung verwendete verifizierte Git-Blob-Kopien und den Vergleich unveränderter Eingaben; der vollständige Generator und die integrierte Parent-Kandidatenvalidierung müssen in der Repository-Umgebung ausgeführt werden.

## Einschränkungen und Restrisiko

Der Parent-Updater muss nach Framework-Integration die reparierte und geprüfte Framework-master-Revision auswählen. Dieser PR verändert den Parent-Gitlink nicht. Eine Wiederholung für den alten Kandidaten kann das korrigierte Archiv nur dann prüfen, wenn der Resolver die neue Revision auswählt.

## Finaler Diff- und Review-Status

Die erwartete Archivänderung besteht exakt aus zwei neuen erhaltenen Definitionsnamen, dem Testquelldigest und der Gesamtzahl. Der zweisprachige Record dokumentiert die begrenzte Änderung. Auslieferung als separater Framework-Draft-PR für CI und Review, ohne Merge.
