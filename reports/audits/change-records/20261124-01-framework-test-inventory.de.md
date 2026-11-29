# Framework-Testinventar und Ausführungsbelege

**Sprache:** [English](20261124-01-framework-test-inventory.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261124-01-framework-test-inventory |
| UTC-Datum | Start 2026-11-24, letzte gezielte Validierung 2026-11-29 |
| Framework-Basisrevision | `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` |
| Issue oder Pull Request | [Framework-PR #190](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/190) |

## Motivation und Problemstellung

Ein Kindprozess oder eine expandierte Inventarzeile konnte wie der Nachweis einer nie gestarteten Testmethode wirken. Mehrere erhaltene Fixtures nutzten zudem Quellpfade aus der Zeit vor der Migration oder veraltete Fixture-Verträge.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderungen betreffen Framework-Auswahl, Python-Discovery, Fixture-Tests und das generierte Spezialarchiv. Für kanonische Ausführungen gelten die bestehenden Offline-, Source-Digest-, Inventar- und Ausgabepfadkontrollen.

## Akzeptanzkriterien

Die kanonische Auswahl akzeptiert höchstens 100 Standardfälle. Selektoridentität, Methodenstart, registrierte Subcase-Zahl und Pflichtskips sind beobachtbar. Ein Speziallauf kann die Ergebnisse nach einem fehlgeschlagenen Versuch weiter erfassen.

## Untersuchte Alternativen

Eine pytest-Installation würde einen neuen Abhängigkeitsvertrag einführen. Automatische H2-Hostfälle benötigen bereitgestellte Hosts, verifizierte TLS- und Protokollclients sowie Aufnahme in die gemeinsame 100-Fälle-Grenze.

## Implementierungsentscheidung

Die Standardauswahl gewinnt den H2-Register-Vertragstest `protocol.h2-registry-opt-in`. Die vorhandenen Cap- und Auswahlprüfungen schützen den Standardteil des Inventars. Das detailliertere Zählfixture `offline.inventory.offline-exception-counts-are-reported-separately` behält seine ID als On-demand-Test. Der Coverage-Finalisierungsselektor registriert seine drei eigenständigen Belegfälle.

`--keep-going --strict-skips` erfasst Versuche einer expliziten Auswahl über die bestehende Connector-CLI. `python -m modsecurity_test_framework.supplemental_python --module tests/no_crs/test_non_nginx_h2_registry.py` startet einen getrennten Framework-Python-Lauf. Die Connector-Ergänzung beschränkt sich auf die zwei geprüften Module mit freien Funktionen und nutzt `ON_DEMAND_TESTS=1`.

## Geänderte Dateien und Tests

- `connector_suite/config/testing/active-cases.json`, `connector.mk`, Inventarrunner und Archivgenerator erfassen und erzwingen den Auswahlvertrag.
- Fünf Fixture-Module korrigieren verschobene Quellen, Paket- und Interpreterargumente in Testdoubles sowie Pflichtfelder des Workflow-Locks.
- `supplemental_python.py`, `test_supplemental_python.py` und `test_active_execution_results.py` prüfen Discovery, Setup, Pflichtskips, doppelte Go-Leaves und Fehleraggregation.
- Der native Generator aktualisierte `test-selection-archive.generated.json` einschließlich erhaltener freier Testfunktionen.

## Befehle und Ergebnisse

| Befehl | Exitcode | Ergebnis | Lauf-ID |
| --- | --- | --- | --- |
| `rtk make check-active-inventory CONNECTOR_TEST_PROFILE=parent` | 0 | Kanonisches Inventar und Archiv akzeptiert, 100 Standardfälle | `chat03-testinventar-20261124.4WI6053N` |
| `rtk bypass python -m modsecurity_test_framework.connector --keep-going --strict-skips --execution …` | 0 | Fünf ausgewählte Standardausführungen bestanden | gleich |
| `rtk bypass python -m modsecurity_test_framework.connector --keep-going --strict-skips --on-demand --execution …` | 0 | Acht On-demand-Ausführungen bestanden, einschließlich aller drei Coverage-Finalisierungs-Subcases | gleich |
| `rtk bypass "$PYTHON" -P -B -m modsecurity_test_framework.supplemental_python --module tests/runners/test_supplemental_python.py` | 0 | 16 Runnertests bestanden, einschließlich Erfolgs- und Fehlerpfad nach await | gleich |
| `rtk bypass "$PYTHON" -P -B -m modsecurity_test_framework.supplemental_python --module tests/no_crs/test_non_nginx_h2_registry.py` | 0 | Zwei H2-Registertests bestanden | gleich |
| `rtk bypass python -m unittest discover -s tests/connector_adapter -p test_active_execution_results.py -v` | 0 | Vier gezielte Belegprüfungen bestanden | gleich |
| `rtk make test-makefile-contract` | 0 | Makefile-Vertrag bestanden | gleich |

Die Befehle verwendeten den Framework-Interpreter und externe Taskwurzeln. Genaue Selektorlisten und Umgebungsbindungen stehen in der Laufübergabe und den Belegen der ausgewählten Läufe. Die anfänglichen Parent-Integrationsprüfungen liefen mit Parent `48c4672d` und Framework `b4d61912` samt lokalen Änderungen.

Die Übernahme von Framework `3ee3ac86` ergab einen Konflikt im generierten Testarchiv. `update-inventory-bindings.py --apply` bestätigte die vorhandenen Bindings. `update-test-archive.py` erzeugte das Archiv aus den zusammengeführten Quellen. Es enthält die NGINX-Definitionen aus #189 und die neuen Testdefinitionen aus #190. `rtk make check-active-inventory` bestand mit explizitem Kandidaten-`TEST_ROOT` und demselben Parent `48c4672d`. Die gezielten Beleg- und Supplemental-Runnertests, `test-makefile-contract` und `test-contract-api` bestanden auf dem zusammengeführten Stand.

## Sicherheitsauswirkung

Offline-Effekte und Source-Digest-Regeln bleiben kontrolliert. Fehlgeschlagene oder übersprungene ausgewählte Ausführungen erfüllen die automatischen Pflichtchecks nicht. Es wurde keine Schwachstelle behoben.

## Dokumentation und Runtime-Evidenz

Der englische und deutsche Change Record dokumentiert Fixture- und Vertragsergebnisse. Es wurde keine Host-Lifecycle-Evidenz erzeugt.

## Nicht ausgeführte Prüfungen

Der vollständige erweiterte Lauf, historische I12-Requalifikation, Go-Buildvarianten, native SDK-Matrix und H2-Hostläufe brauchen ihre jeweiligen Profile und Voraussetzungen. Dem ausgewählten Framework-Interpreter fehlt Ruff.

## Einschränkungen und Restrisiko

Älteren deklarierten Fällen können individuell beobachtete Leaf-IDs fehlen. Freie Funktionen mit parametrisierten Fixtures benötigen einen zugelassenen Runner oder eine Umsetzung. Der H2-Standardfall prüft den Registervertrag. Die vollständige H2-Matrix benötigt weiterhin Host- und Clientbelege.

## Finaler Diff- und Review-Status

Der lokale Framework-Diff war auf die genannten Dateien begrenzt. Explizite Secrets-Prüfungen erfassten die geänderten Dateien und die behaltenen Belege. Der Parent-Pin bleibt von dieser Änderung getrennt.
