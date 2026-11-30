# Connector-Matrixprüfung isolieren

**Sprache:** [English](20261130-02-isolate-connector-matrix-checks.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261130-02-isolate-connector-matrix-checks |
| UTC-Datum | 2026-11-30 |
| Framework-Basisrevision | `9211c55c1f139e679537ba0dd92aafc1866f900d` |
| Issue oder Pull Request | Framework-Branch `codex/archive-matrix-check-isolation-20261130`; externer Verbraucher: Connector-PR #462 |

## Motivation und Problemstellung

Die Connector-Quick-Check-Action erzeugte Matrixberichte vor dem Lint-Lauf.
In einem archivierten Checkout deaktivierten diese Teilausgaben den Archivmodus,
ohne den vollständigen Capability-Katalog bereitzustellen. Die anschließende
No-CRS-Konsistenzprüfung schlug deshalb wegen des fehlenden generierten Katalogs
fehl.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Quick-Check-Composite-Action, der Matrixhelfer und seine Regressionen gehören
zum Framework. Connector-Quellen, Laufzeitverhalten und MRTS sind getrennte
Bereiche. Die bisherigen Ausgabepfadregeln, das Archivprädikat und die strikten
Evidenzprüfungen gelten weiterhin.

## Akzeptanzkriterien

Beide Matrixziele gegen die exakte Connector-Revision ausführen, Fehler erhalten,
alle erzeugten Matrixdateien einschließlich unversionierter Ausgaben vergleichen
und die ursprünglichen Connector- und Framework-Checkouts unverändert lassen.
Die Quick-Checks anschließend im ursprünglichen Connector-Checkout ausführen.

Die aktualisierte Nutzeranforderung verlangt außerdem null neue Issues,
akzeptierte Issues und Security Hotspots in der SonarQube-Cloud-Analyse des
aktuellen PR-Commits.

## Untersuchte Alternativen

Ein beliebiger Ausgabeordner verletzt den Checkout-Pfadvertrag des Generators.
Das nachträgliche Löschen eines Teilbaums könnte vorhandene Daten entfernen.
Eine gelockerte Archiverkennung würde tatsächlich unvollständige Ausgaben
verdecken. Ein privater Checkout der exakten Revision erhält den Generatorvertrag.

## Implementierungsentscheidung

`ci/tools/check-connector-test-matrix.py` führt die vorhandenen Erzeugungs- und
Freshness-Ziele in einem temporären lokalen Connector-Klon aus. Der geprüfte
Framework-Checkout dient als explizite Testquelle. Der Helfer vergleicht die
erzeugten Ausgaben zwischen den Läufen unter derselben privaten `VERIFIED_RUN_ID`
und entfernt den eigenen Klon. Die gebundene Lauf-ID verhindert zeitabhängige
Provenienzunterschiede zwischen den Aufrufen, ohne Berichtsinhalte zu
normalisieren oder auszunehmen. Danach
führt die Action ihren bestehenden Quick-Check aus. Die Quellergänzung bindet
den exakten neuen Action-Hash und erhält den unveränderlichen Migrations-Lock
sowie dessen ursprünglichen Hash.

Die Cloud-Analyse von `bf94aa7a73a0e893eeedfd5fd937452aa9f73576` meldete einen
Wartbarkeitshinweis, weil das Git-Argument `--ignore-submodules=all` dreimal als
Zeichenkette vorkam. Die Nachbesserung definiert dieses Argument einmal und nutzt
es an denselben drei Aufrufstellen. Das Verhalten der Git-Befehle und die
Repository-Grenzen bleiben dadurch erhalten.

## Geänderte Dateien und Tests

Die Änderung ergänzt den Helfer und `tests/ci_security/test_isolated_test_matrix.py`,
aktualisiert die Quick-Check-Action mit ihrer geprüften Quellergänzung und pflegt
den gepaarten Testing-Leitfaden sowie diesen Record. Das Definitionsarchiv wird
mit seinem bestehenden Tool um die 11 verfügbaren neuen Selbsttestdefinitionen
und den geänderten Hash des Action-Tests aktualisiert. Framework-CI entdeckt die
neuen Tests; die Connector-Standardauswahl bleibt bei 100 Fällen.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Zwei vorhandene Integritätstests für archivierte Berichte | 0 | Gepaarte reguläre Archivindizes, Teilausgaben, Quellregeln und strikte Fehler bei fehlenden Ausgaben bestanden. | Lokale gezielte Tests mit Python 3.12.14 |
| `tests.ci_security.test_isolated_test_matrix` | 0 | Alle 11 gezielten Fälle bestanden, einschließlich echter Git/Make-Fixtures, Fehlerweitergabe, unversionierter Abweichungen und Quellerhaltung. | Lokales Python 3.12.14 |
| `check-connector-test-matrix.py` mit archiviertem Connector-PR #462 | 0 | Beide vorhandenen Make-Ziele bestanden; alle 10 erwarteten Ausgaben blieben stabil; die ursprünglichen Checkouts blieben unverändert und der temporäre Klon wurde entfernt. | Parent `7027395f18c5367b4f30cd37d8525506db9be2c2` |
| Geschlossene Action-Quellprüfung | 0 | Alle 24 registrierten Integrationsquellen sind gültig; der unveränderliche Migrations-Lock bleibt unverändert. | Direkter Validator und unabhängiges Review |
| `make check-documentation` | 0 | Links, zweisprachige Variablen, Repository-Pfade und gepaarte Change Records bestanden. | Lokale gezielte Prüfungen |
| `update-inventory-bindings.py --check` | 0 | Vorhandene Quellbindungen ohne Änderung geprüft. | Connector-Inventar |
| `update-test-archive.py` und `--check` | 0 | Definitionsarchiv neu erzeugt und geprüft; der Inventar-Hash bleibt unverändert. | Framework-Definitionsarchiv |
| Festgelegtes Ruff 0.17.4 für Lint und Format | 0 | Beide geänderten CI-Security-Testdateien bestehen nach der Formatierung; ihre Python-ASTs bleiben gleich. | Lokal prüfsummenverifiziertes CI-Tool |
| Festgelegtes Pyright 1.1.414 mit `pyrightconfig.json` | 0 | Keine Fehler oder Warnungen im gesamten konfigurierten CI-Security-Umfang. | Lokal prüfsummenverifiziertes CI-Tool |

## Sicherheitsauswirkung

Die Framework-Identitätsprüfung beim Bootstrap und die Action-Abhängigkeitspins
bleiben erhalten. Die Quellergänzung authentifiziert exakte Action-Bytes. Sie
nimmt keinen Pfad aus und lockert die unveränderliche Migrationsbindung nicht.
Die Änderung beansprucht keine Connector-Sicherheitsbehebung oder Runtime-Freigabe.

## Dokumentation und Runtime-Evidenz

Die englischen und deutschen Testing-Leitfäden beschreiben die private
Matrixprüfung und die unveränderte Archivgrenze. Tests prüfen Orchestrierung
und Berichtskonsistenz. Sie erheben keine Connector-Host-Laufzeitevidenz.

## Nicht ausgeführte Prüfungen

Die historische Laufzeitmatrix wurde für diese Orchestrierungskorrektur nicht
ausgeführt. Lokale Checks nutzen das verfügbare Python 3.12.14. Das im Repository
festgelegte Python 3.15.2 bleibt Gegenstand der Hosted-CI. Das vollständige
Action-Pin-Unittest-Modul lässt sich lokal nicht laden, weil seine unveränderte
Abhängigkeit zur kanonischen Versionsprüfung neuere Python-Ausnahmesyntax nutzt.
Die direkte Prüfung aller 24 Action-Quellen bestand; Hosted-CI muss das gesamte
Modul ausführen. Der neueste Nutzerauftrag ersetzt die ursprüngliche
Sonar-Ausnahme: Der Cloud-Nachweis für den aktuellen Commit muss null Findings
zeigen.

## Einschränkungen und Restrisiko

Der konsumierende Connector-PR benötigt den exakt veröffentlichten
Framework-Commit in Gitlink, zentralem Revisions-Lock und Workflow-Referenzen.
Framework und Connector behalten getrennte Commits und PRs. Daraus folgt keine
Integration in einen Default-Branch.

## Finaler Diff- und Review-Status

Das unabhängige Quellreview fand keinen wesentlichen Blocker. Lokale Whitespace-
und Quellbindungsprüfungen bestanden. Der vorgemerkte Diff enthält die begrenzte
Framework-Implementierung mit Tests und gepaarter Dokumentation. Der Framework-PR
dokumentiert die veröffentlichten Revisionen und die Hosted-Checks des aktuellen
Commits.
