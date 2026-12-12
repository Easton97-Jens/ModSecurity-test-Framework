# Workflow-Umgebung in lokalen Updater-Tests verwenden

**Sprache:** [English](CR-20261212-updater-workflow-env.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-updater-workflow-env |
| Datum (UTC) | 2026-12-12 |
| Framework-Basis | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation und Entscheidung

Die lokalen Git-Tests lesen je einen Shell-Schritt aus dem Parent-Workflow `Update submodules`. GitHub Actions startet diese Schritte mit der Workflow-Umgebung. Resolver- und Checkout-Tests übernehmen dieselbe Umgebung. Die Fixtures geben weiterhin die lokalen Repositorypfade, simulierten Antworten und Ausgabedateien vor. Damit prüfen die Tests gemeinsam verwendete Workflow-Konstanten aus ihrer Deklaration.

## Abnahme und Evidenz

Alle 13 Tests in `modsecurity_connector_tests.test_update_submodules_local_git` bestanden gegen Parent `dae4edfa28b4be2e722bfc56b7a016df58c4ef53` und gegen den lokalen Parent-Vorschlag mit gemeinsamen Konstanten. Beide Läufe enthielten die Negativkontrollen für Remote-Refs, Kandidatenabstammung und Publisher-Identität. `git diff --check` bestand.

Die Änderung betrifft den Framework-Testaufbau. Fixtures verwenden weiterhin lokale Git-Eingaben. Publisher-Tests verwenden schreibgeschützte Stubs. Laufzeitbelege am Produkthost stehen außerhalb dieser lokalen Tests. Framework-CI und Sonar auf dem exakten Head werden im Pull Request geprüft.
