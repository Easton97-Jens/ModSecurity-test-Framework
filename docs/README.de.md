# Framework-Dokumentation

**Sprache:** [English](README.md) | Deutsch

## Anleitungen

| Aufgabe | Anleitung |
| --- | --- |
| Connector-Tests ausführen | [Test-Suite](connector-test-suite.de.md) und [Connector-Integration](connector-integration.de.md) |
| Testfälle definieren oder auswählen | [Katalog und Fälle](catalog-and-cases.de.md) und [Framework-Contract-API](framework-contract-api.de.md) |
| Ergebnisse einordnen | [Tests und Nachweise](testing-and-evidence.de.md) |
| Natives C/C++-Produkt ohne eingestellte Parent-Quellen zulassen | [Geschlossenes natives Quellprofil](testing/native-cpp-source-profile.de.md) |
| P1 bis P4 in jedem Modus, Protokoll und Log-Ziel prüfen | [Lebenszyklus-Matrix](testing/lifecycle-matrix.de.md) |
| Zuständigkeiten und Datenfluss verstehen | [Architektur](architecture.de.md) |
| Änderungen entwickeln oder prüfen | [Entwicklung](development.de.md) und [Änderungsnachverfolgbarkeit](change-traceability.de.md) |
| CI-Vertrauensgrenzen und Sicherheit pflegen | [CI-Sicherheitswerkzeuge](security/ci-security-tooling.de.md) und [GitHub-Actions-Workflow-Sicherheit](github-actions-workflow-security.de.md) |
| Eingabe oder Begriff nachschlagen | [Variablen und Platzhalter](reference/variables.de.md) und [Glossar](reference/glossary.de.md) |

## Generierte Ausgaben

Hier stehen die [Coverage- und Laufzeitberichte](testing/test-coverage-overview.de.md)
und die [Coverage-Zusammenfassung](../TEST-COVERAGE-SUMMARY.de.md) im
Repository-Root. Die Ausgaben über ihren Reportgenerator aktualisieren.

## Dokumentationschecks

```sh
make check-documentation
make check-test-matrix
```

Beide Sprachfassungen pflegen und beim Verschieben eines Themas die Links
anpassen. Für nichttriviale Änderungen einen Framework-eigenen
[Change Record](change-traceability.de.md) führen.
