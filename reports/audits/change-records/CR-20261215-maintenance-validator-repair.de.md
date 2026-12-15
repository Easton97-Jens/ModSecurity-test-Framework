# Change Record: CR-20261215-maintenance-validator-repair

**Sprache:** [English](CR-20261215-maintenance-validator-repair.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261215-maintenance-validator-repair |
| UTC-Datum | 2026-12-15 |
| Framework-Basisrevision | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |
| Issue oder Pull Request | [Framework #302](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/302) |

## Motivation und Problemstellung

Der Parent-Python-Updater [49430967127](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/49430967127) meldete eine veraltete freigegebene SHA-256-Prüfsumme für den geschützten Lighttpd-Workflow und nicht unterstützte Shell-Quotes im No-CRS-Provisionierungsschritt. Die erste PR-CI fand außerdem einen veralteten No-CRS-Quelländerungseintrag und nicht vorlagenkonforme Change-Record-Überschriften.

## Betroffene Komponenten und Sicherheitsgrenzen

Python-Versionsvalidator, No-CRS-Provisionierungsaction, geschlossene Connector-Quellmigrationsautorität, deren Tests und abgeleitete Nachweise. Runner-, Berechtigungs-, Action-SHA-, Pfad- und unveränderliche Migrationsgrenzen bleiben erhalten.

## Akzeptanzkriterien

Die gehärtete Lighttpd-Quelle und die exakt geänderte No-CRS-Quelle müssen ihre unabhängigen Verträge erfüllen. CR und LF werden weiterhin abgelehnt. Alle 24 registrierten Quellen müssen validieren; veränderte Bytes werden abgelehnt. Die Testauswahl bleibt unverändert, und der zweisprachige Change Record entspricht der Vorlage.

## Untersuchte Alternativen

Eine Ausnahme für die Action oder das Umschreiben des unveränderlichen Migrationslocks würde die freigegebene Grenze schwächen. Eine Parsererweiterung nur für diese Shell-Schreibweise würde zusätzliche Komplexität schaffen. Beides wird nicht verwendet.

## Implementierungsentscheidung

Den bereits in Framework #276 gehärteten exakten Workflow binden und den vollständigen unabhängigen Quellvertrag erhalten. CR/LF mit parserkompatibler Shell-Syntax ablehnen. Die alte Mutation an den aktuellen Interpreter-Aufruf mit -P anpassen und den tatsächlichen Provisionierungsschritt testen. Die exakte neue No-CRS-SHA-256-Prüfsumme als Quelländerung mit dem ursprünglichen unveränderlichen Baseline-Anker dokumentieren. Nur betroffene Inventar- und Archivdigests regenerieren.

## Geänderte Dateien und Tests

No-CRS-Action, Python-Vertragsprüfung und Regressionstest, `ci/checks/security/connector_action_pins.py`, `tests/ci_security/test_connector_action_pins.py`, Aktivfallinventar, Testauswahlarchiv und dieser zweisprachige Record.

## Befehle und Ergebnisse

Erste isolierte Quellprüfung: ursprünglichen Shell-Fehler reproduziert, drei zusammengesetzte No-CRS-Jobs validiert, SHA-256 des gehärteten Workflows bestätigt, unabhängigen Quellvertrag bestanden, zwei Digest-Mutationen abgelehnt, sechs Bash-Pfadfälle bestanden und Python-Quellen kompiliert. Isolierte Folgeprüfungen prüfen den unveränderten Migrationslock, alle 24 registrierten Quelldigests, den neuen Quelländerungseintrag und den tatsächlichen Change-Record-Checker. Die Archivdigest-Regenerierung erhält Definitionen und Testauswahl. GitHub-CI ist die abschließende Integrationsprüfung.

## Sicherheitsauswirkung

Keine Berechtigung, Validierung oder Qualitätsgrenze abgeschwächt. Die freigegebene Quelländerung erhält den unveränderlichen Migrationsanker; keine Action und kein Job wird von der Prüfung ausgenommen. Kein MRTS- oder Gitlink-Update.

## Dokumentation und Runtime-Evidenz

Der zweisprachige Record dokumentiert beide Wartungsfehler und ihre Korrekturen. Quell- und Shell-Prüfungen liefern gezielte Evidenz, keine vollständige native Runtime-Abnahme.

## Nicht ausgeführte Prüfungen

RTK-/Projektumgebung des Operators und vollständige native CI-Prüfungen standen im isolierten Scratch-Baum nicht zur Verfügung. GitHub Actions muss die gesamte Änderung verifizieren.

## Einschränkungen und Restrisiko

Nach geprüfter Framework-Integration muss der separate Parent-Submodul-Updater den Pin übernehmen, bevor der ursprüngliche Python-Wartungsworkflow auf master erneut ausgeführt wird.

## Finaler Diff- und Review-Status

Die Folgekorrektur behebt die ursprünglichen PR-Lintfehler ohne Änderung der Testauswahl und ohne Merge. Der PR bleibt für CI und Review geöffnet.
