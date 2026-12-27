# Change Record: CR-20261214-pr-workflow-concurrency

**Sprache:** [English](CR-20261214-pr-workflow-concurrency.md) | Deutsch

## Identität

| Field | Value |
| --- | --- |
| Change-ID | CR-20261214-pr-workflow-concurrency |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation und Problemstellung

Ein Push in einen offenen PR konnte bei drei Framework-Workflows sowohl einen Push- als auch einen PR-Lauf starten.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur Framework-PR-Trigger und Nebenläufigkeit. Rechte, Schritte, geschützte wiederverwendbare Workflows, Parent, Submodul-Pins und MRTS bleiben unverändert.

## Akzeptanzkriterien

Pro passender PR-Aktualisierung ein automatischer Start. Ein neuer Lauf ersetzt ältere Läufe desselben Workflows und PRs. Andere PRs, Pushes auf master, Zeitpläne und manuelle Starts bleiben getrennt.

## Untersuchte Alternativen

Rein manuelle Prüfungen würden neue Commits ohne erforderliche Checks lassen. Ein repo-weiter Schlüssel könnte andere Workflows oder PRs abbrechen.

## Implementierungsentscheidung

pull_request beibehalten, doppelte Push-Trigger auf master begrenzen und je Workflow nach PR-Nummer gruppieren. Andere Ereignisse erhalten Lauf-ID und Versuch als Schlüssel. Der boolesche Abbruchwert erhält den Framework-Vertrag.

## Geänderte Dateien und Tests

13 PR-Workflow-YAML-Dateien und dieser zweisprachige Nachweis. Die drei Doppelstarts betrafen lint, test-common und five-connectors-with-crs-no-mrts-contract.

## Befehle und Ergebnisse

Actionlint 1.7.12 bestand für alle 13 Dateien (Workflow-Validierung ohne ShellCheck und Pyflakes). YAML-Vergleich bestätigt unveränderte restliche Trigger, Jobs und Rechte. CI-Sicherheitsvertrag bestanden.

## Sicherheitsauswirkung

Keine Security-Remediation. CodeQL, Scorecard, Secrets, Dependency-Prüfungen und alle übrigen PR-Checks bleiben aktiv. Geschützte wiederverwendbare Workflows bleiben unangetastet.

## Dokumentation und Runtime-Evidenz

Kein Abbruch auf GitHub beobachtet und keine Laufzeitfreigabe behauptet.

## Nicht ausgeführte Prüfungen

Kein Live-Test mit zwei Pushes, kein vollständiger Framework-CI-Lauf und kein Deployment für den Entwurf.

## Einschränkungen und Restrisiko

Nur Läufe derselben Gruppe können sich abbrechen. Ältere Läufe mit der alten Konfiguration können bis zur Aktivierung einen anderen Schlüssel haben.

## Finaler Diff- und Review-Status

Entwurf zur Review. Whitespace, Struktur und Regeln geprüft. Kein Merge oder Parent-Eingriff.
