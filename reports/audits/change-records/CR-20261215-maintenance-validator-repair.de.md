# Change Record: CR-20261215-maintenance-validator-repair

**Sprache:** [English](CR-20261215-maintenance-validator-repair.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | CR-20261215-maintenance-validator-repair |
| Basisrevision | `f6db24d6ff9a0dfcc0206f6f6682a733b0fb48d6` |
| Datum (UTC) | 2026-12-15 |

## Problem, Entscheidung und Akzeptanz

Der Parent-Python-Updater #49430967127 meldete einen veralteten SHA-256-Pin des geschützten Lighttpd-Workflows und eine nicht unterstützte Shell-Quote im No-CRS-Provisionierungsschritt. Die Prüfsumme bindet nun den bereits in Framework #276 gehärteten exakten Workflow; die separate vollständige Quellvertragsprüfung bleibt aktiv. Die CR/LF-Prüfung verwendet eine mit dem bestehenden statischen Parser kompatible Bash-Syntax und lehnt weiterhin beide Steuerzeichen ab. Der veraltete Mutations-String im Python-Test verwendet jetzt den aktuellen Interpreter-Aufruf mit -P. Der Test prüft auch den tatsächlichen Provisionierungsschritt. Zwei bestehende Inventar-Hashfelder sowie zugehörige Archivdigests werden aus den geänderten Quellen abgeleitet; die Auswahl der Tests bleibt unverändert.

## Ausgeführte Prüfungen

Isolierte Quellprüfung: ursprünglicher Shell-Fehler reproduziert; alle drei tatsächlich zusammengesetzten No-CRS-Jobs ohne Python-Vertragsverletzung; SHA-256 stimmt mit der gehärteten Quelle überein; dedizierter Lighttpd-Quellvertrag ohne Verletzung; zwei Mutationen per Digest abgelehnt; sechs Bash-Pfadfälle (CR, LF und gültige Pfade) bestanden. Die Generator-Helfer bestätigen die zwei Digest-Slots und unveränderte Definitionen. Python-Syntaxprüfung bestanden.

## Sicherheitswirkung und Grenzen

Keine Berechtigung, Qualitätsgrenze oder Validierung abgeschwächt. Kein MRTS- oder Gitlink-Update. Die RTK-/Projektumgebung und vollständige native CI-Prüfung standen hier nicht zur Verfügung; die Belege stammen aus einem isolierten Scratch-Quellbaum. Draft-PR; kein Merge. Nach geprüftem Framework-Merge ist der separate Parent-Submodul-Updater erforderlich.
