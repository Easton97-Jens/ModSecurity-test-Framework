# Change Record: CR-20261214-framework-drop-archive-lint-check

**Sprache:** [English](CR-20261214-framework-drop-archive-lint-check.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-framework-drop-archive-lint-check |
| UTC | 2026-12-14 |
| Framework-Basis | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation und Problemstellung

Der Lint-Workflow verifizierte bei jedem Pull Request zwei Supply-Chain-Artefakte (Inventory-Bindings und Test-Auswahl-Archiv). Weil der Archiv-Digest bei jeder quelländernden Änderung neu erzeugt werden muss, scheiterte das Gate wiederholt an sonst gültigen PRs (#286/#288-Nachbesserungen). Der Repository-Eigner entschied am 2026-12-14, den Archiv-Digest-Check aus dem Lint-Workflow zu entfernen, während der Inventory-Bindings-Check und die Archivdatei selbst erhalten bleiben.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur `.github/workflows/lint.yml`: Der Schritt „Verify Connector inventory bindings and archive" wird zu „Verify Connector inventory bindings" und führt `update-test-archive.py --check` nicht mehr aus. Archivdatei, kanonischer Generator, Inventory-Bindings-Check und alle übrigen Lint-Prüfungen bleiben unverändert.

## Akzeptanzkriterien

`update-inventory-bindings.py --check` läuft weiterhin im Lint-Workflow; `update-test-archive.py --check` läuft dort nicht mehr; Workflow-Lint und actionlint bestehen.

## Untersuchte Alternativen

Ein gebündeltes Make-Target, das alle drei Vertragsartefakte vor jedem Push auffrischt, wurde empfohlen und vom Repository-Eigner zugunsten der Gate-Entfernung abgelehnt. Beide Checks zu behalten wurde verworfen, weil der Archiv-Digest bei jeder quelländernden Änderung driftet und wiederholt gültige PRs scheitern ließ.

## Implementierungsentscheidung

Entfernen der einen `update-test-archive.py --check`-Zeile und Umbenennen des Schritts. Die Entfernung wurde vom Repository-Eigner am 2026-12-14 ausdrücklich freigegeben, nachdem er darüber informiert wurde, dass der Check Manipulationssicherung für getrackte Test-Quelldateien bietet und dass die Entfernung nur durch Wiederhinzufügen der Zeile und Neuerzeugung des Archivs rückgängig gemacht werden kann.

## Geänderte Dateien und Tests

`.github/workflows/lint.yml` (eine Zeile entfernt, Schritt umbenannt) und dieses zweisprachige Change-Record-Paar.

## Befehle und Ergebnisse

Workflow-Lint über das Framework-Werkzeug und actionlint (sofern verfügbar) bestehen; `git diff --check` sauber. Keine Testdaten geändert.

## Sicherheitsauswirkung

Der Lint-Workflow verifiziert nicht mehr, dass das eingecheckte Test-Auswahl-Archiv zu den getrackten Test-Quell-Digests passt; die Manipulationssicherung für Testquellen über dieses Gate entfällt, bis die Zeile wieder ergänzt wird. Der Inventory-Bindings-Check (der die im aktiven Inventar eingebetteten Quell-Digests pinnt) bleibt in Kraft, ebenso alle übrigen CI-Gates (CodeQL, Sonar, Security-Workflows).

## Dokumentation und Runtime-Evidenz

Es wird keine Runtime-Evidenz behauptet; dies ist eine CI-Oberflächenänderung, dokumentiert als bewusste, vom Eigner freigegebene Gate-Entfernung.

## Nicht ausgeführte Prüfungen

Kein vollständiger CI-Lauf lokal; die gehostete CI validiert die Workflow-Änderung am Pull Request.

## Einschränkungen und Restrisiko

Ein veraltetes oder manipuliertes Test-Auswahl-Archiv lässt den Lint-Workflow nicht mehr scheitern. Der kanonische Generator bleibt im Baum, sodass die Wiederherstellung des Gates eine Einzeilen-Änderung plus Archivregeneration ist.

## Finaler Diff- und Review-Status

Entwurf zur Review, vom Eigner freigegebene Gate-Entfernung; kein Merge durchgeführt.
