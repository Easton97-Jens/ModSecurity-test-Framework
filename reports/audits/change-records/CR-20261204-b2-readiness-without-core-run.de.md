# Readiness-Berichte ohne Lauf des ausgewählten Kerns zulassen

**Sprache** | [English](CR-20261204-b2-readiness-without-core-run.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261204-b2-readiness-without-core-run |
| UTC-Datum | 2026-12-04 |
| Framework-Basisrevision | `4d49db8178d8707d44a2ece8c5e9388cdc51bd2b` |

## Motivation und Problemstellung

Review-Punkt B2: `reports/current/readiness(.de).md` und `reports/current/core-completion(.de).md` im Parent zitieren `PASS`-Ergebnisse des Laufs des ausgewählten Kerns vom 2026-07-12. `common/` und `connectors/` haben sich danach geändert, daher tragen die Berichte `status=stale`. Der Betreiber hat entschieden, den Kern vorerst nicht erneut auszuführen und die veraltete Evidenz stattdessen zu löschen.

`check-no-crs-doc-consistency.py` verlangt das Kernabschluss-Paar und für jeden Connector ein `PASS` in der Readiness-Tabelle. Ohne diese Änderung kann der Parent die veralteten Ergebnisse nicht entfernen: Die Prüfung scheitert am fehlenden Paar.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft zwei Dokumentationsprüfungen, die `make lint` im Parent ausführt, und ergänzt ein On-Demand-Testmodul. Produktcode, Harnesses, Workflows und Runtime-Evidenz bleiben unverändert.

## Akzeptanzkriterien

- Mit vorhandenem Kernabschluss-Paar verhalten sich beide Prüfungen wie bisher.
- Ohne das Paar liegt kein Lauf des ausgewählten Kerns vor: Jede Connector-Zeile in `reports/current/readiness.md` muss `NOT EXECUTED` und darf keine `PASS`-Zelle enthalten.
- Eine Datei des Paares ohne ihr Sprachgegenstück scheitert weiterhin.
- `check-remaining-connectors-claim-policy.py` verlangt `PASS` nur, solange der Kernabschlussbericht existiert.

## Untersuchte Alternativen

Die Berichte mit `status=stale` zu behalten, ist der aktuelle Zustand, den der Betreiber abgelehnt hat. Auch den Readiness-Bericht zu entfernen, würde die Claim-Grenze brechen, auf die beide Prüfungen und viele Dokumente bauen.

## Implementierungsentscheidung

- `core_completion_documents` liefert keine Dokumente und keine Run-ID, wenn keine Datei des Paares existiert.
- `check_connector_rows` wendet ohne das Paar die Regel „nur `NOT EXECUTED`“ an und mit dem Paar die bestehenden Regeln (acht `PASS`, `PASS`/`NOT EXECUTED`).
- Die Claim-Policy prüft anhand von `reports/current/core-completion.md`, ob `PASS` verlangt wird.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/documentation/check-no-crs-doc-consistency.py`
- `connector_suite/modsecurity_connector_ci/checks/connectors/all/check-remaining-connectors-claim-policy.py`
- Neu: `connector_suite/modsecurity_connector_tests/test_readiness_core_evidence.py` (5 Fälle, wie andere neue Module on demand).
- `connector_suite/reports/testing/test-selection-archive.generated.json`: neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_readiness_core_evidence` | 0 | 5 Tests OK | `b2stale` |
| Parent `make check-no-crs-doc-consistency` und `check-remaining-connectors-claim-policy` mit diesem Branch, Parent ohne Kernabschluss-Paar (B2-Branch) | 0 | PASS, ok | `b2stale` |
| Dasselbe, Parent mit dem Paar (`master` plus B5) | 0 | PASS, ok | `b2stale` |
| `check-no-crs-doc-consistency` mit Framework-`master` gegen den Parent ohne das Paar | 2 | scheitert am fehlenden Kernabschlussbericht, wie vor dieser Änderung erwartet | `b2stale` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` nach der Neuerzeugung | 0 | verifiziert, Archiv stimmt überein | n/a |
| SonarQube Cloud Runde 1: `python:S3776` (kognitive Komplexität 17 von 15) in `check_connector_rows`; die Zeilenregeln liegen jetzt in `check_row_with_core_run` und `check_row_without_core_run`, danach liefen die Unit-Tests und beide Parent-Prüfungen oben erneut | 0 | 5 Tests OK, PASS, ok | `b2stale` |

## Sicherheitsauswirkung

Zur Laufzeit keine. Die Prüfungen weisen weiterhin jedes `PASS` ab, das kein Kernabschlussbericht stützt; das Entfernen von Evidenz kann also keinen ungedeckten Runtime-Claim hinterlassen.

## Dokumentation und Runtime-Evidenz

Der Parent-Pull-Request löscht das Kernabschluss-Paar, setzt jede Readiness-Zeile auf `NOT EXECUTED` und stempelt die Berichte mit `status=none`. Es fand kein Runtime-Lauf statt.

## Nicht ausgeführte Prüfungen

Host-Runtime-Läufe und der Lauf des ausgewählten Kerns: Der Betreiber hat sie zurückgestellt.

## Einschränkungen und Restrisiko

Ein neuer Lauf des ausgewählten Kerns muss das Kernabschluss-Paar wieder anlegen; danach gelten die bestehenden Regeln unverändert.

## Finaler Diff- und Review-Status

Beide Prüfungen, das neue Testmodul und den Archiv-Digest gemeinsam prüfen.
