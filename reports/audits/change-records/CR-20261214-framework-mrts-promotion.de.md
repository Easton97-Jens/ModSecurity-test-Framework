# Change Record: CR-20261214-framework-mrts-promotion

**Sprache:** [English](CR-20261214-framework-mrts-promotion.md) | Deutsch

## Identität

| Field | Value |
| --- | --- |
| Change-ID | CR-20261214-framework-mrts-promotion |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation und Problemstellung

Die getrackte Coverage-Zusammenfassung wies den kompletten importierten MRTS-Bestand als pending aus (399 Fälle, 0 aktiv zum Zeitpunkt des Snapshots). Die Promotion importierter MRTS-Fälle berechnet der Importer: aktiv wird ein Fall nur, wenn sich Request, Erwartung und Regelklassifikation zuverlässig ableiten lassen. Regeln, die ausschließlich `REQUEST_FILENAME` matchen, galten als unzuverlässig, weil `REQUEST_FILENAME` in der Root-Collection-Liste des Importers fehlte; die negativen Pass-through-Sonden von MRTS `MRTS_061` blieben daher pending, obwohl Request und Erwartung vollständig berechnet sind.

## Betroffene Komponenten und Sicherheitsgrenzen

`ci/provisioning/import-mrts-cases.py` (Klassifikationsliste des Importers) und `ci/reporting/generate-case-matrix.py` (dieselbe duplizierte Collection-Konstante hinter der Tabelle „Coverage By Variable / Collection"). Beide Änderungen sind Ein-Zeilen-Ergänzungen von `REQUEST_FILENAME`. Parent-Connector-Code, Parent-Gitlink und MRTS-Pin bleiben unverändert. `tools/MRTS` blieb schreibgeschützt; die Paketaufbereitung nutzte eine aufgabeneigene Kopie (`mrts-pinned-copy`) unter dem aktiven Laufverzeichnis mit derselben Revision `488e75388d917615feecab91650c3278b9c78b1e` wie der Framework-Gitlink.

## Akzeptanzkriterien

- Der native `make mrts-import`-Ablauf läuft durch und berechnet Status, statt sie zu erzwingen.
- Nur Fälle mit vollständig berechnetem Request, Erwartung und Klassifikation werden aktiv; jeder andere importierte Fall bleibt pending mit dokumentiertem Grund.
- Die Collection-Tabelle der generierten Berichte kann `REQUEST_FILENAME`-Zählungen ausgeben, sobald with-mrts-Fälle diese Variable tragen.
- Kein getrackter generierter Bericht wird durch diese Änderung regeneriert.

## Untersuchte Alternativen

`--case-status active` wurde verworfen: er würde alle 379 nicht vollständig klassifizierten Fälle aktiv markieren und ist unredlich. Ein Klassifikations-Overlay wurde verworfen: Overlays dürfen `variables` und `status` nicht setzen (semantische Schlüssel sind verboten). Ein abgeleiteter Deny-Status für disruptive MRTS-Regeln ohne `status:` wurde verworfen: er würde Erwartungen erfinden, die in der MRTS-Evidenz nicht stehen. Das Zurücknehmen der Generator-Zeile wurde verworfen: die duplizierte Konstante würde auseinanderlaufen und `REQUEST_FILENAME` würde still aus der with-mrts-Coverage-Tabelle fallen.

## Implementierungsentscheidung

`REQUEST_FILENAME` in beiden `ROOT_COLLECTIONS`-Listen ergänzen, damit der Importer rein auf REQUEST_FILENAME basierende Regeln als zuverlässig klassifiziert und der Matrix-Generator dieselbe Collection zählt. Keine Änderung an OUTPUT_ROOT oder am Generator-Ablauf; generierte Berichte wurden nur innerhalb einer aufgabeneigenen Kopie im Laufverzeichnis erzeugt.

## Geänderte Dateien und Tests

`ci/provisioning/import-mrts-cases.py`, `ci/reporting/generate-case-matrix.py` (je eine Zeile), der neue Regressionstest `test_request_filename_rule_with_no_expect_ids_imports_active` in `tests/security_regression/test_mrts_import_integrity.py` und dieser zweisprachige Nachweis. Die beförderte Gruppe sind die vier negativen Sonden von MRTS `MRTS_061` für die Regel-IDs 100148-100151 (Phasen 1-4), jeweils mit erwartetem HTTP 200 / Intervention pass und gepinnter Regel-ID.

## Befehle und Ergebnisse

`make mrts-import` (laufbezogener BUILD_ROOT) importierte 383 upstream-config-tests-Fälle: 4 aktiv, 379 pending. `python -m unittest tests.security_regression.test_mrts_import_integrity tests.security_regression.test_import_mrts_cases_sonar` lief 15 Tests, OK. `make quick-check` bestand, einschließlich `check-mrts-importer.py` (`{"imported": 4, "status": "pass"}`) und `git diff --check`. Ruff über die geänderten Dateien meldet nur die fünf bestehenden E402-Befunde, die an HEAD identisch sind. Ein with-mrts-`make generate-test-matrix`-Render innerhalb der Klon-Kopie zeigte `REQUEST_FILENAME | 16` in der Collection-Tabelle und eine MRTS-Quellzusammenfassung mit 4 aktiv / 379 pending / 4 runtime-executable.

## Sicherheitsauswirkung

Kein Check wird verstummt oder abgeschwächt. Der Importer bleibt konservativ: 379 Fälle bleiben pending, überwiegend weil MRTS-Regeln `deny` ohne explizites `status:` tragen und sich der erwartete HTTP-Status aus der generierten Evidenz nicht ableiten lässt. Promotion wird berechnet, nie erzwungen.

## Dokumentation und Runtime-Evidenz

Die getrackten generierten Berichte (`docs/testing/generated/*`, `TEST-COVERAGE-SUMMARY.md`) wurden hier bewusst nicht regeneriert; die parallele Coverage-Summary-Änderung besitzt die nächste Regeneration. Das Render-Validate nutzte nur eine aufgabeneigene Kopie im Laufverzeichnis. „Aktiv" bedeutet hier berechneter Importer-Status plus Standard-Runtime-Smoke-Tauglichkeit; für die vier beförderten Fälle wird kein Host-Runtime-PASS behauptet.

## Nicht ausgeführte Prüfungen

`make test-mrts-matrix`, Connector-Smokes und jede Host-Runtime-Ausführung wurden nicht ausgeführt: kein Connector-Code änderte sich, und Host-Evidenz bleibt connector-eigen. Vollständige CI und native Sonar-Builds stehen aus.

## Einschränkungen und Restrisiko

Die Konfliktfläche mit der parallelen Coverage-Summary-Regeneration beschränkt sich auf die eine `generate-case-matrix.py`-Zeile; Minderung: diese Änderung regeneriert keinen getrackten Output, der Schnitt ist also eine Ein-Zeilen-Vereinigung, falls beide landen. Die beförderte Gruppe ist bewusst klein; die weiteren 379 pending-Fälle erfordern entweder MRTS-Regeln mit explizitem `status:` oder eine geprüfte Importer-Entscheidung zu statuslosen Deny-Regeln. Die aufgabeneigene Klon-Kopie und Paketkopien bleiben außerhalb des Git-Worktree.

## Finaler Diff- und Review-Status

Committed auf `claude/fw-mrts-promotion-20261214` (1de05add). Nachdem die Digest-Sweep-Änderungen auf master gelandet waren, wurde master ohne Rebase und ohne Force-Push in den Branch gemerged; die beiden Inventory-/Archive-Digest-Artefakte wurden gegen den gemergten Baum kanonisch neu abgeleitet (`update-inventory-bindings.py --apply`, danach Regeneration des Test-Selection-Archivs; beide `--check`-Modi bestanden). Review steht aus; kein Merge nach master, keine Parent-Änderung.
