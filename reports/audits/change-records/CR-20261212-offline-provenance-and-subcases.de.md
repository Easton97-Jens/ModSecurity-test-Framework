# Offline-Provenienz, Teilfälle und Lighttpd-Namespace-Quellgrenze prüfen

**Sprache** | [English](CR-20261212-offline-provenance-and-subcases.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-offline-provenance-and-subcases |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `b24dbe7981f9e067e9f1445f165ff5819668b7da` |

## Motivation und Problemstellung

Elf registrierte Offline-Workflow-Selektoren konnten nach Einrichtung des
Prozess-Guards keinen Framework-Workflow lesen: `framework_revision()`
startete Git bei jedem Aufruf. Zwei weitere Selektoren deklarierten weniger
Teilfälle als tatsächlich liefen: der Lighttpd-Diagnosetest vier statt zwei,
der native Sonar-Workflow-Mutationstest 27 statt 20.
Der geschützte Lighttpd-Namespace-Lauf `48982481737` stoppte danach mit
`runtime.source_symlink`: seine Schlussprüfung erfasste auch neun Symlinks im
vertrauenswürdigen Framework-Checkout, obwohl der Parent-Kandidat keine hat.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Kontext, Offline-Kind-Bootstrap, Lighttpd-Namespace-Workflow und
Helper, gezielte Tests, aktives Inventar und generiertes Spezialarchiv ändern
sich. Parent-Connector und Publisher bleiben getrennt. Der Offline-Prozess-
und Netzwerk-Guard bleibt unverändert.

## Akzeptanzkriterien

Jedes Offline-Kind prüft den angeforderten Framework-Checkout vor dem Guard
frisch; spätere Lesezugriffe auf dieselbe Identität brauchen keinen Prozess.
Andere Wurzeln oder angeforderte Revisionen dürfen keinen Cacheeintrag
übernehmen. Jeder beobachtete Lighttpd- und native Sonar-Mutationsteilfall
besitzt eine stabile, geprüfte Inventar-ID.
Der geschützte Workflow muss jeden Kandidaten-Symlink ablehnen und darf nur den
exakten, verifizierten vertrauenswürdigen Framework-Unterbaum zulassen.
Python-Imports dürfen den Kandidaten-Arbeitsordner auch in Namespace-
Kindinterpretern nicht verwenden.

## Untersuchte Alternativen

Git unter dem Offline-Guard zuzulassen würde die Isolation schwächen. Nur
`expected_subtests` zu erhöhen würde fehlende Fallidentitäten verdecken.

## Implementierungsentscheidung

Nur erfolgreiche Framework-Git-Prüfungen nach aufgelöster Wurzel und
angeforderter Revision cachen; für die Bootstrap-Prüfung den Cache leeren.
Allen beobachteten Varianten explizite `inventory_case_id` zuweisen. Die
vorhandenen Lighttpd-Anchor-IDs bleiben; zwei Delegations- und sieben native
Sonar-IDs kommen hinzu. Anschließend indexierte Quelldigests und Spezialarchiv
mit den Generatoren aktualisieren.
Den gesamten Kandidaten vor Materialisierung des vertrauenswürdigen Frameworks
auf Symlinks prüfen und unmittelbar vor Teststart erneut prüfen; bei der zweiten
Prüfung nur dessen exakten, verifizierten Unterbaum ausnehmen. Den Test aus dem
Framework-Verzeichnis mit Python `-P` und `PYTHONSAFEPATH=1` starten; die
Safe-Path-Einstellung auch in die bereinigte Kindumgebung übernehmen.
Die exakten geänderten Workflow-Bytes mit einem geprüften Current-Source-Digest
an den unveränderlichen Connector-Integrations-Snapshot binden. Weder den
Snapshot ändern noch eine unbeschränkte Workflow-Ausnahme einführen.

## Geänderte Dateien und Tests

`connector_context.py`, `active_test_inventory.py`, gezielte Cache-/Bootstrap-
Tests, Lighttpd- und native Sonar-Tests, `active-cases.json` und
`test-selection-archive.generated.json` ändern sich gemeinsam.
Der geschützte Lighttpd-Namespace-Workflow, sein Vertragstest sowie der
Fixture-Helper und dessen Test ändern sich ebenfalls.
Die Connector-Integrationsautorität und ihr Exakt-Digest-Regressionstest ändern
sich ebenfalls.

## Befehle und Ergebnisse

Sieben gezielte Cache-/Bootstrap-Regressionen bestanden. Der offizielle
Dispatcher beendete 12/12 Selektoren und 79/79 expandierte Fälle ohne
unerfasste ID. `make check-active-inventory` bestand: 80 Standardselektoren/100
Fälle und 1151 On-Demand-Selektoren/2639 Fälle; das Spezialarchiv stimmte.
Dies sind diagnostische Ergebnisse auf einem geänderten Framework-Arbeitsbaum,
keine Prüfung einer sauberen PR-Revision.
Drei gezielte Namespace-Workflow-/Helper-Verträge bestanden nach der Änderung.
Alle 16 Namespace-Vertragstests bestanden nach Ersatz einer veralteten
Quelltext-Schreibweisenprüfung durch einen semantischen `/tmp`-Pfadvergleich.
Das erste `scaffold-lint` auf dem aktuellen Head scheiterte, weil die
Integrationsautorität noch den Baseline-Workflow-Digest erwartete. Der geänderte
Digest ist nun an diesen Change Record gebunden; Canonical-Pin-Lint und
Regressionstests müssen auf dem neuen Head bestehen.
Der oben genannte geschützte Lauf scheiterte vor dem Fixture und ist kein
Hostbeleg.

## Sicherheitsauswirkung

Der Offline-Guard sperrt weiterhin ungeprüfte Prozess- und Netzwerkeffekte.
Die Framework-Identität wird davor geprüft. Teilfall-IDs werden gegen das
exakte geordnete Inventar geprüft, nicht aus einer Anzahl abgeleitet.
Das vollständige Kandidaten-Symlink-Verbot bleibt vor der vertrauenswürdigen
Materialisierung bestehen. Nur der verifizierte vertrauenswürdige Unterbaum
wird aus der Schlussprüfung ausgenommen. Safe-Path-Einstellungen verhindern
Python-Imports aus dem Kandidatenverzeichnis.

## Dokumentation und Runtime-Evidenz

Laufbezogene Dispatcher-Logs und das Summary bleiben außerhalb von Git.
Diese Änderung liefert Test- und Katalogbelege, keine Host-Runtime-Abnahme.
Der exakte geschützte Lauf ist oben genannt; die korrigierte Callee benötigt
nach Integration einen neuen Dispatch vom geschützten Master.

## Nicht ausgeführte Prüfungen

Die gesamte 987-Selektor-Offline-Partition und die H1-/H2-/H3-Hostinventare
wurden auf einer final gelieferten Revision noch nicht erneut ausgeführt.
Das geschützte Namespace-Fixture bestand auf dieser neuen Workflow-Revision
noch nicht.

## Einschränkungen und Restrisiko

Eine HEAD-Änderung im selben Prozess bei gleicher Wurzel und angeforderter
Revision wird erst bei der nächsten expliziten frischen Validierung erkannt.
Das Offline-Kind validiert vor seinem Prozess-Guard frisch. Parent-Integration
und finale Prüfung des exakten Heads bleiben offen.

## Finaler Diff- und Review-Status

Der gezielte Diff und der quellgebundene Katalog wurden geprüft; eine getrennte
lesende Sicherheitsprüfung fand keinen konkreten Fehler. PR-Checks und Prüfung
auf sauberem Head bleiben vor Lieferung erforderlich.
