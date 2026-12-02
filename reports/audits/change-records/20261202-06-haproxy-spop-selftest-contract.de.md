# SPOP-Cleanup-Tests mit erhaltenen nativen Definitionen verbinden

**Sprache:** Deutsch | [English](20261202-06-haproxy-spop-selftest-contract.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-06-haproxy-spop-selftest-contract |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `3273076` |
| Issue oder Pull Request | Lokale Fortsetzung; kein PR erstellt |

## Motivation und Problemstellung

Vier bestehende On-Demand-SPOP-Cleanup-Prüfungen scheiterten gegen die aktuelle externe Parent-Revision `d056959c8c6ee7ff79d816ed6932481c0b58b963`. Die Prüfungen lasen und inkludierten weiterhin nur die Produkt-C-Datei, nachdem native Selbsttestdefinitionen ins Framework verschoben worden waren. Fehlende Metadatenhelfer verursachten drei Kompilierfehler; eine strukturelle Cleanup-Prüfung fand `run_self_test` nicht mehr. Dieselben Fehler sind auf unverändertem Framework-master `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` reproduzierbar.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigener On-Demand-Python-Test und generiertes Testarchiv. Der native Runner verbindet bereits die externe Produkt-C-Quelle mit den erhaltenen Framework-Definitionen. Parent-Produktquelle und Gitlink bleiben unverändert; MRTS bleibt nur lesbar.

## Akzeptanzkriterien

Alle sechs bestehenden Methoden müssen mit den erhaltenen Definitionen bestehen und jede Cleanup-Assertion sowie strikte C17-Compilerflags erhalten. Erfolg, wiederholtes Cleanup, partieller Cleanup-Fehler und Metadaten-Eigentumskollisionen bleiben ausführbar geprüft. Die aktive Auswahl bleibt unverändert.

## Untersuchte Alternativen

Das Wiederherstellen der Selbsttesthelfer in Produkt-C würde die beabsichtigte Eigentumstrennung zurücknehmen. Das Entfernen fehlgeschlagener Assertions oder Abschalten von Compilerwarnungen würde nützliche Cleanup-Prüfungen beseitigen. Der aktuelle native Runner liefert den korrekten Include-Vertrag.

## Implementierungsentscheidung

Jeder kompilierte Harness inkludiert Produkt-C und danach die Framework-eigene native `.inc`, entsprechend der Übersetzungseinheit des Runners. Eine Referenz auf den erhaltenen Kommandoeinstieg erhält den gesamten statischen Definitionsgraphen unter `-Werror` als benutzt, ohne den Host-Selbsttest auszuführen. Die strukturelle Cleanup-Methode liest die erhaltene `.inc`; ihre Assertions bleiben unverändert.

## Geänderte Dateien und Tests

`test_haproxy_spop_selftest_cleanup_contract.py`, das generierte Testauswahlarchiv und dieses EN/DE-Paar. Keine Testmethode wird ergänzt oder entfernt. Die drei kompilierten Methoden regressieren unmittelbar die fehlende Verbindung zu erhaltenen Definitionen und führen weiterhin Metadaten-Cleanup und Kollisionsverhalten aus.

## Befehle und Ergebnisse

Explizite On-Demand-Unittest-Ausführung über RTK mit Framework-eigener Umgebung: 6 Tests PASS, 0 Skips, Exit 0 in 3,995 Sekunden. Die Tests kompilieren C17 mit `-Wall -Wextra -Werror` und führen alle drei Harnesses aus. Native Archiverzeugung/-prüfung, Dokumentations- und Diffprüfungen stehen im externen Ausführungsbericht `chat05-spop-selftest-20261202`.

## Sicherheitsauswirkung

Cleanup-Assertions, Fehlerweitergabe, Dateieigentumsprüfungen und Compilerwarnungen bleiben aktiv. Diese Korrektur verbindet bestehende Prüfungen mit ihrem heutigen Eigentümer; sie ändert keine Runtime- oder Evidenzpromotion.

## Dokumentation und Runtime-Evidenz

Dieser Record hat einen vollständigen englischen Begleiter. Es handelt sich um kompilierte Regressionen und strukturelle Prüfungen; eine neue Connector-Hostausführung oder P1–P4-Abnahme wird nicht behauptet.

## Nicht ausgeführte Prüfungen

Dieser Worker führte keine Hostruntime, vollständige aktive Suite, lokalen Sonar-Scan/Hooks, Remote-Push, PR, Cloud-Analyse oder Merge aus. Lokaler Sonar-Scan/Hooks wurden für die laufende Implementierung ausgenommen.

## Einschränkungen und Restrisiko

Das Modul bleibt On-Demand. Sein PASS prüft die erhaltenen Metadaten-Cleanup-Verträge gegen die bereitgestellte aktuelle Produktquelle und qualifiziert nicht den gesamten SPOP-Lifecycle. Gemeinsame und Runtime-Validierung bleiben bei der Koordination.

## Finaler Diff- und Review-Status

Die isolierte Fortsetzung begrenzt sich auf den verantworteten Framework-Test, das generierte Archiv und gepaarte Records. Finale Prüfungen und exakter lokaler Commit stehen im externen Bericht; Integration und Auslieferung bleiben bei der Koordination.
