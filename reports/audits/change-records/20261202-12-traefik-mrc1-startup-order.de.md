# Änderungsnachweis

**Sprache:** Deutsch | [English](20261202-12-traefik-mrc1-startup-order.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-12-traefik-mrc1-startup-order |
| UTC date | 2026-12-02 |
| Framework base revision | 1de65737668b878bff8cbec9cb46acc8f56c25c1 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation und Problemstellung

Der kanonische MRC1-Start wartete vor dem Traefik-Start auf den Response-Companion. Dessen Listener entsteht erst nach einer erlaubten Autorisierung; die Readiness-Anfrage konnte ihn deshalb nicht erzeugen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Traefik-Runner und Startregression. Parent-Quellcode/Gitlink unverändert; MRTS bleibt schreibgeschützt. Private Provenienzprüfung und Cleanup bleiben durchgesetzt.

## Akzeptanzkriterien

Eager-Provenienz vor Hoststart prüfen, danach Route-Readiness vor dem verzögerten Companion prüfen. Die Regression muss die alte Reihenfolge ablehnen und zugehörige MRC1-Prüfungen müssen bestehen.

## Untersuchte Alternativen

Ein sofortiger Companion-Start im Parent würde den Produktlebenszyklus ändern. Das Entfernen der bestehenden Prüfung nach Readiness würde die Bereitschaftsprüfung schwächen.

## Implementierungsentscheidung

Nur das Companion-Warten vor Hoststart entfernen; Eager-Provenienzprüfung/Receipt und Companion-Prüfung nach der Route beibehalten. Keine öffentliche Konfigurationsänderung.

## Geänderte Dateien und Tests

`runtime_smoke.py`, `test_traefik_mrc1_provenance.py`, generierte Active-Case-Digestbindungen/Archiv und zweisprachige Change Records/Index. Der gemockte Starttest erlaubt Companion-Bereitschaft erst nach dem Route-Readiness-Aufruf und prüft Provenienzbereitschaft vor Hoststart.

## Befehle und Ergebnisse

Fokussierter Unittest-Lauf mit Framework-Python: 29 Tests bestanden (Exit 0). Neue Regression schlug mit altem Quellcode fehl (Exit 1). Der erste Gesamtlauf mit zu langem externem TMPDIR traf zwei AF_UNIX-Pfadgrenzen; die Wiederholung mit kurzem externem TMPDIR bestand. Exakte Befehle und anschließende Dokumentations-/Inventar-/Diffprüfungen stehen extern in `t07-resume-20261202/mrc1-start-order/plan.md`.

## Sicherheitsauswirkung

Keine Sicherheitsremediation oder gelockerte Kontrolle. Socket-Identität, Berechtigungen, Provenienz-Receipt und Cleanup-Prüfungen bleiben aktiv.

## Dokumentation und Runtime-Evidenz

Zweisprachige Records dokumentieren die Änderung. Nur gemockte Regressionsbelege; dieser Worker erhob keine frischen kanonischen Hostbelege.

## Nicht ausgeführte Prüfungen

Frische Hostabnahme und gehostete PR-/Cloud-Gates gehören zur Integration. Lokale Sonar-CLI/Hooks sind auf ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Unit-Tests prüfen die Startreihenfolge, keine vollständige Laufzeitabnahme, P4-Precommit-Verweigerung oder Produktionsreife.

## Finaler Diff- und Review-Status

Begrenzter Quellcode-/Testdiff geprüft; keine Secrets oder rohen sensiblen Daten aufgezeichnet. Sauberer Task-Commit für Integration vorbereitet; kein Push oder Merge durch diesen Worker.
