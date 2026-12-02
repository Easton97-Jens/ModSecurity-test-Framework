# Framework-Vertragskatalog für den HAProxy-Headerbeleg aktualisieren

**Sprache:** Deutsch | [English](20261202-12-framework-contract-catalog-sync.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-12-framework-contract-catalog-sync |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `c990791a` |
| Issue oder Pull Request | Framework-PR #220 |

## Motivation und Problemstellung

Der aktuelle PR-Lint erreichte `check-framework-contract-catalog` und meldete eine veraltete generierte Ressource. Die HAProxy-Quellfixture `case_insensitive_header_name` verlangt bereits sowohl die blockierende Intervention als auch ein passendes Ereignis. Der eingecheckte paketfähige Katalog beschrieb nur die Intervention.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur der generierte Framework-Vertragskatalog ohne Nutzdaten wird aktualisiert. Quellfixture, Parser, Laufzeit-Connector, Parent-Gitlink und MRTS bleiben durch diese Katalogsynchronisierung unverändert. Aus der generierten Beschreibung folgt kein Hostresultat.

## Akzeptanzkriterien

Der Generator bestätigt die eingecheckte Ressource mit `--check`, der Katalog bildet die kombinierte Erwartung der Quellfixture ab und die reguläre Framework-Lint-Route akzeptiert das Ergebnis.

## Untersuchte Alternativen

Die alte Ressource beizubehalten lässt den geprüften Generatorvertrag scheitern. Ein Abschwächen oder Umgehen der CI-Prüfung würde einen echten Widerspruch zwischen Quelle und Ressource verbergen.

## Implementierungsentscheidung

`ci/tools/generate-framework-contract-catalog.py` wird im aktuellen Framework-Baum ausgeführt. Der Generator aktualisiert `modsecurity_test_framework/data/framework-contract-catalog.json` deterministisch und ergänzt beim genannten HAProxy-Fall die Ereignisbedingung zur bestehenden Intervention.

## Geänderte Dateien und Tests

Der generierte Katalog ändert sich. Für diese Korrektur sind keine Änderungen an Fixture, Generatorquelle oder Testassertions nötig.

## Befehle und Ergebnisse

Generierung und separate `--check`-Prüfung bestanden lokal. Die fokussierte H1/P4-Integrationsauswahl bestand 71 Tests. Der vollständige Lint-Lauf und frische CI auf dem späteren PR-Head sind noch erforderlich.

## Sicherheitsauswirkung

Die Ereignisanforderung ist im paketierten Vertrag korrekt abgebildet. Validierung, Authentisierung, Isolierung, Schwärzung und Quality Gate werden nicht gelockert.

## Dokumentation und Runtime-Evidenz

Dieser Eintrag hat ein englisches Gegenstück. Die Katalogsynchronisierung erzeugt keinen nativen Hostbeleg; H1- und H2-Ergebnisse bleiben an ihre tatsächlichen Framework-Revisionen gebunden.

## Nicht ausgeführte Prüfungen

Für den lokalen Integrationszweig wird kein aktuelles CI- oder SonarQubeCloud-Ergebnis behauptet. Die vollständige `test-active`-Suite lief auf diesem Zweig noch nicht.

## Einschränkungen und Restrisiko

Eine Prüfung der generierten Ressource belegt Katalogkonsistenz, keinen kanonischen HAProxy-Lifecycle und kein Cloud Quality Gate. Diese Prüfungen müssen auf dem späteren PR-Head abgeschlossen werden.

## Finaler Diff- und Review-Status

Der generierte Diff und die zugehörige Quellfixture wurden geprüft. Der abschließende Branch-Diff-Review und CI stehen noch aus.
