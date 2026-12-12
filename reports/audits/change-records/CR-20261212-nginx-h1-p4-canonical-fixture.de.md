# Change Record

**Sprache:** Deutsch | [English](CR-20261212-nginx-h1-p4-canonical-fixture.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | CR-20261212-nginx-h1-p4-canonical-fixture |
| UTC | 2026-12-12 |
| Framework-Basis | `617a4330` |

## Motivation und Problemstellung

Der kanonische Regressionstest verwendete für drei lokale P4-Fälle vor dem Header-Commit eine allgemeine Safe-Antwort nach dem Commit. Der Evidenzleser wies die Eingabe ab, weil die gesicherte lokale Antwortfixture fehlte.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die kontrollierten Unit-Eingaben des kanonischen NGINX-Framework-Regressionstests.

## Akzeptanzkriterien

Die drei Fälle verwenden lokale Antwortbytes, ihre ursprüngliche kausale Ereignisreihenfolge und eine vollständige 403-Antwort. Die Assertions zu kanonischer Bindung, Aktion, Originalereignis und Schema bleiben aktiv.

## Untersuchte Alternativen

Die vorhandenen Bundle-Tests verwenden bereits eine gemeinsame lokale Fixture für Antworten vor dem Header-Commit. Ihre Wiederverwendung bindet beide Regressionstests an denselben kontrollierten Eingabevertrag.

## Implementierungsentscheidung

Der kanonische Regressionstest verwendet die vorhandene `local_precommit_fixture()` für `LOCAL_PRECOMMIT_CASES`.

## Geänderte Dateien und Tests

`tests/no_crs/test_nginx_native_canonical_binding.py` wählt für jede der drei Precommit-IDs die lokale Fixture. Die Bundle-Tests prüfen weiterhin, dass abweichende Antwortbytes, bereits gesendete Header und eine falsche Ereignisreihenfolge abgelehnt werden.

## Befehle und Ergebnisse

`python -m unittest discover -s tests/no_crs -p 'test_nginx_native_*.py'` führte die gezielte Framework-Suite aus. Alle 123 Tests bestanden.

## Sicherheitsauswirkung

Originalhashes, Antwortframing, Ereigniskausalität und das kanonische Schema bestimmen weiterhin die Evidenzannahme.

## Dokumentation und Runtime-Evidenz

Die Unit-Suite belegt das Verhalten der kontrollierten Fixtures. Die native Connector-Evidenz stammt aus dem separat gepinnten Parent-H1-Abnahmelauf.

## Nicht ausgeführte Prüfungen

Produktregression und Laufzeitabnahme gehören zum separaten Parent-Pin und dessen Abnahme.

## Einschränkungen und Restrisiko

Die Fixtures prüfen den kanonischen Leser mit kontrollierten Eingaben. Die native Abnahme verwendet je Fall gesicherte Laufzeitoriginale.

## Finaler Diff- und Review-Status

Dieser Framework Change Record begleitet die P4-Regressionskorrektur.
