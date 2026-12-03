# Change Record

**Sprache:** [English](20261130-04-runtime-concurrency-python-job.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261130-04-runtime-concurrency-python-job |
| UTC-Datum | 2026-11-30 |
| Framework-Basisrevision | `9211c55` (Framework-`master` beim Anlegen des Branches) |
| Issue oder Pull Request | Framework-Pull-Request für den Branch `claude/b1-runtime-concurrency-job-20261130` |

## Motivation und Problemstellung

Review-Punkt B1 ergänzt den Parent-Workflow `common-runtime-concurrency.yml`
mit dem Job `runtime-concurrency`. Review-Punkt B10 ergänzt den Job
`connector-parser-fuzz` in `fuzz-common.yml`. Dieser Job installiert das kanonische Python
und führt `make setup-dev` und `make prepare-runtime-components` vor einem
Benchmark und einem ThreadSanitizer-Lauf aus. Der Python-Versionsvertrag führt
ein geschlossenes Inventar Python-bezogener Parent-Jobs und meldet diesen Job
als nicht gelistet.

## Betroffene Komponenten und Sicherheitsgrenzen

`connector_suite/modsecurity_connector_ci/checks/common/check-python-version-contract.py`
und sein Test. Der neue Job muss weiterhin jede Regel für normale Jobs erfüllen
(exakter Setup-Schritt, `check-latest: false`, Interpreter-Prüfung vor der
ersten Python-Nutzung). Keine weitere Grenze ändert sich. Parent-Gitlink
unverändert; MRTS nur lesend.

## Akzeptanzkriterien

- `EXPECTED_NORMAL_PYTHON_JOBS` enthält `common-runtime-concurrency.yml:runtime-concurrency`
  und `fuzz-common.yml:connector-parser-fuzz`.
- Der Inventartest erwartet 49 normale Jobs und nennt beide neuen Jobs.

## Untersuchte Alternativen

Den Benchmark in einem bereits gelisteten Job auszuführen, wurde verworfen: Er
würde eine fachfremde Laufzeitprüfung in einem Struktur- oder Smoke-Job
verstecken.

## Implementierungsentscheidung

Ein Inventareintrag und die passende Testerwartung. Der Parent-Workflow wird
getrennt geliefert; das Inventar ist konsistent, sobald beides gemergt ist und
der Parent diesen Framework-Commit pinnt.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/common/check-python-version-contract.py`
- `connector_suite/modsecurity_connector_tests/test_python_version_contract.py`
- `reports/audits/change-records/20261130-04-runtime-concurrency-python-job.md` und `.de.md`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_python_version_contract` | 1 | 41 Tests, 5 Fehler; dieselben 5 schlagen auf unverändertem `master` mit demselben Parent-Checkout fehl (sie brauchen einen Parent mit passendem Gitlink) | `b1-concurrency-job-20261130` |
| `check-python-version-contract.py` gegen den Parent-B1-Branch | 1 | der Job wird nicht mehr als nicht gelistet gemeldet; verbleibende Meldungen betreffen die nicht gepinnte Framework-Revision | `b1-concurrency-job-20261130` |
| Framework-Repository-Prüfungen | siehe letzter Abschnitt | siehe letzter Abschnitt | `b1-concurrency-job-20261130` |

## Sicherheitsauswirkung

Keine Security-Behebung. Der gelistete Job unterliegt weiterhin jeder
Python-Interpreter-Regel des Vertrags.

## Dokumentation und Runtime-Evidenz

Keine Änderung an Dokumentation für Leser. Keine Runtime-Evidenz erhoben.

## Nicht ausgeführte Prüfungen

Der vollständige Parent-`check-python-version-contract` mit passendem Gitlink
kann erst laufen, wenn dieser Commit im Parent gepinnt ist.

## Einschränkungen und Restrisiko

Bis beide Änderungen gemergt und gepinnt sind, meldet der Parent-Python-Update-
Workflow entweder den nicht gelisteten Job (Parent zuerst) oder den fehlenden
Job (Framework zuerst).

## Finaler Diff- und Review-Status

Gestagter Diff und Whitespace vor dem Commit geprüft; nur Framework-Dateien.
Parent-Gitlink-Disposition: `update_required` nach dem Merge.
