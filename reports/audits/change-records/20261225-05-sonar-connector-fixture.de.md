# Change Record

**Sprache:** [English](20261225-05-sonar-connector-fixture.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261225-05-sonar-connector-fixture |
| UTC-Datum | 2026-12-25 |
| Framework-Basisrevision | `7ee7c6a21662d9d98d9d44c1d6ef9b76bc2e7396` |
| Issue oder Pull Request | Der Pull Request, der diesen Record enthält |

## Motivation und Problemstellung

Der Sonar-Workflow übersetzt alle nativen Framework-Quellen gegen einen festen
Connector-Stand. Der bisherige Stand `1985ee99` enthält noch den
Response-Companion, den SPOP-Agenten und den lighttpd-Sidecar. Der Connector hat
diese Produkte entfernt, deshalb müssen die Framework-Tests gegen einen neueren
Connector analysiert werden.

Die private Sonar-Action akzeptiert genau einen Connector-Stand, und der
Workflow ruft diese Action über einen Commit auf. Die Action muss deshalb
gemergt sein, bevor der Workflow sie verwenden kann.

## Betroffene Komponenten und Sicherheitsgrenzen

Die private Sonar-Action `.github/actions/sonar-private`, ihre geprüfte
Prüfsumme und ihre Offline-Tests. Der Workflow ruft die Action weiterhin mit
`4113b27f` und Connector `1985ee99` auf. Die laufende Analyse ändert sich also
noch nicht.

## Akzeptanzkriterien

- Die Action akzeptiert nur Connector
  `e35695dd826a294123a4d02a0d98241082f6f26a`.
- Der bisherige Stand, Branch-Namen und andere Commits werden abgelehnt.
- Die Prüfungen der Vertrauensgrenzen der Workflows bestehen unverändert.

## Untersuchte Alternativen

- Jeden Commit akzeptieren: Damit entfiele die Prüfung, dass der analysierte
  Connector geprüft wurde.
- Action und Workflow in einem Pull Request ändern: nicht möglich, weil der
  Workflow die Action über den Commit aufruft, den dieser Pull Request erst
  erzeugt.

## Implementierungsentscheidung

`FIXTURE` in `main.cjs` nennt den neuen Stand, `MAIN_SHA256` in
`sonar_diagnostics_contract.py` die neue Prüfsumme dieser Datei. Der nächste
Pull Request ändert den Workflow-Pin und den Connector-Stand gemeinsam.
Pull Request #202 hat dieselbe Reihenfolge verwendet.

## Geänderte Dateien und Tests

- `.github/actions/sonar-private/main.cjs`
- `modsecurity_test_framework/sonar_diagnostics_contract.py`
- `tests/security_regression/sonar-private-diagnostics.test.cjs`: Der bisherige
  Stand gehört jetzt zu den abgelehnten Werten.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| `node --test tests/security_regression/sonar-private-diagnostics.test.cjs` | 0 | 44 bestanden | lokal |
| `test_common_canonical_pins`, `test_sync_canonical_workflow_pins`, `test_update_workflow_tools` | 0 | Bestanden | lokal |
| `check-ci-security-contract.py`, `check-github-actions-workflows.py` | 0 | Bestanden | lokal |

## Sicherheitsauswirkung

Keine. Die Action akzeptiert weiterhin genau einen geprüften Connector-Stand,
und der Umgang mit dem Token ist unverändert.

## Dokumentation und Runtime-Evidenz

Dieser Record liegt auf Englisch und Deutsch vor. Runtime-Evidenz wird nicht
beansprucht.

## Nicht ausgeführte Prüfungen

- Die geänderte Action läuft in diesem Pull Request nicht, weil der Workflow
  noch den vorherigen Commit aufruft. Sie läuft erstmals im nächsten.

## Einschränkungen und Restrisiko

- Bis der nächste Pull Request gemergt ist, verwendet die Analyse den älteren
  Connector.

## Finaler Diff- und Review-Status

Diff, Whitespace und vorgemerkte Dateien wurden vor dem Commit geprüft.
