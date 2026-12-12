# Private Sonar-Action: Wechsel auf die erreichbare Revision, Schritt 1 von 3

**Sprache:** [English](20261212-01-sonar-pin-transition.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-01-sonar-pin-transition |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `cdb7c6bfc321d4f7cd2ae2cb350c696f10e2e6d2` |
| Issue oder Pull Request | Framework #260 (Draft); F3-Nacharbeit zu Framework #223 und Parent #518 |
| Lieferstatus | Draft-Pull-Request; der aktuelle PR-, CI- und SonarQube-Cloud-Status steht in GitHub |

## Motivation und Problemstellung

Framework und Parent rufen die private Sonar-Action
`.github/actions/sonar-private` an der unveränderlichen Revision `4967d2af…`
auf. Diese Revision war ein Branch-Commit von #223. Der Squash-Merge von #223
hat auf `master` die Revision `4113b27f…` erzeugt. Seitdem ist `4967d2af…` von
keinem Branch mehr erreichbar. Räumt GitHub sie als unreferenziert ab, schlägt
jeder Sonar-Job in beiden Repositories fehl.

Beide Revisionen enthalten dieselben eingefrorenen Dateien `action.yml` und
`main.cjs`. Die Metadaten- und Hauptskript-Digests im Vertrag bleiben deshalb
unverändert gültig.

Der Parent kann seinen Pin nicht im selben Pull Request wie das Framework
ändern:

- Das Framework prüft die `sonarqube.yml` des Parent gegen seinen eigenen
  Vertrag.
- Der Parent prüft den Framework-Kandidaten gegen seine eigenen Pins.

Der Wechsel erfolgt deshalb in drei Schritten:

1. **Dieser Record.** Das Framework wechselt auf `4113b27f…` und akzeptiert
   nur für den Parent übergangsweise weiter die vorige Revision `4967d2af…`.
2. **Parent.** Nach dem Submodul-Update stellt der Parent seinen Workflow und
   seine beiden Pin-Werkzeuge auf `4113b27f…` um.
3. **Framework.** Nach dem nächsten Submodul-Update entfernt das Framework die
   Übergangsakzeptanz.

## Betroffene Komponenten und Sicherheitsgrenzen

- Vertrag und Validator:
  - `modsecurity_test_framework/sonar_diagnostics_contract.py`
  - `modsecurity_test_framework/workflow_sources.py`
- Pins:
  - `.github/workflows/sonarqube.yml`
  - `ci/lib/common.sh` (`CI_SONAR_DIAGNOSTIC_COMMIT`)
  - `ci/tooling/security-tools.lock.yml`
  - `ci/tools/sync-canonical-workflow-pins.py`
    (`PREVIOUS_DIAGNOSTIC_COMMIT`, `a7dc6fb0…` → `4967d2af…`)
- Tests:
  - `tests/security_regression/test_sonar_diagnostics_callers.py`
  - `test_ci_security_workflows.py`
  - `framework_sha_fixture.py`
- Inventar: `config/testing/active-cases.json` und das generierte Archiv.

Die Akzeptanz ist eng:

- Nur der Owner `parent` darf die vorige Revision verwenden. Der eigene
  Workflow des Frameworks muss `4113b27f…` verwenden.
- Akzeptiert werden nur genau diese beiden vollständigen 40-stelligen
  Revisionen. Ein anderer SHA, ein Branch- oder Tag-Name oder ein anderer
  Action-Pfad wird weiter abgewiesen.
- Jedes andere Feld des Schritts (Name, Umgebung, Upstream-Action,
  Scanner-Version, Argumente, Modus) muss weiter exakt dem eingefrorenen
  Vertrag entsprechen.
- Der Validator erhält die akzeptierte Menge nur über `scanner_step`. Seine
  vertrauenswürdige Importliste in der Parent-Sandbox ändert sich deshalb
  nicht.

## Akzeptanzkriterien

1. Framework-Workflow, `common.sh` und das Security-Tools-Lock nennen
   `4113b27f…`.
2. Die Parent-`sonarqube.yml` mit der alten Revision `4967d2af…` besteht die
   Workflow-Prüfung des Frameworks weiterhin.
3. Der Framework-Owner, ein anderer SHA, `main` und ein anderes
   Action-Verzeichnis werden abgewiesen.
4. Die kanonischen Pin-Prüfungen und das Inventar bestehen.
5. Parent-`master` mit diesem Framework als verschachteltem Checkout besteht
   die Scaffold-Lint-Gruppen des Parent.

## Untersuchte Alternativen

| Alternative | Entscheidung |
| --- | --- |
| Beide Repositories gleichzeitig ändern | Nicht möglich: Jede Seite prüft die andere gegen ihre eigenen committeten Pins. |
| `4967d2af…` behalten und mit Tag oder Branch schützen | Verworfen: Eine neue veränderliche Referenz müsste geschützt werden, und der Pin wiche weiter von der geprüften `master`-Historie ab. |
| Jede Revision akzeptieren, deren `action.yml`- und `main.cjs`-Digests passen | Verworfen: Das erweitert das Vertrauen von zwei geprüften Revisionen auf eine offene Menge. |

## Implementierungsentscheidung

`scanner_step` erhält einen Parameter `reference`. Er akzeptiert `REFERENCE`
für jeden Owner und für `parent` zusätzlich die vorige Revision aus
`PARENT_REFERENCES`. `scanner_allowed` probiert jede akzeptierte Referenz.

`_validate_private_sonar_step` bildet den erwarteten Schritt aus der Referenz,
die der Workflow tatsächlich nennt. Bei einer ungeprüften Referenz wirft
`scanner_step` einen Fehler. Der Validator meldet ihn als denselben
Vertragsfehler wie bisher.

`framework_sha_fixture.py` schützt beide akzeptierten Referenzen vor dem
SHA-Umschreiben der Fixture, jede mit eigenem Marker.

## Geänderte Dateien und Tests

- die vier Pin-Dateien und die beiden Vertragsdateien oben;
- `test_sonar_diagnostics_callers.py`: neuer Test
  `test_parent_may_call_the_previous_reviewed_revision_during_the_transition`
  - Positivkontrolle: Der Parent darf die vorige Revision aufrufen.
  - Der Framework-Owner darf es nicht.
  - Ein anderer SHA, `main` und ein anderes Action-Verzeichnis werden
    abgewiesen, jeweils durch `scanner_step` und durch
    `expand_workflow_source`.
- `test_ci_security_workflows.py` und `framework_sha_fixture.py`;
- `active-cases.json` und das generierte Archiv;
- dieser Record und sein englisches Gegenstück.

## Befehle und Ergebnisse

Alle Läufe nutzten private `TMPDIR` und `RUNNER_TEMP` im Laufwurzelverzeichnis
`fw-f3-transition-20261212` außerhalb des Repositorys.

| Befehl | Exit-Code | Kurzergebnis | Nachweis |
| --- | --- | --- | --- |
| `test_sonar_diagnostics_callers`, `test_sync_canonical_workflow_pins`, `test_common_canonical_pins` | 0 | 32 Tests OK | Laufprotokoll |
| `make check-canonical-common-pins` | 0 | Bestanden | Laufprotokoll |
| `make check-github-actions-workflows` | 0 | Bestanden | Laufprotokoll |
| `check-canonical-crs-contract-pins` | 0 | Bestanden | Laufprotokoll |
| `check-ci-security-contract.py` | 0 | Bestanden | Laufprotokoll |
| `sync-canonical-workflow-pins.py --check` | 0 | Bestanden | Laufprotokoll |
| `update-inventory-bindings.py --apply`, dann `--check`; `update-test-archive.py`, dann `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; Archiv aktuell | Laufprotokoll |
| `test_sonar_analysis_contract`; `make test-ci-security-contract`; `test_workflow_sources` mit `ON_DEMAND_TESTS=1` | 0 | 21, 458 und 25 Tests OK | `logs/fw-tests/` |
| Gepinntes Ruff 0.17.4 `check --select F821,F823 .`; `check-unused-imports.py` | 0 | Kein Befund; 1.591 erfasst, keiner neu | `logs/fw-checks.log` |
| `make check-documentation` | 0 | Bestanden | `logs/doc.log` |
| Parent-`master` `57f5d626` mit dieser Änderung im verschachtelten Framework-Checkout: `run-active-tests.py --check` und die Gruppen `inventory`, `supply-chain`, `common`, `protocol` | 0 | 23 von 23 Einträgen bestanden | `pa/scaffold-lint.log` |
| Gleiche Paarung, `ON_DEMAND_TESTS=1`: `test_verify_framework_candidate_contract` | 0 | 40 Tests OK | `logs/pa-tests/` |
| Gleiche Paarung: `test_ci_security_workflows`, `ci_security.test_update_workflow_tools`, `test_framework_workflow_pin_projection`; jeweils auch auf der unveränderten Basis `cdb7c6bf` | 1 | 10 Fehlschläge; 2 Fehler; 2 Fehlschläge und 2 Fehler. Auf der Basis dieselben Tests und Meldungen, also älter als diese Änderung (siehe Einschränkungen) | `logs/pa-tests/` |
| Sonar `analyze secrets` auf dem Diff | 0 | Kein Secret | `logs/secrets.log` |
| Update-submodules-Simulation: Parent-`master` `4a2a7872` mit Kandidat `ee1b8a06` als verschachteltem Checkout; `verify-framework-candidate-contract.py` vor und nach dem Sync, `sync-framework-component-versions.py --sync`, `--check` und `--verify-primary`, `generate_compiler_guides.py` | 0 | Alle Schritte bestanden. Die Parent-Zeile `sonar-private@4967d2af…` bleibt unverändert. | `sim3/sim.log`, `sim3/sim-tail.log`, `sim3/guides.log` |
| Nach dem Merge von Framework-`master` `74c6c3f4` (#241) und der einmaligen Benennung des wiederholten Vertragsfehlers (SonarCloud S1192): Ruff, ungenutzte Importe, Inventar, `test_sonar_diagnostics_callers`, `test_sonar_analysis_contract`, `test_workflow_sources` | 0 | Bestanden; 26 und 25 Tests OK; `make test-ci-security-contract` 458 OK | `logs/s1192.log`, `logs/fw-tests/ci_security-s1192.log` |
| Gleicher Stand: Update-submodules-Simulation mit Parent-`master` `a09efd03` (Gitlink `74c6c3f4`) und Kandidat `73184b23`; Parent-Paarung `test_verify_framework_candidate_contract` | 0 | Alle sechs Simulationsschritte bestanden; die Parent-Zeile `sonar-private@4967d2af…` bleibt unverändert; 40 Tests OK | `sim4/sim.log`, `logs/pa-tests/s1192-verify-candidate.log` |

## Sicherheitsauswirkung

Die vertrauenswürdige Menge wächst um genau eine Revision, nur für den Parent
und nur befristet. Diese Revision vertraut der Parent heute schon. Ihre
`action.yml` und `main.cjs` sind identisch mit denen von `4113b27f…`, und der
Vertrag prüft sie gegen dieselben Digests.

Kein Secret, keine Berechtigung, kein Upstream-Pin und keine Pfadregel ändert
sich.

## Dokumentation und Runtime-Evidenz

Keine Änderung der Benutzerdokumentation. Es entstehen keine
Laufzeitnachweise.

## Nicht ausgeführte Prüfungen

- **GitHub-CI und SonarQube Cloud:** Sie laufen nur auf GitHub.
- **Schritt 2 im Parent:** Er braucht diese Änderung zuerst auf
  Framework-`master` und ein Submodul-Update.

## Einschränkungen und Restrisiko

- Bis Schritt 3 kann der Parent weiter `4967d2af…` aufrufen. Räumt GitHub diese
  Revision ab, bevor Schritt 2 gelandet ist, schlägt der Parent-Sonar-Job fehl.
  Der eigene Job des Frameworks hängt nicht mehr davon ab.
- Schritt 3 muss `PREVIOUS_COMMIT` und `PARENT_REFERENCES` wieder entfernen.
  Der neue Übergangstest wird dann zur Negativkontrolle für `4967d2af…`.
- Drei On-Demand-Module scheiterten schon auf der Basis, unverändert durch
  diesen Record:
  - `test_framework_workflow_pin_projection` erwartet noch die alte Revision
    `9ae8ecc4…`. Schritt 3 kann ihn auf `4113b27f…` angleichen, sobald der
    Parent-Pin umgestellt ist.
  - `test_ci_security_workflows` scheitert unter anderem an PyYAML 6.0.3
    gegenüber 6.0.4, einem nicht gesetzten `EXPECTED_PARENT_HEAD` und dem
    Native-Sonar-Workflow. Letzteres behebt Framework #244.
  - `ci_security.test_update_workflow_tools` hat zwei Inventarfehler.

## Finaler Diff- und Review-Status

Elf geänderte Dateien, dazu dieses Record-Paar. Das lokale Review steht im
Pull Request.
