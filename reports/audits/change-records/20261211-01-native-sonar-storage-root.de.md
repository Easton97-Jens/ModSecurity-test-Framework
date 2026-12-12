# Native-Sonar-Workflow: Vertrag zur Speicherwurzel

**Sprache:** [English](20261211-01-native-sonar-storage-root.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-01-native-sonar-storage-root |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue oder Pull Request | Framework #244; gepaarter Parent-Pull-Request Easton97-Jens/ModSecurity-conector#518 |
| Lieferstand | Draft-Pull-Request; aktueller PR-, CI- und SonarQube-Cloud-Status steht in GitHub |

## Motivation und Problemstellung

Framework #239 (`c6f4ad2e`) hat die feste Codex-Hostwurzel in
`prepare-sonar-native-ci.py` durch `storage_root()` ersetzt. Ohne `TEST_STORAGE_ROOT` ist das auf einem
GitHub-Runner `RUNNER_TEMP`. Das Werkzeug akzeptiert `NATIVE_CI_ROOT` nur
unterhalb dieser Wurzel.

Der Parent-Workflow `.github/workflows/sonar-native-security.yml` setzt
`NATIVE_CI_ROOT` weiter auf ein Kind `sonar-native-…` dieser festen Hostwurzel.
Der Parent pinnt Framework `02db2e5f`, das noch die feste Wurzel hat, deshalb
läuft der Workflow heute. Sobald Update submodules `c6f4ad2e` oder neuer
pinnt, brechen beide Native-Sonar-Jobs mit „native CI root must be a canonical
private external project child“ ab. Eine lokale Probe hat das nachgestellt.

Die Parent-Änderung setzt `TEST_STORAGE_ROOT` ausdrücklich auf den
Elternordner von `NATIVE_CI_ROOT`. Das Framework friert diesen
Parent-Workflow als normalisierten SHA-256-Digest ein
(`SONAR_NATIVE_WORKFLOW_NORMALIZED_SHA256`). Dieser Record setzt den Digest
auf den geprüften Parent-Workflow.

## Betroffene Komponenten und Sicherheitsgrenzen

- `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`:
  - der eingefrorene normalisierte Digest des Parent-Native-Sonar-Workflows;
  - ein neuer Mutationsfall, `different storage root`.
- `connector_suite/config/testing/active-cases.json`: die Quellbindung dieser
  Testdatei.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  aus dem Inventar neu erzeugt.

Sicherheitsgrenze: der geschlossene Vertrag des Native-Sonar-Workflows. Der
Digest deckt weiter jeden Schritt, jedes Skript, jedes Argument, jeden
Default, jeden Umgebungswert und jeden Matrixeintrag des Parent-Workflows ab.
Neu akzeptiert wird nur ein globaler Umgebungswert mit festem Literal. Kein
Secret, keine Berechtigung, kein Trigger und kein Scanner-Argument ändert
sich. `prepare-sonar-native-ci.py` und `storage.py` bleiben unverändert.

## Akzeptanzkriterien

1. Der eingefrorene Digest entspricht dem normalisierten, projizierten
   Parent-Workflow mit der neuen Zeile `TEST_STORAGE_ROOT`. Das gilt mit dem
   aktuellen Gitlink (`02db2e5f`) und nach einem simulierten Update auf
   `c6f4ad2e`.
2. Der Vertrag lehnt jede andere Speicherwurzel ab, etwa das temporäre Systemverzeichnis.
3. Die Native-Vertragstests und der Test des Parent-Sonar-Umfangs bestehen im
   simulierten Parent nach dem Update.
4. Inventarbindungen und das erzeugte Archiv sind aktuell; Ruff F821/F823 und
   die Ratsche für ungenutzte Importe bestehen.
5. Der Pin der privaten Sonar-Action (`4967d2af`) bleibt unverändert. Ihn zu
   verschieben braucht eine eigene Entscheidung (siehe Restrisiko).

## Untersuchte Alternativen

| Alternative | Entscheidung |
| --- | --- |
| `prepare-sonar-native-ci.py` akzeptiert wieder die alte feste Wurzel | Verworfen: Das bringt den festen Hostpfad zurück, den #239 entfernt hat. |
| Parent-`NATIVE_CI_ROOT` jetzt auf `RUNNER_TEMP` umstellen | Vorerst verworfen: Das gepinnte Framework `02db2e5f` akzeptiert nur seine feste Wurzel. Die Umstellung muss warten, bis der Parent `c6f4ad2e` oder neuer pinnt. |
| Alten Digest behalten | Verworfen: Nach dem nächsten Update würden die Abruf-Vertragstests am geprüften Parent-Workflow scheitern. |

## Implementierungsentscheidung

Der Parent nennt eine Variable, `TEST_STORAGE_ROOT`, mit dem Wert, den das
gepinnte Framework schon verwendet. Das alte Framework ignoriert sie, das neue
nutzt sie. So funktioniert ein Parent-Workflow auf beiden Seiten des nächsten
Updates.

Das Framework akzeptiert genau diesen Workflow über seinen Digest. Die
Mutationsliste hält fest, dass eine andere Wurzel abgelehnt wird.

## Geänderte Dateien und Tests

| Datei | Änderung |
| --- | --- |
| `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py` | Digest `8346bcb3…` → `c7807678…`; Mutation `different storage root` |
| `connector_suite/config/testing/active-cases.json` | Quelldigest der Testdatei neu gebunden |
| `connector_suite/reports/testing/test-selection-archive.generated.json` | Neu erzeugt |
| Dieser Record und sein englisches Gegenstück | Neu |

## Befehle und Ergebnisse

Alle Läufe nutzten private `TMPDIR`, `RUNNER_TEMP` und `TEST_STORAGE_ROOT` im
Run-Root `fw-f3-sonar-pin-20261211` außerhalb des Repositorys.

| Befehl | Exit-Code | Kurzergebnis | Evidenz |
| --- | --- | --- | --- |
| Probe `external_root()` von `c6f4ad2e`, nur `RUNNER_TEMP` gesetzt | 1 | Abgelehnt: „native CI root must be a canonical private external project child“ (Regression nachgestellt) | `logs/` des Laufs |
| Dieselbe Probe mit `TEST_STORAGE_ROOT` als Elternordner | 0 | Akzeptiert | Derselbe Lauf |
| Update-submodules-Schritte auf Parent `2e036865` → Framework `c6f4ad2e`: `verify-framework-candidate-contract.py` (alt), `sync-framework-component-versions.py --sync`, `--check`, `verify-framework-candidate-contract.py` (neu), `--verify-primary` | 0 | Alle bestanden; `FRAMEWORK_PRIMARY_VERIFIED` | `logs/sim2*.log` |
| Fünf Native- und Sonar-Vertragstests (`ON_DEMAND_TESTS=1`) im simulierten Parent nach dem Update | 0 | 5 Tests OK | `logs/post-update-native.log` |
| Parent `run-active-tests.py --check` und `--group inventory --group supply-chain --group common --group protocol` auf der Parent-Änderung mit Gitlink `02db2e5f` | 0 | Inventar gültig; 23 von 23 Ausführungen bestanden (Parent `2e036865`) | `logs/pa-final-*.log` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | Aktuell nach `--apply` und Neuerzeugung | `logs/fw-*.log` |
| Gepinntes Ruff 0.17.4 `check --select F821,F823 .`; `check-unused-imports.py` | 0 | Kein Fund; 1.592 erfasst, keiner neu | `logs/ruff-f821.log`, `logs/unused-imports.log` |
| Framework-PR-CI und SonarQube Cloud auf `b86a6b32` | – | 16 Checks: 13 bestanden, 3 Advisory-Jobs übersprungen, keiner gescheitert; Quality Gate OK, 0 Issues, 0 Hotspots | GitHub, SonarQube Cloud |
| Parent-PR #518 CI und SonarQube Cloud auf `2e036865` | – | 58 Checks: 53 bestanden (alle 12 Native-Security-Jobs, Sonar C++17/20/23), 5 übersprungen, keiner gescheitert; Quality Gate OK, 0 Issues, 0 Hotspots | GitHub, SonarQube Cloud |

## Sicherheitsauswirkung

Keine Sicherheitskontrolle wird geschwächt. Der Workflow-Digest schließt
weiterhin den ganzen Parent-Workflow. Der neue Mutationsfall lehnt zusätzlich
eine andere Speicherwurzel ab. Der Wert ist ein festes Literal ohne
Ausdruckseingabe. Die Prüfung in `storage.py` lehnt breite und für alle
schreibbare Wurzeln weiterhin ab.

## Dokumentation und Runtime-Evidenz

Keine Änderung an der Nutzerdokumentation; `docs/reference/variables.de.md`
beschreibt `TEST_STORAGE_ROOT` bereits. Es entsteht keine Runtime-Evidenz. Der
echte Native-Sonar-Lauf findet auf GitHub im ersten Update-submodules-Pull-
Request nach dieser Änderung statt.

## Nicht ausgeführte Prüfungen

- GitHub-CI, SonarQube Cloud und die echten Native-Sonar-Jobs: laufen nur auf
  GitHub.
- `scripts/generate_compiler_guides.py` der Update-Simulation: braucht das
  Quelllayout des Kandidaten, das die lokale Simulation nicht bereitstellt. Es
  liest keine der geänderten Dateien.
- Die Scaffold-Lint-Gruppen auf einem committeten Parent nach dem Update: Der
  lokale Sonar-pre-commit-Hook hat den nie gepushten Simulations-Commit
  abgelehnt. Die Vertragstests liefen stattdessen auf dem ungecommitteten
  Stand nach dem Update.

## Einschränkungen und Restrisiko

- Bis die Parent-Änderung gemergt ist, scheitert der Abruf-Vertragstest
  dieses Records gegen Parent-`master`. Er läuft nur auf Abruf, kein
  Pull-Request-Check hängt davon ab.
- `NATIVE_CI_ROOT` und `TEST_STORAGE_ROOT` liegen weiter unter der
  festen Codex-Hostwurzel. Beide auf `RUNNER_TEMP` umzustellen ist Folgearbeit,
  sobald der Parent `c6f4ad2e` oder neuer pinnt.
- Die private Sonar-Action zeigt weiter auf `4967d2af`. Kein Branch und kein
  Pull-Request-Ref erreicht diesen Commit, GitHub kann ihn also irgendwann
  verwerfen. Für den Pin-Wechsel müssen Parent-`sonarqube.yml`, beide
  Parent-Wartungswerkzeuge und der Framework-Gitlink in einem Parent-Commit
  landen. Das widerspricht der Regel, dass abhängige Parent-Pull-Requests den
  Gitlink nicht ändern. Die Entscheidung ist offen.
- Der nächtliche Triage-Lauf kombiniert Parent-`master` mit
  Framework-`master`. Vertragstests, die den Gitlink mit dem Checkout
  vergleichen, scheitern dort deshalb mit „selected Framework revision does
  not match its actual checkout“.

## Finaler Diff- und Review-Status

Drei Dateien plus dieses Record-Paar. Lokale Prüfung: kein Secret (Sonar
`analyze secrets` auf dem Diff, Exit 0), kein I/O-Pfad geändert, Namen
unverändert bis auf das neue Mutationslabel.
