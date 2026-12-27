# Update-submodules-Kontrakt-Tests: Angleichung an den run-trusted-Wrapper

**Sprache:** [English](20261212-02-update-generated-files.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-02-update-generated-files |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `791b980f3a8c2296565fdfc0c78d8da141be493a` (mit `23250fc1…` master gemergt) |
| Issue oder Pull Request | Framework-Draft-Pull-Request; Parent-Run `fw-f3-transition-20261212` |
| Lieferstatus | Draft-Pull-Request; der aktuelle PR-, CI- und SonarQube-Cloud-Status steht in GitHub |

## Motivation und Problemstellung

Der Parent-Workflow „Update submodules" hat seine Sandbox-Aufrufe hinter
`ci/run-trusted-framework.py --tool …` verlagert. Drei Kontrakt-Test-
Erwartungen beschrieben weiterhin den früheren direkten Aufruf von
`run-readonly-submodule-validation-namespace.py`, sodass der On-Demand-
Kontraktlauf gegen jeden aktuellen Parent-master eine veraltete Abweichung
meldet:

1. `READONLY_SUBMODULE_NAMESPACE_CALL` buchstabierte den direkten
   Skriptaufruf; der Workflow ruft den Wrapper (`sudo -n python3 -I
   ci/run-trusted-framework.py --tool readonly-namespace …`) mit dem
   Connector-Kontext und dem Trusted-Framework-Objekt vor `--` auf.
2. Der gemockte `sudo`-Fall prüfte die alte Argumentposition (`$2` =
   Skriptpfad); beim Wrapper liegt der Pfad bei `$3` und der Tool-Name bei
   `$5`.
3. Die Mutation „namespace helper removed" ersetzte einen Pfad, der im
   Workflow nicht mehr vorkommt; sie zielt nun auf den Wrapper-Tool-Namen.

Dieser Record gleicht nur diese Testerwartungen an. Er ändert keinen
Workflow, kein Werkzeug und keine Laufzeitgrenze. Die gesonderte Frage der
veralteten generierten Konfigurationsreferenzdateien, die Update submodules
blockierten, hat Parent #538 auf Parent-master gelöst
(`submodule-document-projection`); der gepaarte Parent-Draft-Patch #545, der
kandidatengerenderte Dateien mitführte, wurde als überholt geschlossen, und
die daran gebundenen Assertions sind in diesem Pull Request wieder entfernt.

## Betroffene Komponenten und Sicherheitsgrenzen

- `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`:
  die drei Angleichungen oben; sonst unverändert.
- `config/testing/active-cases.json` und das generierte Archiv (für die
  geänderten Quell-Digests neu gebunden).

Kein Workflow-, Werkzeug-, Secret-, Berechtigungs- oder Pfadvalidierungs-
Change. Die Tests prüfen weiter dieselben Sicherheitseigenschaften (genau
eine Namespace-Invocation, private Namespace-Eltern, keine Credentials im
Validator-Job, Fail-closed-Verhalten bei Mutationen); sie passen nun zum
Aufrufweg, den der Workflow tatsächlich nimmt.

## Akzeptanzkriterien

1. Der On-Demand-Lauf von `test_ci_security_workflows` meldet keinen neuen
   Fehlschlag gegenüber der unveränderten Basis; die veraltete
   Namespace-Mismatch-Meldung ist weg.
2. Der Test mit gemocktem Namespace übt weiterhin Erfolg, Kandidatenfehler
   und fehlende Fertigmeldung aus und prüft die Bereinigung.
3. Inventarbindungen und das generierte Archiv sind aktuell.

## Untersuchte Alternativen

| Alternative | Entscheidung |
| --- | --- |
| Die veralteten Erwartungen lassen, bis Parent #538 eigene Testupdates bringt | Verworfen: Der On-Demand-Kontraktlauf meldete weiter eine Abweichung, die die Fehlersuche in die Irre führt. |
| Angleichen durch Abschwächen (Assertionen streichen) | Verworfen: Der Wrapper-Aufruf behält jede Sicherheitseigenschaft; die Assertionen brauchten nur die aktuelle Aufrufform. |

## Implementierungsentscheidung

`READONLY_SUBMODULE_NAMESPACE_CALL` beschreibt nun exakt die
Wrapper-Invocation des Workflows, inklusive Connector-Kontext,
Trusted-Framework-Objekt-Trenner und der Sandbox-Argumente nach `--`. Der
gemockte `sudo`-Fall prüft Wrapper-Pfad und Tool-Namen an ihren tatsächlichen
Argumentpositionen. Die Mutation kippt den Wrapper-Tool-Namen, sodass das
Fail-closed-Verhalten weiter geübt wird.

## Geänderte Dateien und Tests

- `test_ci_security_workflows.py` (drei Angleichungen wie oben);
- `active-cases.json` und das generierte Archiv (neu gebunden);
- dieser Record und sein englisches Gegenstück.

## Befehle und Ergebnisse

Alle Läufe nutzten private `TMPDIR` und `RUNNER_TEMP` im Laufwurzelverzeichnis
`fw-f3-transition-20261212` außerhalb des Repositorys.

| Befehl | Exit-Code | Kurzergebnis | Nachweis |
| --- | --- | --- | --- |
| `test_ci_security_workflows` (48 Tests) gegen Parent `ef831c05` + Framework `b24dbe79`, vor und nach der Angleichung | 1 | Gleiche Fehlschlagmenge abzüglich der veralteten Namespace-Mismatch-Meldung; sonst identische Tests und Meldungen zur Basis | `logs/pa-tests/workflow-patch-after-edits.log` (Vergleich vor Angleichung), Laufprotokoll dieses Stands |
| Dasselbe Modul in diesem Worktree gegen Framework `791b980f`-basierte Projektion | 1 | Dieselben sechs Fehlschläge; zusätzliche lokale Fehler stammen aus der Parent-Workflow-Projektion und treten im CI nicht auf | `logs/pa-tests/genfiles-worktree.log` |
| `update-inventory-bindings.py --apply/--check`; `update-test-archive.py [--check]` | 0 | `INVENTORY_BINDINGS_VERIFIED`; Archiv aktuell | `logs/genfiles-merge.log` |
| Ruff F821/F823; ungenutzte Importe | 0 | Kein Befund; 1.582 erfasst, keiner neu | `logs/genfiles-merge.log` |
| Sonar `analyze secrets` auf dem Diff | 0 | Kein Secret | Laufprotokoll |

## Sicherheitsauswirkung

Keine Kontrolle wird abgeschwächt oder geändert. Die Tests erzwingen weiter
genau eine Namespace-Invocation mit privatem Namespace-Elternverzeichnis,
credential-freie Validierung und Fail-closed-Verhalten unter Mutation; sie
beschreiben nun den realen Aufrufweg.

## Dokumentation und Runtime-Evidenz

Keine Änderung der Benutzerdokumentation. Es entstehen keine
Laufzeitnachweise.

## Nicht ausgeführte Prüfungen

- GitHub-CI und SonarQube Cloud: Sie laufen nur auf GitHub.
- Der Projektionsfluss von Parent #538 Ende-zu-Ende: Er läuft nur im
  GitHub-gehosteten privaten Namespace (laut eigenem Record).

## Einschränkungen und Restrisiko

- Die verbleibenden On-Demand-Fehlschläge in `test_ci_security_workflows`
  (PyYAML-Pin, `EXPECTED_PARENT_HEAD`, Publisher-Maintainer-Text) sind älter
  als dieser Record und brauchen eigene Nacharbeit.
- Ändert sich die Wrapper-Form des Workflows erneut, braucht die Konstante
  dieselbe Ein-Punkt-Anpassung; die Mutation hält den Fail-closed-Check lebendig.

## Finaler Diff- und Review-Status

Eine geänderte Testdatei plus die neu gebundenen generierten Dateien und
dieses Record-Paar. Das lokale Review steht im Pull Request.
