# Update submodules: kandidatengerenderte generierte Dateien mitführen

**Sprache:** [English](20261212-02-update-generated-files.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-02-update-generated-files |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |
| Issue oder Pull Request | Framework-Draft-Pull-Request; entblockt Parent-Update submodules (siehe Parent-Run `fw-f3-transition-20261212`) |
| Lieferstatus | Draft-Pull-Request; der aktuelle PR-, CI- und SonarQube-Cloud-Status steht in GitHub |

## Motivation und Problemstellung

Der Parent-Workflow „Update submodules" scheiterte im Lauf `48976157861`,
bevor er einen Pull Request erzeugen konnte. Sein privater Quick-Check im
Read-only-Namespace endete mit Exit 2 in
`make check-connector-config-reference`: `generate-connector-config-reference.py --check`
meldete drei veraltete generierte Parent-Dateien.

Die Ursache ist strukturell. Framework #256 und #262 formulieren die
Kurzbeschreibung von `modsecurity_phase4_mode` neu. Der Renderer der
Konfigurationsreferenz liegt im Framework, sein Ergebnis hängt also vom
Framework-Checkout ab:

- Das Parent-CI bindet die generierten Dateien an den gepinnten Gitlink. Ein
  Parent-Pull-Request mit nur dem neuen Text scheitert an seinem eigenen CI,
  weil der Merge-Preview noch den alten Framework-Stand pinnt.
- Der Quick-Check des Update-Workflows rendert mit dem Kandidaten und verlangt
  den Parent-Baum im Kandidatenstand. Mit den alten Dateien scheitert die
  Prüfung, und es entsteht nie ein Update-Pull-Request.

Beide Regeln sind für sich richtig; zusammen verriegeln sie jedes Mal, wenn
eine Framework-Änderung das Renderergebnis verschiebt.

## Betroffene Komponenten und Sicherheitsgrenzen

- Parent-`.github/workflows/update-submodules.yml` (im gepaarten
  Parent-Pull-Request):
  - ein neuer Validierungsschritt rendert die generierten Dateien gegen den
    Kandidaten, bevor die Read-only-Sandbox startet;
  - der Publisher extrahiert das exakte Kandidatenobjekt per `git archive` und
    stagt dieselben gerenderten Dateien in den Update-Pull-Request;
  - die beiden Wartungspfad-Erlaubnislisten lassen die drei generierten
    Dateien nur als reine Inhaltsänderung zu (Modusänderungen, Hinzufügen und
    Löschen bleiben abgewiesen).
- Dieser Framework-Pull-Request: die Kontrakt-Tests, die das neue Verhalten
  erzwingen, plus die Angleichung dreier veralteter Erwartungen an den
  aktuellen Workflow (der Namespace-Hilfsaufruf läuft über
  `ci/run-trusted-framework.py`, sein Tool-Name und die Position des
  Argumentes im gemockten `sudo`).

Kein Secret, keine Berechtigung, kein Upstream-Pin, keine Pfadvalidierung und
keine Namespace-Grenze ändert sich. Der Quellinventarvergleich der Sandbox
(Prepare gegen Verify) bleibt; das Rendieren liegt vor dem Prepare, das
Inventar bleibt also über den Quick-Check hinweg konsistent.

## Akzeptanzkriterien

1. Der Validierungsjob rendert die generierten Dateien gegen den Kandidaten
   und ordnet den Schritt nach der exakten Kandidaten-Git-Prüfung und vor der
   Read-only-Sandbox ein.
2. Der Publisher rendert aus dem Kandidatenobjekt und stagt die drei
   generierten Dateien zusammen mit dem Gitlink in einem Commit.
3. Die Erlaubnislisten akzeptieren die drei generierten Dateien nur als
   modusunveränderte Inhaltsänderung.
4. Die Kontrakt-Tests erzwingen all das und schlagen bei Mutationen zu.
5. Die bestehenden fehlschlagenden On-Demand-Erwartungen bleiben wie auf der
   Basis; kein neuer Fehlschlag entsteht.

## Untersuchte Alternativen

| Alternative | Entscheidung |
| --- | --- |
| Referenz-Auffrischung vor dem Gitlink-Update aufnehmen | Verworfen: Das Parent-CI bindet die Dateien an den Gitlink; so ein Pull-Request kann nie bestehen. |
| Update-Pull-Request veraltet lassen und den Parent danach fixen | Verworfen: Das Parent-CI auf master wäre bis zu einem zweiten Pull-Request rot. |
| Den config-reference-Check im Quick-Check überspringen | Verworfen: Das würde eine echte Grenze entfernen statt die Dateien mitzuführen. |

## Implementierungsentscheidung

Das Rendieren ist aus dem Kandidatenobjekt deterministisch, deshalb rendieren
Validator und Publisher unabhängig und erzeugen identische Bytes; kein
Artefakttransfer ist nötig. Der Validator rendiert nach der exakten
Kandidaten-Git-Prüfung (dort muss der Baum noch sauber sein) und bevor das
Sandbox-Prepare sein Quellinventar erfasst. Der Publisher rendiert nach
`verify-primary` und stagt die Dateien zusammen mit den registrierten
Komponenten-Pins.

## Geänderte Dateien und Tests

- `test_ci_security_workflows.py`:
  - `READONLY_SUBMODULE_NAMESPACE_CALL` passt nun zum tatsächlichen Aufruf
    `ci/run-trusted-framework.py --tool readonly-namespace`;
  - der gemockte `sudo`-Fall prüft Wrapper-Pfad und Tool-Namen;
  - die Mutation „namespace helper removed" zielt auf den Wrapper-Tool-Namen;
  - neue Pflichtterme und Reihenfolge für den Render-Schritt des Validators;
  - neue Publisher-Assertions für das Kandidaten-Archiv-Rendieren und die drei
    gestagten generierten Dateien;
  - der Fail-closed-Begleitpfad-Test deckt die drei generierten Pfade ab.
- `active-cases.json` und das generierte Archiv (neu gebunden).
- Dieser Record und sein englisches Gegenstück.

## Befehle und Ergebnisse

Alle Läufe nutzten private `TMPDIR` und `RUNNER_TEMP` im Laufwurzelverzeichnis
`fw-f3-transition-20261212` außerhalb des Repositorys.

| Befehl | Exit-Code | Kurzergebnis | Nachweis |
| --- | --- | --- | --- |
| `test_ci_security_workflows` (48 Tests) gegen den gepatchten Parent-Workflow, Parent `ef831c05`, Framework-Checkout `b24dbe79` | 1 | 6 Fehlschläge — dieselben Tests und Meldungen wie auf der ungepatchten Basis; kein neuer Fehlschlag | `logs/pa-tests/workflow-patch-after-edits.log`, Basisvergleich `base-modsecurity_connector_tests.test_ci_security_workflows.log` |
| Dasselbe Modul in diesem Worktree gegen Framework `791b980f` | 1 | Dieselben 6 Fehlschläge; die zusätzlichen lokalen Fehler stammen aus der Parent-Workflow-Projektion (Gitlink `b24dbe79`) und treten im CI nicht auf | `logs/pa-tests/genfiles-worktree.log` |
| Die vier gezielten update-submodules-Kontrakt-Tests | 0/1 | Publisher-Fail-closed und Gitlink-Staging bestehen; der Separationstest trifft die oben gelisteten Altlast-Erwartungen | `logs/pa-tests/workflow-patch-targeted.log` |
| `update-inventory-bindings.py --apply/--check`; `update-test-archive.py [--check]` | 0 | `INVENTORY_BINDINGS_VERIFIED`; Archiv aktuell | `logs/genfiles-checks.log` |
| Ruff F821/F823; ungenutzte Importe | 0 | Kein Befund; 1.582 erfasst, keiner neu | `logs/genfiles-checks.log` |
| Sonar `analyze secrets` auf dem Diff | siehe PR | Vor dem Veröffentlichen ausgeführt | – |

## Sicherheitsauswirkung

Keine Kontrolle wird abgeschwächt. Der Quick-Check rendiert und prüft die
generierten Dateien weiter — nun gegen Bytes, die das Update selbst
veröffentlicht. Die Erlaubnislisten bleiben fail-closed: nur die drei
genannten generierten Dateien, nur als reine Inhaltsänderung. Der Publisher
rendiert aus dem exakten Kandidatenobjekt, nie aus einem veränderlichen Baum.

## Dokumentation und Runtime-Evidenz

Keine Änderung der Benutzerdokumentation. Es entstehen keine
Laufzeitnachweise.

## Nicht ausgeführte Prüfungen

- GitHub-CI und SonarQube Cloud: Sie laufen nur auf GitHub.
- Der Ende-zu-Ende-Update-Lauf: Er braucht zuerst diese Änderung auf
  Framework-master und den gepaarten Parent-Workflow-Patch.

## Einschränkungen und Restrisiko

- Die sechs bestehenden On-Demand-Fehlschläge in
  `test_ci_security_workflows` bleiben (sie sind älter als dieser Record;
  vier verschwinden, sobald der Stand von #244 auf dem getesteten Gitlink
  liegt — auf `b24dbe79` sind sie bereits verschwunden).
- Die gerenderte Menge umfasst aktuell die drei Apache-Referenzdateien.
  Wächst die Renderer-Ausgabe, braucht die Erlaubnisliste dieselbe
  Einzeilenerweiterung pro Datei; die Kontrakt-Tests erzwingen deren
  Vorhandensein.

## Finaler Diff- und Review-Status

Eine geänderte Testdatei plus die neu gebundenen generierten Dateien und
dieses Record-Paar. Das lokale Review steht im Pull Request.
