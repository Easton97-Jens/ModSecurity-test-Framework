# Triage der Abruf-Tests, Speicherwurzel und Repository-Lint

**Sprache:** [English](20261204-01-test-health-on-demand-storage-lint.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261204-01-test-health-on-demand-storage-lint |
| UTC-Datum | 2026-12-04 |
| Framework-Basisrevision | `f5358b833045565d464bd222222f5225d0895f10` |
| Issue oder Pull Request | Dieser Record erfasst lokale Vorbereitung vor PR-Delivery; aktueller PR-/CI-Status steht in GitHub und Abschlussbericht |
| Lieferstand | Lokale Vorbereitungsvalidierung vor PR-Delivery; aktueller PR-/CI-Status steht in GitHub und Abschlussbericht |

## Motivation und Problemstellung

Eine Prüfung der Testgesundheit ergab sieben Befunde (F1–F7). Diese Änderung
behebt den Framework-Anteil von F1, F2, F4 und F5 und repariert Quellanker im
Stil von F7, die bereits gebrochen waren. F3, F6 und der Rest von F7 stehen als
Folgearbeiten unten.

- **F1:** Module hinter `ON_DEMAND_TESTS=1` liefen nie automatisch. Mehrere
  waren unbemerkt gebrochen:
  - `test_runtime_path_policy.py` warf `UnboundLocalError`.
  - Traefik- und andere Module setzten Pfade zusammen, die #434 ins Framework
    verschoben hatte.
  - Der Anker der Lighttpd-Fehlererfassung passte nach einer geänderten
    C-Initialisierung nicht mehr.
- **F2:** Tests und Spezialwerkzeuge setzten einen festen Scratch-Pfad des
  Hosts voraus. Einige leiteten Pfade aus `HOME` ab und scheiterten deshalb
  unter `HOME=/root`.
- **F4:** `TEST-COVERAGE-SUMMARY.md` und das deutsche Gegenstück wirkten
  aktuell, stammten aber aus älteren Fallbäumen.
- **F5:** Ruff `F821` und `F401` liefen nur über eine kuratierte Dateiliste.

## Betroffene Komponenten und Sicherheitsgrenzen

- Neu: `ci/tools/run-on-demand-triage.py` und
  `.github/workflows/on-demand-triage.yml`. Der Workflow ist in den
  Allowlists der kanonischen Wartung registriert, mit aktualisiertem
  geprüftem Digest des Draft-PR-Skripts.
- Neu: `modsecurity_test_framework/storage.py` mit seinen Aufrufern in Tests,
  Harnesses, `run-no-crs-baseline.sh`, dem HAProxy-SPOP-Cache-Miss-Skript und
  den NGINX-Authority-Werkzeugen.
- Neu: `ci/reporting/coverage_summary_stamp.py` mit
  `generate-case-matrix.py` und beiden Coverage-Übersichten.
- Neu: `ci/checks/analysis/check-unused-imports.py` mit seiner Basisliste
  sowie der repositoryweite Schritt und Pfadfilter in
  `ci-security-quality.yml`.
- `Makefile`, die Quellbindungen des aktiven Inventars und das generierte
  Auswahlarchiv.

Die Sicherheitsgrenzen sind:

- **Speicherwurzel.** Sie darf nicht geteilt oder für alle schreibbar sein und
  nicht aus `HOME` stammen.
- **I12-Evidenzwurzeln.** Sie bleiben unverändert: Die Speicherwurzel
  autorisiert keine I12-Evidenz.
- **Rechte des nächtlichen Workflows.** Er hat nur `contents: read`. Er klont
  den öffentlichen Connector-Master ohne Zugangsdaten und behält keine
  Checkout-Zugangsdaten.

Der Framework-Gitlink im Parent bleibt unverändert, und MRTS bleibt
schreibgeschützt. Der nächtliche Workflow liest den Parent-Master nur. Er fügt
dem Parent keine Änderung hinzu.

Die reparierten Abruf-Module sind I12-Testpflege: Sie korrigieren bestehende
Tests und fügen weder I12-Tests noch Kampagnen oder Evidenz hinzu.

## Akzeptanzkriterien

- **Nächtliche Triage.** Ein nächtlicher und manuell auslösbarer Workflow
  führt jedes Modul hinter `ON_DEMAND_TESTS` einmal im kanonischen Layout aus.
  Er ordnet jeden Test `passed`, `environment_missing`, `stale` oder `failed`
  zu und veröffentlicht `summary.json` und `summary.md`. Der Lauf sperrt keinen
  Pull Request und zählt nicht zur Standardsuite mit 100 Fällen.
- **Reparierte Tests.** Die in F1 genannten Module bestehen im kanonischen
  Layout: `test_runtime_path_policy`, `test_traefik_i12_native_backend_wire`
  und `test_lighttpd_i12_offline_preparation` (mit der Diagnose-
  Fehlererfassung).
- **Speicherwurzel.**
  - Der feste Scratch-Pfad des Hosts ist aus Python-Werkzeugen und Tests
    entfernt. Eine Variable, `TEST_STORAGE_ROOT`, wählt die Wurzel.
  - Ohne sie gilt `RUNNER_TEMP`. Fehlen beide, gilt ein privates
    Benutzerverzeichnis unter `TMPDIR`.
  - Nichts wird aus `HOME` abgeleitet.
  - Breite Wurzeln, relative Pfade und `..` werden abgelehnt. Der private
    Fallback muss dem Benutzer gehören und darf weder für die Gruppe noch für
    andere schreibbar sein.
- **HOME=/root.** `make test-crs-provenance-contract` besteht mit
  `HOME=/root`.
- **Coverage-Übersichten.**
  - Jede Übersicht trägt einen Stempel mit Revision, `tests/cases`-Baum,
    Datum und Status sowie eine sichtbare Aktualitätszeile.
  - `status=current` wird abgelehnt, sobald sich `tests/cases` ändert.
  - Die Neuerzeugung stempelt die englische Übersicht als aktuell. Die
    deutsche bleibt als veraltet markiert, bis sie neu übersetzt ist.
- **Ruff.**
  - `F821` und `F823` bestehen für das ganze Repository und lassen jedes neue
    Vorkommen scheitern.
  - Jeder ungenutzte Import (`F401`), den die Basisliste nicht verzeichnet,
    lässt die Prüfung scheitern. Die Basisliste darf nur schrumpfen.
  - Der Schritt läuft bei jeder Änderung an einer Python-Datei.
- **Keine Regressionen.** Im Vergleich pro Test mit der unveränderten Basis im
  selben Layout scheitert kein Abruf-Test, der vorher bestand, außer wo der
  Grund unten dokumentiert ist.

## Untersuchte Alternativen

- **Abruf-Module in jedem Pull Request ausführen.** Verworfen, weil das das
  Budget der Standardsuite mit 100 Fällen sprengen würde. Der nächtliche Lauf
  folgt dem täglichen Zeitplan, den `fuzz-common.yml` im Parent schon nutzt.
- **Den nächtlichen Lauf bei jedem fehlenden Werkzeug oder Evidenzspeicher
  scheitern lassen.** Verworfen, weil das veraltete Tests hinter Umgebungslärm
  verstecken würde. Diese Fälle gelten daher als `environment_missing`.
- **Veraltete Module pauschal löschen.** Verworfen. Die in F1 genannten
  Module, der Lighttpd-Anker und sieben weitere Pfadverknüpfungen sind
  repariert. Die übrigen veralteten Module meldet der nächtliche Lauf, und
  jedes braucht eine eigene Entscheidung.
- **Jetzt alle ungenutzten Importe entfernen.** Versucht und zurückgenommen.
  - `ruff --fix` entfernte rund 1.600 Importe.
  - Der Vergleich pro Test zeigte danach gebrochene Tests. Module werden über
    den Dateipfad geladen und über ihr Modulobjekt gelesen, etwa
    `patch.object(MODULE, "sys")`, `COLLECTOR.HOSTRUNTIME_EVIDENCE_FIELDS`
    oder `from focused_analysis_utils import read_json`.
  - Eine statische Suche kann die übrigen Entfernungen nicht als sicher
    belegen.
  - Deshalb ist jeder Import auf Modulebene wiederhergestellt, und eine
    Ratschen-Basisliste erzwingt die Regel stattdessen für neuen Code.
- **Den Sonar-Diagnose-Pin (F3) hier ersetzen.** Zurückgenommen. Der Pin ist
  Teil eines eingefrorenen Vertrags, den auch der Parent-Workflow und
  Parent-Werkzeuge halten. Eine einseitige Änderung bricht daher die
  repositoryübergreifenden Prüfungen. Sie braucht eine gepaarte Framework-
  und Parent-Änderung.
- **Beide Coverage-Übersichten jetzt neu erzeugen.** Verworfen, weil die
  deutsche Übersicht eine manuelle Übersetzung ist. Der Stempel markiert
  beide als veraltet, bis `make generate-test-matrix` und eine neue
  Übersetzung sie aktualisieren.

## Implementierungsentscheidung

**Triage-Runner**

- `run-on-demand-triage.py` findet versionierte `test_*.py`-Dateien, die
  sowohl den Gate-Marker als auch `load_tests` enthalten.
- Er importiert jedes Modul so, wie der dokumentierte `PYTHONPATH` es tut.
  Ordner, deren Namen keine Bezeichner sind, werden über den Dateipfad
  importiert.
- Jedes Modul läuft in einem eigenen Kindprozess mit `ON_DEMAND_TESTS=1` und
  Zeitlimit. Alle Kinder teilen die Speicherwurzel des Laufs, damit
  Unix-Socket-Pfade so kurz bleiben wie außerhalb der Triage; jedes Kind
  erhält ein eigenes `TMPDIR` und `RUNNER_TEMP` unter dem Ausgabeverzeichnis,
  das innerhalb dieser Wurzel liegen muss.
- Ein fehlendes oder fehlerhaftes Kindergebnis, auch ein altes aus einem
  früheren Lauf, zählt als Absturz. Fehler von git und beim Schreiben der
  Übersicht werden als klare Meldungen ausgegeben.
- Das Kind hält jedes Testergebnis mit Ausnahmetyp und erster Meldungszeile
  fest. Ein `FileNotFoundError` gilt nur dann als veraltet, wenn der Pfad in
  einem der beiden Checkouts liegt.

| Ergebnis | Kategorie |
| --- | --- |
| Skips, Marker `BLOCKED` und `NOT_EXECUTABLE`, Rechtefehler und dokumentierte Meldungen zu fehlender Evidenz | `environment_missing` |
| Import- und Namensfehler, Syntaxfehler und `substring not found` aus Quellankern | `stale` |
| Zeitüberschreitungen, Abstürze und Assertion-Fehler | `failed` |

- Das Ausgabeverzeichnis muss außerhalb beider Checkouts liegen.

**Nächtlicher Workflow**

- Er checkt das Framework an der Workspace-Wurzel aus, damit `setup-python`
  die kanonische `.python-version` liest.
- Er klont den Connector-Master nach `RUNNER_TEMP` und hängt den
  Framework-Checkout als losgelösten Worktree am Submodulpfad ein. So
  entsteht das kanonische Layout ohne zweiten Fetch.

**Speicherwurzel**

- `storage_root()` prüft `TEST_STORAGE_ROOT`, dann `RUNNER_TEMP`, dann ein
  privates Benutzerverzeichnis unter `tempfile.gettempdir()`. Es lehnt `/`,
  `/home`, `/root` und jedes bestehende Verzeichnis ab, in das jeder Benutzer
  schreiben darf, etwa die temporären Systemverzeichnisse.
- Das Makefile nutzt dieselbe Reihenfolge und exportiert das Ergebnis.
  `STATE_HOME` liegt nun standardmäßig darunter, sofern `XDG_STATE_HOME` nicht
  gesetzt ist.
- Diese Pfade bleiben unverändert:
  - Exakte historische Evidenzpfade: das Siegel der Traefik-Abnahme,
    Manifest-Strings sowie JSON- und Patch-Evidenz.
  - Die Provenienzwurzel der Traefik-Composite-Action, die ein geprüfter
    Integrations-Digest schützt.

**Diagnose-Fehlererfassung**

Die Lighttpd-Erfassung verankert sich nun an der einzigen Delegation
`return transaction_begin_internal(` in `msconnector_runtime_transaction_begin`.
Früher war der Anker eine exakte Initialisierungszeile. Eine fehlende oder
doppelte Funktion oder Delegation schlägt geschlossen fehl.

**Coverage-Übersichten**

`coverage_summary_stamp.py` schreibt und prüft den Stempel, und
`generate-case-matrix.py` ruft es nach dem Schreiben der Übersicht auf. Das
neue Ziel `check-coverage-summary-freshness` gehört zu `check-documentation`.
Beide Repository-Übersichten sind nun mit ihren echten Erzeugungsrevisionen
als veraltet gestempelt.

**Ruff**

- `check-unused-imports.py` startet das gepinnte Ruff und schlüsselt jeden
  Fund nach Datei und importiertem Namen, nicht nach Zeile.
- Es scheitert an Funden, die nicht in der Basisliste stehen, und an
  Einträgen der Basisliste, die nicht mehr vorkommen. `--update` entfernt nur
  Einträge. Nicht vertrauenswürdige Ruff-Ausgabe, ein Pfad außerhalb des
  Repositorys oder eine fehlerhafte Basisliste schlagen geschlossen fehl.
- Die Basisliste verzeichnet 1.592 Funde, neun weniger als die Basis. Die
  reparierten Pfadverknüpfungen nutzen nun `source_path` und `test_root`, die
  ihre Module bisher ungenutzt importierten.
- Acht Testmodule, deren `os`-Import durch die Speicheränderung ungenutzt
  wurde, entfernen ihn. Kein anderes Modul importiert diese Testmodule.
- Zwei undefinierte Namen (`F821`) und ein vor der Zuweisung gelesener Name
  (`F823`) wurden behoben.

**Inventar**

Die Bindungen des aktiven Inventars und das Auswahlarchiv wurden mit den
Generatoren des Repositorys aktualisiert.

## Geänderte Dateien und Tests

- **Neue Werkzeuge und Workflow:** Triage-Runner, nächtlicher Workflow,
  Speichermodul, Coverage-Stempel und die Ratsche für ungenutzte Importe.
- **Neue Tests:** `tests/ci_security/test_test_health_tools.py` (24 Tests)
  deckt ab:
  - Modulbenennung und Gate-Erkennung;
  - jeden Klassifikationspfad;
  - einen End-to-End-Lauf auf einem temporären Repository;
  - fehlerhafte, fehlende und alte Kindergebnisse;
  - das Speicherlayout des Kindprozesses;
  - die Ablehnung eines Ausgabeverzeichnisses im Checkout;
  - Stempelübergänge und die Repository-Übersichten;
  - die Ratsche: neue, wiederholte und behobene Funde, Aktualisierung nur
    durch Schrumpfen, nicht vertrauenswürdige Ausgabe und die
    Repository-Basisliste;
  - Vorrang der Speicherwurzel, Modus des privaten Fallbacks, unsichere
    Wurzeln und Pfadteile sowie einen schreibbaren Fallback.
- **Reparierte Abruf-Tests:**
  - `test_runtime_path_policy` (`UnboundLocalError` und der Pfad der
    Composite-Action);
  - `test_traefik_i12_native_backend_wire`;
  - `test_lighttpd_i12_diagnostic_fault_capture` mit vier Varianten für
    fehlende oder doppelte Anker;
  - sieben Module mit veralteten Pfadverknüpfungen: die Apache- und
    NGINX-Treiber für leere Header, Apache-I12-Konfigurationserfassung,
    Observed-Module-Builder, HAProxy-HTX-Transaktions-ID sowie
    Traefik-Native-Abnahme und -Auswahl.
- **Workflow-Registrierung:** `test_canonical_maintenance` erwartet nun 17
  generierte Workflow-Projektionen.
- **Dokumentation:**
  - `docs/connector-test-suite.md` und `.de.md` beschreiben die Triage.
  - `docs/reference/variables.md` und `.de.md` dokumentieren
    `TEST_STORAGE_ROOT` und die Triage-Variablen.
  - `docs/security/ci-security-tooling.md` und `.de.md` beschreiben den
    repositoryweiten Ruff-Schritt.
  - Beide Coverage-Übersichten tragen den Stempel.

## Befehle und Ergebnisse

Die Prüfungen liefen im Framework-Task-Worktree mit laufprivatem `TMPDIR`,
`RUNNER_TEMP`, Python-Cache und virtueller Umgebung unter der Codex-Laufwurzel.
Die Parent-Revision war `017ba7ff`. Die Triage-Vergleiche liefen auf der
Framework-Basis `6cdc21b2`. Vor dem Push wurde der Branch auf `f5358b83`
rebased, der nur #236 und #237 (Referenz der Connector-Konfiguration)
ergänzt. Das generierte Archiv wurde neu erzeugt, und ein verzeichneter
ungenutzter Import, den #237 nun nutzt, verließ die Basisliste. Der zweite
Vergleich fand eine echte Regression; der Commit, der sie behebt, lässt die
Triage-Kinder die Speicherwurzel teilen. Unit-Tests, Ruff, die Ratsche, die
Inventar-, Archiv- und Dokumentationsprüfungen und die betroffenen Module
liefen nach diesem Commit erneut. Danach wurde master zweimal in den Branch
gemergt: `add6253a` (#238) und `02db2e5f` (#240). Die Konflikte lagen im
generierten Archiv und beim zweiten Mal im einzeiligen Inventar, dessen beide
Seiten verschiedene Quellbindungen änderten. Das Archiv wurde auf dem
gemergten Stand neu erzeugt und das Inventar neu gebunden; das Inventar
entspricht der Vereinigung beider Seiten, und die Prüfungen bestanden erneut.

| Befehl oder Verfahren | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Gepinntes Ruff 0.17.4: `ruff check --select F821,F823 .` | 0 | Kein Fund in irgendeiner Python-Datei | `runs/fw-test-health-20261204` |
| `RUFF=<gepinntes ruff> python3 -P ci/checks/analysis/check-unused-imports.py` | 0 | 1.592 verzeichnet, keiner neu | Derselbe Lauf |
| `python3 -m unittest test_test_health_tools` (in `tests/ci_security`) | 0 | 24 Tests OK | Derselbe Lauf |
| `python3 -m unittest discover -s tests/ci_security`, vor den letzten Workflow- und Ratschen-Änderungen | 1 | 453 von 454 Tests OK; `test_pathological_platform_is_rejected_in_linear_time` brauchte bei Last 20 1,4 s statt unter 1,0 s. Auf der unveränderten Basis scheitert er genauso. | `logs/ci-security-2.log`, `logs/ci-security-base.log` |
| `python3 -m unittest` auf den acht Modulen, die die geänderten Workflows, die Ratsche und den Zeittest lesen, nach den letzten Änderungen | 0 | 205 Tests OK | `logs/ci-security-targeted.log` |
| `python3 -m unittest discover -s tests/ci_security` auf dem Korrektur-Commit und erneut nach den SonarCloud-Korrekturen | 0 | 456, dann 458 Tests OK, einschließlich des Zeittests | `logs/ci-security-3.log`, `logs/ci-security-5.log` |
| `check-ci-security-contract.py`, `check-ci-security-evidence-contract.py`, `check-github-actions-workflows.py`, `check-workflow-action-pins.py`, `sync-canonical-workflow-pins.py --check` | 0 | Alle bestehen | Derselbe Lauf |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | Bindungen und Archiv aktuell | Derselbe Lauf |
| `make check-documentation` | 0 | Links, zweisprachige Variablen, Pfadreferenzen, Change Records und Coverage-Aktualität bestehen | `logs/check-documentation-6.log` |
| `HOME=/root make test-crs-provenance-contract` | 0 | 23 Tests OK | `logs/crs-provenance-homeroot.log` |
| `make test-makefile-contract` | 0 | 3 Tests OK | `logs/makefile-contract.log` |
| `git diff --check` | 0 | Keine Whitespace-Fehler | Derselbe Lauf |
| gitleaks 8.30.1 auf gestagtem Diff, Arbeitsbaum und jedem Branch-Commit | 0 | Keine Funde | `gitleaks-*.json` in der Laufwurzel |
| Erster Triage-Vergleich pro Test, Basis `6cdc21b2` gegen `861cb154` | — | 251 Tests bestanden auf der Basis, danach nicht mehr. Ursachen: entfernte Re-Exporte, der einseitige Sonar-Pin, die erweiterten I12-Wurzeln, eine veraltete Inventarbindung und ein Parent-Gitlink, der nicht zum getesteten Framework passte. Alles wurde behoben oder zurückgenommen. | `triage-canon-base`, `triage-canon-after` |
| Zweiter Triage-Vergleich pro Test im selben kanonischen Layout, Basis `6cdc21b2` gegen `08b6e438`, mit Parent-Gitlink auf dem getesteten Framework-Commit | 1 | Exit 1 ist erwartet, solange veraltete oder fehlgeschlagene Tests bleiben. Basis: 5.601 bestanden, 319 Umgebung fehlt, 100 veraltet, 254 fehlgeschlagen. Danach: 5.630 bestanden, 318 Umgebung fehlt, 70 veraltet, 278 fehlgeschlagen; 69 Tests bestehen neu. 40 Tests bestanden auf der Basis, danach nicht mehr. 38 kamen vom simulierten Parent, der Versions-Lock und Workflow-Pins der Basis behielt; mit beiden auf dem getesteten Commit, wie bei einem Submodul-Update, scheitert keiner davon. 1 native Transport-Assertion bestand im Nachlauf. 1 war echt: Die Speicherwurzel pro Kind machte den Pfad des Traefik-Engine-Sockets zu lang. Sie ist behoben. Sieben Tests wechselten von veraltet zu fehlgeschlagen, weil die reparierten Pfade nun ältere Defekte erreichen. | `triage-v2-cb`, `triage-v2-ca` |
| Nachlauf der betroffenen Module auf dem Korrektur-Commit, Parent-Lock darauf gesetzt (`triage-v3-ca`) und zusätzlich die Workflow-Pins (`triage-v4-ca`) | 1 | Kein Test, der auf der Basis bestand, scheitert; jeder verbleibende Fehlschlag scheitert auch auf der Basis | `triage-v3-ca`, `triage-v4-ca` |
| SonarCloud auf PR-Head `e2ac3b60` | 1 | Das Quality Gate scheiterte am Sicherheitsrating des neuen Codes mit 8 Funden: 3 Taint-Funde für einen Pfad oder das Ruff-Programm aus der Kommandozeile, 2 wörtliche öffentliche Temp-Verzeichnisse in der Speicherwurzel, 1 wiederholtes Literal und 2 Dictionary-Comprehensions. Der folgende Commit entfernt diese Kommandozeilen-Eingaben, lehnt für alle schreibbare Wurzeln ab, statt sie zu benennen, ergänzt eine Konstante und nutzt `dict.fromkeys`. | GitHub-Lauf `47419595524` |
| SonarCloud auf PR-Head `b17967df`, nach den Korrekturen und dem Merge von `master` | 0 | Quality Gate bestanden mit 0 Funden und 0 Security-Hotspots | GitHub-Lauf `47503524044` |

## Sicherheitsauswirkung

Es wurde keine Sicherheitskorrektur vorgenommen.

- **Speicherwurzel.** Die Änderung schränkt ein, wohin Tests schreiben. Die
  neue Wurzel lehnt geteilte Wurzeln, relative Pfade und `..` ab. Der private
  Fallback wird auf Eigentümer, symbolische Links und Schreibrechte für Gruppe
  und andere geprüft. Der feste Host-Pfad ist aus den Python-Werkzeugen und
  Tests entfernt.
- **I12-Evidenzwurzeln.** Sie bleiben unverändert. Ein früherer Entwurf ließ
  dort auch `TEST_STORAGE_ROOT` zu. Der Vergleich pro Test zeigte, dass damit
  ein Geschwisterpfad durchkam, deshalb wurde das zurückgenommen.
- **Nächtlicher Workflow.** Er hat nur Leserechte auf die Inhalte, nutzt
  gepinnte Actions, behält keine Zugangsdaten und lädt nur die beiden
  Übersichtsdateien hoch. Testlogs bleiben auf dem Runner.
- Keine Sicherheitsprüfung wurde deaktiviert.

## Dokumentation und Runtime-Evidenz

Englische und deutsche Dokumentation wurden gemeinsam aktualisiert, wie oben
aufgeführt. Es wurde keine Runtime- oder Lifecycle-Evidenz eines Connectors
erhoben oder geändert. Die Triage-Übersichten sind Diagnosen und zählen nicht
als Abnahmeevidenz.

## Nicht ausgeführte Prüfungen

- `ruff format --check tests/ci_security` lief lokal nicht, weil ein lokaler
  Befehls-Hook dieses Unterkommando sperrt. Die neue Testdatei ist auf
  Zeilenlänge und Stil des Formatters geschrieben, und CI führt die Prüfung
  aus.
- Sonar-Analyse und die volle CI-Matrix laufen erst nach dem Push in GitHub.
- Der nächtliche Workflow selbst läuft erst nach dem Merge auf dem
  Standardbranch. Lokal lief derselbe Runner im kanonischen Layout.
- Keine Connector-Host-Runtime, keine I12-Kampagne und keine volle Matrix
  wurden ausgeführt. Sie liegen außerhalb dieser Änderung.

## Einschränkungen und Restrisiko

Diese Punkte sind Folgearbeiten:

- **Verbleibende veraltete Module.** Der nächtliche Lauf meldet die
  veralteten Abruf-Module, die diese Änderung nicht repariert. Sieben Tests,
  die die reparierten Pfade nun weiterführen, scheitern an älteren Defekten:
  Den Empty-Header-Treibern für Apache und NGINX fehlen eine Shell-Funktion
  und `PYTHON_BIN`, und ein Traefik-Test vergleicht einen Quelltext-Anker.
  Jedes braucht eine Reparatur oder eine Löschentscheidung.
- **Ungenutzte Importe.** Die 1.592 verzeichneten ungenutzten Importe
  bleiben. Sie können modulweise entfernt werden, sobald die Leser des Moduls
  bekannt sind; jede Entfernung muss auch die Basisliste verkleinern.
- **F3.** Diese Teile bleiben offen:
  - Die Sonar-Diagnose-Action bleibt auf `4967d2a` gepinnt. Der Ersatz durch
    den Master-Commit `4113b27` (gleicher Action-Baum) braucht gepaarte
    Framework- und Parent-Änderungen: Der Parent-Workflow und seine
    Pin-Werkzeuge halten denselben eingefrorenen Wert.
  - `sonar-native-security.yml` im Parent behält ein festes
    `NATIVE_CI_ROOT`.
  - Die Framework-Version an einer Stelle zu halten und die nativen
    Connector-Tests ins Connector-Repository zurückzuverlagern sind eigene,
    repositoryübergreifende Änderungen.
- **F6:** Große Dateien werden hier nicht aufgeteilt.
- **F7:** Tests, die Quelltext lesen, hängen weiterhin von exakten Zeilen ab.
  Ersetzt wurden nur Anker, die bereits gebrochen waren. Die Umstellung auf
  strukturelle oder verhaltensbasierte Prüfungen ist eine eigene Änderung.

## Finaler Diff- und Review-Status

Der Branch `claude/test-health-f1-f7-20261204` wurde vor jedem Commit
geprüft: gestagte und ungestagte Diffs, `git diff --check` sowie gitleaks auf
gestagtem Diff, Arbeitsbaum und Branch-Bereich, jeweils ohne Funde. Der
Framework-Gitlink im Parent bleibt unverändert; MRTS bleibt schreibgeschützt.
Der aktuelle PR- und CI-Status steht in GitHub.
