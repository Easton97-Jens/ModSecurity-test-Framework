# Framework-CI-Security-Tooling

**Sprache:** [English](ci-security-tooling.md) | Deutsch

Dieser Leitfaden beschreibt die Framework-eigenen CI-Sicherheitskontrollen. Er
gilt ausschließlich für dieses Repository. Er initialisiert, scannt, führt oder
ändert weder den schreibgeschützten Checkout `tools/MRTS` noch leitet er
Sicherheitsaussagen über Connector-Runtimes ab.

## Sicherheitsmodell

Normale Pull-Request-Workflows, einschließlich `ci-security-osv.yml`,
verwenden `pull_request`. Der OSV-Job erhält ausschließlich `contents: read`,
checkt die unveränderliche PR-Basis-SHA ohne persistierte Credentials oder
Submodule aus, holt nur die nummerierte GitHub-Pull-Request-Head-Referenz,
verifiziert die gemeldete Head-SHA und liest ausschließlich die zwei benannten
Dependency-Manifeste als begrenzte Daten. Sein Python-Bootstrap wird einmalig
als reguläre, nicht symlinkte Datei unter privatem `runner.temp` aus der
vertrauenswürdigen Basis materialisiert. Eine vorhandene Basis-`.python-version`
muss ein größenbegrenzter Blob sein und der strikten stabilen
CPython-3.15-Grammatik entsprechen. Vier exakte historische Tupel bleiben
unterstützt: `f73f8842f45318e2df8aff1d31855eeb7c20a22f` liegt vor dieser
Datei und erhält allein den festen Kompatibilitätswert `3.13.14`;
`91145b7ba721bdec4e89af754cf40bf496fd2a08` und `68ca7b411db12ed96ee6208aa792b43e8043470c` und `ff7cae78e085e179950c4b871bbf1d5327c69069` muss genau `3.14.10` enthalten.
Andere CP313-/CP314-Selektoren oder fehlende Basisdateien scheitern geschlossen.
Der ausgewählte Interpreter passt somit zum vertrauenswürdigen
Basis-Lock. Sein ausgecheckter Framework-Quellcode und Scanner-Helper stammen
aus der Basisrevision; der Job liest keinen PR-Head-Python-Selektor, checkt
keinen PR-Head aus und führt keinen PR-Head-Code aus. Alle Routine-Jobs erhalten
nur `contents: read`, verwenden unveränderliche Action-SHAs mit überprüften
Versionskommentaren und checken mit `persist-credentials: false` sowie
`submodules: false` aus. Sie stellen keine Caches wieder her oder speichern
sie und laden keine beliebigen Artefakte hoch.

Jeder normale CI-Security-Pull-Request-Checkout wählt explizit den
unveränderlichen PR-Head statt des synthetischen GitHub-Merge-Refs. Jobs, die
PR- und Nicht-PR-Events bedienen, verwenden `github.event.pull_request.head.sha
|| github.sha`; vertrauenswürdige Default-Branch-Jobs verwenden `github.sha`.
Der Gitleaks-PR-Range-Job verwendet den PR-Head direkt und beweist die
ausgecheckte SHA vor dem Scan. Der OSV-PR-Job führt dagegen nur die
vertrauenswürdige Basisrevision aus und verwendet das verifizierte PR-Objekt
allein zum begrenzten Lesen der Dependency-Manifest-Blobs. Sein isolierter
`setup-python`-Version-Datei-Bootstrap stammt ausschließlich aus der
vertrauenswürdigen Basis oder dem einen SHA-gebundenen
CP313-Kompatibilitätsfall. Der lokale semantische Evidence-Contract prüft
diese Mappings und die ausführbaren Scanner-Kommandos nach dem Entfernen von
Shell-Kommentaren; Bodies von Kontrollfluss, nach `exit` nicht erreichbare
Befehle und nicht aufgerufene Helper werden ausgeschlossen.

Jeder Workflow hat ein explizites Timeout und ein Concurrency-Verhalten. PR-
und normale CI-Jobs brechen überholte Runs desselben Workflow/Ref ab. Die drei
geplanten Wartungsjobs brechen einen aktiven Run bewusst nicht ab: Der
Common-Version-Job validiert nur einen temporären Runner-Kandidaten und besitzt
keinen Auslieferungspfad, der Workflow-/Tool-Updater kann ausschließlich seinen
passenden Draft-Wartungs-PR erstellen oder fortführen, und der Artefakt-Cleanup-
Job löscht nur Artefakte nach seiner dokumentierten Aufbewahrungsrichtlinie.

`security-events: write` ist auf den vertrauenswürdigen Nicht-PR-Upload-Job
in `ci-security-codeql.yml` beschränkt. Sein read-only PR-Pendant
`ci-security-codeql-pr.yml` analysiert den exakten PR-Head mit `upload: never`
und `upload-database: false`; es erhält nie `security-events: write`. OSV und
Scorecard verwenden prüfsummenverifizierte Release-CLIs außerhalb des
Checkouts, erhalten kein GitHub-Token und veröffentlichen kein SARIF. Ihre
PR-Jobs können daher Fork-Heads mit ausschließlich `contents: read`
analysieren. Kein Workflow verwendet `id-token: write`. OSV bewahrt nur
validierte JSON-Vergleichsevidenz an festen Pfaden auf; Scorecard-PR-Jobs
bleiben artefaktfrei.

## Workflows und Scope

| Workflow | Trigger und Vertrauensgrenze | Kontrolle |
| --- | --- | --- |
| `ci-security-workflow-lint.yml` | PR, Default-Branch-Push, manuell | Prüfsummenverifiziertes actionlint mit ShellCheck, offline zizmor, Contracts für immutable Pins/Berechtigungen/Checkout, semantische Evidence-Validierung sowie sichere und unsichere Fixtures. |
| `ci-security-quality.yml` | PR- und Default-Branch-Änderungen am CI-Security-Python-Scope oder an einer beliebigen Python-Datei | Prüfsummenverifiziertes Ruff-Lint/-Format und Pyright mit exakt festgelegter Node.js-Runtime. Der Scope umfasst CI-Security- und Change-Record-Checker, Downloader und deren Tests. Ein repositoryweiter Ruff-Schritt lehnt undefinierte Namen (`F821`, `F823`) in jeder Python-Datei ab, und `ci/checks/analysis/check-unused-imports.py` lehnt jeden ungenutzten Import (`F401`) ab, den `unused-imports.baseline.json` nicht verzeichnet. Die Basisliste darf nur schrumpfen, weil Module auch über ihr Modulobjekt gelesen werden. |
| `ci-security-secrets.yml` | PR, Zeitplan, manuell | Gitleaks checkt den exakten PR-Head aus und beweist ihn; danach scannt es exakt den Bereich Merge-Base bis Head mit `--redact=100`. Die gesamte Historie ist geplant/manuell advisory, bis Findings triagiert sind. |
| `ci-security-osv.yml` | Begrenztes nicht privilegiertes `pull_request`; Zeitplan und manuell auf dem Default-Branch | Der PR-Job führt die vertrauenswürdige PR-Basis-SHA aus, holt die nummerierte PR-Referenz ohne Checkout, verifiziert ihre exakte Head-SHA und vergleicht begrenzte `requirements-dev.txt`- und `requirements-ci.lock`-Blobs ohne Remediation. `setup-python` erhält ausschließlich eine private reguläre, nicht symlinkte Versionsdatei aus einem größenbegrenzten Trusted-Base-Blob. Striktes CPython 3.15 ist erforderlich, ausgenommen allein die exakte Basis vor dem Selektor `f73f8842f45318e2df8aff1d31855eeb7c20a22f`; diese wählt allein `3.13.14`, sowie die exakten Übergangsbasen `91145b7ba721bdec4e89af754cf40bf496fd2a08` und `68ca7b411db12ed96ee6208aa792b43e8043470c` und `ff7cae78e085e179950c4b871bbf1d5327c69069`, die `3.14.10` erfordern. Jeder andere CP313-/CP314-Selektor oder eine andere fehlende Basisdatei scheitert geschlossen, und kein PR-Head-Python-Selektor, Source oder Workflow-Content wird gelesen oder ausgeführt. Er scheitert nur bei neu eingeführten OSV-Schwachstellengruppen. Jede Revision muss `requirements-dev.txt` enthalten; der PR-Head muss `requirements-ci.lock` enthalten, während eine Basisrevision vor dessen Einführung eine begrenzte leere optionale Eingabe erhält. Basis-, Head- und Vergleichs-JSON werden erst nach Regular-File-, Größen- und JSON-Validierung einen Tag aufbewahrt. Die benannten Eingaben traversieren niemals `tools/MRTS`; geplante/manuelle Default-Branch-Scans sind advisory. |
| `sonarqube.yml` | Default-Branch-Push, manuell und PR desselben Repositorys | Inline-Vorbereitung für SDK/NGINX/native Kompilierung, unveränderlich gepinnter offizieller Scanner, festes Framework-Projekt und abschließendes Quality Gate. Der Token steht nur im Scan-Schritt bereit; weder lokale Scanpflicht noch eigenständiger privater Wrapper bleibt. |
| `check-python-version.yml` | Geplant/manuell auf der vertrauenswürdigen `master`-Revision | Ein dreistufiger CPython-Wartungsworkflow löst einen Kandidaten auf, validiert ihn und darf erst danach einen Draft-Review-PR veröffentlichen. Die zwei read-only Stufen verwenden die ausgecheckte vertrauenswürdige Revision und kein Token; die Kandidatvalidierung materialisiert nur den festen Pfad `${{ runner.temp }}/framework-python-3.15-candidate`. Der Publisher ist durch `github.ref == 'refs/heads/master'` und einen validierten Kandidaten begrenzt, löst ihn unabhängig erneut auf, beschränkt Änderungen auf die kanonische Zuweisung in `ci/lib/common.sh`, die generierte `.python-version`, das Quelldigestinventar und das abgeleitete Spezialistenarchiv und verwendet den festen Review-Branch `automation/update-framework-python-315`. |
| `ci-security-codeql-pr.yml` | PR | CodeQL analysiert den exakten PR-Head mit ausschließlich `contents: read`, dem `linked`-Tool-Bundle der gepinnten Action, `upload: never` und `upload-database: false`. Es analysiert GitHub Actions, Python und C/C++ und ignoriert `tools/MRTS/**`; es erhält nie eine Code-Scanning-Write-Berechtigung. |
| `ci-security-codeql.yml` | Default-Branch-Push, Zeitplan, manuell | Vertrauenswürdiges CodeQL analysiert die exakte `github.sha` mit demselben begrenzten Sprach-Scope und `linked`-Tool-Bundle. Seine eine Job-spezifische `security-events: write`-Berechtigung wird ausschließlich nach Nicht-PR-Ausführung zum Upload von Code-Scanning-SARIF verwendet. Go oder JavaScript/TypeScript werden nicht behauptet; C/C++ verwendet `build-mode: none`, damit der Scan keine Connector- oder MRTS-Abhängigkeiten provisioniert. |
| `ci-security-scorecard.yml` | PR; Default-Branch-Push, Zeitplan, manuell auf dem Default-Branch | Ein prüfsummenverifiziertes OpenSSF-Scorecard-Binary bewertet den exakten lokalen PR-Checkout ohne GitHub-Token. Das PR-Ergebnis wird JSON-validiert, bleibt aber artefaktfrei. Vertrauenswürdige Default-Branch-Jobs verwenden die exakte `github.sha`, bewahren eine validierte begrenzte JSON-Datei einen Tag auf und bleiben advisory, weil kein Score-Schwellenwert gesetzt ist; Scanner- und JSON-Validierungsfehler sind nicht advisory. SARIF wird nicht hochgeladen. |
| `ci-security-dependency-review.yml` | PRs mit Abhängigkeitsänderungen | Dependency Review prüft hochschwere Schwachstellen und Runtime-/Development-Scopes ohne automatische Remediation oder PR-Kommentare. |
| `check-common-versions.yml` | Geplant/manuell auf der vertrauenswürdigen Default-Revision | Der einzige kanonische Maintenance-Orchestrator bewahrt einen Caller-gebundenen Plan auf. Bevor einer der frischen Runner den nativen Workflow-Tool-Helper aufruft, installieren Candidate und Publisher die vorhandenen hash-gesperrten CI-Abhängigkeiten und führen `pip check` aus; anschließend sichern sie vor der Plan-Anwendung die native Workflow-Tool-Eingabefläche und leiten den exakten Lock-basierten Tool-Kandidaten ab. Beide prüfen Release-Provenance, Prüfsummen geänderter Tool-Assets und einen isolierten vorgeschlagenen Baum; der Publisher bindet seine Revalidierung an die SHA-256 des Candidate-Jobs, akzeptiert nur einen exakten Allowlist-begrenzten Draft-PR-Branch und prüft bei einem bestehenden Branch dessen nativen Teil gegen die aus der Basis abgeleiteten Bytes. |
| `update-submodules.yml` | Geplant/manuell auf der vertrauenswürdigen Default-Revision | Ein nur lesender Resolver löst ausschließlich die volle SHA auf `Easton97-Jens/MRTS` `refs/heads/main` auf. Ein separater nur lesender Validator initialisiert ausdrücklich nur das deklarierte Submodule `tools/MRTS`, prüft den detached Kandidaten und führt `make quick-check` aus. Der Default-Branch-Publisher validiert die SHA erneut, akzeptiert einen bestehenden Draft-Branch nur bei alleiniger `tools/MRTS`-Änderung, verwendet einen normalen Push ohne Force und erstellt ausschließlich einen passenden Draft-PR. |

Die vorhandenen Workflows `lint.yml`, `test-common.yml`, Action-Version-Check,
kanonische Common-/Workflow-Tool-Wartung und Artefakt-Cleanup verwenden
denselben Contract für immutable Actions, Berechtigungen, Checkout, Timeouts
und Concurrency.
Dieser Scope härtet nur die Workflow-Ausführung von `test-common.yml`; seine
eigenständig geregelte Common-Case-Katalog-Assertion und
Materialisierungssemantik sind kein CI-Security-Produktfix.

## Provenienz- und Abhängigkeitskontrollen

`ci/tooling/security-tools.lock.yml` ist der maßgebliche Record für jede
Remote-Action und jede heruntergeladene CLI in diesem CI-Scope. Er dokumentiert
Name, Version, immutable Release-Commit, Upstream-Release, Lizenz, Zweck,
Plattform, Update-Verfahren sowie bei heruntergeladenen Binaries/Packages das
exakte Release-Asset und SHA-256.

Der CI-Security-Contract löst außerdem jede geparste nicht lokale Workflow-
Referenz `uses` rekursiv auf und bindet sie unabhängig von der YAML-Key-
Schreibweise an den Action-Namen und exakten `immutable_commit` dieses Locks.
Source-Prüfungen für immutable Pins und Release-Kommentare bleiben Defense in
Depth. Regression-Fixtures beweisen die Zurückweisung von Quoted-Keys und
Flow-Mappings mit einer abweichenden Voll-SHA.

### Pins der Go-Analysewerkzeuge

Go-Analysewerkzeuge haben kein Release-Asset; sie sind daher nur in
`ci/lib/common.sh` als Gruppen `CI_GO_TOOL_STATICCHECK_*` und
`CI_GO_TOOL_GOVULNCHECK_*` gepinnt, jeweils mit den Feldern `MODULE`,
`PACKAGE`, `VERSION` und `MODULE_SUM`: `staticcheck` (`honnef.co/go/tools`
`v0.8.2`) und `govulncheck` (`golang.org/x/vuln` `v1.10.0`), jeweils mit ihrer
`h1:`-Modulsumme. Ein Verbraucher baut die exakte Paketversion mit seiner
eigenen gepinnten Go-Toolchain und prüft die Modulsumme vor und die
Build-Informationen der Binary nach dem Build. `load_canonical_go_tools()` in
`ci/tools/common_canonical_pins.py` parst diese Zuweisungen, ohne die Datei
auszuführen, und weist unvollständige Gruppen, Versionsbereiche, fremde
Paketpfade und Shell-Ausdrücke zurück; `check-common-versions.py
--validate-canonical` erzwingt dieselbe Gruppenform und Zuordnung wie für die
übrigen kanonischen CI-Pins.

Jeder Action-Record legt zusätzlich seine `release_resolution` fest. Die
meisten Actions verwenden den offiziellen Endpunkt `latest-release`.
`github/codeql-action` verwendet stattdessen den überprüften Modus
`same-major-release`, weil dessen Antwort von `releases/latest` ein CodeQL-
Bundle statt der Action beschreiben kann. Der Resolver liest eine begrenzte
offizielle Release-Seite, akzeptiert nur veröffentlichte numerische
Nicht-Prerelease-Action-Tags im gelockten Major `v4` und löst genau diesen Tag
über die Git-API zu seinem unveränderlichen Commit auf. Er behandelt weder ein
Bundle noch einen neuen Action-Major als Action-Update.

Diese Unterscheidung ist durch den beobachteten Master-Fehler in Lauf
`31975000540` erforderlich: `github/codeql-action/releases/latest` lieferte
einen CodeQL-Bundle-Tag (`codeql-bundle-v2.26.3`). Deshalb konnte der generische
Parser für stabile Actions keinen gültigen Action-Tag erzeugen und der
kanonische Resolver scheiterte geschlossen. Die minimale Korrektur erhält den
bestehenden automatischen Update-Pfad innerhalb desselben Majors, bezieht den
`latest_upstream`-Vergleich für CodeQL aber von der begrenzten offiziellen
Release-Seite und wählt nur numerische, veröffentlichte, nicht vorveröffentlichte
Action-Tags über alle Majors hinweg. Ein automatisch ausgewählter Tag
desselben Majors wird weiterhin über die Git-API aufgelöst und muss zu seinem
unveränderlichen Commit passen. Ein neuer Major ist ausschließlich
Prüfmetadaten und wird niemals stillschweigend durch die Wartung angewendet.

`ci/tools/fetch-security-tool.py` akzeptiert ausschließlich benannte
Lock-Records, direkte HTTPS-GitHub-Release-Assets und ein absolutes,
symlinkfreies striktes Child des dem aktuellen User gehörenden
`RUNNER_TEMP`-Verzeichnisses. Ein abgeschlossener Redirect ist ausschließlich
zu `github.com`, `objects.githubusercontent.com` oder
`release-assets.githubusercontent.com` zulässig. Das Tool prüft SHA-256 vor
dem Veröffentlichen einer Raw-Executable oder vor dem Entpacken eines Archivs,
lehnt unsichere Archivpfade, Links und Devices ab, extrahiert nur die gelockte
Executable oder den gelockten Package-Tree und veröffentlicht das Ergebnis
atomar. Es installiert kein Paket in den Framework-Checkout.

`ci/tools/update-workflow-tools.py` bleibt der native Updater-Helper für diesen
Lock-Scope; er hat keinen separaten GitHub-Actions-Publisher mehr. Sein
Lock-basierter Kandidat darf nur Release/Version, immutable Commit sowie in
einem Tool-Record das erwartete Asset-Tupel und SHA-256 ändern. Der kanonische
Workflow sichert die feste Validierungs-Eingabefläche des Helpers vor der
Plan-Anwendung, leitet den Kandidaten danach aus Snapshot und generiertem Lock
ab und scheitert geschlossen bei veraltetem Lock, unerwartetem Feld, URL,
Asset-Namensregel oder Digest. Sowohl die read-only-Candidate-Validierung als
auch die Publisher-Revalidierung prüfen geänderte Tool-Assets per Prüfsumme und
wenden nur in einem begrenzten Runner-Temporär-Proposed-Tree an. Nach der
Ableitung des nativen Kandidaten wird dieser Proposed-Tree aus der
vertrauenswürdigen Quelle `common.sh` vollständig regeneriert, bevor seine
Bytes mit dem kanonischen Planergebnis verglichen werden. Damit scheitert ein
gemeinsames Action-/Tool-/Runtime-Update geschlossen, wenn eine generierte
Ansicht nicht denselben kanonischen Output hat. Der Publisher
bindet die zweite Ableitung an die SHA-256 des Candidate-Jobs, prüft die exakte
Draft-PR-Identität und Branch-Allowlist und prüft vor der Wiederverwendung
eines bestehenden Branches dessen Basisidentität und erzeugte Bytes des
nativen Teils. Er erstellt oder aktualisiert nur die feste Draft-PR. Er führt
kein heruntergeladenes Asset aus, verwendet kein
`pull_request_target`, keinen Force-Push und keinen Merge.

Das optionale GitHub-API-Bearer-Credential des Helpers ist auf feste
repositorybezogene HTTPS-Pfade bei `api.github.com` begrenzt, wenn ein
explizit überprüfter Caller es setzt. Die konsolidierten Candidate- und
Publisher-Validierungsschritte erhalten kein `GITHUB_TOKEN`; Release-,
Download- und andere Host-Requests erhalten nie ein Credential. Redirects
werden abgewiesen, bevor ein Credential Autoritätsgrenzen überschreiten kann,
und Tokens werden nie in Plänen, Zusammenfassungen oder Diagnosen ausgegeben.
Die Workflow-Berechtigungen und die repositorybegrenzte
Publisher-App-Token-Grenze ändern sich dadurch nicht.

Der kanonische Common-Maintenance-Job prüft auch bei einem fatalen
Resolver-Ergebnis, dass der erzeugte JSON- und Markdown-Plan vorhanden ist.
Nur der Markdown-Plan wird an die Hosted-`GITHUB_STEP_SUMMARY` angehängt; der
JSON-Plan bleibt runner-lokal und wird nicht dauerhaft aufbewahrt. Danach gibt
der Job den ursprünglichen Nicht-Null-Resolvercode zurück. So bleibt der Fehler
diagnostizierbar, ohne Resolver-, Inventar-, Digest- oder Publisher-Gates zu
schwächen; sie bleiben fail-closed.

Der gemeinsame Maintenance-Plan löst und klassifiziert immer die
verbindlichen globalen Scopes für Go-FTW, Albedo, die kanonischen Python-/PyYAML-/
Node-Pins und die kanonischen CI-Pins. Ein `--component`-Filter schränkt nur
zusätzliche Runtime- und Source-Komponenten ein. Die Reconciliation des
Review-Plans validiert diese globalen Scopes anhand der normalisierten
`component_results`, die den konkret geprüften Component-IDs zugeordnet sind;
aggregierte Ergebnis-Scopes wie `github-actions` und `ci-security-tools` sind
selbst keine Component-IDs. Damit bleibt die globale Abdeckung für geplante,
manuell ausgelöste, vollständige und component-gefilterte Läufe erhalten,
während ein Plan mit fehlendem verbindlichem Scope zurückgewiesen wird. Der
Validator weist außerdem doppelte normalisierte Component-IDs und nicht
passende feste globale Scope-/Component-Zuordnungen zurück. Die geprüften
dynamischen Familien für Action-Komponenten (`github-action-*`) und
Security-Tool-Komponenten (`ci-tool-*`) bleiben zulässig; die festen
Zuordnungen für Go-FTW, Albedo, Python, PyYAML, Node und die benannten
aggregierten CI-Hilfskomponenten bleiben erhalten.

Der Producer-/Reconciler-Vertrag behält die optionalen
`component_results`-Felder `current`, `latest_compatible`, `latest_upstream`
und `source` auch dann bei, wenn eine Komponente dafür keinen Wert besitzt;
der kanonische Producer stellt diese nicht verfügbaren Werte als leere
Strings dar. Die Validate-only-Normalisierung akzeptiert diese begrenzten
leeren optionalen Werte und prüft `source` nur, wenn es nicht leer ist, auf
HTTPS. So bleibt das gemeinsame Plan-Schema mit allen verbindlichen globalen
Komponenten kompatibel, ohne einen nicht verfügbaren Hinweiswert in einen
Resolverfehler umzuwandeln.

Bevor ein Review-Issue gelesen oder geschrieben wird, validiert der Reconciler
den rohen, runner-lokalen Plan einschließlich seiner kanonischen SHA-256. Er
übergibt die akzeptierte normalisierte Darstellung anschließend direkt an den
Reconciliation-Kern; er validiert normalisierte Default-Werte nicht erneut als
den signierten Rohplan, schreibt das Artefakt nicht um und berechnet
`plan_sha256` nicht neu. Direkte Aufrufer behalten dieselbe Rohplan-
Validierungsgrenze vor der Normalisierung. Daher kann ein impliziter aktiver
Review-Status die signierte Plan-Darstellung nicht verändern und die Gates für
Trusted Branch, App-Token, Scope oder Digest nicht abschwächen.

`update-submodules.yml` bleibt bewusst vom Lock-/Tool-Updater getrennt: Es
aktualisiert nur den Framework-eigenen `tools/MRTS`-Gitlink, niemals MRTS-
Inhalt. Es akzeptiert nur eine volle SHA vom benannten MRTS-`main`-Branch,
initialisiert im Runner-lokalen Checkout ausdrücklich nur dieses direkte
Submodule und veröffentlicht ausschließlich einen verifizierten Gitlink-only-
Draft-PR. Sein Publisher verwendet keinen App-Private-Key, keinen Force-Push, keinen Default-
Branch-Push, keinen Merge und keine PR-ausgelöste Ausführung.

`requirements-ci.lock` ist eine generierte Ansicht der kanonischen CI-Python-
und PyYAML-Felder in `ci/lib/common.sh`
(`CI_CANONICAL_PYTHON_VERSION`, `CI_CANONICAL_PYYAML_VERSION` und
`CI_CANONICAL_PYYAML_SHA256`). Der generierte Lock enthält das exakte geprüfte
Artefakt und den offiziellen PyPI-SHA-256; `ci/tools/sync-canonical-python-pins.py
--check` prüft ihn netzwerkfrei.
Workflows wählen den exakten geprüften Patch mit `check-latest: false` und rufen
`bash ci/tools/install-hash-locked-ci-dependencies.sh` ohne Argumente auf. Das
Shell-Skript delegiert an den geprüften Standardbibliothek-Installer
`ci/tools/install_hash_locked_ci_dependencies.py`. Wheel-Pins behalten den
Hash-gesperrten binären Installationspfad. Der Quellcodepfad für CPython 3.15
verifiziert vor der Verwendung das offizielle PyYAML-Quellarchiv und die vier
exakten Wheels für setuptools, wheel, Cython und packaging aus
`ci/pyyaml-build-tools.lock.json`. Build-Werkzeuge laufen in einer temporären
virtuellen Umgebung mit bereinigter Umgebung; Build und Installation verwenden
weder Index noch Abhängigkeitsauflösung. Das Backend baut ein reines Python-Wheel
ohne LibYAML. Dessen lokal ermittelter SHA-256 wird vor der Runtime-Installation
gesperrt. Nur PyYAML gelangt in die Runtime-Umgebung; Build-Werkzeuge bleiben
in der temporären Umgebung. Beide Umgebungen erhalten `pip check`. Das Ziel
muss eine virtuelle Umgebung oder das gegen `pythonLocation` und die gewählte
ausführbare Datei verifizierte setup-python-Präfix von GitHub Actions sein.
Temporäre Build-Dateien sowie erzeugte Wheel-/Hash-Locks bleiben unter externem
`RUNNER_TEMP` oder `TMPDIR` und werden beim Verlassen entfernt.
Reguläre Dependabot-`github-actions`-Versions-PRs sind mit
`open-pull-requests-limit: 0` deaktiviert. `check-common-versions.yml` ist der
einzige reguläre Publisher für kanonische Action-/Tool-Releases: Er erstellt
oder aktualisiert genau einen festen Draft-PR mit `common.sh`, dem Lock, den
generierten Workflow-Ansichten und der gepaarten Dokumentation. Das Limit null
unterdrückt keine Dependabot-Sicherheitsupdates; sie bleiben ein separater
Security-Alert-/Review-Pfad und werden nicht mit regulären Versionsupdates
gebündelt. Dependabot überwacht weiterhin `pip`; jedes vorgeschlagene Update
unterliegt dem Lock-/Provenienzreview und dem Immutable-Pin-Contract, und kein
Workflow behebt Abhängigkeiten automatisch.

Source-Builds benötigen ein explizites `RUNNER_TEMP`-Verzeichnis außerhalb des
Checkouts. Es muss dem aktuellen Benutzer gehören, darf keine Gruppen-/
Weltschreibrechte haben und muss einen physischen Pfad mit vertrauenswürdigen
Vorfahren verwenden; root-eigene gemeinsame Vorfahren mit Sticky-Bit sind
erlaubt. Generische Werte aus `TMPDIR`, `TMP` und `TEMP` wählen den Build-Root
nicht aus. Bei lokalem venv-Aufruf ist `RUNNER_TEMP` explizit auf das task-eigene
externe Verzeichnis zu setzen. Der temporäre Build-Unterordner bleibt privat;
der Backend-Prozess erhält nur diesen Unterordner als `TMPDIR`.

## CPython-Baseline und Wartungsvertrag

`.python-version` ist der einzige kanonische Framework-Interpreter-Selektor.
Sie muss eine reguläre, nicht symlinkte UTF-8-Datei sein, die genau einen mit
Zeilenumbruch abgeschlossenen stabilen Wert `3.15.<numeric patch>` enthält.
Sie erlaubt keinen floating selector, kein wildcard, kein prerelease, keine
alternative Implementierung und keine zweite Zeile. Jeder aktive
`actions/setup-python`-Use wählt sie mit `python-version-file: .python-version`
und `check-latest: false`, mit Ausnahme der zwei separat verifizierten
Datendateien unten:

- Nur der Job `candidate-validate` in `check-python-version.yml` darf
  `${{ runner.temp }}/framework-python-3.15-candidate` verwenden. Der Updater
  schreibt diesen festen privaten Runner-Pfad erst, nachdem er den erwarteten
  Kandidaten unabhängig nach derselben strikten Grammatik akzeptiert hat; die
  Datei ist regulär und nicht symlinkbar, und kein Aufrufer kontrolliert ihren
  Pfad.
- Nur der OSV-Job `pull-request-head` darf
  `${{ runner.temp }}/framework-osv-trusted-base-python-version` verwenden. Er
  materialisiert diesen festen privaten Pfad nach Größen- und Stable-3.15-
  Validierung aus der vertrauenswürdigen Basis-`.python-version`. Nur die exakte
  historische Basis `f73f8842f45318e2df8aff1d31855eeb7c20a22f` darf bei fehlender
  Datei `3.13.14` erzeugen. Die exakte Basis
  `91145b7ba721bdec4e89af754cf40bf496fd2a08` und `68ca7b411db12ed96ee6208aa792b43e8043470c` und `ff7cae78e085e179950c4b871bbf1d5327c69069` muss `3.14.10` enthalten.
  Nur diese exakten SHA-/Versionspaare verwenden den binären Inline-Bootstrap.
  Aktuelle vertrauenswürdige Basen rufen ihren ausgecheckten zentralen Installer
  auf; sie holen keinen Bootstrap-Code vom PR-Head und verwenden keinen
  Ersatzpfad bei fehlendem Helper. Dies erhält das vertrauenswürdige
  Basis-Interpreter-/Lock-Paar.


`ci/tools/update-python-version.py` ist der einzige native Updater der Python-
Baseline. Er bezieht Metadaten nur vom dokumentierten öffentlichen
Python.org-JSON-Endpunkt, weist Redirects und nicht erkannte Metadaten zurück,
akzeptiert nur veröffentlichte stabile CPython-3.15-Patch-Releases und schreibt
nur den kanonischen Pin in `ci/lib/common.sh`; `.python-version` wird daraus
neu erzeugt. Er verwendet weder einen
GitHub-Token noch HTML-Scraping. Der geplante/manuelle Workflow
`check-python-version.yml` trennt read-only Auflösung von Kandidatvalidierung.
Sein Publisher löst den Kandidaten unabhängig erneut auf und validiert ihn,
ist durch `github.ref == 'refs/heads/master'` beschränkt und kann nur einen
Draft-PR auf `automation/update-framework-python-315` mit
ausschließlich `ci/lib/common.sh`, dessen generierter Ansicht `.python-version`,
`connector_suite/config/testing/active-cases.json` und
`connector_suite/reports/testing/test-selection-archive.generated.json`
als Änderungspfaden erstellen oder aktualisieren. Er
merged nicht automatisch und verwendet keinen floating version selector.

`ci/tools/sync-maintenance-test-views.py --root . --write` führt zuerst den
vorhandenen Inventar-Binding-Generator und danach den Spezialistenarchiv-Generator
aus; `--check` prüft beide ohne Schreibzugriff. Der kanonische Common-Updater
führt dies zuletzt aus, ergänzt ausschließlich diese zwei Datenausgaben in
seinen geschlossenen Publisher-Pfaden und stellt sie beim Fehler mit dem
bestehenden transaktionalen Rollback wieder her. Der Python-Publisher prüft vier
exakte Pfade und seine einzelne kanonische Zuweisung. Vor dem Checkout eines
vorhandenen Draft-Heads liest sein vertrauenswürdiger Helper begrenzte reguläre
Git-Blobs, erhält Dateimodi und vergleicht beide Metadatendateien bytegenau mit
der vertrauenswürdigen Basis plus neuem Common-Quelldigest. Jede Auswahl und
jedes andere Feld bleiben unverändert; das Archiv darf nur seinen Inventar-Digest
ändern. Git- und geerbter Repository-Kontext werden bereinigt. Ein fehlgeschlagener
eigenständiger `--write`-Lauf kann teilweise erzeugte Metadaten hinterlassen und
muss den Job vor Veröffentlichung abbrechen; Common-Maintenance stellt den
vollständigen Snapshot wieder her.

Die Static-Tool-Baselines folgen demselben Vertrag: `pyproject.toml` deklariert
Ruff `target-version = "py315"`, und `pyrightconfig.json` deklariert
`"pythonVersion": "3.15"`. Dies sind Analyse-Baselines, keine Behauptung,
dass ein lokaler oder gehosteter Validierungslauf für
`CI_CANONICAL_PYTHON_VERSION` abgeschlossen
ist.

Der aktuelle OSV-Scope ist absichtlich explizit. Sein `.lock`-Suffix ist kein
Python-Requirements-Dateiname, den OSV Scanner direkt akzeptiert. Deshalb
materialisiert der Workflow den exakten Git-Blob als `requirements-ci.txt` im
privaten Runner-Temporärspeicher, bevor er ihn scannt. Dies ist ein
Eingabekompatibilitätsadapter, keine Dependency-Umschreibung,
Source-Tree-Änderung oder automatische Behebung.
Der benutzerdefinierte JSON-Lock der Build-Werkzeuge wird von OSV Scanner nicht
automatisch erkannt. Der aktuelle Scan der zwei Manifeste belegt daher keine
Schwachstellen-Scanabdeckung für die vier Build-Abhängigkeiten. Deren exaktes
Quellen-/Hash-Review und Installer-Tests sind separate Evidenz und kein OSV-PASS
für diese Pakete. `pyproject.toml` enthält
derzeit CI-Tool-Konfiguration statt Projektabhängigkeiten, und das Framework
besitzt keine Constraints- oder Go-Modul-Verträge. Ein zukünftiger
Manifesttyp benötigt ein explizites Lock-, Scanner-Scope- und Contract-Update
statt stiller rekursiver Erkennung.

Zum Aktualisieren eines Records müssen Upstream-Release-Tag-zu-Commit-Identität,
Lizenz, Asset-Dateiname/-Member und SHA-256 geprüft werden. Aktualisiere Lock,
passende Workflow-Versionskommentare, Contract-Tests und diesen Leitfaden in
einer geprüften Änderung. Der native Updater wendet dieselben Tupelregeln an
und hinterlässt weiterhin einen Draft-PR zur Prüfung; ersetze niemals einen
SHA-Pin durch einen mutablen Tag.

## Evidence, Aufbewahrung und SonarQube Cloud

Die Security-Workflows veröffentlichen absichtlich keine beliebigen
Scanner-Artefakte. Gitleaks redigiert Findings. Nur vertrauenswürdige
Nicht-PR-CodeQL-Ausführung verwendet den GitHub-Code-Scanning-SARIF-Kanal; das
PR-Pendant führt absichtlich keinen SARIF- oder Datenbank-Upload aus. OSV
validiert seine exakte-Basis-, exakte-Head- und Vergleichsdateien vor der
Aufbewahrung der Vergleichsevidenz für einen Tag als reguläre begrenzte JSON-
Objekte; die OSV-Eingabereports müssen zusätzlich das erwartete
Result-/Package-/Group-Schema erfüllen. Scorecard validiert sein PR-Ergebnis
ohne Artefakt und bewahrt seine begrenzte Current-Revision-JSON-Evidenz einen
Tag auf. Keiner der Scanner lädt SARIF hoch. Für CodeQL-Plattform-Records,
begrenzte OSV- und Scorecard-Artefakte und Workflow-Logs gelten deshalb
getrennte GitHub-Aufbewahrung und Zugriffskontrollen.

Die Artefaktausnahme bleibt absichtlich eng: OSV lädt nur die drei festen
PR-JSON-Pfade hoch, und OSV-/Scorecard-Default-Branch-Jobs laden nur eine
feste Current-Revision-JSON-Datei hoch. Jede Datei ist ein symlinkfreies,
reguläres UTF-8-JSON-Objekt mit höchstens 1 MiB. Namen verwenden die
GitHub-Run-ID, es gibt keine Glob-Uploads oder nachgelagerten
Artefakt-Consumer, und für die Aufbewahrung wird keine zusätzliche
GitHub-Write-Permission vergeben. Scorecard ist Governance-Evidenz, kein
kosmetisches Ziel: lokale Ergebnisse ohne Token beweisen weder Branch
Protection noch Reviews, Security Policy, SAST, Fuzzing, Maintained-Status
oder Repository-Token-Berechtigungen. Ergebnisse lösen Review und technisch
begründete Remediation aus; sie autorisieren niemals automatische Policy- oder
Dependency-Änderungen.

[Der Sonar-Workflow](../../.github/workflows/sonarqube.yml) ist die gepflegte
ausführbare Sonar-Integration. SDK-Vorbereitung, NGINX-Headerkonfiguration und
native Compiler-Erfassung stehen inline im YAML; zur Laufzeit erzeugte Skripte
bleiben in privaten externen Runner-Verzeichnissen. Die eigenständige private
Node-Action, der Diagnosevertrag und Sonar-spezifische CLI-/Konfigurationsdateien
sind entfernt. Dies ändert das frühere Vertrauensmodell des eigenen Wrappers
bewusst. Gewöhnlicher Umgang mit Zugangsdaten, unveränderlich gepinnte offizielle
Actions und das Quality Gate bleiben; ein lokaler Sonar-Scan ist keine
Voraussetzung für Repository-Lesezugriffe oder Entwicklung. Nützliche generische
Pfad-, Herkunfts-, Null-Guard- und Runner-Regressionen laufen unter neutralen Namen weiter;
gemeinsame Runtime-Aufrufer verwenden die generische Quellpfad-Policy.

Die offizielle `SonarSource/sonarqube-scan-action` `v8.5.1` ist auf
`70bad232163b09d998ea0707ee80c0ec80798c16` gepinnt und verwendet Scanner
`8.5.0.16571` mit aktiver Signaturprüfung. Ihr Ziel ist
`Easton97-Jens_ModSecurity-test-Framework` in Organisation `easton97-jens` unter
`https://sonarcloud.io`. Der Job hat eine Grenze von 60 Minuten und wartet bis zu
600 Sekunden auf das abschließende Quality Gate.
Default-Branch-Pushes, manuelle Läufe und Pull Requests desselben
Repositorys analysieren die exakt ausgecheckte SHA. Fork-PRs können den Job
mit Token nicht betreten. `SONAR_TOKEN` steht ausschließlich dem unveränderlich
gepinnten offiziellen Scanner-Schritt zur Verfügung; Checkout-Credentials
werden nicht persistiert und der GitHub-Token hat nur `contents: read`.
Die Installation nativer Analysevoraussetzungen prüft Ubuntu `26.04` /
`resolute` und einen lesbaren regulären Ubuntu-Archiv-Keyring, bevor sie eine
feste Deb822-Quelldatei mit Root-Eigentümer schreibt. Sie aktiviert nur das
offizielle HTTPS-Ubuntu-Archiv (`resolute`, `resolute-updates`,
`resolute-backports`) und Sicherheitsarchiv (`resolute-security`) mit vorhandenem
Signaturschlüssel und Standardkomponenten. APT-Indexfehler bleiben durch
`APT::Update::Error-Mode=any` fatal; alle bisherigen nativen Pakete bleiben
verpflichtend. Dies repariert Runner mit fehlenden Ubuntu-Indexquellen, ohne
Repository-Signaturen zu umgehen oder das Quality Gate zu verändern. Lokale
Profil-/Mutationstests und Syntaxprüfungen belegen keine erfolgreiche gehostete
Paketinstallation, native Analyse oder ein bestandenes Quality Gate.

Generische CI-Verträge binden die offizielle Scan-Action an ihre kanonische
Quelle und den passenden generierten Lock, erhalten die Token-Grenze für
dasselbe Repository und halten Tokens aus jobweiten Umgebungen und Shell-
Schritten heraus. Fokussierte Offline-Regressionen extrahieren und prüfen die
Python-Texte aus dem Workflow, Quell-Snapshots und Ablehnung unsicherer Pfade.
Sie führen weder gehosteten SDK-/nativen Build noch Scanner aus. Der Workflow
wartet auf die serverseitige Verarbeitung und das abschließende Quality Gate;
fehlende Credentials, Scanner-Fehler und fehlgeschlagene Gates bleiben Fehler.
Vor dem Ersatz der bestehenden GitHub-App-Analyse durch die
CLI muss die automatische Analyse dieses Projekts deaktiviert werden.
Ein vorhandener Token-Name beweist weder Projektberechtigung noch einen
erfolgreichen Scan.

`sonar-project.properties` erfasst das gesamte gepflegte Repository:
Python-Tools, Runner und Normalizer, Shell-/Provisioning-Skripte, GitHub
Actions, native Quellen sowie generische YAML-/JSON-Konfiguration und Fixtures.
Nur das unabhängige `tools/MRTS/**`, generierte `reports/**` und Git-Metadaten
`.git/**` sind ausgeschlossen. Der Git-Metadaten-Ausschluss gilt sowohl für
MAIN als auch TEST; gepflegte Dotfiles und Workflow-Konfiguration bleiben im Scope.
Die Python-Analysebaseline lautet `sonar.python.version=3.15`.
Python-Dateien `test_*.py`/`*_test.py` und Go-Dateien
`*_test.go` sind TEST; Implementierungshelfer und CFamily-Dateien bleiben MAIN.
Coverage liegt ausdrücklich außerhalb des Benutzerauftrags
(`sonar.coverage.exclusions=**`); Security-, Reliability- und Duplikationsanalyse
bleiben ohne Regelunterdrückung oder Quality-Gate-Änderung erhalten.

Der native Inline-Compiler-Recorder führt echte C-/C++-Kompilierung mit den
vorhandenen nativen Rezepten aus und verlangt danach exakte Gleichheit zwischen
den versionierten nativen Framework-Übersetzungseinheiten und der
Kompilierungsdatenbank. Eine neue Einheit scheitert, bis ihre tatsächliche
Erfassung umgesetzt ist. Kein Framework-Smoke-Programm und keine native WAF-
Transaktion wird ausgeführt. Der Workflow materialisiert die explizite externe
Produkteingabe `CONNECTOR_REVISION=1985ee990150e25d638ac3bb05c1249c47d3f0d8` für
referenzierte Header und native Rezepteingaben; diese Eingabe ist unabhängig
gebunden und qualifiziert keine aktuelle Parent-Rust-Runtime.

Datenbank, Objekte, SDK-Layout-Links, Quelldigests, Compiler-Logs und Scanner-
Cache/-Arbeitsdateien bleiben außerhalb beider Quellcheckouts in privaten
Laufpfaden. Vorbereitete oder verlinkte Ausgaben werden abgelehnt. Der Recorder
erhält ein physisches `__file__` und den Selbstaufruf `--record-compile`, erfasst
erfolgreiche Compilerbefehle und prüft vor Veröffentlichung der Datenbank erneut
Workflow-/Recorder-, Quell- und Host-Header-Snapshots. Bestehende generische
native Rezept- und Provisionierungsmodule bleiben gemeinsame Quellen; es wird
kein gepflegter eigenständiger Sonar-Vorbereitungseinstieg benötigt.

Die Inline-SDK-Vorbereitung ruft den bestehenden Framework-Provisioner und
nativen Builder auf. Diese prüfen kanonischen ModSecurity-Origin, freigegebenen
exakten Commit und Submodul-Identitäten. Frische private Run-/Quell-Wurzeln
werden vor der Provisionierung zugelassen. NGINX-Header stammen aus der
freigegebenen konfigurierten Quelle und deren tatsächlicher Include-Liste;
installierte `include/lib`- und native `headers/src/.libs`-SDK-Layouts bleiben
getrennt. Compilation Database Mode erhält die Eingabe für die CFamily-
Sicherheitsanalyse. Sprach-/Regelverfügbarkeit, Server-Verarbeitung, Findings,
Hotspots und das Quality Gate des aktuellen Heads benötigen Live-Nachweise.
Das Workflow-Refactoring führte lokal weder native Vorbereitung noch Cloud-
Analyse aus; reine Kompilierung und Quellprüfungen qualifizieren weder
Connector-Sicherheit noch Runtimeverhalten.

Die Hosted-Analyse von PR #138 bei `5ef4dc3c` baute das freigegebene SDK auf
Ubuntu 26.04, kompilierte die eine gepflegte C-Einheit und schloss CLI-Upload
und Server-Verarbeitung ab (Analyse `eb2599ca-c449-4e33-8cb3-e643eb0b593d`).
CFamily führte acht Taint-Regeln ohne daraus resultierende Befunde aus; Python
aktivierte 32 Taint-Regeln. Der Scan indexierte vor der Git-Metadaten-Korrektur
764 Dateien mit Profilen für C, Python, Shell, YAML und JSON. Diese Revision
enthielt keine analysierte C++- oder Go-Einheit; aktivierte Sprachunterstützung
belegt keinen sprachspezifischen Scan.

Vier Python-Sicherheitsmeldungen im Compiler-Recorder wurden einzeln anhand des
ausgelieferten lokalen CLI-Aufrufers geprüft und als Fehlalarme abgeschlossen.
Das feste private Evidence-Ziel, Compiler-Auswahl durch den gleich privilegierten
Operator, listenbasierte Prozessargumente und JSON-Inhalte begründen keine HTTP-
oder Privilegiengrenze. Diese quellbezogene Einstufung ändert weder Regeln noch
Quality Gate. Der frische Readback meldete danach Sicherheitsrating A und ein
bestandenes Gate für diese Analyse; der ursprüngliche Hosted-Job behält sein
zuvor fehlgeschlagenes Gate-Ergebnis. Jeder Follow-up-Head benötigt frische
Hosted- und Server-Evidence. Die Shell-Analyzer-Warnung bei `ci/lib/common.sh`
Zeile 2617 ließ sich mit `bash -n` und `sh -n` nicht reproduzieren; der notwendige
arithmetische Ausdruck bleibt erhalten. Ein bestandenes Gate belegt weder
vollständige Sicherheit noch die Abwesenheit von Schwachstellen.

## Lokale Validierung

Verwende eine Framework-virtuelle Umgebung sowie task-eigene Cache-/Output-
Pfade; erstelle keine virtuelle Umgebung oder Caches in `tools/MRTS`.
Fokussierte Befehle sind:

```sh
make test-ci-security-contract
make check-documentation
make lint
```

Der dedizierte semantische Workflow-Evidence-Check ist außerdem verfügbar als:

```sh
python3 ci/checks/security/check-ci-security-evidence-contract.py
```

Der CI-Workflow führt außerdem die gepinnten Tools actionlint, zizmor, Ruff
und Pyright aus. Fehlt lokal eine Hilfsruntime, dokumentiere die Einschränkung,
statt eine globale oder User-Site-Installation zu verwenden.
