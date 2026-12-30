# Entwicklung

**Sprache:** [English](development.md) | Deutsch

Diese Anleitung ist der gepflegte Einstiegspunkt für Framework-Beiträge,
CI-Layout und lokale Validierung. Sie trennt absichtlich reproduzierbare
Repository-Arbeit von Connector-eigenen Builds und Runtime-Evidence.

## Lokales Setup

Verwende explizite, beschreibbare Orte außerhalb des Git-Worktrees für
Quellkopien, Build-Produkte, Logs, temporäre Dateien und Evidence. Die zentrale
[Variablen- und Platzhalterreferenz](reference/variables.de.md) definiert die
akzeptierten Werte und Pfadgrenzen.

```sh
make setup-dev
make quick-check
make lint
```

Das Abrufen von Upstream-Abhängigkeiten und das Ausführen von Host-Smokes sind
explizite Operationen. Sie dürfen nicht still in einen Checkout schreiben,
einen vorhandenen Quellbaum ersetzen oder eine nicht verfügbare Abhängigkeit in
einen PASS verwandeln.

### Wiederherstellung gepinnter Apache-Quellen

Der Apache-Preparer behält die kanonische HTTPD-Version, Source-URL und Prüfsumme
aus `ci/lib/common.sh`. Ein reguläres HTTPD-Archiv im zulässigen Download-Root
darf nur nach erneuter Prüfung seiner erforderlichen literalen SHA-256
wiederverwendet werden. Geprüfte Prüfsummenmetadaten werden vor der Extraktion
verifiziert; ein validierter privater Metadatencache darf wiederverwendet werden.
Cache-Wiederverwendung belegt weder einen Netzwerkdownload noch Host-Runtime.
Nach beiden Prüfsummenprüfungen wird das Archiv in den privaten Apache-Build-Root
kopiert und dort erneut gehasht; ausschließlich diese geprüfte Kopie wird
extrahiert.

Bei fehlendem HTTPD-Archiv erlaubt ausschließlich ein direktes HTTP 404 vom
kanonischen Release-Endpunkt die Wiederherstellung desselben Dateinamens vom
offiziellen Endpunkt `https://archive.apache.org/dist/httpd/`. Andere HTTP-Fehler,
Redirects, Timeouts, TLS-Fehler, ungültige Provenienz, unsichere Pfade und
Prüfsummenfehler bleiben blockierend. Der tatsächliche Transfer-Endpunkt oder
die geprüfte Cache-Wiederverwendung wird getrennt von der kanonischen
Quellidentität dokumentiert. APR- und APR-util-Bezug einschließlich der direkten
No-Redirect-Grenze von APR-util bleiben unverändert.

`make test-httpd-source-recovery` führt die fokussierte Offline-Regressionssuite
aus. Sie prüft den Quellenbezug, nicht die Runtime-Reife eines Connectors.

Die HTTPD-2.4.69-Prüfsumme wird direkt ohne Redirects von der unveränderlichen
offiziellen Distributionsrevision
`https://dist.apache.org/repos/dist/!svn/bc/89000/release/httpd/httpd-2.4.69.tar.bz2.sha256`
abgerufen. Die kanonische Metadaten-URL des abgelösten Releases leitet auf
`archive.apache.org` um; ein reproduzierter TCP-Verbindungs-Timeout dort begründet
diese geprüfte Quellenauswahl. TLS-Prüfungen, Wiederholungsgrenzen und Timeouts
bleiben erhalten. Exakte Release-URL, SHA-256 der Metadatenbytes, Dateiname und
unabhängiger Archiv-Pin aus `common.sh` müssen vor der Extraktion übereinstimmen.
Eine neue Version erfordert eine geprüfte Revision-/Objektanpassung. Der echte
direkte HTTP-200-/TLS-Transfer und beide Hashes werden getrennt von der kanonischen
Quellidentität aufbewahrt; ein gültiger privater Metadatencache belegt geprüfte
Bytes, keinen frischen Netzwerktransfer.

Beim unabhängig geprüften HTTPD-2.4.69-Tupel wählt dasselbe direkte primäre 404
stattdessen das nachgewiesene unveränderliche Source-Archiv der
Distributionsrevision 89000, passend zum obigen Prüfsummenobjekt. Nativer
Python-Cacheproducer und eigenständiger Apache-Preparer verlangen direktes HTTP
200 ohne Redirect sowie den unveränderten unabhängigen Archiv-Pin. Der native
Producer erstellt vor dem Bezug seinen eigenen Cachemarker; kopierte Dateien
dürfen nicht durch erfundene Marker adoptiert werden. Andere Release-Tupel
behalten die bisherige Archiv-Wiederherstellung bei.
Der geprüfte Dateiname stammt vom unveränderlichen Metadatenobjekt; Verbraucher
lesen das aktuelle kanonische Tupel aus `common.sh` und prüfen dessen exakten
HTTPS-Ursprung und Pfad sowie das Fehlen von Query und Fragment, ohne Versions-
oder URL-Pin zu kopieren.

### Konfigurierte NGINX-Header für C-Prüfungen

Der gemeinsame Helfer `nginx_include_flags_or_blocked` unterstützt installierte
Header und konfigurierte NGINX-Quellbäume. Die Include-Liste für konfigurierte
Quellen umfasst neben den HTTP-v2/v3-Verzeichnissen auch `src/event/quic`, damit
eine echte QUIC-fähige `objs/ngx_auto_config.h` die Datei `ngx_event_quic.h`
einbinden kann. Vorrang installierter Header, Voraussetzungen konfigurierter
Quellen und Fehler bei fehlenden Headern bleiben unverändert; das
QUIC-Verzeichnis ist keine zusätzliche Pflichtvoraussetzung für ältere oder
nicht-QUIC-fähige Quellbäume. C-Kompilierung mit diesen Flags belegt nur die
Kompilierung, keine TLS-Linkage, keinen H2/H3-Verkehr oder Connector-Runtime-
Qualifikation.

## Repository-Layout

| Pfad | Verantwortung |
|---|---|
| `ci/lib/` | Gemeinsame Shell- und Python-Helfer |
| `ci/provisioning/` | Explizite Source-, Build- und Runtime-Vorbereitung |
| `ci/runtime/` | Runtime-Smoke-Einstiegspunkte |
| `ci/checks/` | Katalog-, Dokumentations-, Evidence-, Protokoll- und Sicherheitschecks |
| `ci/reporting/` | Generatoren für begrenzte Berichte und Snapshots |
| `tests/runners/` | YAML-Validierung, Materialisierung, Auswahl und Assertions |
| `tests/normalizers/` | Begrenzte Artefaktnormalisierung |
| `tests/cases/` | Framework-eigener YAML-Fallkorpus |

Bewahre Connector-Implementierungscode, Host-Konfiguration und
connector-spezifische Runtime-Evidence im Connector-Repository. Framework-Code
darf keinen versteckten Workspace- oder Parent-Directory-Fallback erhalten.

## Dokumentationspolicy

Die gepflegte manuelle Dokumentation besteht aus den kanonischen Paaren in
`docs/`, einschließlich der Änderungsnachverfolgbarkeit, sowie den Variablen-
und Glossarreferenzen. Englische und deutsche Partner müssen dieselben Pfade,
Befehle, Identifikatoren, Defaults, Tabellen und Sicherheitsgrenzen behalten.

Nicht triviale Framework-Änderungen benötigen außerdem den in der
[Änderungsnachverfolgbarkeit](change-traceability.de.md) beschriebenen
gepaarten Record. Der Record gehört in dieses Repository und darf keine
Framework-Fakten mit Connector-Findings oder Parent-Repository-Änderungen
vermischen.

Workflow-Provenienz, Scanner-Grenzen und der lokale CI-Security-
Validierungscontract werden im [CI-Security-Tooling](security/ci-security-tooling.de.md)
gepflegt.

Generierte Berichte werden nur über ihren Generator geändert. Die Root-Datei
`TEST-COVERAGE-SUMMARY.md` ist eine bewusste öffentliche/generierte Ausnahme,
weil Framework- und Connector-Checks sie verwenden. Sie ist kein zweites
manuelles Statusdokument.

Verwende `make check-documentation` nach einer Dokumentationsänderung. Es
führt Link-, Variablen-/Referenz- und Repository-Pfad-Checks aus. Vermeide
lokale Entwicklerpfade, temporäre absolute Beispiele, reine Redirect-Markdown-
Dateien und kopierte Berichtssnapshots.

## Validierung und Review

| Änderungsbereich | Mindestvalidierung |
|---|---|
| Markdown-Navigation oder Referenzen | `make check-documentation` und `git diff --check` |
| Zweisprachige Dokumentation, Records oder Vorlagen | `make check-bilingual-docs` und `make check-doc-links` |
| Framework-CI-Security-Workflows oder Tooling | `make test-ci-security-contract` und `make check-change-records` |
| Variablen oder Platzhalter | `make check-variable-documentation` |
| Lokale Makefile-Skriptpfade | `make test-makefile-contract` (auch Teil von `make lint`) |
| YAML-Katalog oder Runner-Verhalten | `make check-no-crs-catalog` und fokussierte Tests |
| Generierte Berichte | `make refresh-framework-reports` und `make check-test-matrix` |
| Runtime- oder Evidence-Helfer | Relevante fokussierte Checks plus Connector-eigener Harness |

Führe zuerst den kleinsten relevanten Check und vor der Übergabe die
Repository-Checks aus. Schwäche keinen Test ab, benenne keine Fall- oder
Regelidentität um und ändere kein generiertes Artefakt nur wegen eines
Pfadumzugs.

## Qualität und Wartung

### Verträge des Parent-Submodul-Updaters

Das Framework besitzt die wiederverwendbaren Parent-Updater-Tests in
`connector_suite/modsecurity_connector_tests/test_update_submodules_local_git.py`
und `test_ci_security_workflows.py`. Wähle den vorgesehenen Parent-Checkout über
`CONNECTOR_ROOT` mit seiner tatsächlichen `CONNECTOR_REVISION` und diesen
Framework-Checkout über `TEST_ROOT`; der Adapter sucht keinen Parent implizit.
Mit gewählter Framework-Python-Umgebung und Adapter-Importpfad werden die
archivierten lokalen Git-Tests ausdrücklich ausgeführt:

```sh
ON_DEMAND_TESTS=1 python3 -m unittest \
  modsecurity_connector_tests.test_update_submodules_local_git -v
```

Die Routentests führen den tatsächlichen Inline-Shellcode des ausgewählten
Parent-Workflows aus. Sie verwenden getrennte lokale `master`- und `rust`-Refs,
echte Parent-Commits und für den finalen normalen Rust-Push ein privates
Bare-Remote. Das GitHub-Authentifizierungssetup ist ein begrenzter Fixture-Stub.
Geprüft werden geschützte Validate-only-Routen, unveränderliche Parent-Baselines,
Driftablehnung und die Ablehnung von Rust-Branch-Wiederverwendungszuständen.
Bestehende Master-Publisher-Identitäts- und Ancestryregressionen bleiben gewählt.
Der Befehl erweitert keine Default-Ausführungsquote und belegt weder eine
GitHub-Publikation noch Connector-Hostverhalten. Vor der vollständigen
Vertragsabnahme muss auch der passende statische Workflowvertrag gegen den
ausgewählten Parent-Workflow bestehen; ein lokales Git-PASS ersetzt ihn nicht.

Der bestehende `test-common`-Workflow kompiliert Quellen und materialisiert YAML;
er hat keinen Parent-Checkout und führt dieses On-demand-Modul nicht aus. Es gibt
keine vorhandene Parent-Fixture-SHA zu aktualisieren. Ein SHA-gebundener normaler
CI-Bootstrap ist eine getrennte Änderung. Die Parent-Route wird in
[Parent-PR #628](https://github.com/Easton97-Jens/ModSecurity-conector/pull/628)
vorbereitet; ein unabhängiger Framework-Draft schließt diese
Abhängigkeitsintegration nicht ab.

Formatierung, Shell-Syntax, Python-Kompilierung, Dokumentationschecks,
Security-Data-Flow-Checks, Katalogvalidierung und Evidence-Checks bündelt
`make lint`. Qualitätsbefunde sollen im besitzenden Code oder Dokument
behoben werden, statt als paralleles Planungsdokument erhalten zu bleiben.

Halte Secrets, Credentials, rohe Request-Bodies, rohe Response-Bodies und
ungeprüfte Runtime-Logs aus versionierten Dateien heraus. Bevorzuge begrenzte
Metadaten und die Privacy-Regeln in
[Testing und Evidence](testing-and-evidence.de.md).

## Historischer Kontext

Frühere CI-Audits, SonarCloud-Remediation-Listen, Roadmap-Snapshots und
TODO-Inventare wurden in die aktiven Wartungsregeln oben zusammengeführt. Git
bleibt der Ort für abgeschlossene Planungsdetails.
