# Native Connector-Regressionstests

**Sprache:** [English](README.md) | Deutsch

## Aktueller HAProxy-Umfang, 2026-12-29

SPOP ist aus aktiver Ausführung und Auswahl entfernt. Natives HTX bleibt eines
von neun kanonischen Produktprofilen; vollständige Abnahme bleibt **0/9**.
Für die erhaltene native Lane `connector_native_tests.haproxy_direct_native` nutzen.
`haproxy_native.py` bietet gemeinsame Prüfer ohne eigenständigen Agent-Fallback.
Alte SPOP-Belege bleiben historisch und qualifizieren kein HTX. Die alte HAProxy-
CRS-Zelle ist bis zu einer eigenen echten HTX-CRS-Qualifikation nicht verfügbar.
Frühere datierte Zähler unten beschreiben ausschließlich ihre damalige Auswahl.

## Aktuelle Integration der rust-Basis, 2026-12-27

Das Legacy-C-Inventar wählt77 Ausführungsselektoren mit100 Fällen unter der
unveränderten Obergrenze von80 Selektoren/100 Fällen. Die aktuelle rust-Basis
ergänzt echte Hostkontrollen und dokumentiert fünf Offline-Ausnahmen ausdrücklich.
Ältere80/100-Angaben unten beschreiben ihre damaligen Checkpoints; die aktuelle
Auswahl ist77/100. Python ist auf3.15.3 festgelegt. Nach der Integration bestehen
245 fokussierte Native-/Direktausführungs-/Quellprojektions-/Isolationskontrollen
mit diesem tatsächlichen Interpreter. Historische Hostläufe werden dadurch nicht
wiederholt; die zehn vollständigen Profile bleiben unabgenommen.

Dieses Paket besitzt die nativen Selbsttestdefinitionen, die aus den
Produkt-Übersetzungseinheiten des Connectors ausgelagert wurden.
`extraction-manifest.json` verzeichnet die ursprünglichen Funktionsdigests.
Definitionen und Assertions blieben bei der Auslagerung erhalten. Die
Produktprogramme bieten ihre Service-, Konfigurations- und Metadatenbefehle an;
sie führen diesen Testbestand nicht mehr über `--self-test` aus.

Dies sind ausdrücklich ausgewählte Spezialtests. Sie vergrößern das automatisch
ausgewählte Standardinventar nicht. Ein bestandener nativer Selbsttest ist kein
Nachweis eines Connector-Laufs im Host. Der Runner verlangt
`ON_DEMAND_TESTS=1` oder eine durch das Inventar zugelassene Ausführung.

```sh
ON_DEMAND_TESTS=1 python connector_native_tests/run.py \
  --connector-root /absolute/Connector \
  --connector-revision FULL_40_CHARACTER_CONNECTOR_HEAD \
  --test-root /absolute/Framework/connector_native_tests \
  --profile native-selftest \
  --target envoy-bridge \
  --output-root /absolute/existing/external/output
```

| Target | Erhaltene Prüfungen |
| --- | --- |
| `envoy-bridge` | Allow, Header-Deny und URI-Deny |
| `lighttpd-bridge` | Starter-Capability und nicht promotender Probevertrag |
| `traefik-decision-service` | Allow, URI-Deny und Header-Deny |
| `traefik-engine` | Protokollparsing und Eigentum des privaten Listeners |
| `haproxy-modsecurity-binding` | Native Regeln, Request-/Body- und Lifecycle-Prüfungen |

`traefik-engine` benötigt zusätzlich `--socket-parent` mit einem vorhandenen
kurzen externen Elternverzeichnis. Der Runner erzeugt dort ein eigenes privates
Unterverzeichnis. `haproxy-modsecurity-binding` verlangt entweder
`--argument=--self-test --argument=/absolute/lifecycle-rules.conf` oder
`--argument=--self-test-crs --argument=/absolute/crs-preamble.conf`.
Komplexe Targets benötigen ein kompatibles natives ModSecurity-SDK samt
Bibliothek. Explizite `--modsecurity-include` und `--modsecurity-lib` wählen
vorhandene Installationen aus.

Das Framework erzeugt eine private externe Übersetzungseinheit, welche den
expliziten Produktquellcode und die Definitionen des Frameworks einbindet. So
bleibt der Zugriff auf private C-Helfer erhalten, ohne die Produktprogramme vom
Framework abhängig zu machen. Die Kompilierung behält C17,
`-Wall -Wextra -Werror` und pthread-Unterstützung bei. Jeder Aufruf besitzt
zeitlich begrenzte Compiler-/Testprozessgruppen und getrennte Ausgaben.

`result.json` verzeichnet beide Repositoryrevisionen, das Profil, den tatsächlichen
Exitstatus, lokale Produktänderungen und einen Digest von `input-bindings.json`.
Diese Datei bindet die tatsächlich verwendeten Produkt-/Testeingaben; nach dem
Lauf erfolgt eine erneute Prüfung. Geänderte Eingaben lassen den Aufruf scheitern.
`--build-only` dokumentiert ausschließlich die Kompilierung. Fehlgeschlagene
Spezialtests bleiben fehlgeschlagen und behalten ihre Diagnoseausgaben.


## Common-Rust-Probe mit ursprünglichen Header-Fällen

Der explizite Produktvertrag `rust-product-v1` enthält dreizehn Kernfälle: die
ursprünglichen IDs `common.header-valid-length` und
`common.header-duplicate-length`, drei vorhandene Installer-Supply-Kontrollen,
vier Workflow-Fixture-Kontrollen und vier Runtime-Pfad-Policy-Fälle.
Der erhaltene Überlaufvektor ist die separate On-Demand-Ausführung
`rust.common.header-overflow-length`. Jede Common-Ausführung besitzt genau ihre
zugehörige `.case`-ID. Legacy-C-Selektoren und 80/100-Budget behalten ihren Vertrag.

Die feste Common-Probe führt ihre zwei ursprünglichen Fälle und den expliziten
Überlaufspezialisten aus. Die elf Infrastrukturfälle laufen über ihre eigenen
zugelassenen Gruppen; ihre Ergebnisse erweitern keine Common-Parser- oder
nativen Hostnachweise.

Die Lane `rust-common` ruft
`modsecurity_core::headers::parse_content_length` des ausgewählten Parents auf.
Ihre geschlossene Fixture erhält die ursprünglichen Vektoren für Länge42,
doppelte Header und Überlauf mit `SIZE_MAX` des Hosts. Nur der Core-Abhängigkeitspfad
der Fixture wird in den privaten Build projiziert; ihre übrigen Quell- und
Lockbytes bleiben unverändert. Cargo läuft offline und gesperrt mit Warnungen
als Fehlern. Physische Compilerwerkzeuge, Version und Host werden ausdrücklich
ausgewählt. Die Fixture verzeichnet null native WAF-Transaktionen und -Events.

Den Clean-Combination-Controller mit vorhandenen absoluten Pfaden aufrufen:

```sh
PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_SOURCE" \
  --framework-source "$FRAMEWORK_SOURCE" \
  --connector-revision "$CONNECTOR_REVISION" \
  --development-framework-revision "$FRAMEWORK_REVISION" \
  --output-root "$PRIVATE_EXTERNAL_OUTPUT" --python "$PYTHON" \
  --profile rust-common --cargo "$PHYSICAL_CARGO" --rustc "$PHYSICAL_RUSTC" \
  --cargo-home "$EXTERNAL_CARGO_HOME" \
  --rust-version "$EXACT_RUST_VERSION" --rust-host "$EXACT_RUST_HOST"
```

Beide Revisionen müssen vollständige Commit-IDs sein. Der Controller authentifiziert
private saubere Klone, erhält den gespeicherten Parent-Gitlink und erreicht
`test-rust-common-framework-probe` über den echten Parent-Make-Dispatcher.
Das explizite Framework-Override wird als Entwicklung mit
`standard_combination=false` ausgewiesen; die erfasste Produktzulassung enthält
beide Revisionen. Ohne Override ist der authentifizierte gespeicherte
Framework-Pin erforderlich. Compiler- und Python-Provisionierung sind in dieser
Probe deaktiviert.

Der feste Rust-Make-Aufruf mit drei Fällen setzt die bestehenden 600-Sekunden-
Einzelfallgrenzen zu einem begrenzten Make-Ausführungsfenster von 1.800 Sekunden
zusammen. Quellzulassung und Einrichtung innerhalb von Make verbrauchen dieses
Budget; der vorhandene Supervisor führt zusätzlich begrenztes Cleanup aus.
Einzelne Fall- und Stufengrenzen bleiben durchgesetzt. Legacy-Einzelprobe, Zulassung und
Interface-Controller behalten ihre 180-Sekunden-Grenzen. Der Rust-Controller
erfasst zusätzlich die physische Make-Identität und eigene Prozessaufsicht,
auch bei fehlgeschlagenen oder zeitlich abgebrochenen Aufrufen.

Die vollständige Katalog-/Quellzulassung umfasst vor der Auswahl alle Kernfälle
und On-Demand-Ausnahmen. Jeder Aufruf erhält exakte Fallausgabe, Compiler- und
Fixture-ELF-Hashes, Quell- und Fixture-Projektion, gemessene Werkzeuge,
Format-/Clippy-/Build-Stufen, getrennte Logs und eigenes Prozess-Cleanup.
Der Controller konsumiert die physischen Belege und Dateien. Quell- oder
Artefaktdrift, fehlende Fälle, widersprüchliches Cleanup, Diagnosen und Exitfehler
lassen die Probe scheitern. Tatsächliche Fallausführung ist eine eigene
Abnahmeschicht gegenüber Guard-Tests; diese Parser-Probe qualifiziert keinen
Connector-Lauf im Host.

## Historische retirierte Rust-HAProxy-SPOP-/HTX-Lane

Dieser frühere Entrypoint ist retiriert. Die folgende Checkpointbeschreibung und
der Befehl sind historisch, keine aktive Ausführung oder aktuelle Qualifikation.

`haproxy_native.py` wählt `CONNECTOR_TEST_PROFILE=haproxy-rust-spop-htx-native`.
Sie startet echtes HAProxy mit Parents Rust-HTX-Response-Companion-Filter,
den echten Rust-SPOP-/MRC1-Dienst und das ausdrücklich ausgewählte native SDK.
Die private HTTP/1-Fixture mit aktueller Identität ist vom reinen nativen
HTX-Engine-Profil getrennt. Parent- und Framework-Revision bleiben unabhängig;
die Lane aktualisiert weder Parent-Gitlink noch promotet sie ein ganzes Profil.

Den ausgewählten Host mit Parents
`modsecurity-connectors/haproxy/tools/build-native.py` bauen. Exaktes Checkout,
Revision, Framework-Python, externe Cargo-Targets/-Caches, native SDK-Pfade,
private externe Ausgabe und kurzen externen `TMP_ROOT` wählen, dann aufrufen:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Der Review muss zu aktuellen Rust-/Lock-/Builder-/Host-/statischen Bibliotheksbytes
und dem versionierten HAProxy-Archivvertrag passen. Der Aufruf prüft tatsächlichen
Compiler, echten Host-Kindprozess, Dienstprogramm, geladenes SDK und
SDK-Version über modsecurity-rs. Eine frische private UDS-Vorprüfung im gleichen
Ausführungskontext erfolgt vor Hoststarts. Jeder Aufruf hat ein 600-Sekunden-Limit
und begrenztes Prozess-/Thread-Cleanup.

Die Lane prüft ursprüngliche P1-P4-Ownership, Deny/Redirect, P1-TX-Variablen für
P3/P4, HEAD/204/304, getrennte/gemeinsame 100-Antworten, erste Client-Bytes vor
Upstream-EOS, Off/Safe/natives Reject, vier parallele Requests je gewöhnlichem
Modus, SIGTERM bei aktivem Owner, echte IPC-Deadline mit Erholung, Client-Reset
und vorzeitiges Upstream-Ende. Das Byte-Relay erzeugt keinen zweiten MRC1-Decoder,
keine Engine und keine erfundene Antwort. Die Client-Reset-Fixture aktiviert
Backend-`option abortonclose` ausdrücklich zur Überwachung der fertigen Request-
Verbindung, sendet nur das beobachtete sechs Byte lange Body-Präfix und hält den
Upstream bis zur Bestätigung des Client-Fehlers durch den ursprünglichen nativen
Owner offen. Exakte native Byte-Zähler hängen dadurch nicht vom DATA-Scheduling
nach dem Reset ab; zwei Peer-Fehler werden nicht vermischt.

`summary.json` bindet Quellen/Artefakte/Konfiguration, tatsächliche Host-Log-Zuordnung,
Client-Beobachtungen und unabhängig neu berechnete originale Common-Event-Hashes.
Verlangt werden genau ein Cleanup mit ursprünglichem typisiertem Grund und
Peer-Flags, kein erfundenes EOS/Outcome und entfernte eigene Prozessgruppen,
Origin-/Relay-Threads und private Sockets. Die gemessene Stable-Fixture besteht
45 HTTP/45 Transaktionen/220 Originalevents. Dies ist Konsistenznachweis, keine
kryptografische Authentifizierung. Vollständige Direkt-HTX-, H2-/H3-/TLS-/Versions-/
Konfigurations-/C-Differential-/Fehler-/Fuzz-/Mutation-/Last-/Reload-/CPU-Worker-/
Hard-Hang-Abnahme bleibt erforderlich. Strict-Start bleibt gemäß unveränderter
Postcommit-Fähigkeit null des kanonischen Profils abgelehnt.

## Native Rust-NGINX-Host-Lane

`nginx_native.py` baut und lädt das Rust-Modul aus Parent gegen ausdrücklich
ausgewählte NGINX-Quellen und Build-Verzeichnisse. Die Host-Lane läuft auf Abruf;
das Standardinventar bleibt unverändert. Sie vergibt oder fordert keine Rechte;
der Aufrufer stellt den genehmigten Root-Master-Ausführungskontext bereit. Die
bestehende Framework-Preflight verlangt echte `nobody:nogroup`-Worker, chown,
Zugriff auf die öffentliche Fixture, Worker-eigenen Zustand, verweigerten Zugriff
auf private Regeln/Konfiguration und den tatsächlichen Loopback-Listener. Eine
fehlgeschlagene Preflight ergibt `BLOCKED` / Exit 77.

Exaktes Connector-Checkout/Revision, Framework-Pfade, externe Cargo-Caches/-Targets,
vorhandene SDK-Include-/Bibliotheksverzeichnisse und private externe Ausgabe per
Umgebung auswählen. `CONNECTOR_TEST_PROFILE` muss `nginx-rust-native-h1` sein.
Framework-eigenes Python sowie Cargo und libclang verwenden:

```sh
"$PYTHON" -P -m connector_native_tests.nginx_native \
  --nginx-source "$NGINX_SOURCE_DIR" \
  --nginx-build "$NGINX_BUILD_DIR" \
  --worker-parent "$WORKER_PARENT"
```

Das Build-Verzeichnis muss das passende `nginx`-Programm, `Makefile` und generierte
Header enthalten. Jede ABI-Konfiguration erhält ein eigenes Cargo-Target-
Unterverzeichnis; Bindings werden nicht zwischen Host-Konfigurationen übernommen.
Der Worker-Parent ist ein genehmigtes externes Verzeichnis für eine temporäre
öffentliche Fixture und Worker-Zustand. Regeln, Konfiguration, Ereignisse und
Receipts bleiben privat; private Vorfahren werden nicht durchsuchbar gemacht.

Geprüft werden Allow, P1/P2/P3-Deny, aufgeteilte dateibasierte Request-Bodies,
committed P4 Safe/Strict und Inspektion im Standard-Off-Modus, HEAD, ausdrücklich
ausgeschaltete WAF, interne Redirects, unveränderter Redirect, Keepalive,
parallele Requests und Reload. Tatsächliche Worker-Identitäten vor/nach Reload
und die eigene Prozessgruppe bis Shutdown werden geprüft. Auf ein globales
600-Sekunden-Limit folgt eine getrennte begrenzte Teardown-Frist.

`summary.json` bindet beide Quellbäume, Revisionen/Dirty-Flags, NGINX-Build-
Konfiguration, Programm-/Modul-/SDK-Digests, Regeln/Konfiguration und Ereignisdatei.
Vor PASS werden nach Shutdown Quellenbindungen, sämtliche Artefakte und Eingaben
erneut geprüft. Common-Ereignisprojektion/-Hashes, Vorgänger, Transaktionssequenz,
geordnete erlaubte P1-P4, EOS sowie genau ein erfolgreicher Logging-/Cleanup-
Abschluss werden mit vertrauenswürdiger Launcher-Run-ID und echten Worker-IDs
validiert. Der Common-Hash-Prüfer wird mit dem vorhandenen lighttpd-Harness geteilt.
Er prüft Konsistenz privater lokaler Nachweise und ist keine Authentifizierung.

Stricts verkürzte HTTP-Antwort und Engine-Entscheidung bleiben getrennt erhalten;
ein unbeobachtetes Reset-/Abort-Ereignis wird nicht erfunden. Begrenzte H1-Nachweise
qualifizieren nicht alle Direktiven, Fehler, Host-Versionen, Kompression, H2/H3,
große Bodies, Fuzzing, Differential-, Sanitizer-, Last- oder Produktionsanforderungen.
Connector-Promotion in Parent und der separate Submodul-Update-Workflow bleiben
getrennt.

## Native Rust-Apache-Lane mit Prefork

`apache_native.py` verwendet Profil `apache-rust-native-prefork-h1`, ein explizites
externes Apache-SDK und dieselbe Quellen-/Artefakt-/Worker-/Preflight-Grenze wie
NGINX. Das SDK muss APXS, Header, httpd und die ausgewählten MPM-/Core-/Proxy-DSOs
enthalten. `APACHE_SDK_PREFIX` bezeichnet dessen externes Installationspräfix,
`WORKER_PARENT` einen genehmigten externen Fixture-/Worker-Parent. Mit denselben
expliziten Connector-/Framework-/Cargo-/Engine-/Output-Umgebungswerten wie oben:

```sh
"$PYTHON" -P -m connector_native_tests.apache_native \
  --apache-prefix "$APACHE_SDK_PREFIX" \
  --worker-parent "$WORKER_PARENT"
```

Die Lane prüft 47 HTTP-Fälle und acht Konfigurationsablehnungen. Sie beobachtet
P1/P2/P3, statisches/progressives Safe-P4, Strict-/Off-Trunkierung mit tatsächlich
übertragenem Body und fehlendem Chunked-Abschluss, unverändertes32.014-Byte-
Spool/Replay, HEAD, VHost-Off, Redirect, Keepalive, Parallelität und Reload.
Directory-/Location-Fälle prüfen Parent-zuerst-Regeln, verschachteltes Off/On,
On-Verzeichnis im Off-VHost, scoped P2/P4, Sibling-Isolation und Reload. Eine
workerlesbare .htaccess-Datei wird trotz Host-AllowOverrideList abgewiesen.
Thread-MPMs bleiben abgewiesen.
Die Loopback-Echo-Fixture enthält ausschließlich begrenzte Testdaten und wird
mit dem Host beendet. SDK-Header bestimmen die getrennte Cargo-ABI-Identität.

`native_common.py` teilt Source-/Artefaktbindung, HTTP-Lesen, Prozessaufsicht und
Common-Ereignisvalidierung; die bisherigen NGINX-Defaults bleiben unverändert.
Beide Host-Lanes prüfen reale Master-Mappings für Modul/Engine vor und nach
Reload zusätzlich zu ldd und Dateidigests. Apache prüft konkrete Regelzahlen,
P4-Bytes/EOS/Präfix und beobachtete Safe-/Abort-Ausgänge. Ein Transportereignis mit
Status0 behauptet keine übertragene Statuszeile. PASS folgt erst nach erneuter
Bindungs-/Artefakt-/Eingabeprüfung und vollständigem Abbau. Diese begrenzte
Prefork-H1-Abnahme ersetzt keine vollständige Directory-/Regex-/VHost-, .htaccess-,
Worker-/Event-/TLS-/H2-/Fehler-/Last- oder Legacy-Parität. Phase-/Entscheidungs-URI
muss zum vorbereiteten Ziel passen; kanonische Cleanup-Zeilen enthalten keine URI.
Beide privaten Event-Dateien erhalten unabhängige Common-Hash-/Sequenzprüfungen:
203 Ereignisse und 44 vollständige Transaktionen im Scope-Lauf. Zwei deaktivierte
Fälle und die .htaccess-Ablehnung vor Fixups starten absichtlich keine Transaktion.
Standardauswahl und MRTS bleiben unverändert.

### Drei ursprüngliche Apache-Baseline-Fälle

Der getrennte On-Demand-Caller `apache_catalog.py` verwendet die Vorbereitung des
Prefork-H1-Hosts und den bestehenden Cleanup-Besitzer. Seine Baseline-Auswahl
akzeptiert genau diese drei ursprünglichen YAMLs:

```sh
ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml \
  --case tests/cases/no-crs-baseline/deny_request_body_marker_403.yaml
```

Es gelten das bestehende Profil und die expliziten Quellen-/Output-/SDK-Werte
oben. `PATH` muss das installierte physische Rust-Toolverzeichnis auswählen;
`CARGO_TARGET_DIR` muss einen expliziten privaten externen Pfad auswählen.
Wiederverwendung verlangt den protokollierten Produzenten und unveränderte
Buildinputs. Der Caller protokolliert tatsächlichen Compiler und ELF-Produzenten;
Cargo bleibt offline und locked. Der bisherige Caller mit47 Fällen, seinen acht
Ablehnungskontrollen und der600-Sekunden-Grenze bleibt erhalten.
Für öffentliche Worker-Fixtures gilt der normale Native-Child-Umask `0022`;
private Runnerverzeichnisse und Dateien behalten explizit `0700` und `0600`.

Originalpfade, Header, Body, Baseline-Preamble und Assertions bleiben unverändert:
1100001/P1/403,1100002/P1/429 und1100101/P2/403. Ihre identischen Regelblöcke werden
einmal über `runner_core.write_rules_file` gerendert. Auditpfade nutzen die
bestehende Worker-State-Projektion; die Rules gelangen bytegleich ins private
Runnerverzeichnis, bevor die Worker-Ownership gesetzt wird. Rules/Config bleiben
für Worker gesperrt. Nach Hostende werden die tatsächlichen Auditbytes privat
gesichert, bevor die Workerprojektion entfernt wird. Audit ist Ausgabe und keine
statische Quellenbindung.
Der unveränderte Materialisierer verlangt zunächst einen fehlenden Auditpfad.
Erst nach dem Rendern bereitet die Fixture exklusiv eine leere `0600`-Auditdatei
für den tatsächlichen SDK-Writer vor. Sie ergänzt keine Regeln und bindet Audit
nicht als statischen Sourceinput.

Originale Clientbytes, Auditassertions und native Regel/Phase/Status werden über
die bestehenden gemeinsamen Validatoren geprüft. Eine zusätzliche Readiness-
Transaktion wird getrennt erfasst und nie zum YAML-Fall erklärt. Tatsächliche
Native-IDs bestimmen, welcher beobachtete Worker welchen Originalfall ausführte.
Zwei beobachtete Worker belegen nicht, dass beide native Transaktionen ausführten.
Der Caller hält Quellen-, Host-, Artefakt-, Client-, Audit- und Cleanup-Belege
getrennt fest. Die Standard-Inventarauswahl ändert sich nicht.

**Historischer Prefork-H1-Checkpoint, c98/970c90, 2026-12-28.** Parent
`c98c04594a88a4ab64a206f213bf32b63565b4e3` mit ausdrücklich ausgewähltem Framework
`970c90ae28d6c500828034aed6fe9beb76ca2ed5` besteht alle vier tatsächlichen
Apache 2.4.72-/libModSecurity 3.0.19-Kohorten:

| Tatsächlicher Compiler | Original-YAML-Ausführungen | Zusätzliche Readiness | Original-TX/Events | Legacy-HTTP/TX/Events |
| --- | ---: | ---: | --- | --- |
| Rust 1.100.1 | 3 | 1 | 4/15 | 47/ 44/ 203 |
| Rust 1.90.0 | 3 | 1 | 4/15 | 47/ 44/ 203 |

Das sind drei einzigartige alte YAMLs auf zwei Compilern, also sechs
Originalausführungen und mit getrennter Readiness acht Original-Lane-TX / 30
Events. Legacy ergibt 94 HTTP / 88 TX / 406 Events. Zusammen führen die vier Läufe 100
Fallprüfungen, 102 tatsächliche Clientanfragen, 96 TX mit 96 normalen Cleanups, 436
Events und 32 Startkontrollen aus. Alle vier Master und 12 beobachteten Worker
fehlten am letzten Cutoff; alle Workerprojektionen wurden nach normalem SIGWINCH /
Master-Exit 0 entfernt. Die Originallanes sichern tatsächliche Clientbody- und
Auditbytes. Legacybodys wurden live geprüft; gespeicherte Legacybelege umfassen
Status, Länge und Framing, ohne Rohbody- oder Auditarchiv.

Stable verwendet für beide Kohorten das frische c98-Artefakt aus dem erhaltenen
früheren Retry wieder:
`a4509f032fcc4962e2b4be7d298803ccaf508852f01ac97feeb8e98729027345`.
Physisches Rust 1.90.0 baut zunächst
`c897cf0b29d58bc6d8f451b416baa65c3ca721836aca51be0dfc2b897c2d4cef` im eigenen,
zuvor leeren Target mit 35 Compilezeilen; die Legacykohorte verwendet dieses
Artefakt wieder. Unveränderte Buildinputs und Artefakte wurden vorher/nachher
geprüft; der normale Offline-/Locked-Cargoaufruf lief je Kohorte. Wiederverwendung
erzeugte keine Compilezeilen; das sind keine vier Neubuilds. Frühere BLOCKED- und
FAIL-/NOT_VERIFIED-Versuche bleiben unverändert.

Die nativen Ergebnisse sind an dieses ausdrückliche Entwicklungspaar gebunden;
Parents aufgezeichneter Framework-Pin
`42f34b33aeec5751ebc6829edf23996f11f3d23f` bleibt unverändert. Das ausgewählte SDK
mappt System-PCRE außerhalb seines vollständigen Prefix; eine vollständige
SDK-Abhängigkeitsschließung ist nicht belegt. Coverage bleibt ungemessen, weil
dem installierten Framework-Python das Coverage-Paket fehlt. Vollprofilabnahme
bleibt 0/10. An Framework 970c90 bestehen Common 52323821042,
Connector-Vertrag 52323820886 und Lint 52323820828. Parent c98-Rust-CI besteht;
seine zwei getrennt aufgezeichneten Integrationsgates bleiben FAIL. Diese
CI-Ergebnisse bedeuten keine Vollprofilabnahme. Private Native-Verifikation 43 und
unveränderliches Artefaktmanifest 44 binden die vier Kohorten; ihr letzter
Parent-Lesecutoff ist 2026-12-28T15:23:18.784257+00:00.

**Zwei ursprüngliche Pass-through-Singletons und c98/fac1d0-Qualifikation, 2026-12-28.** Derselbe
Caller akzeptiert zusätzlich jeweils eines der folgenden Original-YAMLs einzeln.
Sie dürfen weder miteinander noch mit dem Baseline-Trio kombiniert werden:

```sh
ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/response/body/response_body_pass.yaml

ON_DEMAND_TESTS=1 "$PYTHON" -P -m connector_native_tests.apache_catalog \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --case tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml
```

Beide behalten `GET /`, originale Header und Regeln 2701/P4 beziehungsweise
3362/P1 sowie ursprüngliche HTTP-200-/Body-Erwartungen. Der Responsebody-Fall
behält `rule_id: none`; beim Headernamenfall fehlt `expect.rule_id` weiterhin.
Preamble und Auditpfade bleiben im bestehenden Materialisierer `None`; es wird
keine Auditausgabedatei erzeugt. Das Baseline-Trio behält ursprüngliches Preamble,
Auditvorbereitung und Assertions. Der Responsebody-PASS qualifiziert Pass-through;
Responsebody-Blocking bleibt unbelegt.

Beim Singleton leitet ein exaktes `ProxyPassMatch "^/$"` nur `/` zum eigenen
Backend. Sein Handler liefert `core.response_body(document)` als HTTP 200
`text/plain` mit tatsächlicher Inhaltslänge und protokolliert das eine reale
Backend-`GET /`. `/allow` bleibt statische Readiness. Der Finalizer verlangt genau
Original- und Readiness-Native-TX, unveränderte Common-IDs/Hashketten sowie
ursprüngliche gemeinsame Assertions. Der Defaulthandler bleibt Echo; zusätzliche
Default-Proxykonfiguration ist leer. P3-Header- und NGINX-spezifische MIME-Fälle
liegen außerhalb dieser Auswahl.

Alle acht tatsächlichen Apache-2.4.72-Prefork-H1-/libModSecurity-3.0.19-Kohorten
bestehen an Parent `c98c04594a88a4ab64a206f213bf32b63565b4e3` und ausdrücklich
ausgewähltem Framework `fac1d0167c74c33ebc1f66efaaae49778296a62b`. Jede Zeile lief
einmal mit physischem Rust 1.100.1 und einmal mit physischem Rust 1.90.0:

| Lane je Compiler | Fallprüfungen | HTTP-Anfragen | Native TX/Events |
| --- | ---: | ---: | --- |
| Responsebody-Singleton | 1 | 2 | 2/10 |
| Headernamen-Singleton | 1 | 2 | 2/10 |
| Baseline-Trio | 3 | 4 | 4/15 |
| Legacy47 | 47 | 47 | 44/203 |

Fünf einzigartige Original-YAMLs ergeben somit zehn Originalausführungen neben
94 Legacyprüfungen. Diese 104 Fallprüfungen und sechs getrennte Readinessanfragen
ergeben 110 HTTP-Anfragen, 104 native TX, 476 Events, 104 normale Cleanups und 64
Startkontrollen.
Jedes der vier Singletonbackends protokolliert genau ein `GET /`; Native-IDs
belegen bei jedem Singleton einen tatsächlichen Originalexecutor unter zwei
beobachteten Workern. Alle acht Master, 20 beobachteten Worker und acht CLI-Gruppen
fehlen, alle acht Projektionen sind nach normalem SIGWINCH /Exit 0 entfernt.
Originale Clientbodys und Baseline3-Auditbytes sind gesichert. Legacybodys wurden
live verglichen; für Legacyantworten sind nur Status, Länge und Framing gespeichert.

Beide Compilerkohorten verwenden unabhängige neue Cachekopien der oben
identifizierten qualifizierten Module `a4509f…` /`c897cf…`. Alle acht normalen
Offline-/Locked-Cargoaufrufe liefen ohne Compilezeilen; Modulbytes, Produzenten und
c98-/Lock-/ABI-/SDK-/physische Toolinputs bleiben vorher/nachher gleich. Keine neue
Targetdatei teilt einen Inode mit alten Quelldateien; kein Cargoaufruf lief in
versiegelten alten Targets. Das ist Artefaktwiederverwendung ohne Frischbauaussage.

Das unveränderliche 503-Artefakt-Bundle bindet diese Läufe über Native-Verifikation 24
und Artefaktmanifest 25, SHA256
`831392f2ca0a17376c803023cf26e28b02787e38411bbc7ba843236893bc729e`.
Runtimequellen- und unabhängiger Readercutoff sind 2026-12-28T16:30:07.926212Z und
16:30:24.175533Z, bei null verbleibenden eigenen Prozessen. Früherer c98/970c90-
Checkpoint und beide BLOCKED-/FAIL-Versuche behalten ursprüngliche Bindung und
Status. Das aktuelle Ergebnis qualifiziert dieses Entwicklungspaar; aufgezeichneter
Framework-Pin `42f34b33`, System-PCRE-Abhängigkeit außerhalb des vollständigen SDK-Prefix,
ungemessene Coverage und Vollprofilabnahme 0/10 bleiben unverändert.

## MTP1-Go-/Rust-Komponenten-Interoperabilität

`traefik_mtp1.py` wählt das ausdrückliche On-Demand-Profil
`traefik-rust-mtp1-peer`. Der unveränderte Parent-Go-Response-Observer läuft gegen
Rust-TrustedBinding, reale Loopback-Autorisierung, privaten MRC1-Transport und
ursprüngliche native Runtime. Der äußere Go-Response-Writer verwendet den
httptest-Recorder. Dieser Umfang belegt Komponenten-Interoperabilität; echter
Traefik-Host, späte Aktion am physischen Client, vollständiger Controller/CLI,
begrenzte Worker, Mehrkern- und All-Profil-Abnahme bleiben eigene Arbeit.

Exakte Connector-Revision, Framework-Quellen/Python, externes Cargo-Home/Target/
Output, bestehende SDK-Include-/Bibliotheksverzeichnisse und kurzes eigenes
privates Socket-Elternverzeichnis auswählen. Ein bestehender kompatibler Go-
Compiler ist erforderlich; `GOTOOLCHAIN=local` verhindert implizite Toolchain-
Downloads. Rust1.90 und Stable sind unabhängige ausführbare Auswahlen. Keine
Berechtigungen oder Pakete werden installiert.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-mtp1-peer \
  "$PYTHON" -P -m connector_native_tests.traefik_mtp1 \
  --socket-parent "$PRIVATE_SOCKET_PARENT"
```

Die Lane baut einen regulären Cargo-Verbraucher aus hashidentischen, außerhalb
beider Checkouts materialisierten Produktquellen. Nur Workspace-Mitgliedschaft
und Fixture der Testprojektion werden ergänzt. Alle aufgelösten Paketversionen,
Quellen und Prüfsummen müssen dem ursprünglichen Parent-Cargo.lock entsprechen;
ein zusätzlicher Locked-Build prüft den gewählten Graphen. Unveränderter Produkt-
RPATH-Helfer und unabhängige Loader-Prüfung binden das Programm an das explizite
SDK. Quellen-/Projektions-/Artefaktdigests werden bis zum Abbau erneut geprüft.
Produktquellen, Pins und Gitlinks bleiben unverändert.

Ein frischer UID-/GID-/Private-UDS-Preflight im selben Launcher geht dem Lauf
voraus. Vier Fälle prüfen Allow, native P1-/P2-Ablehnungen und committed Safe-P4
mit tatsächlicher Go-Reservierungs-/Bestätigungs-/Writer-Logik. Der Receipt fordert
vier Autorisierungen, zwei MRC1-Sitzungen, sechzehn Common-Event-Hashes und vier
normale P5-Cleanups. Private vertrauenswürdige Fallkennungen, Phasenfolge,
Original-Handle-Routing, Regeln992001/992002/992004 und Safe-log_only mit dreizehn
inspizierten Byte müssen übereinstimmen. Die opake Go-Korrelation begründet keine
Reuse-Aussage. Private Header/Capabilities dürfen weder Upstream noch öffentlichen
Recorder erreichen.

Compiler/Peers verwenden begrenzte Prozessgruppen und getrennte Logs. Der Rust-
Besitzer prüft null ausstehende/private Sitzungen, entfernte Endpunkte und beendete
Peers; das Framework erhält Fehlerdiagnostik vor Entfernung seiner privaten
Runtime-Projektion. Acht gezielte Guards weisen fehlerhafte Metadaten, ersetzte
Regeln, fehlenden Safe-Nachweis, verlorene/doppelte Transaktionen, geänderte
aufgelöste Pakete, veränderte Baueingaben und veränderte Endartefakte ab.
Standardinventar und MRTS bleiben unverändert; das Profil hebt die volle
ForwardAuth-Host-Abnahme nicht an.


## Echter ForwardAuth-Produktdienst

Das ausdrückliche Profil `traefik-rust-forwardauth-service-peer` wählt das echte
Parent-Programm `traefik_forwardauth_service` anstelle der begrenzten Bibliotheks-
Fixture. Unveränderte Go-Kompatibilitätsbrücke und alle Quellen-/Projektions-/
Lock-/Artefakt-/Native-Regel-/privaten Provenienz-/Safe-Prüfer bleiben erhalten.
Dies ist eine Produktdienst-Komponentenprüfung mit äußerem httptest-Writer; sie
qualifiziert keinen echten Traefik-Host, WASM-Ersatz, Mehrkern oder physische späte Aktion.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-forwardauth-service-peer \
  "$PYTHON" -P -m connector_native_tests.traefik_mtp1 --service \
  --socket-parent "$PRIVATE_SOCKET_PARENT"
```

Die byteidentische externe Produktprojektion baut die echte Cargo-Binärdatei,
danach per Locked-Build gegen Parent-Paketidentitäten. Live-Prozess-Mappings
müssen ausgewähltem Programm und libModSecurity entsprechen. Echte Config-CLI
geht dem Start voraus; Bereitschaft wird ohne verbrauchten Request beobachtet.
Vier unveränderte Go-Fälle verlangen4 Autorisierungsantworten,2 MRC1-Sitzungen,
13 vollständige Frame/Results,16 Common-Events und4 normale P5-Cleanups. Der
Dienst muss endliches Kontingent normal drainieren, Endpunkte entfernen und
enden; opake Capabilities erscheinen nie in Receipts oder Diagnostik.

`traefik_service_lifecycle.py` ergänzt zwei unabhängige echte Produktaufrufe,
jeweils mit frischem Preflight im selben Launcher und Live-Programm-/SDK-Mappings.
Ein HTTP-Slot und Ein-Request-Kontingent müssen408 für unvollständige Header
liefern und einen zweiten wartenden Peer nie bearbeiten; keine native Transaktion
beginnt. Ein weiterer Fall nutzt echte MTP1-Annahme/-Abfrage und MRC1v3-CLAIM,
danach SIGTERM während die Original-Response-Lease auf Eingabe wartet. Signal-
Grace übersteuert Kontingentdrain; nativer Besitzer dokumentiert genau einen
lokalen Connectorfehler und P5-Cleanup ohne erfundene Client-/Upstream-Trennung.
Vier Common-Events behalten exakte Besitzer-/private Kennungen, Folge und Hash-
Prüfungen. Nativer Zustand, Sockets und Prozesse müssen vor Projektionsabbau
beendet sein. Auch verschachtelte Fehlerdiagnostik bleibt erhalten.

Stable432 und echter Rust1.90-Produktlauf437 bestanden diese Fälle. Vollständiger
MSRV-Workspace434 bestand640 eindeutige Tests plus2 Doctests. Zehn gezielte
Guards433 bestanden; zusätzliche Forced-Event-JSON ist ausdrücklich synthetisch,
mit normalisiertem Besitzer/Zeitstempel und nur Validator-Testeingabe. Alter
Komponentenmodus bestand435. Keine Go-Produktions-/Referenzänderungen, Standard-
auswahl-, Parent-Gitlink-/Pin- oder MRTS-Änderung. Volle Parent-Migration und
Startup-/Config-/Host-/Protokoll-/Fehler-/Fuzz-/Mutations-/Last-/CPU-Worker-
Qualifikation bleiben gesonderte Pflicht.


Native Ergebnisvalidierung verlangt außerdem die feste öffentliche
Interventionsbegründung der Referenz in P1/P2/P4. Fehlende, leere oder ersetzte
Werte werden durch bestehende Guard-Methoden abgewiesen; gepaarte Parent-
NativeOps-Korrektur ist erforderlich.462 besteht51 gezielte Guards;463 echtes
MSRV-Produkt/Lifecycle und464 bisheriger Modus bestehen.461 erneuert nur die
Quellidentität:9285 Definitionen,100 Standardfälle.446 volle lokale Lint-Rezeptur
erreichte den Berichtsleser, der den externen Berichtseingabepfad des Tasks
zurückwies.458 korrigierte diesen nur lesenden Selektor auf bestehende Framework-
Berichte und bestand alle8 verbleibenden unveränderten Rezeptbefehle inklusive
Dokumentation. Build-/Cache-/Laufdaten bleiben extern. Dies ist Präfix plus
korrigierter Rest; frische vollständige CI des aktuellen Commits bleibt Pflicht.

## Echte Rust-Envoy-Host-Lane

Das ausdrücklich angeforderte Profil `envoy-rust-native` baut das Parent-Binary
`engvoyext_proc` mit `cargo build --locked` und verwendet ein ausdrücklich
ausgewähltes offizielles Envoy-Programm. Dessen geschützten absoluten Pfad,
unabhängig geprüften Release-SHA-256 und erwartete Version angeben. Die üblichen
expliziten Parent-/Framework-Wurzeln und Revisionen, Framework-Python, privates
externes `CARGO_TARGET_DIR`/Ausgabeziel und ausgewähltes natives SDK sind nötig.

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=envoy-rust-native \
  "$PYTHON" -P -m connector_native_tests.envoy_native \
  --envoy-binary "$ENVOY_BIN" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version "$ENVOY_VERSION" --modsecurity-version "$MODSECURITY_VERSION"
```

Für Einstieg `engvoyext_proc` mit `--authz-transport grpc` akzeptieren direktes
`ext_proc` und Composite `ext_authz` ausdrücklich `--engine-workers 2` (oder
`auto`, `1` bis `8`). Native und ursprüngliche
Katalog-Runner teilen den [Worker-Nachweisvertrag](../docs/connector-test-suite.de.md#native-envoy-prozessworker).
Ohne Option (`None` im Selektor) bleibt der ursprüngliche Besitzer erhalten.
HTTP-Autorisierung und der separate Einstieg `envoy-ext-authz` weisen die
ausdrückliche Worker-Auswahl vor dem Build ab. Die Poolauswahl ist kein
Hostergebnis. Die Fixture behält acht aktive Streams und 4-MiB-Nachrichten;
die Fundingprüfungen des Produkts bleiben unverändert.

An diesem Callerstand sind echte Composite-N2-Proxyhostläufe mit beiden
Compilern **NOT_RUN**. Aufgelöstes `auto` über eins, Runtimeabdeckung aller
akzeptierten Anzahlen und HTTP-Pools bleiben unqualifiziert; HTTP-Poolauswahl
wird weiterhin abgewiesen. Vollprofil- sowie Worker-/Mehrkern-/Lastabnahme
bleiben offen.

Für den gRPC-Composite-Pfad aus Autorisierung und Response
`CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native` wählen und
`--adapter ext_authz` ergänzen. Er lädt die Composite-Vorlage des Parents,
behält Request-SKIP/NONE beim Beobachter und leitet nur die ursprüngliche
untypisierte ext_authz-Zuordnung weiter. Der vollständige33-Byte-Hostpuffer
bleibt von nativen Engine-Limits getrennt. Beide gewählten Runtime-Request-
Modi erhalten vollständige Autorisierungsproben. Sechs Konfigurationen ergänzen
die15 direkten Fälle um zwei Grenzfälle:33 Byte passieren die Zulassung,
34 Byte erzeugen ursprüngliches Host413 ohne erfundene native Transaktion.
Der Upstream prüft unabhängig vollständige Body-Bytes, P1/P2-Zulassung und
Entfernung des clientseitigen reservierten Lease-Headers; auch Client-HTTP-
Header dürfen keine interne Zuordnung enthalten.

Composite-Events müssen Integration `ext_authz` angeben; direkte Events bleiben
`ext_proc`. Quell-/Artefakt-/SDK-Bindung, native Ketten, echte First-Byte-Barriere,
Host-Ursachen, Client-Framing und ungezwungenes Cleanup behalten dieselben
Prüfungen. Dieses Profil qualifiziert weder separates HTTP-ext_authz noch
native dynamische Module, vollständige Versions-/Protokollmatrix,
Worker-/Mehrkern- oder Lastabnahme.

Die Lane erfasst tatsächliche Compiler-Version, beide Quellidentitäten, Build-
argv, Artefakthashes, tatsächliche Dienst-/SDK-Mappings und den Envoy-Prozess.
Envoy validiert die TLS-Streaming-Vorlage des Parents. Fixture-Anpassungen
wählen dynamische Loopback-Ports, temporäre TLS-Zugangsdaten, externe Request-ID-
Korrelation, empfangenen Metadaten-Namensraum, ein begrenztes payloadfreies
Host-Accesslog und den eigenen Buffered-Request-Fall. Fehlerkontrollen und
RPC-Fristen der Vorlage bleiben wirksam. Native Engine-Limits gehören
libModSecurity; Fixture-Daten-/Framegrenzen definieren keine WAF-Inspektionspolicy.

Ein frischer Current-Identity-Preflight läuft vor dem Host im selben Launcher.
Der Standardmodus dieses TCP-Profils mit gleicher Benutzeridentität braucht
keine sachfremden NGINX-Worker-Wechsel oder UDS; explizite Worker ergänzen einen
privaten UDS-Preflight. Der Client prüft das temporäre Zertifikat.
Angenommene TLS-Handshakes und Fixture-I/O sind begrenzt. Host-/Dienst-
Prozessgruppen, Upstream-Thread und temporärer privater Schlüssel müssen vor
PASS verschwunden sein. Inputs/Artefakte werden bis zum Ende auf Unverändertheit
geprüft; fehlgeschlagene Beobachtungen und geschützte Logs bleiben erhalten.

Die direkte Lane verwendet fünf Konfigurationen für15 HTTP/1-TLS-Fälle: Allow, P1/P2/P3-Deny,
geteilte Request-Übertragung, geprüften Redirect, HEAD, spätes Off/Safe/Strict,
gepufferte Requests und nativen Response-Reject unter Safe. Bei späten Fällen
wartet der Upstream bis der Client ein Präfix empfangen hat, bevor späte
Bytes/EOS folgen. Ursprüngliche Core-Events behalten ihre RPC-lokale Bedeutung;
unabhängige Common-Hash-Prüfung, Besitzer-/Run-/Fallzuordnung und genau ein
erwartetes Cleanup sind nötig. Kein künstlicher Core-Host-Action-Event wird ergänzt.

HTTP-Framing-Abschluss und Fixture-Nutzdatenvollständigkeit sind eigene Felder.
An nativem P4/EOS können bereits sämtliche Nutzdaten beim Client sein.
Strict und nativer Reject verlangen eine tatsächlich unvollständige HTTP-
Nachricht nach dem gemessenen ersten Byte; zurückgehaltene Nutzdaten werden
daraus nicht abgeleitet. Das Receipt erfasst `message_framing_complete`,
`fixture_payload_complete`, `framing_error`, Byte-Anzahl und Digest ohne
Response-Body-Bytes zu speichern. Safe bei später Regel verlangt eine vollständige
Antwort. Nativer Reject behält seinen typisierten `body_limit`-Event und
`error`-/`transaction_error`-Cleanup. Normale Regeln behalten normales Cleanup;
Redirect bleibt von Deny getrennt.

Korrelierte Envoy-Access-Records müssen gRPC 10 für Strict und gRPC 9 für nativen
Reject belegen und deren Ursache von einem Timeout unterscheiden. Vom Host
gemeldeter und tatsächlich clientseitig sichtbarer HTTP-Status bleiben nach
Commit getrennt. Dies ist beobachtete HTTP-Beendigung ohne unbeobachtete
Klassifizierung als TCP-Reset.

Stable 1.100.1 (566) und echtes Rust 1.90.0 (567) bestehen je 15 Fälle,
15 ursprüngliche native Transaktionen und 64 unabhängig geprüfte Events:
14 normale Cleanups plus ein erwartetes Native-Limit-Fehlercleanup. Sechzehn
gezielte Evidence-Guards bestehen (557). Beide Läufe nutzen Envoy 1.40.2 und
unveränderte libModSecurity 3.0.19, Parent 0e5b33b0 Rust-Quelle
`90ff51ebef4133b974b7663cded0a62785aa812ffbde72e739f568bc7b37ee98`,
Framework-Programmquelle
`ddb6e5077169fdeeff341d9b3c19af9d2812b60c0f7450c157864c1ca757fcc8`.
Diese Receipts qualifizieren die genannten lokalen Quellbytes; veröffentlichte
Head-Paare und CI werden bei Lieferung separat geprüft.

Diese begrenzte echte Host-Lane schließt die volle Envoy-Matrix,
HTTP/2/HTTP/3, ext_authz-/Composite-Besitz, C-Referenzvergleich,
Fehler-/Fuzz-/Mutations-/Last- oder native CPU-Mehrkernqualifikation nicht ab.
Sie ersetzt nicht den CLI-/Completion-Vertrag des erhaltenen C-Shell-Runners.
Default-Auswahl, Parent-Gitlink/Revisionspins und MRTS bleiben unverändert.
Vollständige Parent-/Framework-Rust-Migration bleibt nötig und offen.

## Echte Rust-stock-lighttpd-Host-Lane

Das eigene On-Demand-Modul `lighttpd_stock_native.py` wählt Profil
`lighttpd-rust-stock-native`. Architektur: Client -> Rust-Sidecar mit
Verkehrsbesitz -> unverändertes stock-lighttpd-Backend. Es ist eine gewöhnliche
Loopback-Fixture mit gleicher Prozessidentität. Das geschützte Stock-Profil mit
Artefaktattestierung und das native gepatchte lighttpd-Plugin behalten eigene
Zulassungs- und Abnahmeregeln.

Explizite Parent-/Framework-Roots und exakte Revisionen, Framework-Python,
SDK-Include-/Bibliothekspfade und einen externen vorhandenen `BUILD_ROOT` mit
externem `CARGO_TARGET_DIR` darunter verwenden. Der Aufrufer bereitet dieses
private Build-Elternverzeichnis vor. Über `CONNECTOR_TEST_OUTPUT_ROOT` ein
vorhandenes freigegebenes externes Evidenz-Elternverzeichnis wählen. Build- und
Laufzeitdaten liegen außerhalb der Quellen. Nach Setzen dieser Variablen:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=lighttpd-rust-stock-native \
  "$PYTHON" -P -m connector_native_tests.lighttpd_stock_native \
  --lighttpd-build-review "$LIGHTTPD_HOST_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_HOST_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Der Review ist vom Operator geprüfter lokaler Build-Nachweis, keine signierte
Attestierung. Sein SHA-256 wird explizit gewählt. Er enthält `version`, den
Quellarchiv-`sha256`, `archive_url`, `owned_or_third_party_c_source_changed=false`
und ein `artifacts`-Objekt mit `lighttpd`, `mod_accesslog.so` und `mod_proxy.so`.
Jeder Eintrag enthält absoluten regulären `path` und `sha256`; alle drei teilen
ein geschütztes Buildverzeichnis. Quelldaten müssen zum gewählten Parent-
`connectors/lighttpd/lighttpd-version.contract` passen. Offizielle unveränderte
Quellen nach Prüfsummen-/Lizenzprüfung bauen, Build-Nachweise behalten und den
entstehenden Review hashen. Geprüft wurde lighttpd 1.4.85, Quell-SHA-256
`18de51b393bac4a6827879e1a7ff377c169e414bae92cd245091d80fc2601d13`.
Der aufgabenlokale CMake-Build wählte lighttpd/accesslog/proxy mit zusätzlichen
Upstream-Warnungen; staticfile/setenv sind eingebaut. Keine Systeminstallation
wird geändert.

Der Runner baut das echte Rust-Programm, protokolliert den tatsächlichen
Compiler, prüft dessen Loader-Auswahl, ruft den vorhandenen nativen Versionstest
von modsecurity-rs auf und prüft lebende Dienst-/SDK- sowie Host-/Modul-Mappings
vor und nach dem Austausch. Frischer Preflight der aktuellen Identität beweist
nur Voraussetzungen. Quellbindungen umfassen Parent-Rust/Lock, Framework-Python,
gewählte kanonische Fallquelle, Hostvertrag, erzeugte Konfigurationen und
geprüfte Artefakte; nach eigenem Prozess-Cleanup wird erneut geprüft.

Acht unveränderte `REAL_BACKEND_CASES` liefern Allow/leer, P1-/P2-/P3-Deny,
natives Request-Reject, Safe-P4-Rate-Limit und Strict-P4-Semantik. HEAD und
Erholung nach Intervention ergänzen das statische Backend. Eine eigene erzeugte
mod_proxy-Fixture aktiviert Request-/Response-Streaming zu einem begrenzten
kontrollierten Origin; sie wird nicht als kanonisches Parent-Template bezeichnet.
Echte erste Client-Bytes kommen bei Off/Safe/Strict und nativem Reject in Safe
vor Origin-EOS. Große längendefinierte, ProcessPartial- und Chunked-Requests
müssen den echten Origin mit voller Länge und SHA-256 erreichen. Backend-Logs
müssen belegen, dass Sperren vor P2 keinen Backend-Request erzeugten.

Originale Ereignishashes werden unabhängig mit der Common-Projektion berechnet;
Identitäten, Phasenfolge, ein Cleanup und echte Host-Ergebnisse müssen zu
Client-Beobachtung und finalem einmaligem Snapshot-Receipt passen. Receipts
enthalten keine Nutzdaten/opaque Handles; Origin-Beobachtungen behalten nur
Länge/Hash. Alle eigenen Prozessgruppen und Origin-Threads müssen ohne
Erzwingen enden. Fehlende/geänderte Nachweise, doppelte JSON-Schlüssel,
nicht endliche JSON-Zahlen, reduzierte Fallwahl, falsche erste-Byte-Aussagen und
erfundene Abbrüche lassen die Lane fehlschlagen.

Finale Läufe vor Veröffentlichung Stable 657 und echtes Rust-1.90-MSRV 658
bestehen jeweils 22 Prüfungen/22 Transaktionen/112 originale Ereignisse für Parent
a78a66d4 und die ungecommittete Framework-Implementierung. Beide binden
Framework-Python-Quelle
348204533c5e50b055c9c47a11aec06c599364c1700b4ab9646871a907af794c
und Parent-Rust-Quelle
24ad82224983309e5412bd1308a8b37f65c0b256e1e92b75a73606d6358ea32b.
Alle eigenen Gruppen endeten null und verschwanden. Strict und natives Reject
empfingen alle 18/22 Nutzbytes, aber unvollständiges Chunk-Framing; beim
statischen Strict-Fall mit Content-Length kann die HTTP-Nachricht bereits
vollständig sein. Dies sind getrennte Beobachtungen; weder Zurückhalten der
Nutzdaten noch TCP-RST wird bewiesen. Finale Stable-/MSRV- und veröffentlichte
Paarqualifikation werden getrennt protokolliert.

Diese begrenzte HTTP/1-Fixture schließt Protokoll-/Versions-/Konfigurations-,
C-Referenz-Differenz-, Fehler-/Fuzz-/Mutations-/Last-, Reload-, natives Plugin-
oder CPU-Mehrkernabnahme nicht ab. Sie promotet keine Connector-Capabilities,
ändert keine Parent-Pins und ersetzt keine Referenz. Gesamtmigration bleibt Pflicht.

## Native direkte Rust-HAProxy-HTX-Lane

`haproxy_direct_native.py` wählt
`CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native`. Das ist ein separater
nativer Engine-Pfad: Ein echter HAProxy mit dem Rust-Filter des Parent ruft die
vorhandene Core-Runtime und modsecurity-rs auf derselben ursprünglichen nativen
Transaktion auf. Er startet keinen SPOP-/MRC1-Dienst. Die aktuelle begrenzte Lane
wählt HTTP/1, `nbthread 1` und das explizit geprüfte native SDK.

Den Parent-Host mit dessen vorhandenem Helfer `build-native.py --direct-engine`,
expliziten SDK-Pfaden und neuem externem Buildverzeichnis bauen. Beide exakten
Repository-Revisionen, Framework-eigenes Python, externe Cargo-/Evidenz-/Temp-
Roots und `ON_DEMAND_TESTS=1` auswählen, dann aufrufen:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_direct_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Das Review muss zu aktuellen Rust-/Lock-/Builder-/Host-/statischen Bibliotheks-
Bytes, ausgewähltem HAProxy-Archivvertrag und `native_engine_feature=true`
passen. Sein `native_sdk` muss exakt die ausgewählte geschützte Bibliothek
bezeichnen. Compiler, native SDK-Identität und echte Host-/Bibliotheks-Mappings
werden unabhängig geprüft. Geerbte Preflight-Prüfung im selben Kontext,
600-Sekunden-Aufrufgrenze, Quell-/Inputbindung und Cleanup eigener Prozesse/
Threads bleiben erforderlich.

Die Fixture prüft Konfiguration/Standards/wiederholte Modi und kontrollierte
Startablehnung bei fehlenden/ungültigen nativen Regeln. HTTP-Fälle umfassen P1-/
P2-/P3-Sperre, Redirect, TX-Variablen desselben Owners bis P3/P4, HEAD/204/304,
getrennte/gemeinsame 100-Antworten, spätes Off/Safe, natives Request-/Response-
Reject, spätes Regel-Drop unter Safe, parallele Requests, echten Client-Reset,
vorzeitig geschlossenen Upstream, schonendes Leerlaufen bei aktiver Antwort und
nachfolgende Zulassung. Späte Fixtures messen echte Client-Präfixbytes vor
Freigabe von Upstream-EOS. Vollständiges Framing und terminal unvollständige
Nachrichten bleiben getrennte Beobachtungen.

Direktes P2 streamt. Die begrenzte `/p2-wait`-Origin liest ursprüngliche Request-
Bytes und bleibt ohne konkurrierende Response bis zum tatsächlichen P2-Client-
Ergebnis offen. Die beobachtete Dispatch-Anzahl wird ausdrücklich als null oder
eins festgehalten; jeder Dispatch muss exakte Body-Länge/Digest und ursprüngliche
Header erhalten. Die Lane behauptet kein Zurückhalten des Requests vor P2.
Cores Zähler angebotener Request-Bytes wird getrennt vom bestehenden Inspected-
Zähler null geprüft; native P2-Regel-/Limit-Events liefern unabhängigen
Entscheidungsnachweis.

Echte HAProxy-Zugriffsrecords ordnen Fallnamen ursprünglichen
`haproxy-htx-<native-stream-id>`-Identitäten zu. Vertrauenswürdige Operator-Run-ID,
Integration `htx-filter`, ursprüngliche globale Common-Hashkette, exakte
Phasenfolge, typisierte Fehler-/Peer-Flags, Zähler, tatsächliche Aktionen und
genau ein ursprüngliches P5-Cleanup müssen passen. Synthetische Validator-Zeilen
sind ausdrücklich Unit-Test-Eingaben und niemals Laufzeitnachweis.
Vollständige Profil-/Konfigurations-/Versions-/Protokoll-/C-Differential-/Fehler-/
Fuzz-/Mutation-/Last-/Reload-/Multicore-/Hard-Hang-Abnahme und alle verbleibenden
Rust-Migrationsarbeiten bleiben erforderlich. Parent-Gitlink/Revisionspins und
MRTS bleiben unverändert.

Direkte Receipts halten payloadfreie `origin_errors` und `origin_observations`
mit Fallidentität, Exception-Typ, Body-Länge/Digest und Fixture-Request-ID-
Metadaten fest. Der abschließende Snapshot folgt dem Cleanup der Origin-Threads.
Jeder Origin-Fehler, einschließlich während des Cleanups eintreffender Fehler,
lässt den Lauf scheitern. Ein synthetischer Negativguard prüft diese späte
Fehlergrenze; er ist kein Host-Nachweis. Frühere fehlgeschlagene Läufe bleiben
neben späteren Beobachtungen erhalten.

Bei direkter P3-Sperre/-Weiterleitung sendet die Origin Response-Header mit
angekündigter ausstehender Entity und wartet vor dem Schließen auf das echte
Client-Ergebnis. Sie sendet nach der Header-Entscheidung des Hosts keinen
konkurrierenden Body. Eine ausbleibende P3-Aktion lässt Status-/Framing-, native
Regel-, Phasen- und Origin-Timeout-Prüfungen weiter scheitern. Späte P4-Fälle
behalten getrennte Barrieren für echtes Client-Präfix vor EOS.

## Native Rust-Lane für gepatchtes lighttpd

`lighttpd_patched_native.py` wählt
`CONNECTOR_TEST_PROFILE=lighttpd-rust-patched-native`. Sie lädt das Parent-Rust-
Modul `mod_msconnector.so` im echten ausgewählten lighttpd-1.4.85-ABI-2-Host und
verwendet über modsecurity-rs die ursprüngliche native Core-Transaktion. Die
Stock-Sidecar-Lane bleibt separat. Diese Lane aktiviert keinen Standardfall im
Inventar und ändert keine Parent-Pins.

Zuerst das Parent-Build-Review mit
`modsecurity-connectors/lighttpd/tools/build-native.py` erzeugen. Beide exakten
Repository-Revisionen, Framework-eigenes Python, externe Cargo-/Evidenz-/Temp-
Roots und `ON_DEMAND_TESTS=1` auswählen, dann aufrufen:

```sh
"$PYTHON" -P -m connector_native_tests.lighttpd_patched_native \
  --lighttpd-build-review "$LIGHTTPD_BUILD_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Review/Quelle/Lock/Compiler, Archiv-/Patch-/Versionsvertrag, SDK-Konfiguration,
abgeschlossene Bootstrap-Inputs, Host-/Modul-/Bibliotheksbytes und echte Prozess-
Mappings müssen passen. Separat gehashte Bootstrap-Ausgaben gelten nicht als
unabhängig reproduziert. Host-Preflight mit aktueller Identität belegt nur
Voraussetzungen. Alle Inputs und Quellbindungen werden nach eigenem Cleanup
erneut geprüft.

Zwölf Startkontrollen decken Off/Safe/Strict, deaktivierte Konfiguration,
nicht unterstützte gepufferte Modi, erforderliches Request-Gate, inkompatible
Gate-/Body-Policies, Strict ohne beobachtete Responses und ungültige/fehlende
Runtime-Eingaben ab. Sechs echte Host-Szenarien prüfen 22 HTTP-Fälle/22 native
Transaktionen/108 Originalevents: P1/P2-Sperre vor Upstream, P3/P4-Sperre,
TX-Zustand desselben ursprünglichen Kontexts, Redirect, HEAD, 204/304, 100+finale
Response, Erholung, spätes Safe/Strict, natives Request-/Response-Reject und
echte Upstream-Verkürzung. Späte Szenarien verlangen echte Client-Präfixbytes vor
Origin-EOS; unvollständiges Framing wird getrennt von Payload geprüft.

Vertrauenswürdige Host-Identitäten und Operator-Provenienz, ursprüngliche Common-
Hashkette, Phasenfolge, typisierter Fehler, native Regel/Ergebnis, Body-Zähler und
genau ein Cleanup müssen zu echten Beobachtungen passen. Synthetische Negativguards
prüfen Evidenzaustausch sowie Framing-/Cleanup-Fehler; sie sind kein nativer
Laufzeitnachweis. Jeder Origin-Fehler, auch nach Thread-Cleanup, lässt die Lane
scheitern. Echte native PIDs erhalten schonendes SIGINT; Exit null und das
Verschwinden eigener Prozessgruppen/Threads sind ohne Zwangs-Cleanup erforderlich.

Stable und echtes Rust 1.90 mit libModSecurity 3.0.19 qualifizieren begrenztes H1
in einem Prozess mit Identity-Encoding. Vollständige Versions-/Protokoll-/
Konfigurations-, Reload-/Worker-/Mehrkern-, Encoding-, C-Differenz-, Fehler-/Fuzz-/
Mutations-/Last- und Hard-Native-Hang-Abnahme bleiben erforderlich. Referenzcode
und Obergrenze der Standardauswahl bleiben unverändert.

## Bestehende Katalogfälle gegen Rust-Envoy

Das Opt-in-Modul `connector_native_tests.envoy_catalog` führt ausdrücklich
ausgewählte vorhandene Eingaben aus `tests/cases/*.yaml` durch den tatsächlich
gewählten Envoy und den produktiven Rust-Dienst aus. Für `--adapter ext_proc`
gilt `envoy-rust-native`, für `--adapter ext_authz` gilt
`envoy-rust-ext-authz-native`. Wie bei der nativen Lane sind exakte Parent- und
Framework-Revisionen, SDK-Wurzeln, Framework-Python, externe Build-/Beleg-/
Temp-Wurzeln und `ON_DEMAND_TESTS=1` anzugeben:

```sh
"$PYTHON" -P -m connector_native_tests.envoy_catalog \
  --adapter ext_proc \
  --envoy-binary "$ENVOY_BINARY" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version 1.40.2 --modsecurity-version 3.0.19 \
  --case tests/cases/phases/phase2/phase2_args_pass.yaml \
  --case tests/cases/response/headers/response_header_basic.yaml
```

`--case` wird für 1–32 ausdrücklich ausgewählte Dateien wiederholt. Dadurch
entstehen keine neuen Standardausführungen oder Standardfälle. Wiederverwendet
werden vorhandener RunnerCore-Lader, Laufzeit-Fall-IDs, Regel-/Audit-Platzhalter-
Renderer, Request-/Body-Aufbereitung und Antwort-/Body-/Audit-Assertions.
Original-YAML, Regeln, Request und effektive Erwartung bleiben über ihre Hashes
gebunden; der Beleg ordnet native Korrelations-IDs den unveränderten Katalog-IDs
zu. Vorhandene YAML-Dateien und Erwartungen werden nicht umgeschrieben.

Jeder Fall verwendet einen privaten, einzeln konfigurierten nativen Dienst und
eine echte Envoy-Instanz. Der kontrollierte TLS-Origin liefert
`RunnerCore.response_body`, HTTP 200, text/plain und einen festen
Last-Modified-Header. Der Client erhält Methode, Ziel, Header-Reihenfolge/
-Werte und Body; ergänzt werden Host bei Abwesenheit, begrenztes Content-Length-
Framing und ein ausdrücklicher x-request-id-Korrelationsheader. Beim Composite
wird zusätzlich die Entfernung des reservierten Lease-Headers geprüft.
Der vollständige Request muss in den unveränderten 33-Byte-Autorisierungspuffer
des Composite-Templates passen; größere Eingaben werden nicht still gekürzt.

HTTP-Ergebnisse und ursprüngliche native Entscheidungen werden getrennt
geprüft, einschließlich ursprünglicher Regel-ID, Status und deklarierter Phase.
Quell-/Artefakt-/Live-Mapping-, Ereignis-Hash-/Reihenfolge-/Einmal-Cleanup-,
Host-Access-, ursprüngliche Request-Body-/Ziel-, Audit- und Nachprozessprüfungen
bleiben verpflichtend. Ein bestandener Durchleitungsfall belegt weder
Response-Body-Blockierung noch Streaming auf der Leitung.

Nicht unterstützte Hostkonfiguration, Erwartungsbelege, Transport, mehrdeutige
Phasen, benannte nicht disruptive Regeltelemetrie sowie Framing- oder
Korrelationskollisionen werden vor Build oder Hostverkehr sichtbar zurückgewiesen.
Sie gelten nicht als übersprungene bestandene Fälle. Diese begrenzte Anbindung
führt nicht den gesamten archivierten Katalog aus: weitere Fälle, andere
Connector-Profile, CRS sowie vollständige Konfigurations-/Versions-/Protokoll-/
Fehler-/Fuzz-/Mutations-/Last-/Worker-/Multicore-Abnahme bleiben erforderlich.

## Kanonischer eigenständiger Envoy-Einstieg

Sowohl nativer als auch vorhandener Katalog-Runner für Envoy akzeptieren
`--service-entry envoy-ext-authz` zusammen mit `--adapter ext_authz`.
Standard bleibt `--service-entry engvoyext_proc` für beide bisherigen Adapter.
Der eigenständige Einstieg wird mit direktem ext_proc vor Lane-Erstellung
zurückgewiesen. Der Beleg erfasst gewähltes Paket und Programm; Build, ELF-/
Live-Mappings, SDK, Quellen, Native-/Host-/Origin-/Client-Prüfungen und eigener
Cleanup bleiben unverändert. Damit wird der kanonische Composite-Dienst samt
Response-Observer gewählt; separates HTTP-Autorisieren oder experimentelle
native Module werden dadurch nicht qualifiziert.

## Ausdrückliche private HTTP-Autorisierung

Beide Envoy-Runner akzeptieren zusätzlich `--authz-transport http` mit
`--adapter ext_authz` und beiden genannten Programmeinstiegen. Standard bleibt
`grpc`. Ungültige HTTP-/Direkt-Kombinationen scheitern vor Erstellung oder Build.
Parent besitzt den separaten HTTP-Dienst und sein Template; dieser Framework-Pfad
wählt und prüft diese Implementierung mit dem verpflichtenden gRPC-Response-Observer.

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native \
  "$PYTHON" -P -m connector_native_tests.envoy_native \
  --adapter ext_authz --service-entry envoy-ext-authz --authz-transport http \
  --envoy-binary "$ENVOY_BINARY" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version 1.40.2 --modsecurity-version 3.0.19
```

Der Operator muss ein kurzes kanonisches externes `TMP_ROOT` angeben. Der Runner
erstellt darin einen privaten 0700-Ordner, weil normale Belegpfade die Linux-
Unix-Socket-Pfadgrenze überschreiten können. Der echte Dienst erstellt einen
0600-Socket und authentifiziert dieselbe Kernel-UID/GID; Identität, Modus, Inode
und Fehlen nach geordnetem Dienst-Shutdown werden erfasst. Der Runner entfernt
seinen Ordner erst nach Prüfung der Socket-Entfernung. Es wird kein TCP-Fallback
gewählt. Das prüft die HTTP-Verbindung; der Loopback-RPC des Response-Observers
braucht weiterhin eine eigene geschützte Installation.

Der Renderer weist veränderte feste Kontext-Formatter, fehlendes Entfernen von
Client-Headern, partielle Host-Bodies, falschen Zuordnungsnamensraum, doppelte
Request-Phasen-Ownership, weiterreichende Metadaten-Matcher, geänderte RPC-Fristen
oder einen TCP-Autorisierungsendpunkt zurück. Harmlose Client-Kontextheader-
Kollisionen dürfen weder hostgewählte Metadaten beeinflussen noch den Origin
erreichen. Client-/Origin-Belege speichern nur Vorhandenseinsflags; interne
Zuordnungswerte werden nie in den Bericht kopiert. Quellen, echte Programme/SDK/
Live-Mappings, Hostursachen, ursprüngliche Ereignishashes und bisherige physische
Client-/First-Byte-/Cleanup-Assertions bleiben verpflichtend.

Der HTTP-Smoke nutzt sieben Konfigurationen und 24 HTTP-Fälle mit 23 nativen
Transaktionen und 84 ursprünglichen Ereignissen. Die zusätzliche Host-Body-
Ablehnung erhält keine erfundene native Transaktion. Er ergänzt native terminale
Request-Fälle: P1-Status 500–504,
P2-Status 503 und P1-Redirect 307. Er prüft exakte native Blockierungs-Bodybytes,
ursprüngliche Regel/Status/Phase/Cleanup, ausbleibenden Originverkehr und die
Hostursache ext_authz_denied, statt einen Dienstfehler mit gleichem sichtbarem
Status zu akzeptieren. Das sind zusätzliche kontrollierte Fixtures; die
ursprünglichen YAML-Fälle werden nicht umgeschrieben.

Derselbe Parameter gilt für `connector_native_tests.envoy_catalog` mit
ausdrücklicher `--case`-Auswahl. Vorhandene Regeln, IDs, ursprüngliche Requests und
Erwartungen, Body-/Audit-Assertions und Vorher-/Nachher-Hashes bleiben gleich.
HTTP ergänzt reservierte Kontext-Kollisionsprüfungen und wiederholt die private
Headerprüfung nach Prozessende. Standardinventar und Auswahlgrenze ändern sich
nicht. Weitere Katalogfälle, vollständige Protokoll-/Konfigurations-/Versions-/
Fehler-/Lastmatrizen, dynamische Module, Worker/Multicore und harte native Hänger
bleiben offen.

## Ausdrückliche Traefik-Rust-Wasm-API-Untersuchung

`connector_native_tests.traefik_wasm` prüft einen Framework-eigenen Rust-Gast in
einem echten, ausdrücklich gewählten Traefik-Programm. Das separate Testprofil
`traefik-rust-wasm-api` weist seine Belege als `sdk_host_api_investigation`,
`native_engine_exercised: false` und null native Transaktionen/Ereignisse aus.
Es ersetzt keine Go-Middleware und schließt `traefik-native-uds` nicht ab.

Erforderlich sind die üblichen ausdrücklichen Parent-/Framework-Revisionen und
Wurzeln, Framework-Python/PYTHONPATH, externe Build-/Beleg-/Temp-Wurzeln,
`ON_DEMAND_TESTS=1` sowie ein installiertes `RUSTUP_TOOLCHAIN` mit dem Target
`wasm32-wasip1`. `TMPDIR` muss ein kanonisches privates 0700-Verzeichnis sein,
dessen Vorfahren andere Nutzer nicht austauschen können. Der Runner prüft diese
Voraussetzungen und installiert nichts.

```sh
env CONNECTOR_TEST_PROFILE=traefik-rust-wasm-api \
  "$PYTHON" -P -m connector_native_tests.traefik_wasm \
  --traefik-binary "$TRAEFIK_BINARY" --traefik-sha256 "$TRAEFIK_SHA256" \
  --traefik-version 3.8.3
```

Die abgeschlossene Fixture verwendet Registry-`http-wasm-guest = 1.2.0`,
Preview1-`wasi = 0.11.1` und das bereits gewählte `serde_json = 1.0.157`. Ihr
eigenständiges Lock behält Parent-Paketidentitäten bis auf das exakt geprüfte
Gast-SDK bei; das Parent-Lock bleibt gleich. Builds verwenden `--locked`,
ausdrückliche externe Targets und Warnungen als Fehler. Compiler, Fixture-Dateien/
Lock, tatsächlich kompiliertes Wasm, Host, generierte Konfiguration und
Quellbindungen vor/nach der Ausführung begleiten den Beleg.

Vier echte Host-Instanzen prüfen Unix-Sockets und Loopback-TCP jeweils mit und
ohne Antwortpufferung. Die 20 HTTP-Prüfungen umfassen binäre Request-/Antwortdaten,
eine First-Prefix-Barriere zwischen Origin und Client, acht erwartete HTTP-502-
Kontrollen bei ausbleibender Antwort oder ungültiger Bestätigung und gültigen
Folgeverkehr. Es gibt 32 ausgehende Callback-Versuche. Pro Austausch gilt eine
einzige absolute Gastfrist von 500 ms; die äußere Lane endet spätestens nach
600 Sekunden. Die ungepufferte Variante liest bewusst keinen Antwortbody:
http-wasm-Antwortcallbacks belegen weder inkrementelle Body-Prüfung noch P3/P4-Parität.

Jeder Host erhält einen frischen Preflight im tatsächlichen Startkontext.
Kernel-SO_PEERCRED bindet Unix-Peers an Host-PID/UID/GID; verbundene TCP-Tupel und
der Socket-FD des Hosts binden die Loopback-Variante. Beides prüft keinen Betrieb
unter einer anderen Identität. Begrenzte Fixture-Threads, private Socket-Inode-
Ownership, exaktes HTTP-Framing, fehlendes natives SDK-Mapping, normales Host-Ende
und vollständiges Aufräumen eigener Ressourcen sind vor PASS erforderlich.
Diese Beobachtungen belegen den SDK-/Host-API-Pfad; native Engine-Entscheidungen
brauchen eigene Belege.

## Aktuelle Stock-NGINX-Hostmatrix

Die unveränderte Lane `connector_native_tests.nginx_native` besteht zusätzlich
NGINX1.31.11 Mainline und1.30.9 Stable mit tatsächlichem Rust1.90.0/Stable1.100.1
und nativem SDK3.0.19. Vier frische Compiler-/ABI-Targets behalten tatsächliches
Modul-ELF, Compiler-Producer, Stock-Archiv-/Quell-/Buildidentitäten und Original-
belege. Jede Lane besteht27 HTTP-Prüfungen/26 native Transaktionen/123 Common-
Ereignisse; insgesamt108/104/492. Anfängliche und Ersatzworker verwenden Kernel-
UID/GID65534; alle16 beobachteten Worker-PIDs erscheinen in ursprünglichen
nativen Transaktions-IDs.

Echte Läufe umfassen frischen Root-Master-/Worker-/Pfad-Preflight im Startkontext,
wirkliche Modul-/SDK-Mappings, Native P1–P4/Default/Off/Safe/Strict, Keepalive,
geteilten dateibasierten Requestbody, internen Redirect,12 parallele Requests,
Worker-Reload und ungezwungenes Cleanup. Unabhängiges1531 prüft exaktes
veröffentlichtes6272f71b/81c5dce5, unverändertes Root-Rustbc36454f/Framework-
Runtimeb9e1cd70, ursprüngliche Hashes/Journale, tatsächlichen Compiler-ELF-
Producer, gespeicherte Client-Beobachtungen und beendete Worker.

Der eingefrorene Runner vergleicht Client-Body-Bytes live. Seine Belege speichern
Längen/Status/Verkürzung statt Client-Rohbodies/Body-Hashes; unabhängige Prüfung
kann diese Bytes nicht erneut lesen. Strict-Client-Verkürzung bleibt von seinem
unbeobachteten Transport-Abortevent getrennt. H2/H3, allgemeine Speicher-/CPU-/
Fehler-/Langzeitlast- und vollständige Profilabnahme bleiben offen. Kanonisches
Versionstupel,80 Standardselektoren/100 Fälle,9424 archivierte Definitionen/740
Quellen und Parent-/MRTS-Pins bleiben gleich. Siehe
[bestehenden Change Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.de.md).
## Native NGINX-TLS-HTTP/2-Lane

`connector_native_tests.nginx_h2` ist das ausdrückliche Profil
`nginx-rust-native-h2`. Erforderlich sind ON_DEMAND_TESTS=1, die üblichen
ausdrücklichen Parent-/Framework-Revisionen, ein externer Ausgabeordner und:

```sh
"$PYTHON" -P -m connector_native_tests.nginx_h2 \
  --native-review /external/private/native-matrix-independent-review.json \
  --native-review-sha256 <exact-lowercase-sha256> \
  --nginx-version 1.31.11 --rust-version 1.100.1 \
  --worker-parent /external/traversable/task-tmp
```

Der alternative explizite Buildmodus ersetzt die beiden Reviewargumente durch
`--build-review /external/private/nginx-h3-build-review.json`,
`--build-review-sha256 <exact-lowercase-sha256>` und
`--original-build-receipt /external/private/original-build-receipt.json`.
Die Modi sind unvereinbar. Er nutzt die vollständigen H1-Build-/ABI-/Compiler-/
echten Cargo-Produktions- und SDK-Loaderprüfungen. Historischer Build und aktueller
H2-Aufrufer bleiben getrennt. Ein BuildReview allein ist keine H2-Runtime-Abnahme.


Der private Prüfbeleg wählt genau ein zuvor qualifiziertes Stock-H1-Tupel.
Prüfbeleg, erfolgreicher Originalbeleg, aktuelle Parent-Rust-Quellen, geschlossene
Host-/Modul-/SDK-Hashes und ursprüngliche ABI-/Konfigurationseingaben müssen vor
der Lane-Anlage übereinstimmen. Artefakte werden nur gelesen, nie neu gebaut.
Der Worker-Elternordner muss den beschriebenen Root-Master-/Nonroot-Worker-
Pfad-Preflight erlauben. Die Fixture erzeugt eine private temporäre TLS-CA samt
Schlüssel, prüft TLS1.3/ALPNh2 und entfernt den privaten Schlüssel beim Cleanup.
Der öffentliche installierte libnghttp2-HPACK-Decoder und der vorhandene
begrenzte H2-Wire-Helfer werden wiederverwendet.

Vier echte Hostläufe decken Mainline1.31.11/Stable1.30.9 und tatsächliche
Modul-Erzeuger Rust1.90.0/Stable1.100.1 mit SDK3.0.19 ab. Jeweils18 HTTP-Streams,
17 native Transaktionen und81 ursprüngliche Ereignisse bestehen; gesamt72/68/324.
Acht verifizierte TLS-Verbindungen betreffen anfängliche/neu geladene Worker.
Alle16 beobachteten Worker haben Kernel-UID/GID65534; acht führen die erfassten
nativen Transaktionen aus. Geprüft werden P1-/P2-/P3-Deny, vollständige Safe-
Antwort, physischer Strict-/Default-Off-RST_STREAM-Code2, unbeeinträchtigter
gleichzeitiger Stream, Folgeanfrage derselben Verbindung, HEAD, vier offene
Streams, deaktivierter Bypass und Reload.

Wire-Belege enthalten tatsächliche Antwort-Hashes, Längen, Status und originale
END_STREAM-/RST_STREAM-Frames. Eindeutige synthetische URI-Pfade und vertrauens-
würdige Host-Verbindungs-/Worker-Einträge ordnen die Streams ursprünglichen
Native-IDs, Common-Hashes/-Sequenzen und genau einem normalen Cleanup zu.
Query-Strings bleiben geschwärzt; der erste Query-basierte Join scheiterte und
bleibt erhalten. Aus einem Client-Reset wird kein natives Transportereignis
erfunden. Der Host muss ungezwungen enden, ohne verbliebene Prozessgruppe,
Worker-Projektion oder privaten TLS-Schlüssel. Aufruffrist:600s.

Unabhängige Prüfung1552 bestätigt die vier Läufe1548–1551 und den eingefrorenen
Framework-Kandidaten runtimeef51d8a8; Parent-Rust bleibtbc36454f. Schutztests1553
bestehen150 Tests in neun ausdrücklichen CI-Modulen, darunter20 neue H2- und25
bestehende SDK-Kontrollen. CI setzt für diesen benannten Schutztestschritt
ON_DEMAND_TESTS=1; der alte Schritt konnte den SDK-Loader auslassen. Bestehende
H2-Helferregressionen1545 bestehen27 Tests. Generator1554 archiviert9444
verfügbare Definitionen/741 Quellen; das sind keine9444 ausgeführten WAF-Fälle.
Standard80 Selektoren/100 Fälle, Release-/Pin-Identitäten sowie Altfälle und
Erwartungen bleiben erhalten. H3, Client-Abbruch/Upstream-Reset, große/langsame
Bodies, vollständiges Streaming/Konfiguration/C-Parität, Fehler-/Last-/native
Speicherprüfung und vollständige Profilabnahme bleiben offen. Gesamtstand0/10.


## Native NGINX-HTTP/3-Lane und optionaler Client

`connector_native_tests.nginx_h3` wählt das ausdrückliche On-Demand-Profil
`nginx-rust-native-h3`. Es passt die native H2-Fixture mit einem langlebigen
HTTP/3-Clientprozess an. Es installiert keine Abhängigkeiten, baut keine Hosts,
ändert keine Standardfallauswahl und fällt nicht auf TCP/H2 zurück. Der erste
echte Stockhostlauf scheiterte am HEAD-Parsing und am P3-Streamabschluss.
Sein ursprüngliches Receipt bleibt FAIL; die vier korrigierten
quellengebundenen H3-Laufzeitergebnisse sind unten festgehalten.

Der optionale eigenständige Client benötigt CPython 3.15.3 auf Linux x86_64 in
einem **separaten task-eigenen Venv**. Direkte Abhängigkeit ist aioquic 1.10.0;
acht transitive Pakete und alle neun exakten Wheel-Hashes stehen in
[nginx-h3-client-linux-x86_64.txt](../connector_suite/modsecurity_connector_ci/requirements/nginx-h3-client-linux-x86_64.txt).
Nach gesonderter Autorisierung und Erstellung dieses Venv werden ausschließlich
die festgelegten Binär-Wheels installiert und auf Kompatibilität geprüft:

```sh
"$CLIENT_PYTHON" -m pip install --require-hashes --only-binary=:all: \
  -r "$FRAMEWORK_SOURCE/connector_suite/modsecurity_connector_ci/requirements/nginx-h3-client-linux-x86_64.txt"
"$CLIENT_PYTHON" -m pip check
```

Das normale Framework-Venv, Systempakete und die automatische CI-Auswahl bleiben
unverändert. Die Clientidentität enthält tatsächliche Python-/Paketversionen
und Hashes der konsumierten aioquic-Quellen. Dieser Abhängigkeitsvertrag ist
keine allgemeine Distributions- oder Gesamtlizenzgarantie.

Die Lane wird mit beiden Framework-Importwurzeln, dem normalen ausdrücklichen
Parent-/Framework-Kontext, dem genehmigten Root-Master-Ausführungskontext und
einer externen Ausgabewurzel gestartet:

```sh
env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=nginx-rust-native-h3 \
  CONNECTOR_ROOT="$CONNECTOR_ROOT" CONNECTOR_REVISION="$CONNECTOR_REVISION" \
  TEST_ROOT="$FRAMEWORK_SOURCE" FRAMEWORK_ROOT="$FRAMEWORK_SOURCE" \
  FRAMEWORK_REVISION="$FRAMEWORK_REVISION" \
  CONNECTOR_TEST_OUTPUT_ROOT="$CONNECTOR_TEST_OUTPUT_ROOT" \
  PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$PYTHON" -P -m connector_native_tests.nginx_h3 \
  --build-review /external/private/nginx-h3-build-review.json \
  --build-review-sha256 <exact-lowercase-sha256> \
  --nginx-version 1.31.11 --rust-version 1.100.1 \
  --client-python "$CLIENT_PYTHON" \
  --worker-parent /external/traversable/task-tmp
```

Der private Buildreview muss tatsächlich abgeschlossene Buildprüfungen, Status
`PASS_NGINX_H3_BUILD_REVIEW`, `nginx_version`, `rust_version`, den aktuellen
`connector_rust_source_sha256`, absolute `nginx_source`/`nginx_build` und ein
geschlossenes `artifacts`-Objekt mit `nginx`-, `module`- und `libmodsecurity`-
Pfad-/SHA256-Records enthalten. Seine `runtime_inputs`-Map enthält
`src/core/nginx.h` der gewählten Quelle sowie Build-`Makefile` und
`ngx_auto_config.h` mit aktiviertem HTTP/3. Das ist ausschließlich Buildevidenz.
Historische H1/H2-Receipts erfüllen diesen neuen Quell-/ABI-Vertrag nicht.
Host-/Modul-/SDK-Artefakte bleiben während der Ausführung unverändert.

Der ausgewählte Stockhost benötigt `--with-http_v3_module`, TLS und ein frisch
gebundenes Rustmodul; gecachte offizielle Archive können in neue Quell-/Build-/
Prefix-Wurzeln extrahiert werden. Die Fixture reserviert UDP getrennt vom
bisherigen ausschließlich TCP prüfenden Port-Preflight. Root-/chown-/Worker-/
Pfadkontrollen bleiben erhalten. Sie vertraut einer privaten Fixture-CA und
verlangt tatsächliches ALPN h3 sowie eine TLS-1.3-Ciphersuite aus dem
ursprünglichen aioquic-Handshakeereignis. Roh-Payloads, TLS-Geheimnisse,
Pakettraces und rohe QUIC-Verbindungskennungen werden nicht gespeichert.

Die Fixture behält ihre ursprünglichen neunzehn synthetischen Requests: native P1/P2/P3-Denials,
vollständige Safe-Body-Fortsetzung, ursprüngliches serverseitiges
`StreamReset` 0x102 bei Strict/Default-Off, einen unbeeinträchtigten parallelen
Stream, späteren Follow-up über denselben langlebigen QUIC-Client, deaktivierten
Bypass, HEAD, vier überlappende Requests, einen geteilten/dateibasierten
Requestbody sowie ursprüngliche/neu geladene Worker. Tatsächliche Antwortlängen/
SHA256, Status und ursprüngliche FIN-/Resetereignisse bleiben erhalten. Das
Client-JSON hält das Gesamtergebnis in `status` und die HTTP-Status-Map pro
Stream in `response_status` als getrennte Felder. Die gewählte Stockquelle
verwendet Stream-IDs 0/4/8 und setzt
`$connection_requests=(stream_id>>2)+1`; der Runner prüft diese Ordinalzahl pro
eindeutigem synthetischem URI und ursprünglicher Native-ID. `$connection` ist
je H3-Stream eine andere virtuelle Verbindung und wird niemals als gemeinsame
H2-Verbindungsinvariante verwendet. Ursprüngliche Common-Hashes/-Sequenzen,
P1–P4 und einmaliger Cleanup bleiben erforderlich; ein Clientreset erfindet
kein gesondertes natives Transportereignis. UDP-Abschluss des Clients,
normaler Hostexit/Reload, keine überlebende Prozessgruppe sowie Entfernung von
Worker-Projektion und privatem Schlüssel werden unter dem unveränderten
600-Sekunden-Aufrufbudget geprüft.

Nach den bisherigen initialen Fällen wird genau ein separater P3-Redirectrequest
ergänzt. Er verlangt native Regel 991007 bei Response-Headern, Status 307,
exakte Location `https://redirect.invalid/keep%2Fbytes`, sauberes FIN und
Unterdrückung der ursprünglichen statischen Entity. Location-Länge/SHA256 müssen
mit dem ursprünglichen dekodierten `HeadersReceived`-Ereignis übereinstimmen.
Seine erwartete 164-Byte-Entity besteht aus unverändertem Stock-
`ngx_http_error_307_page` und `ngx_http_error_tail` und steht vor Ausführung fest;
nur diese neue Location setzt `server_tokens off` und `msie_refresh off`.
Der Buildreview bindet zusätzlich diese gewählte Stockquelldatei. Tatsächliche
Request-/Native-Eventzahlen werden aus abgeschlossenen Receipts berichtet.

Die Probe speichert die tatsächlich gesendete Methode je zugewiesenem Stream.
Ausschließlich für HEAD erlaubt ihre eigene H3-Unterklasse eine gültige
Repräsentations-`Content-Length` mit leerem Body und verlangt null empfangene
DATA-Bytes. Der installierte Parser validiert weiterhin Headersyntax und die
Bodylänge jedes anderen Streams. Echte QPACK-/`handle_event`-Guards erhalten
Fehler bei fehlenden GET-Bytes, nichtleeren HEAD-DATA und ungültiger
Längensyntax. Installierte Bibliotheken und Dependency-Lock ändern sich nicht.
Ein vollständiger P3-Denialbody mit anschließendem Reset bleibt ein Fehler;
P3 verlangt sein ursprüngliches sauberes FIN. Weitere Parent-H3-Änderungen vor
Headercommit erfordern ein frisches quellengebundenes Hosttuple; das unten
abgeschlossene Ergebnis qualifiziert das aufgezeichnete Runtime-Produzentenpaar.

Fokussierte optionale Guards laufen mit Client-Venv und beiden Importwurzeln:

```sh
env PYTHONPATH="$FRAMEWORK_SOURCE:$FRAMEWORK_SOURCE/connector_suite" \
  "$CLIENT_PYTHON" -B -m unittest tests.connector_adapter.test_nginx_h3_lane -v
```

Sie prüfen tatsächliche aioquic-Request-/Reset-/H3-Ereignisklassen ohne
Netzverkehr sowie Wire-/Hostzuordnung, frische Artefaktauswahl und
Fehler-Cleanup. Ihr Ergebnis belegt keinen tatsächlichen QUIC-Handshake und
keine gehostete NGINX-Transaktion; echte Hostreceipts bleiben eine getrennte
erforderliche Evidenzschicht.

### Vier native NGINX-H3-Kohorten (2026-12-29)

Das begrenzte Ergebnis von `nginx-rust-native-h3` gehört zu Runtime-Produzent
Parent `be9a4b144c297ddb9baaf6a9e0305df4d6934b61` / Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`, mit unverändertem nativem SDK
3.0.19 über modsecurity-rs. Alle vier gewählten Kohorten aus Stockhost und
physischem Compiler bestehen die synthetische H3-Fixture einschließlich ihres
separaten P3-Redirectrequests.

| Stock-NGINX | Physisches Rust | HTTP-Requests | Ursprüngliche native Transaktionen | Common-Events | Normale Cleanups |
| --- | --- | ---: | ---: | ---: | ---: |
| 1.31.11 | 1.100.1 | 20 | 19 | 91 | 19 |
| 1.31.11 | 1.90.0 | 20 | 19 | 91 | 19 |
| 1.30.9 | 1.100.1 | 20 | 19 | 91 | 19 |
| 1.30.9 | 1.90.0 | 20 | 19 | 91 | 19 |
| Gesamt | Vier Kohorten | 80 | 76 | 364 | 76 |

Acht verifizierte TLS-1.3-/ALPN-h3-Verbindungen nutzen tatsächliches UDP und
erhalten acht originale `StreamReset`-Ereignisse mit Code `0x102` bei
Strict/Default-Off. Sechzehn anfängliche/neu geladene Worker haben erfasste
Kernel-UID/GID 65534; acht verschiedene Worker besitzen tatsächlich native
Transaktionen. Diese Zahlen trennen beobachtete Worker von ausführenden
Ownern. Jede ursprüngliche Transaktion hat genau einen normalen Cleanup.
Common-Hashvorgänger laufen je Worker weiter, während Transaktionssequenzen
getrennt bleiben; alle 364 ursprünglichen Eventhashes werden unabhängig
neu berechnet.

Alle vier Kohorten beobachten P3-Deny HTTP 403 mit vollständigem 17-Byte-Body
und FIN, HEAD HTTP 200 mit null Bodybytes und FIN sowie P3-Redirect HTTP 307
mit fester 164-Byte-Stockentity, FIN und exakter Location
`https://redirect.invalid/keep%2Fbytes`. Safe liefert den vollständigen
13-Byte-Body; Strict/Default-Off setzen ihre Requeststreams zurück, während
unbeeinträchtigter Stream, Folgeanfrage nach Reset und Verkehr nach Reload
bestehen. Vertrauenswürdige URI-/Stream-/Worker-Accessrecords erhalten die
Zuordnung zu ursprünglichen nativen Transaktions-IDs. Der Clientreset ist eine
getrennte Wire-Beobachtung, kein neues natives Resetereignis.

Die vier Rustmodul-Produktionen enthalten `fresh=false` in ihren tatsächlichen
Cargo-Records. Vier Root-Buildreviews binden physische Compiler-/ELF-Metadaten,
gewählte HTTP/3-ABI-Eingaben, Host-/Modul-/SDK-Artefakte und aufgezeichnete
Live-Mappings. Der vorhandene Mainline-Stockhost wird ausdrücklich nur lesend
wiederverwendet. Originale Stockquelldateien bleiben byteidentisch zu ihren
Archiven: 519 für 1.31.11 und 504 für 1.30.9. Dieses Ergebnis führt historische
H1-/H2-Receipts nicht erneut aus und qualifiziert sie nicht neu.

Die unabhängige rein lesende Prüfung besteht mit Cutoff
2026-12-29T05:49:12.488446Z und Beleg-SHA256
`8f6d068a9c28a1cdef2ce2a975202ecbd777b45835e8f47a508393fd30eb7978`.
Sie liest alle 128 Runtime-Dateien mit 774431 Bytes aus dem Belegmanifest mit
SHA256 `82c3b21e1a02608bbef9b4ca490c55b9d563caf14252a7b04b76e4c6c7514c71`.
An diesem Review-Cutoff stimmen alle 17 gebundenen Quelleingaben überein.
Der ältere Runtime-FAIL mit 28 Dateien und 6034 versiegelte Targetdateien
behalten ihre exakten Pfade, Hashes, Größen und Modi. Drei separate
Setupverweigerungen behalten Exits 2, 1 und 77, jeweils mit null nativen Hosts
und null HTTP-Requests. Alle 20 erfassten Host-PIDs, vier Prozessgruppen und
12 UDP-Ports sind abwesend; Master enden ohne erzwungene Terminierung mit Exit
null, private Schlüssel und Worker-Projektionen sind entfernt.

Gespeicherte Antwortlängen und SHA256 werden gegen feste Quellfixtures geprüft;
separate rohe Responsebody-Dateien und Pakettraces liegen nicht vor. Dies ist
ein begrenztes synthetisches H3-Ergebnis. Vollständige Protokoll-/Versions-/
Konfigurations-/Fehler-/Last-, Legacy-/C-Differenz- und Profilabnahme bleiben
erforderlich; die Gesamtabnahme der Migration bleibt 0/10. VM-Identität,
gesamte Heapgrenzen oder ein Coverage-Prozentsatz sind nicht belegt. Spätere
Readercommits sind keine neuen Hostqualifikationen.

## Separate Traefik-WASM-MSE1-Lane für gepufferten Handoff und Aktionen

`connector_native_tests.traefik_wasm_mse1` wählt das explizite Profil
`traefik-wasm-mse1-handoff`. Die Lane baut den veröffentlichten Parent-Guest
`modsecurity-connectors/traefik/wasm-mse1-handoff` und den tatsächlichen
`traefik_engine_service` auf frischen, getrennten Native-/WASI-Targets. Sie
verlangt tatsächliches Traefik 3.8.3, gesperrtes Guest-SDK 1.2.0, Native-SDK
3.0.19 und einen explizit gewählten physischen Rust-Compiler samt vorhandener
`wasm32-wasip1`-Bibliothek. Die bisherige SDK-API-Untersuchung bleibt mit ihrem
ursprünglichen Ergebnis 40 HTTP/64 Callbacks/Null Native getrennt. Ihr
simulierter Peer wird hier nicht wiederverwendet.

Nach Setzen der üblichen expliziten Parent-/Framework-/Quell-/Ausgabeumgebung:

```sh
export ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=traefik-wasm-mse1-handoff
"$PYTHON" -P -m connector_native_tests.traefik_wasm_mse1 \
  --traefik-binary /external/private/traefik \
  --traefik-sha256 <selected-ELF-sha256> --traefik-version 3.8.3 \
  --toolchain-root /external/private/selected-toolchain/bin \
  --compiler-version 1.100.1 --cargo-home /external/existing-cargo-cache \
  --sdk-prefix /external/private/sdk-v3.0.19/prefix \
  --target-root /external/private/fresh-empty-target \
  --socket-parent /external/private/short-owned-socket-parent
```

Mit `--actions` kommen acht funktionale Hostfälle hinzu: ursprüngliche
P1/P2/P3/P4-Deny-YAMLs und das ursprüngliche P1-Redirect-YAML sowie drei ausdrücklich
separate P2/P3/P4-Redirect-Marker. Jeder Fall behält einen ursprünglichen MSE1-Owner.
Originalregeln, IDs, URI, Header, Auditvorgaben und Erwartungen werden durch den
bestehenden Katalogvertrag materialisiert. P3 erhält den erforderlichen
Last-Modified-Originheader. Die drei Marker sind keine ursprüngliche Korpusabdeckung.

Native Entscheidung und separater OUTCOME-Bericht werden unabhängig von
wirklichem Clientstatus, Location, exakten Ersatzbytes und Backendaufrufen
geprüft. P1/P2 dürfen keinen Backendaufruf auslösen; P3/P4 erhalten die ursprünglichen
Anfragebytes. Alle ursprünglichen Common-Events bleiben erhalten und werden
unabhängig geprüft. Die ursprünglichen Katalogassertionen prüfen die native
Entscheidung; der zusätzliche Hostbericht wird separat geprüft. SDK-Mutationen
belegen keinen ursprünglichen Antwort-COMMIT oder Clienterfolg. Die drei bisherigen
Allow-Fälle, globale Defaultauswahl und alle vorhandenen Fristen bleiben gleich.
Beide SDK-Puffer bleiben nötig; dies belegt weder First-byte-/Streamingverhalten
noch einen vollständigen Ersatz der Go-Middleware.

Target- und Socket-Eltern müssen bereits physische eigene `0700`-Verzeichnisse
sein; das Target muss leer sein. Der Socket-Elternpfad muss Platz für direkte
`/s`- und Preflight-`/p`-Pfade innerhalb der Unix-Socket-Grenze von 107 Bytes
lassen. Szenarien laufen nacheinander mit je einem quotierten Engineprozess
und einem Traefikprozess. Der Runtime-Preflight im selben Ausführungskontext
liegt vor dem Verkehr. Bereitschaft verwendet Engine-stdout/Socket-Metadaten
und den Traefik-Verwaltungsendpunkt; sie öffnet keine Bereitschaftsverbindung
zum Native-UDS mit Quote eins. Cargo läuft offline/locked. Frühere geschützte
Targets werden nicht als neue Artefakte umetikettiert.

Die ersten beiden Läufe verwenden unverändert den ursprünglichen Fall
`tests/cases/negative-pass-through/v3_request_headers_names_pass_no_match.yaml`,
einschließlich Regel 3362, GET `/`, `X-Smoke-Header`, Status 200 und ursprünglicher
`TEST-OK-IF-YOU-SEE-THIS`-Erwartung. Der zweite führt dieselbe Definition mit
gemessener Origin-Wartezeit über 500 ms aus; Fallfristen und Connect-Budget des
Guests bleiben gleich. Ein dritter separater Native-Zustandsmarker verwendet
dieselbe HTTP-Form mit eigenen Regeln: Nur P1 setzt TX-Wert 47; P3 und P4 prüfen
jeweils Existenz und Wert. Dies ist kein ursprünglicher Korpusfall. Anfrage und
Antwort bleiben gepuffert; vertrauenswürdige Listener-IP und -Port stammen aus
der tatsächlichen Fixture.

Receipts behalten ausgewählte Quell-/Lock-/Compiler-/ELF-/WASM-/SDK-Hashes,
tatsächliche Engine-Modul-/Bibliotheksmaps, nativefreie Traefik-Maps und die
ursprüngliche Engine-Eventdatei. Der enge Validator erhält originale Native-IDs
`traefik-<seq>` und nutzt die vorhandene Common-Eventintegritätsprojektion für
P1-P4 und genau eine normale Bereinigung. Eine erfolgreiche UDS-Verbindung/BEGIN
und der ursprüngliche Owner über beide Callbacks sind ausdrücklich eine
Quell-plus-Lauf-Folgerung aus Quote eins, terminalem Serviceende, einer originalen
Transaktion und dem veröffentlichten Guest-ContextSlot/RequestHandoff. Dies
sind keine Syscall-Zählung oder direkte Peer-PID-Beobachtung. Runtime-Skalare
attestieren keine vollständige effektive Konfiguration oder Include-Hülle.
PASS verlangt natürliches Engineende, ungezwungenes Hostende, beendete
Fixture-Threads und entfernten eigenen Socket. SDK-Mutationen belegen kein
COMMIT, HostOutcome oder disruptive physische Aktion. Tatsächliche Laufergebnisse
stehen im [bestehenden Change Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.de.md);
die vollständige Profilabnahme bleibt 0/10.


### Historischer Hoststand nur für Allow

Beobachtet am veröffentlichten Parent
`d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5` mit gewählter Framework-Runtime
`0c3e6f07737d079a06fac1be83fbd7464eae85aa`: Tatsächliche Rust-Compiler
1.100.1 und 1.90.0 bauen jeweils frische Native-/WASI-Artefakte und bestehen
alle drei ausgewählten echten Traefik-3.8.3-/SDK-3.0.19-Beobachtungen. Gesamt:
6 Produkt-HTTP-Anfragen, 6 Native-Transaktionen, 30 originale Common-Events
und 6 normale Bereinigungen. Eine unveränderte ursprüngliche YAML-Definition
läuft viermal; zwei Ausführungen verwenden die separate Markerdefinition.
Die verzögerten Origin-Wartezeiten messen 750.285129 und 750.217218 ms.
Dreißig eigene Plugin-Verzeichnisse werden mit `0700` beobachtet; alle zwölf
Engine-/Hostprozessgruppen enden ungezwungen mit Exit 0. Ursprüngliche Quellen,
Clientbytes, Eventprojektion, Engine-ELF-/Bibliotheksmaps und nativefreies
Traefik sind an diese Läufe gebunden. Private retentive Kopien erhalten die
vier tatsächlich neuen Native-/WASM-Binaries mit Compiler-/Cargo-Produzenten;
der tatsächliche MSRV-WASM-Hash beginnt `4c3439ff`, unabhängig vom früheren
Komponentenartefakt.

Dies bleibt die explizite Entwicklungskombination; aufgezeichneter Framework-
Gitlink `42f34b33` bleibt gleich. Verbindung/BEGIN und Owner über beide Callbacks
bleiben Quell-plus-Lauf-Folgerungen, keine direkten Peer-PID- oder Syscall-
Beobachtungen. Das vorhandene Native-SDK nutzt System-PCRE; an diesem reinen
Allow-Stand bleiben vollständige Abhängigkeits-/Konfigurationshülle, ungepufferte
Pfade, disruptive physische Aktionen und vollständige Profile offen. COMMIT/HostOutcome wird nicht
abgeleitet. Der alte Null-Native-SDK-Modus bleibt gleich. Vollständige
Profilabnahme bleibt 0/10.

### Qualifizierte vollständige Aktionsauswahl, 2026-12-28

Die vollständige `--actions`-Auswahl besteht an Parent
`90690b9b2b40c1e8f1623506081e7c8ecf4af65a` / Framework
`d8fcacc189195f6019a91b274e0b33f9c64038b1` mit echtem Traefik 3.8.3,
Guest-SDK 1.2.0 und nativem SDK 3.0.19. Physisches Rust 1.100.1 und 1.90.0
schließen jeweils 11 HTTP-Ausführungen, 11 ursprüngliche native Transaktionen,
51 Common-Events und 11 normale Cleanups ab: gesamt 22/22/102/22. Elf Szenarien
laufen zweimal, darunter acht Aktionen je Compiler. Sechs eindeutige
Original-YAML-Definitionen ergeben vierzehn Ausführungen; acht Ausführungen
verwenden separate TX-/Redirect-Marker. Diese Zahlen erweitern nicht die
ursprüngliche Korpusabdeckung.

Tatsächliche Clients erhalten P1-P4-Deny als 403, ursprüngliches P1-Redirect
als 302 mit `https://no-crs.invalid/redirect` und separate P2/P3/P4-Redirects
als 307 mit exakten Locations `https://example.test/mse1/p2?q=%2f#fragment`,
`https://example.test/mse1/p3?q=%2f#fragment` und
`https://example.test/mse1/p4?q=%2f#fragment`. Aktionen liefern exakt den
17-Byte-Body `request rejected\n`; Allow behält die erwarteten 24 Bytes.
P1/P2-Aktionen lösen null Origin-Anfragen aus, P3/P4 eine. Ursprüngliche
Regel-/ID-/URI-/Header-/Audit-/Erwartungsassertionen bleiben gleich und bestehen.

Ursprüngliches `engine_decision` wird getrennt von der abgeschlossenen
SDK-Änderung geprüft, die für beide Aktionen als `phase1_intervention` bis
`phase4_intervention` gemeldet wird. Tatsächliche Clientbytes, Status, Location
und Origin-Aufrufe werden unabhängig beobachtet; ein COMMIT der ursprünglichen
Antwort wird nicht abgeleitet. P2-Aktionsevents behalten null
`body_bytes_inspected` bei positivem `body_bytes_seen`; inhaltsprüfende Regeln
und tatsächliche Aktionen bestehen, aber dieser Zähler belegt keine exakte
Anzahl inspizierter Bytes.

Vier tatsächliche Cargo-Artefakte enthalten `fresh=false` und belegen neue
Native-/WASM-Kompilierung je Compiler in unabhängigen Targets. Alle 44 Engine-/
Hostprozessgruppen enden ungezwungen mit Exitcode null; Fixturethreads und
eigene Sockets sind entfernt. Die unabhängige rein lesende Verifikation besteht;
der Change Record erhält ihren Beleg und Produzentenhashes. Frühere aggregierte
Schema-/Parser-FAILs behalten ihre ursprünglichen Summaries und Events.

Diese Qualifikation gehört zum obigen Quellpaar einschließlich aufgezeichneter
Entwicklungskombination mit ausgewähltem Framework. Spätere Readerheads sind
keine neuen Hostqualifikationen. Verbindungs-/BEGIN-Kardinalität und Owner über
beide Callbacks bleiben Quell-plus-Lauf-Folgerungen ohne direkten FD-/Syscall-,
Peer-PID- oder VM-Identitätsbeleg. BufferRequest/BufferResponse bleiben Pflicht;
Grenzen eigener Kopien sind keine gesamten Heapgrenzen. Streaming,
First-Byte-Verhalten, späte Aktionen, vollständiger Go-Ersatz und vollständige
Profilabnahme bleiben bei 0/10 offen.

## HAProxy-Original-P1-Katalog (auf Abruf)

`haproxy_catalog.py` wählt genau die vorhandenen
`tests/cases/no-crs-baseline/deny_header_marker_403.yaml` und
`tests/cases/no-crs-baseline/deny_with_alternative_status.yaml`. Originalregeln,
Anfragen, Erwartungen und YAML-Digests bleiben gleich. Der Caller rendert die
kanonische Preamble `tests/rules/no-crs-baseline.conf` und vorhandene Auditmakros
und prüft Regeln 1100001/1100002, tatsächliches HTTP 403/429 und originale Auditmeldungen.
Nur das erforderliche Standard-Host-Feld wird bei Fehlen ergänzt; es gibt keinen
zusätzlichen Korrelationsheader. Tatsächliche HAProxy-Accessrecords mit Methode/URI
ordnen beide Anfragen ihren ursprünglichen Transaktionen
`haproxy-htx-<native-stream-id>` zu. Common-Hashkette, P1-Aktion, genau ein normaler
P5-Cleanup und null Origin-Dispatches müssen übereinstimmen.

Framework-Interpreter, explizite Repositoryrevisionen, externe Wurzeln, natives
SDK 3.0.19 und `CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native` werden wie
beim vorhandenen Direct-Caller gewählt. Einen frischen geprüften nativen Host mit
Parent `build-native.py --direct-engine` und dessen exaktem aktuellem
HAProxy-Archivvertrag bauen (3.2.28 an diesem Vorbereitungscheckpoint).
Mit `ON_DEMAND_TESTS=1` ausführen:

```sh
"$PYTHON" -P -m connector_native_tests.haproxy_catalog \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19
```

Die vorhandene Vorbereitung prüft Buildreview, tatsächlichen Compiler und
natives SDK, Live-Host-/Bibliotheksmaps und den Preflight im selben Kontext.
Vorhandene Quellennachprüfungen, die 600-Sekunden-Grenze und eigene Prozess-/Thread-
Bereinigung bleiben Pflicht. Rohe Clientbody- und Auditbytes bleiben in begrenzten
privaten Belegen; das Receipt bindet ihre Digests. Der zusätzliche Producer wird
vom nativen Framework-Quelldigest konsumiert und im vorhandenen Rust-Quellenpool
deklariert. Defaultfälle, Selektoren und Quoten bleiben gleich; funktionale Guards
bleiben ausdrücklich auf Abruf.

Das Original `deny_request_body_marker_403.yaml` verlangt
`request_body_buffered` und wird vor nativer Vorbereitung oder Traffic verweigert.
Der Caller behält `nbthread 1`, Request-Streaming und Strict-Verweigerung des
Direct-Pfads. Er ergänzt keine SPOP-, Worker-, Reload- oder Late-Abort-Qualifikation.
Fokussierte Materialisierungs-/Assertionsguards bestehen. Das begrenzte
3.2.28-Hostergebnis mit beiden physischen Compilern ist unten festgehalten.

### Zwei Original-P1-Fälle mit HAProxy 3.2.28 (2026-12-29)

Das Runtime-Produzentenpaar lautet Parent
`cbc0a6c23f6420417ed8f365f8f37ba7cba81e3c` / Framework
`8d2c8b241aab4b48babb9c9ed51b935878fd9a55`. Beide unveränderten Original-P1-
Fälle liefen mit frisch gebautem Stock-HAProxy 3.2.28 unter physischem Rust
1.100.1 und 1.90.0 sowie dem unveränderten libModSecurity-3.0.19-SDK über
modsecurity-rs. Je Compiler gibt es einen frischen Host und eine Rust-Staticlib,
die ausgewählten 3.2.28-ABI-/Headerflags, einen Preflight im selben Kontext und
eine tatsächliche SDK-Identitätsprobe; ELF-Produzentenmetadaten bestätigen den
ausgewählten Compiler.

| Physisches Rust | HTTP-Requests | Ursprüngliche native Transaktionen | Common-Events | Normale P5-Cleanups | Origin-Dispatches |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.100.1 | 2 | 2 | 6 | 2 | 0 |
| 1.90.0 | 2 | 2 | 6 | 2 | 0 |
| Gesamt | 4 | 4 | 12 | 4 | 0 |

Die beiden Definitionen bleiben `deny_header_marker_403.yaml` und
`deny_with_alternative_status.yaml` unter
`tests/cases/no-crs-baseline/` des Frameworks. Originalregeln, Eingaben,
Erwartungen und YAML-Bytes sind unverändert. Regel 1100001 liefert HTTP 403 mit
Auditmeldung `no-crs phase-1 deny`; Regel 1100002 liefert HTTP 429 mit
`no-crs phase-1 alternative status`. Vorhandene Baseline-Preamble und
Auditmakros bleiben erhalten. Die vollständigen Clientbodys haben unter beiden
Compilern identische SHA256: 403 umfasst 93 Bytes mit
`0d3e98ca727fc1201b436170af5a63f23348aaf146a3ac6234f6c4da283e8b34`;
429 umfasst 117 Bytes mit
`ae138caf8767f7be2fe6f47f1663b0e2e28d903264707aa9b6f73bb7b223902c`.
Die Identität der Originalanfragen folgt aus unveränderter Quellserialisierung
und tatsächlichen Methoden-/URI-/Access-, nativen Transaktions- und
Regelbeobachtungen. Nur der erforderliche Standard-Host wird bei Fehlen ergänzt;
ein Korrelationsheader wird nicht hinzugefügt. Ein Paket- oder Syscalltrace wird
nicht behauptet.

Die unabhängige rein lesende Prüfung besteht mit Cutoff
2026-12-29T05:26:57.416879Z und Beleg-SHA256
`daf365827c9a6d0824e3142f64f8e63aade35b417c87ece30e9dab8320e3f9e5`.
Sie liest und prüft das Runtime-Belegmanifest mit 67 Dateien, 152027 Bytes und
SHA256 `132cb99c6af1953477b475e1cef27157a2f888521c05dfeffc9fb74032d6599c`,
einschließlich aller 12 originalen Common-Eventhashes und normaler Bereinigung.
Alle erfassten Host-/Controller-/Build-PIDs und Prozessgruppen, Originthreads,
vier TCP-Listener und die aktuelle private UDS-Wurzel sind ohne erzwungenes
Hostende entfernt. Ein separater früherer Setupaufruf behält Exit 2, null Hosts
und null HTTP-Requests; seine Korrektur ergänzte nur
`CONNECTOR_TEST_OUTPUT_ROOT`.

Damit sind diese beiden P1-Definitionen in vier HTTP/1-Ausführungen mit
`nbthread 1` qualifiziert. Gepuffertes P2, Strict, Multithreading, Reload, SPOP,
andere Hostversionen, native Heapgrenzen, Produktionsreife und vollständige
Profilabnahme bleiben offen; Coverage ist nicht gemessen. Die ältere Legacy-
Beobachtung mit 47 Fällen unter 3.2.26 ist keine neue 3.2.28-Qualifikation.
Die Gesamtabnahme der Migration bleibt 0/10. Spätere Dokumentationscommits sind
keine neuen Hostqualifikationen.


## Begrenzte Apache-H1-Ergebnisse, 2026-12-29

- [x] Alle 24 ausgewählten Kohorten bestehen: Prefork, Worker und Event jeweils
  mit den physischen Rust-Compilern 1.100.1 und 1.90.0 sowie dem gewählten SDK
  aus httpd 2.4.72 / libModSecurity 3.0.19.
- [x] Fünf unveränderte ursprüngliche YAML-Definitionen haben 30 ausgewählte
  Ausführungen; 18 Readiness-HTTP-Anfragen des Katalogcallers sind separat.
  Die 47 synthetischen nativen legacy47-Definitionen haben 282 Ausführungen.
- [x] Die ausgewählten Läufe umfassen 330 HTTP-Anfragen, 312 native Transaktionen,
  1.428 verifizierte Common-Events und 312 normale P5-Cleanups. Das unabhängige
  Review prüft alle 24 tatsächlichen Summaries und alle 1.506 erhaltenen nativen
  Rohdateien.
- [ ] Vollständige Protokoll-, Konfigurations-/Versions-, Last-, Heap-/Ressourcen-,
  Hard-Hang- und C-Differentialabnahme sowie die übrigen alten YAML-Fälle bleiben
  offen. Die Vollprofilabnahme der Migration bleibt bei 0/10.

Jede erfolgreiche Kohorte verwendet Parent
`567686a62c49b58a8b84fe9508cebfb316c9a64d`. Die tatsächlichen Framework-Stände
sind `c33159394ed352fb766f98c53a30d24b193f8eeb` für Kohorten 1–16,
`6f3db1501da4057a90a67a785b00bf8c8a24d91f` für 17–20 und
`75778f3d5e606c0ad0cc532d3156e7b6258b6006` für 21–24: 16/4/4 erfolgreiche
Aufrufe. Spätere Reader-Heads übernehmen diese Runtime-Identitäten nicht.

| MPM | Physisches Rust | Ausgewählte Kohorten | Tatsächliches Framework | Ergebnis |
| --- | --- | --- | --- | --- |
| Prefork | 1.100.1 | 13–16 | c3315939 | 4 PASS |
| Prefork | 1.90.0 | 17–20 | 6f3db150 | 4 PASS |
| Worker | 1.100.1 | 1–3, 21 | c3315939 / 75778f3d | 4 PASS |
| Worker | 1.90.0 | 4–6, 22 | c3315939 / 75778f3d | 4 PASS |
| Event | 1.100.1 | 7–9, 23 | c3315939 / 75778f3d | 4 PASS |
| Event | 1.90.0 | 10–12, 24 | c3315939 / 75778f3d | 4 PASS |

Jedes MPM-/Compilerpaar wählt das Baseline-Trio, die ursprünglichen Einzeltests
für Body-Pass und Headernamen-Pass sowie einen synthetischen legacy47-Lauf.
Das sind genau fünf ursprüngliche YAML-Definitionen:
`deny_header_marker_403.yaml`, `deny_with_alternative_status.yaml`,
`deny_request_body_marker_403.yaml`, `response_body_pass.yaml` und
`v3_request_headers_names_pass_no_match.yaml`. Ihre ursprünglichen Eingaben,
Regeln, Header und Erwartungen bleiben unverändert. Die 30 Originalausführungen,
18 Readiness-Anfragen und 282 synthetischen Ausführungen sind keine zusätzlichen
Originaldefinitionen und kein vollständiger alter Katalog.

Die synthetischen Läufe qualifizieren nur ihre konkrete H1-Fixture:
Server-/VHost- und Directory-/Location-Vererbung, verschachteltes Off/On und
geordnete Scope-Regeln, Keepalive, P1–P4 einschließlich Safe/Strict/Off-Ausgängen,
32.014-Byte-Spool/Replay, parallele Anfragen und Graceful-Reload. Die sechs
ungültigen Kontrollen und zwei reinen Syntaxkontrollen bleiben von Runtime-
Belegen getrennt. Preflight im selben Kontext, exakte Quellen-/Artefakt-/SDK-
Bindungen, beobachtete Owner-/Frontend-Ausführung, Worker-UID/GID/PGID/TIDs,
reale Modul-/Engine-Mappings und normaler Abbau bleiben Pflicht. Legacy-Reloads
behalten zwei disjunkte Generationen mit je zwei Workern; beobachtete Threadzahlen
allein sind keine Zahlen tatsächlich ausgeführter Owner.

| Letzte synthetische Kohorte | MPM / Rust | Ausgeführte Frontend-TIDs | Ausgeführte Owner-TIDs |
| --- | --- | --- | --- |
| 22 | Worker / 1.90.0 | 7 | 4 |
| 23 | Event / 1.100.1 | 6 | 4 |
| 24 | Event / 1.90.0 | 6 | 3 |

Die letzten drei Läufe prüfen 141 HTTP-Anfragen, 132 Transaktionen, 609 Events
und 132 normale Cleanups. Alle 66 erfassten Prozess-/Threadidentitäten und sechs
Listener-Ports sind nach dem Abbau verschwunden; das Worker-Projektionsverzeichnis
ist leer und kein auftragseigener Prozess bleibt übrig.

Der frühere Fehler der anfänglichen Beobachtung in Kohorte 17 auf `c3315939`
und der Reloadfehler auf `197b44d3` behalten ihre Originalbelege und
unklassifizierten Ursachen. Der separate Worker-Kohorte-21-Fehler auf `6f3db150`
behält seine 44 bestandenen Prüfungen, `worker_reload_drain_timeout` und den
bereits gelesenen Snapshot mit einem neuen Worker mit korrekten Credentials.
Die späteren positiven Kohorten klassifizieren diese fehlgeschlagenen Aufrufe
nicht um. Nur die Worker-/Event-Fixture-Kapazität änderte sich auf
`MinSpareThreads 3` / `MaxSpareThreads 5` für den unveränderten Zwei-Worker-Guard;
Prefork, Rust, Core, SDK und Originalfälle änderten sich nicht. Dies ist ein
Fixture-Kapazitätsabgleich, kein nativer Rust- oder C-Fix.

Für synthetische legacy47-Antworten vergleichen unveränderte Prüfungen die
wirklichen Bodies während des Laufs; erhaltene Metadaten enthalten Länge/Framing,
keine gespeicherten Rohbodies oder Body-Hashes. Die ursprünglichen YAML-Body-
Assertions und das Audit-Readback der Baseline behalten ihre separaten Belege.
Breitere Body-/Differentialaussagen folgen nicht aus den synthetischen Metadaten.

Die eingefrorenen Belege gehören zum privaten Lauf
`finish-apache-mpm-20261228`, Phase `two-worker-spare-fixture-native`, Fortsetzung
`remaining3-20261229`. Der SHA256 der Tabelle `cohort-table.json` mit 24 Zeilen
lautet `b9b75f2dcf51fba98d4be0730e9899fb51141f3b4ec92e812b038a13bf314d39`;
CSV- und Markdown-Begleiter erhalten dieselben Zeilen. Der SHA256 des finalen
`final-manifest.json` lautet
`cee68eaddb185776e7cb13684322aacb7dc470c7d41722787f5f14811d05c7ef`.
Der unabhängige Beleg `result.json` aus `remaining3-independent-review` hat SHA256
`222cffba9aa6be7582dbf2d184f0da691bfbcce8f7199960eb41a37bdbb9a13a`
und meldet keine Befunde. Die ausgewählten Quellenzahlen bleiben bei 316
Parentpfaden, 123 Framework-Bindings und 14 Rust-Zeilen × 439 Quellindizes.
Defaultauswahl, Inventar, Archiv, Revisionspins und MRTS bleiben durch diesen
Reader-Nachtrag unverändert. Die vollständige Apache-/Profilabnahme bleibt offen.


### Main-Quellintegration, 2026-12-29

Die vorherigen Hostbelege bleiben dem isolierten Parent `567686a6` mit
16 Framework-Kohorten auf `c3315939`, vier auf `6f3db150` und vier auf `75778f3d`
zugeordnet. Seine Projektion umfasst 316 Parentpfade, 123 Framework-Bindings und
439 Quellindizes in jeder der 14 Rust-Zeilen (13 core plus eine offline). Die
kombinierte aktuelle Main-Projektion umfasst 316 Parentpfade, 126 Framework-
Bindings und 442 Quellindizes in jeder dieser 14 Rust-Zeilen. Der Default mit
75 Selektoren / 98 Fällen bleibt unverändert. Die gemeinsame Main-Readerhistorie
für HAProxy, Traefik und NGINX bleibt erhalten.

Die bereits aufgezeichneten Main-Quellprüfungen umfassen 55 Apache-/Infrastruktur-
Unitprüfungen, Ruff, offizielle Metadaten und Formatierung. Diese Quellintegration
liefert keine neue Main-Hostqualifikation: Native Main-Hostausführung ist NOT_RUN.
Die obigen 330 HTTP-Anfragen / 312 Transaktionen / 1.428 Events / 312 normalen
P5-Cleanups behalten ihre tatsächlichen isolierten Runtime-Quellenpaare. Die
vollständige Profilabnahme bleibt bei 0/10. Frühere Absätze über ausschließlich
Prefork oder abgewiesene Thread-MPMs in der erhaltenen Historie beschreiben ihre
aufgezeichneten Stände, nicht den integrierten Caller-Vertrag.


### Aktueller MPM-Aufruf

Beide integrierten Apache-Caller akzeptieren `--mpm prefork|worker|event`; ohne
Angabe bleibt Prefork gewählt. `CONNECTOR_TEST_PROFILE` muss dazu passend
`apache-rust-native-<mpm>-h1` sein. Mit derselben oben beschriebenen expliziten
Quellen-, physischen Compiler-, SDK- und privaten externen Output-Umgebung lautet
das Worker-Beispiel:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=apache-rust-native-worker-h1 \
  "$PYTHON" -P -m connector_native_tests.apache_native \
  --apache-prefix "$APACHE_SDK_PREFIX" --worker-parent "$WORKER_PARENT" \
  --mpm worker
```

Der Katalogcaller erbt denselben MPM-Parser und benötigt zusätzlich seine
unveränderte ursprüngliche `--case`-Auswahl. Die beiden reinen Syntaxkontrollen
bleiben Konfigurationsbelege; die ausgewählten Hostkohorten behalten die oben
aufgezeichneten getrennten Quellenidentitäten.


## NGINX: Quellintegration des ursprünglichen P1-Katalogs (2026-12-29)

Der kombinierte Main-Quellbaum enthält jetzt `connector_native_tests/nginx_catalog.py` und dessen geprüfte
Produzententests. Die Integration erhält sämtlichen bisherigen Main-Code,
Readertext und offene Anforderungen für Apache/MPM, HAProxy, gepufferte
Traefik-Aktionen und NGINX H3. Die beiden lighttpd-Vorbereitungshooks erhalten
alle bisherigen Ausführungsanweisungen in Reihenfolge; Prüfungen und
Runtime-Guards bleiben unverändert. Main behält seine 126 bisherigen
Framework-Quellen und 316 Parentpfade, ergänzt die beiden tatsächlichen
Katalogaufrufer und deklariert damit 128 Framework- plus 316 Parenteingaben in
allen 14 unveränderten Rust-Zeilen: je 444 Referenzen, 13 Core und 1 Offline.
Standard 75 Selektoren/98 Fälle sowie aufgezeichnete Framework-/MRTS-/Versionspins
bleiben unverändert. Das offizielle Archiv erhält jetzt 10259 gespeicherte
Definitionen in 769 Quellen.

Die kombinierte Quellintegration besteht 97 gezielte Quellmethoden, Ruff für 7
betroffene Pythondateien, Syntax/Import, offizielle Rust-/Standard-
Bindungsprüfungen und den offiziellen Archivautor/-check. Das sind
Quellprüfungen. Native-/HTTP-/Cargo-Läufe gehören nicht zu dieser Integration;
Main-Canonical wartet auf Roots neuen Checkpoint, die gemeinsame
Rust-Kompilation bleibt separat geplant.

Die folgenden Kapseln erhalten ihre exakten ursprünglichen datierten Quell-,
Fehler- und Runtimeabschnitte aus den eingefrorenen Readerbytes der Komponenten.
Ihre kleineren historischen Quellgraphzahlen und Quellprüfungssummen gehören
zu diesen aufgezeichneten Ständen. Die qualifizierten Hostläufe behalten die
in den Kapseln genannten isolierten Produzentenpaare; spätere Readerköpfe und
dieser kombinierte Main erben keine neue Hostqualifikation. Die vollständige
Profilabnahme bleibt bei 0/10.

### Originaler NGINX-H1-P1-Katalog (Quellenstand, 2026-12-29)

[Der H1-Katalog](nginx_catalog.py) wählt genau die bestehenden YAMLs `deny_header_marker_403` und
`deny_with_alternative_status`. Originale GET-Ziele, `X-Modsec-Smoke`-Werte,
kanonische No-CRS-Präambel, Regeln, Normalizer und Erwartungen bleiben
unverändert: HTTP403/Audit1100001 und HTTP429/Audit1100002. Es wird kein
Korrelationsheader ergänzt. Die vorgesehene originale native ID bleibt
`ngx-workerPID-sequence`; vertrauenswürdige Access-Methoden-/URI-/PID-Daten
ordnen sie dem tatsächlich beobachteten Nonroot-Worker zu. Bei429 fordert die
Engine `rate_limit`, während die tatsächliche NGINX-Hostaktion `deny` lautet.
Gepuffertes P2 und jede andere Auswahl werden vor Artefakt- oder Lanevorbereitung
abgelehnt.

Dieser ausdrückliche H1-Consumer liest unveränderte
`PASS_NGINX_H3_BUILD_REVIEW`-Provenienz für Stock1.31.11/1.30.9 und physisches
Rust1.100.1/1.90.0. Geschlossene Host-/Modul-/libModSecurity3.0.19-Hashes,
gewählte ABI-Eingaben, Compilerhash und tatsächliche Compiler-/ELF-/Loader-/
Produktionslogs müssen übereinstimmen. Originale Buildproduzenten bleiben
Parent `be9a4b144c297ddb9baaf6a9e0305df4d6934b61` und Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`. Deren H3-Profil und historischer
Framework-Fingerprint bleiben erhalten. Der aktuelle H1-Caller erfasst und
prüft seine eigene getrennte Framework-Quellenbindung. Der Root-Rust-Fingerprint
muss weiterhin
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098`
sein; der abweichende Main-Fingerprint darf diese Buildreviews nicht übernehmen.

Der ausdrückliche Einstieg `python -m connector_native_tests.nginx_catalog`
verlangt `ON_DEMAND_TESTS=1`, Profil `nginx-rust-native-h1`, beide wiederholten
`--case`-Argumente, `--build-review`, dessen exakten `--build-review-sha256`,
ausdrückliches `--nginx-version`, `--rust-version` und ein externes
`--worker-parent`. Drei historische Reviews enthalten den SHA des originalen
Buildreceipts ohne dessen Pfad: `--original-build-receipt` muss diesen Pfad
liefern und zum authentischen SHA passen. Ein vorhandener eingebetteter Pfad
muss zusätzlich exakt übereinstimmen. Kein altes Review und kein fehlender Hash
wird erfunden. Dieser Consumer ruft nie Cargo auf und baut keinen Host neu.

Die Quelle erzwingt Root-Master-/Nonroot-Worker-/Pfad-Preflight, private
Originalaudit-Ausgabe, reine TCP-Readiness mit null HTTP-Requests, vollständige
Clientbody-/Framingprüfungen, null P1-Origin-Aufrufe, originale Common-Hashketten
und genau ein normales P5-Cleanup je Transaktion. Zusätzliche native
Transaktionen schlagen fehl; ein leerer Nicht-HTTP-TCP-Accessdatensatz wird
getrennt gezählt. Jeder Host-/Controller- oder Cleanupfehler liefert1;
erzwungener Abbau kann nicht bestehen.

- [x] Neuer Caller mit32 reinen Quellunittests;17 unveränderte Infrastrukturunits
  bestehen zusätzlich (insgesamt49). Erste RED-Assertions und GREEN mit
  unveränderten Testmethoden sind erhalten.
- [x] Vier authentische Buildtupel bestehen die rein lesende Zulassung. Eine
  tatsächliche neue Producer-Quellenbindung wird über den unveränderten offiziellen
  Autor registriert:126 Framework- plus311 Root-Eingaben,437 Verweise für jede
  von14 Ausführungen. Default75-Selektoren/98-Fälle, Identitäten/Gruppen und
  geschützte Pins bleiben unverändert. Das offizielle Archiv erhält jetzt10206
  Definitionen in767 Quellen.
- [ ] Neue H1-Hostläufe der Originalfälle und unabhängiger Runtimereview. Host-/
  HTTP-Evidenz dieses Callers ist `NOT_RUN`; bestehende H3-Runtimebelege
  qualifizieren ihn nicht.
- [ ] Vollständige H1-/Profil-/Migrationsabnahme mit restlichem Korpus,
  gepuffertem P2, Worker/Reload, Differenzial-, Fehler- und Lastanforderungen.
  Vollprofilabnahme bleibt insgesamt0/10; Coverage ist wegen des fehlenden
  eigenen Werkzeugs `NOT_RUN`.

Dieser Quellenstand führt keinen nativen Build, Host, H1-/H2-/H3-Wiederholungslauf
oder Vollprofilaufstieg aus. Sämtliche Historie und offenen Kriterien bleiben
erhalten; spätere Readercommits sind keine neue Runtimequalifikation.



### Erhaltener H1-Preflightblocker und Fixture-Pfadrechtefix (2026-12-29)

Der erste öffentliche Originalfall-CLI-Aufruf auf Parent
`bb9ad70d9ea4b1885654b0455a562bcedcbb738f` und Framework
`aa535c7c1458bb5b581a79aa49f313b9a70a1c45` mit NGINX1.31.11 und Rust1.100.1
liefert1, nachdem der frische Ausführungskontext-Preflight77 liefert:
`worker_read_denied` für die harmlose `allow`-Fixture. Root-Identität, gemappte
UID/GID65534, Identitätswechsel, Capabilities, chown, State-Schreiben, alle vier
Deny-Prüfungen privater Pfade und Portprobe bestehen. Hostversions-,
ELF-Producer- und SDK-Loader-Metadatenschritte bestehen ebenfalls. Kein
NGINX-Master/-Worker, originaler HTTP-Request oder native Transaktion startet.
Origin-Fixturethread und Workerprojektion werden entfernt, die CLI-Prozessgruppe
ist beendet und beide beobachteten Ports haben keinen Listener. Die restlichen
drei Kohorten sind `NOT_RUN`; es gibt keine Wiederholung. Der erhaltene
öffentliche Fehlerbeleg hat SHA256
`0d600b0de2fbbfbbd12018c4ef1b6f3b54aa4d8214babe5a0a65da0dd4702c33`.

Die Quelle behält `umask0077`, aber `mkdir0755` allein erzeugt darunter
`www0700`. Die entfernte Runtimeprojektion kann nach dem Cleanup nicht mehr
gemessen werden; diese Ursache folgt aus Quelle und tatsächlicher Launchermaske.
Ein neuer Quelltest führt die echte Dateisystemvorbereitung von `execute` unter
0077 und0022 aus und fängt den unveränderten Preflight vor jedem Hoststart ab.
Seine echte0077-Assertion vor dem Fix beobachtet0700 statt0755. Genau eine
Anweisung, `docroot.chmod(0o755)`, setzt jetzt nach mkdir den vereinbarten
öffentlichen statischen Verzeichnismodus. Es enthält nur `allow` mit den Bytes
`ordinary-response\n` und Modus0444. State bleibt0700 mit Eigentümer65534:65534;
Runtime-/Auditverzeichnisse bleiben0700, Regeln/Konfiguration/Audit/Events0600.
Globale Maske und jede Preflight-/Isolationsprüfung bleiben exakt erhalten.
Externe Befehlsmetadaten, Netzwerk, Originthread und Hoststart sind in diesem
reinen Quelltest abgefangen; die Projektionsvorbereitung ist echt.

Identische RED-/GREEN-Testbytes bestehen mit beiden Masken. Alle32 bisherigen
Katalog- und17 Infrastrukturmethoden bleiben byteidentisch; die vollständige
gezielte Suite besteht jetzt50 Methoden. Der offizielle Autor aktualisiert nur
den tatsächlichen Callerdigest:126 Framework- plus311 Root-Eingaben ergeben
weiter437 Verweise in allen14 unveränderten Ausführungen mit13 Core/1 Offline
und unveränderten Default75-Selektoren/98-Fällen. Das offizielle Archiv erhält
jetzt10207 Definitionen in767 Quellen.

Historische13-Dateien-Quellsnapshots, erster Preflightblocker, früherer privater
Modusvergleichsfehler,128 alte H3-Rawdateien,28 alte H3-Fehlerdateien,6034
versiegelte Targetdateien und519/504 originale Stockquellmitglieder bleiben
erhalten. Rust-Quellenfingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098`
und originale ELF-/Compiler-/SDK-Identitäten bleiben unverändert. Neuer Caller
und12-Dateien-Quellenstand erhalten frische Quellhashes; ältere Snapshots bleiben
historische Provenienz und ersetzen keine aktuellen Quellen.

- [x] Einzeiliger Fixture-Pfadrechtefix und reiner RED-/GREEN-Quellregressionstest.
- [ ] Unabhängiger Quellreview, Sourcecheckpoint/Canonical und getrennt
  freigegebener einzelner Wiederholungstest. Dieser Quellenfix führt keinen
  nativen oder HTTP-Lauf aus.
- [ ] Originalfallmatrix und vollständige H1-/Profilabnahme; die Gesamtmigration
  bleibt0/10. Daraus folgen kein Rust-/SDK- oder C-Fix, Produktionsnachweis oder
  Coverageprozentsatz; Coverage bleibt wegen des fehlenden eigenen Werkzeugs
  `NOT_RUN`.



### Originale NGINX-HTTP/1-Fälle: Korrektur der angeforderten Deny-Aktion (2026-12-29)

Die frühere Katalogaussage, die originale429-Regel müsse `rate_limit` anfordern,
wird durch diese Korrektur ersetzt. Der tatsächliche Rust-Emitter erhält
`DecisionKind::Deny`: Sowohl `engine_decision` als auch `phase1_intervention`
fordern `deny` an, auch bei HTTP429; das Hostereignis behält
`actual_action=deny`. Die getrennte Host-Dispatch-Klassifikation von Status429
ändert diese originale Engine-Aktion nicht. Die unveränderte originale
YAML-Intervention und Regel1100002 lauten deny. Ausschließlich die beiden
erwarteten `requested_action`-Felder dieses ausdrücklich auf zwei Fälle
begrenzten Callers werden korrigiert; generischer RateLimit-, Rust-, Core- und
SDK-Code bleibt unverändert. Originale403/429-Eingaben, Header, Regeln, Präambel,
Audit-IDs1100001/2, Phase, Status, PID/Owner-Zuordnung, FNV-Ketten, Ereigniszahlen
und normale P5-Prüfungen bleiben streng. Die vorherige explizite chmod-Korrektur
des öffentlichen Verzeichnisses bleibt erhalten.

Die erhaltene Ausführungshistorie enthält drei getrennte Ergebnisse:

- Der erste öffentliche Aufruf war bei der Worker-Lesevorprüfung `BLOCKED77`,
  mit null NGINX-Mastern, originalen HTTP-Anfragen und nativen Transaktionen.
- Der erste Root-Canonical-Aufruf scheiterte, weil die Kind-Umask0077 geklonte
  öffentliche Fixturedateien auf0600 setzte. Ein kleiner realer Clone belegte
 0077/0600 und0022/0644 bei identischen Bytes; der anschließende Canonical v2
  unter0022 bestand ohne Änderung an Produkt oder Testprüfung. Beide Ergebnisse
  bleiben erhalten.
- Der separat freigegebene Wiederholungslauf1.31.11/Rust1.100.1 bestand die
  Vorprüfung und sendete beide originalen Anfragen. Er erhielt vollständige
 403/154-Byte- und429/170-Byte-Bodys, beide originalen Body-/Auditprüfungen, sechs
  FNV-gültige Ereignisse und zwei normale P5-Bereinigungen. Er endete trotzdem
  wegen der falschen Caller-Erwartung mit `FAIL`. In dieser Fehlerzusammenfassung
  wurde kein Origin-Zähler erhalten; `Origin0` und ein Lane-`PASS` sind deshalb
  unbelegt. Die anderen drei Kohorten bleiben `NOT_RUN`.

Die tatsächlichen Produzenten dieses Wiederholungslaufs bleiben Parent
`38f93835b7ebf167b64beaf0a78b402f2693831b` / Framework
`c6cc483a7daaa454d7333c72d6df1535a070c643`; diese späteren reinen Quelländerungen
qualifizieren keinen neuen Hostlauf. Das Rohmanifest mit43 Dateien hat SHA256
`40db5cdbadde1889fd3ab1359b768d53c9d5a238cc692a2712984b6e8af190d0`;
die unabhängige Diagnose hat SHA256
`b70a91f7bfba84cf838b42e4bdd5d973f5f40f47da9e618f2922e29eb701a301`.
Master-Ende und Bereinigung eigener Prozesse, Projektionen und Ports bestanden
im erhaltenen fehlgeschlagenen Lauf. Daraus folgen weder ein nativer
Produktfehler noch eine erfolgreiche Lane.

Zwei neue Quelltests scheitern zuerst am unveränderten Caller: Echte originale
429-Deny-Ereignisse werden verworfen, während die Änderung beider Aktionsfelder
auf `rate_limit` mit gültig neu berechneter FNV-Kette fälschlich akzeptiert wird.
Identische neue Testmethoden-Bytes bestehen nach dem Zweifeldfix, einschließlich
Negativprüfungen jedes Ereignisses und beider Ereignisse zusammen. Der
synthetische Helfer nutzt jetzt die originale deny-Intervention; zwei bestehende
Assertions folgen dieser Korrektur, während48 andere alte Testmethoden
byteidentisch bleiben. Alle52 gezielten Quellmethoden, Ruff, Syntax/Import sowie
offizielle Inventar-/Archivprüfungen bestehen. Der offizielle Autor aktualisiert
ausschließlich den tatsächlichen Caller-Digest.126 Framework- plus311
Root-Eingaben ergeben weiterhin437 Referenzen je14 unveränderter Rust-Zeilen:
13 Core und1 Offline. Standard75 Selektoren/98 Fälle bleiben unverändert. Das
offizielle Archiv erhält jetzt10209 Definitionen in767 Quellen.

Alle acht Reader behalten ihre vorherigen Bytes als Historie. Historische
Quellsnapshots, beide öffentlichen Fehlerläufe, frühere private Fehler, beide
Canonical-Ergebnisse,128 alte H3-Rohdateien,28 alte H3-Fehlerdateien,6034
versiegelte Targets und519/504 originale Stock-Quellmitglieder bleiben erhalten.
Rust-Quellfingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098` und die
originalen ELF-/Compiler-/SDK-Identitäten bleiben unverändert. Dieser reine
Quellschritt führt keine Native-/öffentliche CLI-/HTTP-, Cargo-/Build- oder
Canonical-Ausführung durch.

- [x] Zweifeldkorrektur des Callers mit echtem RED/GREEN-Nachweis identischer
  neuer Tests und strengen Negativprüfungen neu gehashter Aktionen.
- [ ] Unabhängiger Quellreview, neuer Quellcheckpoint und echter Canonical-Lauf,
  danach ein separat freigegebener einzelner Wiederholungslauf.
- [ ] Originalfallmatrix und vollständige H1-/Profilabnahme; die vollständige
  Migration bleibt bei0/10. Daraus folgen keine Produktions-, Heap- oder
  Coverage-Qualifikation; Coverage bleibt wegen des fehlenden eigenen Werkzeugs
  `NOT_RUN`.




### Bestätigte originale P1-HTTP/1-Fälle: vier NGINX-/Compiler-Kohorten (2026-12-29)

Alle vier begrenzten H1-Kohorten bestehen unabhängig: NGINX 1.31.11 und 1.30.9,
jeweils mit physischem Rust 1.100.1 und 1.90.0. Zwei unveränderte originale
YAML-Definitionen ergeben acht originale Fallausführungen:8 HTTP-Anfragen,
8 native Transaktionen,24 Common-Ereignisse und8 normale P5-Bereinigungen. Jeder
Lauf speichert ausdrücklich `backend_requests=0`, `origin_observations=[]` und
`origin_errors=[]`. Über alle vier Läufe nutzt Readiness 4 TCP-Verbindungen und
0 HTTP-Anfragen/0 native Transaktionen. Damit ist die hier beschriebene begrenzte
originale P1-H1-Matrix abgeschlossen.

Das tatsächliche H1-Runtime-Produzentenpaar lautet Parent
`8d948212dbf70b5ef9314fb3c86cbba02948747f` / Framework
`32bca75a6332eced7afbf480b2e6c8e04f557b93`, mit Rust-Quellfingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098` und
Caller-Fingerprint
`47349ebeec6ec2b484448dadbca06e959acc008a5f6f31166394598d1a20e4c4`. Die vier
originalen H3-Builds bleiben bei Parent
`be9a4b144c297ddb9baaf6a9e0305df4d6934b61` / Framework
`693762adbee28d6df357afccbd3c3d0a6917fcad`; deren Framework-Fingerprint lautet
`fdfa3cabc43f392ff7fa183c9b0fd04a2109a8c761787f4e42d5b780dc4d8160`. Die
unveränderten originalen Buildbelege und unveränderlichen ELFs werden getrennt
von der aktuellen H1-Caller-Quellbindung zugelassen. Sie behalten das Profil
`nginx-rust-native-h3`; die H1-Hostqualifikation folgt aus den tatsächlichen
neuen Läufen. Originalreceipts erhalten Cargo `fresh=false`; diese H1-Läufe
führen weder einen Modulneubau noch Cargo aus.

Tatsächliche physische Identitäten und H1-Summaries aus dem Vierzeilenaggregat:

| NGINX / physisches Rust | Compiler-SHA256 | Host-SHA256 | Modul-SHA256 | H1-Summary-SHA256 | Originaler H3-Buildreview-SHA256 | Originaler Buildreceipt-SHA256 |
| --- | --- | --- | --- | --- | --- | --- |
| `1.31.11 / 1.100.1` | `4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df` | `24873f5a82f630fa8bd29319aca2fc6926846e84b306a9bfab74d7827097c044` | `f294fd5ee00f347ce4dd99bedcefedd4bba404620ec02aa7a469b7e8749bf997` | `5fef9ee1d72c2004ad584781b79996eff91be8922a5652524bf19376646d5843` | `d785665a791caff7efa9c14f3083302e875c1655f63b7c6a335d2e5a24cdc282` | `dbc34d0624901a1d2f7a307a9649fd97c885b8cf0ef3641fc9bb83eaf6fc2f91` |
| `1.31.11 / 1.90.0` | `e6abf55ab1859e7c990be77fd593f51661ea99fb2fde626ae9f4108aaa34e7fa` | `24873f5a82f630fa8bd29319aca2fc6926846e84b306a9bfab74d7827097c044` | `76ea2917b1b7a3c5ad132c8cff4509ec25112578145509be0eb1db054090fca1` | `58a404be085c72d76b788e2e9ae6ff726f5d33eaa8592b599cfc3db6a282fa4a` | `9848c9bea93ed773618460fb97ec8d7b5f74eadf1490169285b654637bf7c2c0` | `8cc0634e534575b1b7f2ad029b67dab154d8d292ac10fab7bf2a23e8599a624d` |
| `1.30.9 / 1.100.1` | `4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df` | `cd5e3032d61514f193a19ce873f0ca5443817757e1ac07013f5572ae040fe57c` | `55a2eda2249758f6c884deca4dbc4eb34944d085aaf4003f317d083e24e18783` | `fe6c5098c658534bc848b76274a7a357e245780f354d2b04362d39bdc63b2d79` | `d9bea36e2d2cd6d085232b06996e26f06645812f93e3ae62f67d1252ada8cc7e` | `dc88f68a8b7211e05fb3a8a0bf2a5c0a3616a90e99632a2034bb9093e382ed1c` |
| `1.30.9 / 1.90.0` | `e6abf55ab1859e7c990be77fd593f51661ea99fb2fde626ae9f4108aaa34e7fa` | `cd5e3032d61514f193a19ce873f0ca5443817757e1ac07013f5572ae040fe57c` | `5b14c35b81cf168e161677446b6dfef994aa0bf490a6d5702f68980783b581f7` | `74453262ab681e35e73e2edb988e15ef4994205d8a92c079e122ebd3baef2558` | `62d13ff841cd80e0049ae67aad8cd7b6507b092d1a2136a78aa61ad1489a5132` | `53ddbc0dba119e8fb57d31e5e1f0ea8fd26fb6b902e98b816727a5aefb0d0588` |

Alle vier Tupel nutzen libModSecurity3.0.19, SHA256
`57ac2eae5b21603213cd853d141287410847b4e114e6fda3004bbba8671da298`. Der erste
d785-Buildreview enthält `root_review.build_receipt` und dessen authentischen
Receipthash. Die anderen drei Originalreviews enthalten ausschließlich
`root_review.build_receipt_sha256`. Ihre Zulassung verlangt den expliziten Pfad
`--original-build-receipt` und prüft ihn gegen diesen Originalhash; ein
eingebetteter Pfad muss mit dem expliziten Pfad übereinstimmen. Historische
Reviews und Receipts werden weder umgeschrieben noch umetikettiert oder um
erfundene fehlende Eigenschaften ergänzt.

Sowohl `deny_header_marker_403` als auch `deny_with_alternative_status` behalten
originale Methode, URI, Header, Regeln, Präambel, Erwartungen und Normalisierer.
Es wird kein Korrelations-Anfrageheader ergänzt. Die Audit-Regel-IDs bleiben
1100001/2, die tatsächlichen Status 403/429. Beide originalen Body-/Auditprüfungen
und der unveränderte Common-FNV-/Originalereignisprüfer bestehen in jedem
Tupel, einschließlich `requested_action=deny`, `actual_action=deny`, echter
PID-/Native-Owner-Zuordnung und einer normalen P5 je Originaltransaktion.
Vollständige Clientbodys werden erhalten und getrennt nach Hostversion
aufgeführt; beide Compiler stimmen innerhalb jeder Version überein:

| NGINX | 403-Bodybytes | Vollständiger 403-Body-SHA256 | 429-Bodybytes | Vollständiger 429-Body-SHA256 |
| --- | --- | --- | --- | --- |
| `1.31.11` | `154` | `a2ca9c630b7725f33a632bf563da396cddbb1f8648721b238113eba2e4504769` | `170` | `b9c46004d604647f8b496fe6cd93c83e3e1d55fae9d62e7b601f98a2c8e558d2` |
| `1.30.9` | `153` | `206c2f0b4ecdda6c36ff9efabe0f84440f887763a7d8d52ad9554551a28a890a` | `169` | `5c82cd249b6095493c8dbdf5b8dcbf79c09f392f76ea086f62ca691129bf11e6` |

Jedes Tupel besteht 14 unveränderte Vorprüfungen im tatsächlichen Laufkontext.
Vier tatsächliche Root-Master und acht beobachtete, ausführende Worker mit
UID/GID65534 sind an die Läufe gebunden. Load-Maps wurden ausschließlich auf
Masterseite erhalten, zweimal je Tupel, passend zu ausgewähltem Modul und SDK;
separate Worker-Speichermaps wurden nicht erhoben. Alle vier Master enden
normal mit Code0 ohne erzwungenen Abbau. Die 12 nativen PIDs, eigenen
CLI-Prozessgruppen, Origin-Threads und Worker-Projektionen sind beendet bzw.
entfernt; alle 8 beobachteten Listenerports haben zum unabhängigen
Review-Stichtag keinen LISTEN-Eintrag.

SHA256 des unabhängigen Reviews des ersten Laufs:
`6e15bebf733b7b62ee0abb3e186265dc7d66ffeca00cddb239ecaf9badc70175`.
SHA256 des unabhängigen Reviews der verbleibenden drei Läufe:
`b55ae7bd61776cd3b65425a9d577e872500c2bd98edb659204f910de7477cd40`.
Das tatsächliche `aggregate-four.json` hat SHA256
`cb30d601d722069590f601aa6b3e7ce4a855d5417b3d97fbe74277bcbbef80ff`.
Das erste Paket erhält 40 Rohdateien; das getrennte Drei-Lauf-Paket erhält 94.

Der Quellcheckpoint erhält 52 bestandene gezielte Quellmethoden und echte
RED/GREEN-Belege. Der unabhängige Quellreview mit SHA256
`d589716bccc79fd2c0350bbd058b98926752501f504691a478163dec7c42b1c7` bestätigt
die Zweifeldkorrektur der Caller-Erwartung und erhaltene Prüfungen; Rust-,
Core- und SDK-Verhalten bleiben unverändert. Der tatsächliche Canonical für die
aktuellen Köpfe bestand, Log-SHA256
`e4634ceb4c0fcd5d2e98ccebece206a4e1ed94661c5086fb4ed4b6e9118b4a94`.
Die normale Fast-Forward-Quellpublikation beider exakter 8d/32b-Checkpoints ist
mit SHA256
`bb460a2074f9f660544b9052b5db1d29e8167d00d05b70ee852457c95ad6def7` erhalten.
Dies sind erhaltene Quell-/Canonical-/Publikationsergebnisse, keine für diesen
reinen Reader-Nachtrag wiederholten Tests.

Frühere Ergebnisse behalten ihren ursprünglichen Status: Die Vorprüfung
`BLOCKED77` mit37Dateien startete0Master/0originaleHTTP/0 nativeTX; die
angeforderte-Aktion-Lane mit 43 Dateien und `FAIL` erhält ihre partiellen
HTTP-/Body-/Audit-/FNV-/Normal-P5-Belege, enthält aber keinen Origin-Zähler und
wird weder zu einem `Origin0` noch einem Lane-`PASS`. Der frühere
Canonical-Clone-Fixturefehler unter 0077 bleibt `FAIL`, neben dem anschließenden
echten 0022-PASS. Historische 13/12/12-Quellsnapshots, 128 H3-Rohdateien,28 H3-
Fehlerdateien,6034 versiegelte Targetdateien und 519/504 Stock-Quellmitglieder
bleiben mit ihren ursprünglichen Produzentengrenzen erhalten. Alle bisherigen
Readerbytes und offenen Anforderungen bleiben als Historie erhalten; dieser
Abschnitt aktualisiert den aktuellen Stand ausschließlich für die beiden
originalen H1-P1-Fälle.

- [x] Vier Versions-/Compiler-Tupel unabhängig PASS für die beiden unveränderten
  originalen H1-P1-Definitionen und acht Ausführungen.
- [x] Originalprüfungen, Quell-/Artefakt-/Receiptidentitäten, native Ownership,
  FNV-Ketten, normale P5, Origin0, Readiness0HTTP und Bereinigung sind erhalten.
- [x] 52 Quellmethoden, tatsächlicher Canonical, unabhängiger Quellreview und normale
  Quellpublikation sind erhalten.
- [ ] Vollständige H1-/Profilabnahme, P2, vollständige effektive Konfigurations-/
  Abhängigkeitsclosure, Last/Reload und Heapanalyse bleiben offen. Dieser
  Meilenstein führt keine H2-/H3-Wiederholung aus. Die vollständige Profilabnahme bleibt bei 0/10; Coverage bleibt
  wegen des fehlenden eigenen Werkzeugs `NOT_RUN`. Dieser Meilenstein
  qualifiziert Combined Main nicht. Spätere Reader-/Integrationsköpfe brauchen
  ihre eigene zulässige Quellbindung und belegen keinen neuen Hostlauf. Dieser
  Dokumentationsschritt ändert ausschließlich acht Reader, führt keine
  Native-/Cargo-/Quelltests aus und lässt Prüfungen, Standardinventar/-archiv
  und Versionspins unverändert.


## lighttpd: Quellintegration des ursprünglichen P1-Katalogs (2026-12-29)

Der kombinierte Main-Quellbaum enthält jetzt `connector_native_tests/lighttpd_catalog.py` und dessen geprüfte
Produzententests. Die Integration erhält sämtlichen bisherigen Main-Code,
Readertext und offene Anforderungen für Apache/MPM, HAProxy, gepufferte
Traefik-Aktionen und NGINX H3. Die beiden lighttpd-Vorbereitungshooks erhalten
alle bisherigen Ausführungsanweisungen in Reihenfolge; Prüfungen und
Runtime-Guards bleiben unverändert. Main behält seine 126 bisherigen
Framework-Quellen und 316 Parentpfade, ergänzt die beiden tatsächlichen
Katalogaufrufer und deklariert damit 128 Framework- plus 316 Parenteingaben in
allen 14 unveränderten Rust-Zeilen: je 444 Referenzen, 13 Core und 1 Offline.
Standard 75 Selektoren/98 Fälle sowie aufgezeichnete Framework-/MRTS-/Versionspins
bleiben unverändert. Das offizielle Archiv erhält jetzt 10259 gespeicherte
Definitionen in 769 Quellen.

Die kombinierte Quellintegration besteht 97 gezielte Quellmethoden, Ruff für 7
betroffene Pythondateien, Syntax/Import, offizielle Rust-/Standard-
Bindungsprüfungen und den offiziellen Archivautor/-check. Das sind
Quellprüfungen. Native-/HTTP-/Cargo-Läufe gehören nicht zu dieser Integration;
Main-Canonical wartet auf Roots neuen Checkpoint, die gemeinsame
Rust-Kompilation bleibt separat geplant.

Die folgenden Kapseln erhalten ihre exakten ursprünglichen datierten Quell-,
Fehler- und Runtimeabschnitte aus den eingefrorenen Readerbytes der Komponenten.
Ihre kleineren historischen Quellgraphzahlen und Quellprüfungssummen gehören
zu diesen aufgezeichneten Ständen. Die qualifizierten Hostläufe behalten die
in den Kapseln genannten isolierten Produzentenpaare; spätere Readerköpfe und
dieser kombinierte Main erben keine neue Hostqualifikation. Die vollständige
Profilabnahme bleibt bei 0/10.

### lighttpd-Katalog ursprünglicher P1-Fälle: Quellvorbereitung (2026-12-29)

Der ausdrücklich gewählte On-Demand-Einstieg
`connector_native_tests.lighttpd_catalog` wählt genau die zwei unveränderten
ursprünglichen YAML-Definitionen
`tests/cases/no-crs-baseline/deny_header_marker_403.yaml` und
`tests/cases/no-crs-baseline/deny_with_alternative_status.yaml`. Regeln,
kanonische No-CRS-Präambel, Requestmethode/-pfad/-header/-body und Erwartungen
bleiben erhalten. Die ursprünglichen Assertions verlangen HTTP 403/429 sowie
Auditregeln 1100001/1100002 mit ihren ursprünglichen Meldungen. Der Client
ergänzt nur einen fehlenden Standard-Host, keinen Korrelationsrequestheader.
Vollständige Clientbody-Länge/SHA256/privates Bodyartefakt und HTTP-Framing
bleiben für die Gegenprüfung erhalten.

Stock und Patched bleiben getrennte Profile. Stock startet wegen seines
One-Shot-Belegs je Originalfall einen neuen Sidecar. Vorhandene Stderr-Readiness
und TCP-Readiness des Stockhosts senden keine zusätzliche HTTP-Transaktion.
Core erzeugt in jeder frischen Runtime unabhängig `lighttpd-1`: Die Zuordnung
umfasst deshalb eigene Service-PID, Eventdatei, tatsächliche Modul-/SDK-Mappings
und passenden Live-Snapshot, statt eine globale PID-ID zu erfinden. Beim
429-Deny meldet Stock `rate_limit`, Patched entsprechend seiner vorhandenen
Hostaktion `deny`. Beide behalten die ursprünglichen HTTP-/Auditerwartungen.
Patched verknüpft den tatsächlichen Antwort-Transaktions-ID-Header mit seiner
nativen Host-PID und unveränderter Originalmethode/-URI. Je Fall sind die
ursprünglichen Common-Hashes/-Phasen, ein normaler P5-Cleanup und null
Upstream-/Originanfragen erforderlich.

Die bestehende Umgebung mit expliziter Connector-/Frameworkrevision und
privatem `CONNECTOR_TEST_OUTPUT_ROOT` verwenden. `LIGHTTPD_BUILD_REVIEW` ist der
absolute Reviewpfad, `LIGHTTPD_BUILD_REVIEW_SHA256` sein geprüfter Digest. Der
Review muss zur gewählten Route und zum aktuellen Quellen-/Artefakt-/SDK-/
Compilervertrag passen.

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=lighttpd-rust-stock-native \
"$PYTHON" -P -m connector_native_tests.lighttpd_catalog \
  --route stock \
  --lighttpd-build-review "$LIGHTTPD_BUILD_REVIEW" \
  --lighttpd-build-review-sha256 "$LIGHTTPD_BUILD_REVIEW_SHA256" \
  --modsecurity-version 3.0.19 \
  --case tests/cases/no-crs-baseline/deny_header_marker_403.yaml \
  --case tests/cases/no-crs-baseline/deny_with_alternative_status.yaml
```

Für Patched `--route patched`,
`CONNECTOR_TEST_PROFILE=lighttpd-rust-patched-native` und den unabhängig passenden
nativen ABI-2-Buildreview verwenden. Unveränderte native SDK-/Bootstrap-/
Inputprüfungen und alle 12 vorhandenen Patched-Konfigurationskontrollen gelten
weiter. Beide Runtime-Bodymodi bleiben `streaming`; der ursprüngliche gepufferte
P2-Fall wird vor jedem nativen Runner/Build/Host zurückgewiesen und niemals als
Streaming-PASS umbenannt.

An Parent-Basis `258423c6` / Framework-Basis `e3e32d1f` ist dies ein reiner
Quellkandidat. Zwei anfängliche Testmethoden am öffentlichen Einstieg behalten
drei RED-Assertions; danach bestehen dieselben Testbytes unverändert. Die
gezielte Auswahl besteht mit 43 Methoden: 16 neue Katalogkontrollen und 27
unveränderte Stock-/Patched-Guards. Das sind synthetische/Unitprüfungen, keine
neue Hostqualifikation. Vorbereitungsanweisungen und alle übrigen nativen
Lane-Methoden sind per AST-Vergleich erhalten. Der tatsächliche Producer ist im
Rust-Quellgraph registriert; Default75 Selektoren/98 Fälle und die vorhandenen
13 Core- plus eine Offlinezeile bleiben erhalten. `coverage.py` fehlt in den
gewählten bestehenden Umgebungen; Coverage ist NOT_RUN, ohne Prozentangabe oder
Installation. Native Builds, tatsächliche Originalfall-Hostläufe, kanonische
Abnahme, unabhängiger Review und Veröffentlichung bleiben bei Root. Frühere
Belege behalten ihre Quellpaare. Daraus folgen keine geschützte Stock-
Attestierung, gepufferte P2-, Strict-/Spätaktions-, Thread-, Reload-, Whole-Heap-
oder vollständige Profilabnahme; vollständige Profilabnahme bleibt 0/10.

Die zwei betroffenen echten Metadatenguards bestehen ebenfalls: insgesamt
45 gezielte Methoden. Offizielle Rust-/Defaultbindings und Archiverzeugung/-
prüfung bestehen mit 125 Frameworkquellen, 311 Parentquellen und allen 14 Zeilen
im exakten Graph aus 436 Quellen. Das Archiv verzeichnet 10181 verfügbare
Definitionen/767 Quellen, keine ausgeführten WAF-Fälle.




### Nachtrag zur Stock-Snapshot-Erwartung (2026-12-29)

Historische native Belege bleiben bei Parent `a25c0906` / Framework `0ef8a501`.
Der Patched-Originalfalllauf mit Stable Rust 1.100.1 bestand mit zwei HTTP-
Requests, zwei nativen Transaktionen, sechs Events, zwei normalen P5-Cleanups
und null Originanfragen. Der erste Stable-Stocklauf bestand alle sieben
Vorbereitungsstufen, beide ursprünglichen HTTP-403/429- und Audit-1100001/1100002-
Assertions, sechs Events und zwei normale P5-Cleanups in getrennten Sidecar-
Prozessen. Sein Gesamtergebnis bleibt FAIL: Der abschließende 429-Snapshot meldet
`engine_decision=rate_limit`, während der neue Aufrufer `block` verlangte. Beide
ursprünglichen Fehlerpakete einschließlich des früheren privaten Fehlers der
Annahme `nlink == 1` bleiben ohne Umdeklaration erhalten.

Diese reine Quellkorrektur ändert das eine Aufruferargument beim ursprünglichen
Status 429 auf `rate_limit`, sonst auf `block`. Gemeinsamer strikter Snapshot-
Verifier, ursprüngliche YAML/Regeln/Requests/Audits/Statuserwartungen, Stocks
`contract_action=rate_limit` und Patched-Hostaktion `deny` bleiben unverändert.
Zwei echte RED-Regressionen durchlaufen tatsächliche Stock-Steuerung und
Snapshotreader mit unverändertem striktem Verifier; identische Testbytes
bestehen danach GREEN. Ein falscher 429-Block-Snapshot bleibt verweigert.
Diese zwei Quellprüfungen ergänzen die unveränderten 45 Methoden. Der Quellgraph
bleibt bei 125 Framework- plus 311 Parenteingaben über alle 14 Zeilen, mit
75 Defaultselektoren/98 Fällen und 13 Core- plus einer Offlinezeile. Kein
nativer/Cargo-/Retry- oder kanonischer Lauf gehört zu dieser Quellkorrektur;
historisches Patched-PASS qualifiziert ihre neue Quellrevision nicht.
Unabhängiger Root-Review, Checkpoint/kanonische Prüfung und ein separat
freigegebener Stock-Retry bleiben ausstehend. Vollständige Profilabnahme bleibt
0/10.




### Ergebnisse der ursprünglichen Lighttpd-P1-YAMLs mit beiden physischen Compilern (2026-12-29)

Dieser datierte Ergebnisnachtrag schließt den oben beschriebenen nativen
Meilenstein mit zwei Fällen ab. Wiederverwendet werden unverändert
`deny_header_marker_403.yaml` und `deny_with_alternative_status.yaml`, mit
ursprünglichen Regeln, Requests, Headern, Erwartungen, Normalizern und Audit-
Regel-IDs `1100001` / `1100002`. Vier bestandene HTTP/1.1-Tupel führen diese
**2 Definitionen 8-mal** aus: **8 HTTP, 8 ursprüngliche native Transaktionen,
24 ursprüngliche Events, 8 normale P5-Cleanups und 0 Originanfragen**. Es kommt
kein Korrelationsrequestheader und kein HTTP-Readinessrequest hinzu.

Alle Zeilen verwenden externes lighttpd **1.4.85** und libModSecurity **3.0.19**.
Die physischen Compiler sind Rust **1.100.1 (20ddd0171 2026-11-25)** und
**1.90.0 (1159e78c4 2025-09-14)**. Zähler und PIDs gehören zum jeweiligen
gespeicherten Runtimebeleg; frühere fehlgeschlagene Versuche zählen nicht mit.

| ID | Route | Physisches Rust | Runtime Parent / Framework | HTTP / TX / Events / normales P5 / Origin | Bodybytes 403 / 429 | Native PID 403 / 429 |
| --- | --- | --- | --- | --- | --- | --- |
| P-S | patched | 1.100.1 | a25c0906 / 0ef8a501 | 2 / 2 / 6 / 2 / 0 | 158 / 174 | 3763738 / 3764007 |
| S-S | stock | 1.100.1 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 0 / 0 | 4122931 / 4123046 |
| P-M | patched | 1.90.0 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 158 / 174 | 435859 / 436113 |
| S-M | stock | 1.90.0 | aa461499 / d5027f5b | 2 / 2 / 6 / 2 / 0 | 0 / 0 | 684098 / 684190 |

`P-S` behält den historischen Parent
`a25c0906c2a6f3364c68b92a06cfd589e794a68e` / Framework
`0ef8a50196ae4429f529649d1ca7ee84160f97ec`. Die übrigen drei Runtimezeilen
binden Parent `aa461499b14e5b8c7e8fd3271985f55b9f864637` / Framework
`d5027f5b50d5215bb7958563667c3584e37ea74c`. Ihre gemeinsame Parent-Rustquelle
ist `8f7a86ff89853afa153a3ec6b0cbda1dcd2d2f5f7de03f77608a2d76ffbf8a13`;
`P-S` hat den nativen Framework-Quelldigest
`94c602513205a940d6938d186020a75f8b3f49dc309a1f9df31b8be928618096`, die
drei späteren Runtimeaufrufer binden dagegen
`9ecdb75afe8e872f88ef6c36f4e0f819c88dd210dd9ee502fb579555396b0d8d`.
Das Stable-Stock-ELF wurde physisch vor der Aufruferkorrektur am historischen
Paar mit denselben Rustbytes produziert; sein späterer Runtimebeleg behält die
eigene Aufrufer-/Quellidentität. Daraus entsteht keine neue Viererqualifikation
des aktuellen Main oder eines späteren Dokumentationscommits.

| ID | Gewähltes ELF SHA256 | Build-/Produktionsbeleg SHA256 | Unabhängiger Artefaktreview SHA256 |
| --- | --- | --- | --- |
| P-S | `1b155d7c6dd623bfc6cc84926f011b9c0bab0bfd21b3af0259b9a4aae50b4757` | `f726030c40177a0309924c31b4c8f18859fbf01196acba47f6f551177f54d4c7` | `81b5f69006c1f18af0b6f56531d1ffe8e9fcad784f75e3fa266f3cf1bb31db0c` |
| S-S | `5585359729bce8b8016452feac5032ae88fc20ef7f916d88cb7390d69a038b44` | `9bbe05930b040757f0bc6fa3e1a99c83eb03225dbcc70501922afc638cac2804` | `ee9a6df538782acf756863d81a1c232c6977ac6c76385902f6ed672a23577641` |
| P-M | `7e23b49ca180059d1bc51fd5e1dca58e771e5c22a16e61294c83923804c09011` | `68c13346aca8252c667b19c6c975fd0bd77070f0d0dc41bc70086dba405d9ff5` | `f351a36b6105668162ff225c16d66ed11541e862805c0212d9c0d9b70a59802d` |
| S-M | `fb7f834aba7b27bd65b48a417c1d080410d8f891f277109e755b805c84742e1a` | `eea0e4ac1a3604e236a675ca9ff13564640a9e2c4efba17ac356dfd4e140b515` | `0a1aa4abb2b0410bafef9d131e3de974075ae69c53ba8f84cfbe71dd7d6f3ed9` |

Die Patched-Buildbelege sind die tatsächlichen ABI-2-Buildreviews. `S-S`
bezeichnet den rein lesenden Metadatennachtrag zur ursprünglichen
Cargoproduktion; `S-M` bezeichnet das eine neue Stock-Produktionsergebnis. Ihre
unabhängigen Artefaktreviews sind getrennt vom unveränderten Stock-C-Hostreview
`4311a9dd704881736d671f39935db836c676fba28a96503746d4034e336cafbb`.
Alle gewählten SDK-Bibliotheken binden
`57ac2eae5b21603213cd853d141287410847b4e114e6fda3004bbba8671da298`.

| ID | Rawsummary SHA256 | Unabhängiger Rawreview SHA256 |
| --- | --- | --- |
| P-S | `4f6823842174b7f10ef2bf5af959c52ba18217fb1270a3c56df569ee53c3bb77` | `4a1a6b6eea0eafcdeb09a7b9dfd67972c3d4d404a53f9473599b76b38433a7cb` |
| S-S | `e4c94a82f3e127fcc643eaada3da7eef2a4406eb88a9fc024d47df921e547851` | `dd8feb74dc32220c09e3b95f053e77748fa9bf9448639266bebfe3456d618980` |
| P-M | `b33e46e2caab6dd0b9d81dea684626415310a936cde8373accf042b5966f10b5` | `7c7d62bef2a0a2f57ffb262bf3834975ea7147c5d21f4e666d308e8fc904bebd` |
| S-M | `b505e146d3e4f3714110db53eb3be540706e144868f273723c40836b8e6fecbf` | `46d76339540633cd8c18b0ab9c6adef47098ac9574a98eaef0bdc11cb3d6d4c2` |

Patched-Belege behalten die vollständigen **158 / 174 Byte** langen Bodys;
Stock behält beide vollständigen **0-Byte**-Bodys. Ursprüngliche Body-/Framing-/
Statusassertions, Auditmeldungen/Regel-IDs, exakt materialisierte Regeln und
native FNV-Ketten bestehen. Bei Stock gilt `lighttpd-1` nur innerhalb des
jeweils getrennten einmaligen Sidecarprozesses: ursprüngliche Methode/URI und
Fall über tatsächliche PID, Eventdatei, Receiptbindung und einzelnen
Schema-2-Snapshot zuordnen. Wiederholte IDs niemals über diese PIDs verbinden.

| ID | Ursprünglicher Status | Native Owner PID | Native TX | Einzelner Snapshot SHA256 |
| --- | --- | --- | --- | --- |
| S-S | 403 | 4122931 | `lighttpd-1` | `79b8583eb23a981ad24b0b36104bfb6ac13423bb18b77360509b5fb0f8f70098` |
| S-S | 429 | 4123046 | `lighttpd-1` | `269fc069eb253375f5a55f04d7a45f5601741050ddd98c2fbfddf83f6d4b5f3f` |
| S-M | 403 | 684098 | `lighttpd-1` | `9101fb5e0dca9e87b8e91530189402ae75662c41e67f920c90310a76d859a067` |
| S-M | 429 | 684190 | `lighttpd-1` | `7143b02c0df2e41c61ba7124e06253b8432301908f98b61602f7085a9c8485c5` |

Der Stock-403-Snapshot hat `engine_decision=block`, `contract_action=deny`; der
429-Snapshot hat `engine_decision=rate_limit`, `contract_action=rate_limit`.
Die nativen Patched-Hostaktionen bleiben für beide Originalstatus `deny`.

Das unabhängige Viereraggregat
`3cc61e107fa132a220827bb0278532db6fcaf292824e74583957696867ffc343`
verzeichnet **404 physische Vergleiche / 337 Dateien**, einschließlich aller
vier Rawmanifeste und vorhandenen Originalassertions-/FNV-/Audit-/Rules-/
Snapshotreader. Der primäre Stock-MSRV-Review
`46d76339540633cd8c18b0ab9c6adef47098ac9574a98eaef0bdc11cb3d6d4c2`
behält den Quellleseschluss **2026-12-29T11:45:54.904735Z**. Das Aggregat ist
ein rein lesender Review gespeicherter Austausche, kein weiterer nativer Lauf.

Die Stock-MSRV-Produktion dauerte **17.517s** mit **4** tatsächlichen Compile-
Zeilen. Die folgende öffentliche CLI führte beide unveränderten Cargo-
Pflichtaktionen aus: Service-`build --locked` und den exakten
`engine_lifecycle`-SDK-Identitätstest. Beide meldeten tatsächlich **0** neue
Compile-Zeilen. Die Patched-MSRV-Produktion behält **54** Compile-Zeilen /
**30.44s** Cargozeit; ihr späterer SDK-Pflichtguard kompilierte **1** Einheit und
bestand **1** Test bei **17** herausgefilterten Tests. Wiederverwendungszähler
sind beobachtete Logfakten, kein vorausgesetztes Cacheergebnis.

Die erhaltene Quellkorrektur bestand **47** gezielte Methoden und den
unabhängigen Quellreview
`83e8a76db784dadd821ea20091cbbf0ae2c1d4fb1e19cacdfd06edf73082f640`.
Ihr echter kanonischer PASS-Log ist
`e23d64d468c3936303d3c092bd1d4452b4ba1c6d2b48650d8a5b1e53ed924aee`
(**74.957s**); normale Komponentenveröffentlichung ist in
`a846edceaf8dfb774faaa5c2d9615287a2e2caf6cc13d27ed6a3824dbb64dfcd`
belegt. Diese Quell-/kanonischen/Veröffentlichungsprüfungen sind historisch
und werden durch diesen reinen Readernachtrag nicht wiederholt. Coverage bleibt
NOT_RUN ohne installiertes `coverage.py`; es gibt keine Prozentbehauptung.

Der ursprüngliche Snapshot-Erwartungs-FAIL, der private `nlink == 1`-STOP, der
erste MSRV-`PRIVATE_MONITOR_ABORT` durch das Readerrennen an der kurzlebigen
`.global-cache-journal` und private Readerpfad-/Schemafehler bleiben erhalten.
Die **684** partiellen Dateien liegen weiter im unveränderten Archiv
`f97feab5fca108bb7d80040a57fdd25b23f0faa7d953c3a5b5b9e30fc9652cd3`.
Kein Fehlerbeleg wird als PASS umbenannt; aus diesen Aufrufer-/Beobachterfehlern
wird kein C-/Rust-/SDK-Defekt abgeleitet.

Root schloss das native Fenster mit
`69e6d9ea0f5416564a3ece97301d77e6450e736f1e3f7c7c5f6793760df90697`: eigene
native/Host-/Cargo-/CLI-Prozesse und Sitzungen sind **0**, tatsächliche eigene
Ports sind weg und kein weiterer Lighttpd-Start ist eingeplant. Root übergab
die serielle Cargo-Home-Schreibberechtigung an Envoy. Nur einzelne Rawdateien
und gewählte Artefaktrecords sind eingefroren; **das vollständige Home und die
Targets bleiben unversiegelt**. Gespeicherte Live-Mappings qualifizieren nur
den belegten Ausführungskontext **UID0** und die jeweiligen PIDs, ohne Nonroot-
oder allgemeine Prozessisolationsbehauptung.

Alle **38** gespeicherten SDK-Bootstrapeingaben behalten ihre Hashes, unabhängige
Bootstrapreproduktion bleibt aber unbelegt. Das SDK mappt weiterhin System-
PCRE außerhalb seines vollständigen Präfixes; eine vollständige SDK-
Abhängigkeitshülle ist damit nicht belegt. Zu diesem Ergebnisnachtrag gehören
keine Code-, Guard-, Originalfall-, Defaultauswahl-, Inventar-/Archiv- oder
Revisionspinänderungen. Daraus folgen keine neue Whole-Main-, P2-, Thread-,
Reload-, Last- oder vollständige Profilqualifikation. **Vollständige
Profilabnahme bleibt 0/10**; die gesamte Migration bleibt unvollständig.


## Originaler Apache-P3-Responseheader-Fall: reiner Quellennachtrag (2026-12-29)

Die ausdrückliche Auswahl in `apache_catalog.py` lässt jetzt zusätzlich genau
`tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml` als Singleton zu.
Erhalten bleiben das originale GET `/no-crs/response-header`, der Responseheader
`X-Modsec-Upstream: block` der Origin, Regel `1100201`, natives `response_headers` /
`phase3`, Deny und HTTP 403. Der bestehende Materialisierer lädt die unveränderte
`tests/rules/no-crs-baseline.conf` vor den originalen YAML-Regeln. Der Receipt
bindet den tatsächlichen Preamble-Pfad und SHA256 über den bestehenden
Artefaktvertrag sowie den effektiven Regelhash. Keine Regel wird rekonstruiert.

Der Responseheader-Vertrag von Shared `load_cases` / `validate_supported` bleibt
standardmäßig deaktiviert. Nur Apaches genaue originale P3-Auswahl aktiviert den
begrenzten Materialisierer für skalare Header; verwaltete Framingfelder bleiben
abgewiesen. Die Headerfall-Bindung erhält vollständige originale Response-,
Request-, Erwartungs-, YAML- und Regeleingaben. Bestehende `verify_unchanged`-,
Body-/Audit-, Owner-, Phasen-, Original-ID-, FNV-Ketten- und normale
Cleanup-Assertions bleiben erhalten. Dieses P3-YAML erhält keine erfundene
Auditpflicht. Sein Caller verlangt einen echten Origin-GET; Readiness ist eine
separate Transaktion und ersetzt weder diesen Request noch belegt sie
P1-artige Null-Origin-Evidenz.

Die fünf zuvor ausgewählten Definitionen bleiben verfügbar: Das Baseline-Trio
enthält bereits den gepufferten originalen P2-Fall, und die beiden alten Pass-
Singletons behalten ihre Materialisierung ohne Preamble und Audit. Hinzu kommt
nur der eine ausdrückliche P3-Singleton, ohne zusätzliche P2-/P4-Singletonfähigkeit.
Die bisherigen Absätze zur älteren Auswahl aus fünf Definitionen und deren
historischen Hostergebnissen behalten ihren ursprünglichen Geltungsbereich.

Source V1 bestand die vollständige Shared-/Apache-Auswahl mit 48 Unitmethoden.
Source V2 ergänzte die Preamble-Metadatenregression: echtes RED für `None` gegen
Artefakt, danach bestanden alle 27 Apache-Methoden mit identischen Testbytes.
Die 22 Methoden des Shared-Moduls und beide Shared-Quell-/Testdateien sind seit
V1 unverändert und wurden in V2 nicht erneut ausgeführt. Gezielt ausgeführte
Ruff-/Syntax- und exakte Metadatenprüfungen der alten Singletons und des Trios
bestanden; dies sind Quellprüfungen, kein P3-Hostlauf.

Die unveränderten offiziellen Autoren aktualisierten zwei bestehende Rust-
Quellenbindungen und erzeugten 10271 verfügbare Definitionen / 769 Quellen,
neun Definitionen mehr als die Basis mit 10262. Die 320 Parent-Pfade,
128 Framework-Bindungen, 14 Zeilen mit je 448 Indizes, die Aufteilung in
13 Core-/einen Offline-Fall und das bytegleiche Default-Inventar
(75 Selektoren / 98 Fälle) bleiben unverändert. Die Auflösung aller
523 Default-Bindungen über die tatsächliche Source-Map fand keinen der vier
geänderten Quellpfade.

Der P3-Hoststatus ist **NOT_RUN**; Prefork Stable bleibt **NO_GO**, bis Root den
originalen P3-Hostlauf nach Envoy getrennt finanziert und freigibt. Es entsteht
keine neue MPM-/Compiler-Matrixzeile, kein natives PASS und keine Aussage über
Vollprofil, Last oder Coverage. Die vollständige Profilabnahme bleibt 0/10.
Siehe den [bestehenden Originalfall](../tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml),
[Apache-Quellprüfungen](../tests/connector_adapter/test_apache_catalog_lane.py)
und den [Shared-Katalogvertrag](catalog_cases.py).


## Begrenzte Envoy-Composite-gRPC/H1-Hostbelege (2026-12-29)

Das tatsächliche Runtime-Quellpaar ist Parent `028f61494071637d7862c1df55f1aebba7a83b51`
und Framework `dceec0249dc9c973864efd9d230f79a6c1435eea`, mit SDK 3.0.19,
Envoy 1.40.2 sowie physischem Rust 1.100.1 und 1.90.0. Je Compiler liefen die
beiden bestehenden öffentlichen CLIs mit ausdrücklich `engvoyext_proc` /
`ext_authz` / gRPC / `--engine-workers 2`, mit HTTP/1.1 TLS für Downstream
und Upstream.

| Auswahl je Compiler | HTTP | Pools | Native TX | Common-Ereignisse | P5-Cleanup |
| --- | ---: | ---: | ---: | ---: | --- |
| Native kontrollierte Szenarien | 17 | 6 | 16 | 69 | 15 normal + 1 erwartetes `transaction_error` / `error` |
| Zehn unveränderte Original-YAMLs | 10 | 10 | 10 | 32 | 10 normal |

Über beide Compiler: 54 HTTP-Prüfungen, 52 Native TX, 202 Common-Ereignisse,
50 normale P5-Cleanups und zwei erwartete Native-Limit-Fehlercleanups.
Die Host-Body-Aufnahmekohorte hat zwei HTTP-Beobachtungen, aber nur eine
Native TX. EOS-Flags behalten ihre tatsächlich beobachteten Werte je Transaktion.

Je Compiler wurden 32 konkrete Kinder beobachtet/konfiguriert; 20 führten
Transaktionen in Originaljournalen aus. Beide Kinder führten tatsächlich in
vier normalen Mehrrequest-Kohorten aus: `streaming-off` (8 HTTP),
`streaming-safe` (2), `streaming-strict` (2) und `buffered-off` (2).
Jedes Original-YAML startet einen neuen Pool; seine einzelne Transaktion
belegt nicht die Ausführung beider Kinder. Originaljournale bleiben getrennt,
jede TX gehört genau einem Kind mit ihrer originalen FNV-Kette. Quellen und
die gebundenen Artefaktmanifeste mit 32 Belegen blieben unverändert; der
Shutdown war ungezwungen und ließ keinen eigenen Prozess oder Port zurück.

Beide Compiler-Producer und beide öffentlichen CLI-Auswahlen bestanden.
Die unabhängigen Stable- und MSRV-Reviews ihrer jeweils 273 Rawdateien
bestanden ohne Findings. Native17 erhält tatsächliche Originalvalidator-/
Clientbeobachtungen ohne gespeicherte Raw-HTTP-Bodybytes. Die zehn Katalog-
Bodies und Audits wurden aus ihren Originaldateien erneut geprüft. Prüfungen
eigener Prozesse/Ports gelten für die aufgezeichneten Identitäten; sie sind
kein vollständiger OS-Census.

Die getrennte Quell-/SDK-Evidenz bleibt bei 39 Fällen je Compiler und beiden
Clippy-Prüfungen; der Caller bei Framework `dceec024` hat 23 Unitmethoden.
Apaches Komponentencheckpoint `3342d1bb8293c433705aaa6ebb01c840e0cebf7b`
enthält 49 Quellunit-Definitionen: V1 führte die vollständige Auswahl mit
48 Methoden aus; V2 führte danach 27 Apache-Methoden aus, während Shared22
bytegleich blieb und nicht erneut lief. Produktaufnahme, 17 Infrastruktur-
Methoden und echter Canonical dieses Checkpoints bestanden. Dessen früherer
Exit2 vor dem Checkpoint bleibt historisch. Der originale Apache-P3-Hostfall
bleibt `NOT_RUN` / `NO_GO`; erforderlicher Origin-Request und separate Readiness
wurden nicht neu ausgeführt.

Dies qualifiziert nur die aufgezeichnete ausdrückliche Auswahl mit zwei
Kindern über gRPC/H1. Die früheren reinen Quellenaussagen mit `NOT_RUN` und
offenem Checkpoint behalten ihren historischen Cutoff. Integrierte Main-
Quellen/Reader sind kein neuer Main-Hostlauf. Auto größer eins, HTTP-Pools,
H2/H3, Reload- und Lastabnahme bleiben offen; Main-/Vollprofilabnahme bleibt 0/10.
