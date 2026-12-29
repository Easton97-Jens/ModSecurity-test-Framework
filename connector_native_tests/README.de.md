# Native Connector-Regressionstests

**Sprache:** [English](README.md) | Deutsch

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
| `haproxy-spoa-starter` | Allow, lokales Deny und ungültiger Request |
| `traefik-engine` | Protokollparsing und Eigentum des privaten Listeners |
| `haproxy-modsecurity-binding` | Native Regeln, Request-/Body- und Lifecycle-Prüfungen |
| `haproxy-spop-runtime` | SPOP-Framing, Queue, Fehler, Deadlines und Cleanup |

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

## Native Rust-HAProxy-SPOP-/HTX-Lane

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

Nur für direktes ext_proc ausdrücklich `--engine-workers 2` (oder `auto`,
`1` bis `8`) ergänzen, um den Prozesspool zu prüfen. Native und ursprüngliche
Katalog-Runner teilen den [Worker-Nachweisvertrag](../docs/connector-test-suite.de.md#native-envoy-prozessworker).
Ohne Option bleibt der ursprüngliche Besitzer. Composite-/HTTP-Worker werden abgewiesen.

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

## Separate Traefik-WASM-MSE1-Lane für den Allow-Handoff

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
Beobachtungen. Das vorhandene Native-SDK nutzt System-PCRE; vollständige
Abhängigkeits-/Konfigurationshülle, ungepufferte Pfade, disruptive physische
Aktionen und vollständige Profile bleiben offen. COMMIT/HostOutcome wird nicht
abgeleitet. Der alte Null-Native-SDK-Modus bleibt gleich. Vollständige
Profilabnahme bleibt 0/10.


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
