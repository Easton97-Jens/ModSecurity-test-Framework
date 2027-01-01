# Test-Ownership und Framework-Schnittstelle

**Sprache:** [English](connector-test-suite.md) | Deutsch

Aktueller Umfang, 2026-12-29: neun kanonische Profile, HAProxy HTX bleibt
erhalten, vollständige Profilabnahme **0/9**. Aktuelle Auswahl-/Quellzahlen stehen
im HTX-only-Quellenstand unten; datierte Zähler bleiben historisch.

## Integrationscheckpoint der eingehenden rust-Basis, 2026-12-27

Das eingehende Legacy-C-Inventar wählte77 Ausführungsselektoren mit100 Fällen unter der
unveränderten Obergrenze von80 Selektoren/100 Fällen. Diese rust-Basis
ergänzt echte Hostkontrollen und dokumentiert fünf Offline-Ausnahmen ausdrücklich.
Ältere80/100-Angaben unten beschreiben ihre damaligen Checkpoints.
Python ist auf3.15.3 festgelegt. Nach der Integration bestehen
245 fokussierte Native-/Direktausführungs-/Quellprojektions-/Isolationskontrollen
mit diesem tatsächlichen Interpreter. Historische Hostläufe werden dadurch nicht
wiederholt; die damals zehn vollständigen Profile blieben unabgenommen.

Am anschließenden Sonar-Workflow-Checkpoint umfasste die Legacy-Auswahl
75 Selektoren/98 Fälle unter derselben Obergrenze; aktuell sind es 70 Selektoren/92 Fälle. Der separate Rust-Vertrag
unten besitzt dreizehn Kernfälle und einen On-Demand-Spezialisten; er wählt
den Legacy-C-Katalog nicht aus.

Das Framework besitzt Common- und Connector-Tests, Fixtures, Fehlermodule,
Testadapter, Auswahl und Inventare, Bereitstellung, Orchestrierung, Erfassung,
Korrelation, Validierung und Reportgeneratoren. Dazu gehören Prüfungen der
Connector-Makefiles, Workflows und Repository-Verträge.

Der Connector besitzt produktiven Common- und Connector-Code, Module, Services,
Response-Companions, Konfiguration, Build-Abhängigkeiten, Installation,
Paketierung und Deployment. Root-/Komponenten-Make-Targets und CI-Einstiege
rufen das gepinnte Framework auf. Produktive Envoy-Launcher liegen unter
`connectors/envoy/scripts/`; produktive Regelauswahl verlangt eine explizite Regeldatei.

Die Abhängigkeit verläuft Connector → Framework. Das Framework besitzt kein
Connector-Submodule. `tools/MRTS` hat eine eigene gepinnte Quell- und Integrationsgrenze.

## Quellen- und Auswahlverträge

`TEST_ROOT` wählt den Framework-Checkout. `CONNECTOR_ROOT` wählt den
Produktcheckout, und `CONNECTOR_REVISION` muss seinem exakten Git-HEAD entsprechen.
`CONNECTOR_TEST_PROFILE` wählt das Profil. `CONNECTOR_TEST_OUTPUT_ROOT`
muss außerhalb beider Checkouts mit vertrauenswürdigen Vorfahren ohne Symlinks
bereits existieren. Connector-Tests weisen fehlende oder ungültige Produkteingaben
ab. Reine Framework-Selbsttests verwenden ihren eigenen Quellkontext.

Standardmäßige Legacy-Auswahlautorität ist
`connector_suite/config/testing/active-cases.json`. Die Inventarzulassung weist
mehr als 100 Standardfälle ab. Die aktuellen Standard- und On-Demand-Zahlen
stehen im gewählten Inventar. Definitionen, ausgewählte Fälle, Ausführungen und
beobachtete Läufe sind unterschiedliche Größen. Ein Wiederholungsversuch gehört
zum selben Fall. Archivierte Einträge verlangen explizite On-Demand-Auswahl.

Der separat ausgewählte `--product-contract rust-product-v1` verwendet
`active-cases.rust-v1.json` und `product-contracts/rust-product-v1.json` unter
`connector_suite/config/testing/` als kanonischen Vertrag. Das Hostprofil bleibt
eine unabhängige explizite Eingabe. Authentifizierte Commit-Blobs binden Registry,
Inventar, Source-Map, sämtliche ausgewählten Produktquellen sowie alle Kern- und
On-Demand-Definitionen. Die globale Zulassung erfolgt vor Auswahl oder Start
eines Falls. Das Rust-Kerninventar umfasst dreizehn Fälle: zwei Common-Fälle,
drei Installer-Supply-Kontrollen, vier Workflow-Fixtures und vier Runtime-Pfad-
Policy-Fälle. Ein Überlauffall bleibt ausdrücklicher Spezialist. Die
Infrastrukturgruppen behalten ihre ursprünglichen Fall-IDs und Assertions;
ihre Ausführung qualifiziert keinen Host und keine native WAF-Transaktion.

Direkte Rust-Aufrufe verlangen außerdem
`--expected-product-contract rust-product-v1`. Der generische Framework-Make-
Adapter setzt beide Produkteingaben standardmäßig auf `legacy-c`; Rust wird mit
den beiden Make-Argumenten
`CONNECTOR_TEST_PRODUCT_CONTRACT=rust-product-v1` und
`CONNECTOR_TEST_EXPECTED_PRODUCT_CONTRACT=rust-product-v1` ausgewählt.
Eine explizit geprüfte Entwicklungskombination übergibt zusätzlich
`CONNECTOR_TEST_DEVELOPMENT_FRAMEWORK_REVISION=<full-framework-revision>`.
Die Revision muss der exakte ausgewählte Git-SHA mit vierzig kleingeschriebenen
Hexzeichen sein. Diese drei Eingaben erlauben keine Produktauswahl über geerbte
Umgebungsvariablen. Parent-Make übergibt beide Rust-Kennungen wörtlich. Die feste
Common-Probe behält ihre eigene erfasste Entwicklungsrevision. Siehe die
[Variablenreferenz für Quell-Checkouts](reference/variables.de.md#connector-schnittstelle-für-quell-checkouts).

Für `--profile rust-common` erreicht der Clean-Combination-Controller Parent-Make
und die feste Rust-Probe des Frameworks mit drei Fällen. Die zwei ursprünglichen
aktiven Common-IDs behalten ihre Vektoren und Assertions; der Überlauf besitzt
eine eigene Spezialisten-ID. Belege erfassen gespeicherten und ausgewählten
Framework-Commit, expliziten Entwicklungsmodus, physische Werkzeuge,
Fixture-/Lock-Projektion, tatsächliche Parserausgabe und Cleanup. Befehl und
Nachweisvertrag stehen bei der [Common-Rust-Probe](../connector_native_tests/README.de.md#common-rust-probe-mit-ursprünglichen-header-fällen).
Diese Parseraufrufe verzeichnen null native WAF-Transaktionen/-Events.
Host-, Protokoll-, Fehler- und Lastabnahmen bleiben eine eigene erforderliche
Schicht der Connector-Profile.

Nach Prüfung beabsichtigter Framework-Quelländerungen werden die zugehörigen
vorhandenen Digest-Slots mit `update-inventory-bindings.py --check` oder explizitem
`--apply` gepflegt. Das reine Authoring-Argument `--inventory` akzeptiert genau
`connector_suite/config/testing/active-cases.json` (Legacy-Standard) oder
`connector_suite/config/testing/active-cases.rust-v1.json`. Das versionierte Tool
unter `connector_suite/modsecurity_connector_ci/tools/` mit explizitem Framework-
Kontext aufrufen. Es erhält Selektoren, Fallzuordnung und Budgets, prüft die
Rust-Partition und ersetzt atomar nur die ausgewählte kanonische Datei.
Diese Option wählt kein Ausführungsinventar und umgeht keine Zulassung
committeter Quellen; gepflegte Metadaten müssen weiterhin committet und
authentifiziert werden.

Für eine geprüfte Ergänzung oder Stilllegung einer Rust-Produktdatei innerhalb
erhaltener Produktbereiche zunächst nur `source_policy.paths` in der kanonischen
`connector_suite/config/testing/product-contracts/rust-product-v1.json` ändern.
Danach `--refresh-rust-membership` ausdrücklich zusammen mit dem Rust-
`--inventory` und `--check` oder `--apply` wählen. Der Autor verlangt für jede
bisherige Core-/Spezialistenzeile die vollständige alte Quellunion, übernimmt
die geschlossene Registryliste und leitet die neuen Schema-5-Indizes mechanisch
ab. Framework-Bindings, Selektoren, Fälle und Partitionen bleiben erhalten;
partielle alte Zeilen oder eine ungültige Registry werden abgewiesen. Check
meldet `SOURCE_MEMBERSHIP_DRIFT`, ohne zu schreiben. Apply verwendet dieselbe
atomare Ersetzung mit geprüftem Original und ist idempotent. Gewöhnliche
Pflege liest die Mitgliedschaftsregistry nicht. Dieser reine Framework-Autor
liest und authentifiziert keinen Produktbaum; beide Repositories getrennt
committen und das tatsächliche ausgewählte Quellpaar durch die normale
Zulassung prüfen, bevor die neue Kombination als zugelassen gilt.
Der veraltete leere Root-Bereich `tests/` ist aus der festen Policy entfernt.
Rusttests innerhalb der Crates bleiben enthalten. Neue unregistrierte Quellen
im alten Root-Testordner werden weiter abgewiesen; kein Platzhalter ist nötig.



### Beobachtetes Host-Verhalten priorisieren

Die erhaltenen No-CRS-Smoke-Auswahlen beobachten je eine erlaubte und eine
blockierte Anfrage. Die alte HAProxy-Kompatibilitätszelle ist nach der Entfernung
nicht verfügbar; der separate Direct-HTX-Originalfall-Caller ersetzt sie nicht automatisch. NGINX nutzt das native H1-Modul
über den normalen isolierten Host-Runner. Das ist getrennt von der
geschützten NGINX-Exact-Head-Suite für den Log-Callback. Im Parent-Checkout
wählt `make test-no-crs` den No-CRS-Lauf aus,
`make test-host-smoke` die konfigurierten Smoke-Ausführungen mit Anfragen und
`make runtime-smoke-nginx` nur die beiden NGINX-Fälle. Der reine Host-Lauf
prüft nach einem Einzelfehler die verbleibenden Hosts weiter; die Regeln
für Fehler und übersprungene Tests bleiben unverändert. Beides ist kein
Nachweis für P2–P4 oder Produktionsreife.

Die No-CRS-Auswahl enthält weiterhin reine Konfigurationsprüfungen. Diese
schicken keine Anfragen und gelten nicht als Host-Beobachtung. Frühere HAProxy-
Kompatibilitätsergebnisse bleiben historisch. Die kurzen Smoke-Läufe für Envoy,
Traefik und lighttpd gelten weiterhin für ihre bisherigen Kompatibilitätsprofile, nicht für natives HTX, ext_proc,
native UDS oder gepatchtes lighttpd. Den getrennten nativen Lifecycle-Lauf
startet der Parent explizit mit
`make ON_DEMAND_TESTS=1 full-lifecycle-all-connectors` und den dort
benötigten laufspezifischen Eingaben. Ein blockierter Host oder fehlender
Beleg ist kein PASS und darf nicht durch ein anderes Profil ersetzt werden.

Der native Gesamtlauf ist eine Abnahme, kein Smoke-Bericht. Er verlangt eine
frische Lauf-ID und alle sechs unterschiedlichen Connectoren. Ein fehlender,
nicht ausgeführter, übersprungener, blockierter, abgebrochener oder veralteter
**Pflichtfall** verhindert die Abnahme. Nach den Host-Läufen werden die
kanonischen Nachweise und der gemeinsame Sechs-Connector-Kern geprüft.
Nicht gewählte Katalogeinträge und historische Berichte bleiben getrennt
und zählen nicht als Abdeckung dieses Laufs.

Die synthetische HAProxy/SPOP-Offlinebeobachtung und ihr Selektor sind entfernt.
Das historische Konfigurations-Ledger bleibt eine explizite Offlineprüfung
außerhalb des Standardbudgets. Im Connector-Kontext oben wird es mit
`--on-demand --execution offline.configuration-ledger` im Inventarrunner ausgewählt.
Die kanonischen Discovery-, Limit-, Herkunfts-, Isolations- und
Sicherheitsprüfungen bleiben bestehen.

Schema 4 führte getrennte feste Framework-Quellprüfsummen und
`connector_source_paths` ein. Schema 5 erhält diese geordneten Pools und speichert
`sources` jeder Ausführung als Ganzzahlindizes in den Pool mit Framework-Pfaden
vor Produktpfaden. Schemas 1–4 bleiben kompatibel. Boolesche, unbekannte, doppelte
und ungenutzte Referenzen werden abgelehnt. Rohes JSON und expandierte
UTF-8-Quellpfade sind jeweils auf 2097152 Bytes begrenzt. Die Expansion wird vor
Materialisierung oder Quelllesezugriffen geprüft. Die Pflege erhält die
Indexreihenfolge und aktualisiert atomar.

Produkteingaben werden aus der gewählten Revision erfasst, in Belege aufgenommen
und vor sowie nach der Ausführung erneut geprüft. Collector-Änderungen verlangen
eine geprüfte feste Prüfsumme. Produkt-Updater erhalten das unabhängige Framework-Inventar.

`connector_suite/source-map.json`, `migration-baseline.json` und `test-map.tsv`
erfassen Quell-IDs, Prüfzwecke, Selektoren, Aufrufer und Framework-Pfade.
Die Python-Namensräume heißen `modsecurity_connector_tests`,
`modsecurity_connector_ci` und `connector_suite.adapters`. Go-Tests verwenden
externe Overlays für Paketinternazugriff. Native Test-Übersetzungseinheiten liegen
unter `connector_native_tests/`.

Der Migrationsmap-Generator erzeugt Schema 3 mit einer `prerequisites`-Referenz
je Test-ID auf einen Ausführungskatalog. Die TSV erhält ihre ursprünglichen
sieben Spalten und ergänzt maschinelle Voraussetzungen sowie lesbare Spalten
für Tool, SDK, Host, Profil, Privilegien, Abhängigkeiten, Checkout und externe
Ausgabe. Quellrouten von Make, CI/Actions, Python, nativem C/C++, Go, Rust und
Framework-Selbsttests behalten ihre Quellstellen und bedingten oder ungeklärten
Status. Discovery und Quellbindung belegen Auswahleingaben. Verfügbarkeit und
Ausführung benötigen eigene Prüfungen. Fallprofilmetadaten bleiben vom
Laufzeitparameter `--profile` getrennt.

Die Map erfasst außerdem `migration.test-ownership`,
`migration.shared-test-mechanics`, `migration.mrts-separate-packet`,
`migration.connector-thin-integration` und `migration.clean-pair-integration`.
MRTS-Definitionen, Validierungsquellen und Paketintegration besitzen eigene
Guards und eine eigene Review-Grenze.

### Eingabe- und Werkzeugautorität

Das validierte Framework-Root wählt das kanonische Inventar unabhängig von
`RUNNER_TEMP`, `TMP_ROOT` und `CONNECTOR_TEST_OUTPUT_ROOT`.
Kanonische Lesezugriffe dürfen neben Root und dem effektiven Nutzer die UID des
vertrauenswürdigen Checkout-Eigentümers zulassen. Alternative Inventare bleiben
auf den effektiven Nutzer beschränkt. Sie müssen Zulassungsfixtures unter einem
unabhängig deklarierten Anwendungsroot außerhalb der Produkt- und
Framework-Checkouts sein. `TMPDIR` und ein CLI-`--output-root` verleihen
keine Leseberechtigung für Eingaben.

Die Zulassung durchläuft vertrauenswürdige Verzeichnisse über gehaltene
Nofollow-Deskriptoren und liest vor strengem JSON-Parsing eine begrenzte reguläre
Datei ohne Schreibrechte für andere. POSIX-`//`-Pfade werden zum
`/`-Anker der Deskriptortraversierung normalisiert. Kanonische Root-eigene Quellen
bleiben für einen zugelassenen unprivilegierten Leser lesbar. Absichtlicher
Namespace-Austausch durch dieselbe UID und Austausch der vertrauenswürdigen
Anwendungsumgebung liegen außerhalb dieser Grenze.

Die authentifizierte Parent-Bridge stellt `connector-context` über
`ci/run-trusted-framework.py --tool connector-context` bereit. Sie erhält
Quellauthentifizierung und Privilegien-Guards. Rohe Git-Objektidentität verwendet
festes unprivilegiertes `git hash-object --no-filters`; unveränderliche Bytechecks
verwenden SHA-256. Ein versiegeltes eigenes JSON-memfd trägt Quelldateiname und
exakte Argumentliste. Collector-Metadaten binden exakte Quellpaare getrennt von
Payload-Argumenten.

Die native Lighttpd-Vorbereitung lässt den Ausgaberoot-String vor Runtime-Policy,
Verzeichnisanlage oder Subprozessen zu. Namen unterstützen alphanumerische
Unicode-Zeichen und kombinierende Zeichen sowie `/._-+@`. Leerraum,
Steuerzeichen, Parser-Satzzeichen und führendes `//` werden abgelehnt. Diese
Pfade erreichen auch configure, config.status und Make. Die Zulassung deckt
deshalb deren nachgelagerte Interpretation ab.

`--shellcheck` wählt einen vorhandenen ausführbaren Dateipfad, der vor actionlint
vollständig aufgelöst und unmittelbar vor Nutzung erneut geprüft wird. Pfade
mit Leerzeichen oder befehlsähnlichem Text bleiben literale Programmpfade.
Nicht auflösbare Befehlsstrings werden abgelehnt. Das gewählte Tool und seine
Elternpfad-Policy bleiben vertrauenswürdige Eingaben.

## Aufruf

Diese Schnittstelle läuft aus einem Quellcheckout. Python startet mit `-P` und
`PYTHONSAFEPATH=1`. Nur Framework-Root und `connector_suite/` gehören in
`PYTHONPATH`. Produktquellen werden über begrenzte Schnittstellen geladen.

Im Connector-Checkout das gepinnte Framework explizit auswählen, wenn die
Umgebung Pfade eines anderen Worktrees exportiert:

```sh
FRAMEWORK_ROOT="$PWD/modules/ModSecurity-test-Framework" \
CONNECTOR_TEST_OUTPUT_ROOT="$EXTERNAL_OUTPUT" \
PYTHON="$FRAMEWORK_PYTHON" make check-active-inventory
```

Der öffentliche Adapter für Quellcheckouts unterstützt auch getrennte Checkouts:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector \
  --connector-root "$CONNECTOR_ROOT" --connector-revision "$CONNECTOR_REVISION" \
  --test-root "$FRAMEWORK_ROOT" --profile h1 \
  --output-root "$EXTERNAL_OUTPUT" --group inventory --check
```

Ohne `--check` wird die ausgewählte Standardgruppe ausgeführt. Weitere
Inventarfälle verlangen `--on-demand` und einen expliziten Gruppen-, Fall- oder
Ausführungsselektor. Benannte Spezialisteneinstiege verlangen zusätzlich
`ON_DEMAND_TESTS=1`. Breite Kampagnen benötigen ihren eigenen aktuellen Umfang
und ihre Voraussetzungen.

### Rust-Workspace-Testlauf

Der Rust-Workspace besitzt mit `make rust-test` einen eigenen Testlauf außerhalb der 100-Fälle-Auswahl. Er verlangt das exakte `CONNECTOR_ROOT` und `CONNECTOR_REVISION`, `CONNECTOR_TEST_PROFILE=rust-workspace`, ein vorhandenes externes `CONNECTOR_TEST_OUTPUT_ROOT`, den Framework-eigenen `PYTHON`-Interpreter und einen externen `BUILD_ROOT`.

Der Runner wählt `Cargo.toml` und `Cargo.lock` an der Wurzel oder das bisherige Paar unter `rust/`, sofern beide Root-Marker fehlen. Ein vorhandenes ungültiges Root-Paar wird ohne Fallback abgewiesen. Workspace-Dateien müssen reguläre Dateien sein; das Manifest muss innerhalb der Eingabegrenze von 1 MiB eine `[workspace]`-Tabelle enthalten. Die Connector-Erkennung verlangt zusätzlich die Rust-Verzeichnisse für Core, FFI und Connectoren. Exakte Git-Root- und Revisionsprüfungen bleiben verpflichtend.

Der Runner verlangt cargo-nextest `0.9.154`, ausgewählt über `CARGO_NEXTEST` oder PATH. Das gepinnte experimentelle Format `libtest-json-plus` `0.1` liefert echte Testereignisse; ein separates vollständiges Nextest-JSON-Inventar bindet jede Testidentität. Wiederholte Kompatibilitäts-Suite-Abschnitte erhöhen die Fallzahl nicht. Tests laufen ohne Wiederholungen oder Fail-fast. Ignorierte oder gefilterte Tests erzeugen `blocked`, niemals `passed`.

Cargo-Metadaten bestimmen alle Workspace-Pakete mit aktivierten Doctests. Pro Paket listet der Runner Rustdoc-Tests separat und führt sie aus; stabile Harness-Ausgabe wird mit dem Inventar abgeglichen. Auch Pakete mit null Doctests verlangen beide erfolgreichen Schritte. Der Receipt-Adapter verwendet keine Nightly-Flags. Sein Nextest-Werkzeug kann mit einer separaten Rust-Toolchain ab 1.91 gebaut werden; Tests bauen und laufen weiter mit der Projekt-MS​​RV 1.90.

Jedes eindeutige Verzeichnis `rust-test-*` enthält `summary.json` (Schemaversion `2`) und getrennte `.stdout`-/`.stderr`-Dateien pro Schritt. Der Beleg erfasst exakte Revisionen, beide Dirty-Worktree-Flags, Manifest-/Lock-Digests, den Rust-Quelldigest und ausgewählte Framework-Runner-Quelldigests. Quellbindungen werden vor und nach jedem Kindprozess geprüft. Die bestehende Framework-Überwachung erhält Prozessgruppen-Cleanup mit einem gemeinsamen Budget von 600 Sekunden für alle Schritte. Rohlogs bleiben lokal; Test-Payloads werden nicht in die Zusammenfassung kopiert.

Der erste echte Framework-Lauf bestand 585 Tests und prüfte alle neun Doctest-Pakete (aktuell null Doctests). Einunddreißig fokussierte Parser-/Runner-/Prozess-/Layout-Regressionen bestanden unter Python 3.15.2. Diese Ergebnisse ändern nicht das Standardinventar und belegen keine Host-Runtime-Unterstützung. Vollständige Framework-QA und CI für den aktuellen Commit bleiben separate Anforderungen.

### Native Envoy-Prozessworker

Die expliziten nativen Envoy-Runner `connector_native_tests.envoy_native` und
`connector_native_tests.envoy_catalog` akzeptieren `--engine-workers 2` (oder
`auto`, `1` bis `8`) für direktes `ext_proc` oder Composite `ext_authz`,
Diensteinstieg `engvoyext_proc`, mit `--authz-transport grpc`. Ohne die Option
(`None` im Selektor) bleibt der bisherige einzelne native Besitzer erhalten.
Der separate Einstieg `envoy-ext-authz` und HTTP-Autorisierung weisen die
ausdrückliche Worker-Auswahl vor dem Build ab. Die Testumgebung behält ihre
Gesamtgrenze von acht aktiven Streams und 4-MiB-Nachrichten; Worker-Grenzen
und Funding gehören weiterhin dem Produkt. Die bisherigen expliziten Argumente
für Quellen, Envoy-Artefakt, SDK und externe Ausgaben, `ON_DEMAND_TESTS=1` und das
gewählte Profil bleiben nötig: `CONNECTOR_TEST_PROFILE=envoy-rust-native` für
direktes `ext_proc` oder `CONNECTOR_TEST_PROFILE=envoy-rust-ext-authz-native` für
Composite `ext_authz`.

Optionszulassung und gezielte Unitprüfungen sind keine Proxyhostabnahme.
Echte Composite-N2-Hostläufe mit beiden Compilern sind an diesem Callerstand
**NOT_RUN**. Aufgelöstes `auto` über eins, Runtimeabdeckung aller akzeptierten
Anzahlen und HTTP-Pools bleiben unqualifiziert; HTTP-Pools werden weiter
abgewiesen. Vollprofil-, Worker-/Mehrkern- und Lastabnahme bleiben offen.

Ein frischer Preflight des Ausführungskontexts umfasst die private
Unix-Socket-Wurzel. Jeder konfigurierte Slot erfasst die Kernel-Peer-PID/UID/GID,
den direkten Elternprozess, die Prozessgruppe, den Prozessstart, die exakte
ausführbare Datei und die live geladenen ausgewählten SDK-Dateien. Diese
Beobachtungen werden nach den Requests vor dem Stoppen des Supervisors
wiederholt. Die SDK-Mappings des Supervisors selbst belegen keine native
Ausführung in seinen Kindprozessen.

Originaljournale bleiben getrennt, beispielsweise unter
`events.jsonl.worker-0-12345` für Slot 0 mit seiner tatsächlichen PID 12345.
Der Leser prüft private reguläre
Dateideskriptoren samt ursprünglicher Inode, Eigentümer und Modus, wendet eine
gemeinsame Grenze von 4 MiB an und weist zusätzliche Dateien oder ein geteiltes
bisheriges Journal ab. Jede originale Hashkette wird unabhängig neu berechnet;
jede Transaktion bleibt in einem Journal. Die bisherigen Assertions für Phasen,
native Entscheidungen, Host/Client/Ursprung und Cleanup gelten weiter.
Bestehende Katalog-Assertions erhalten die Originalzeilen, ohne ein kombiniertes
Journal zu schreiben oder Fall-IDs, YAML, Regeln oder Erwartungen zu ändern.

Im Worker-Modus erhält die Supervisor-PID das Stoppsignal; sie muss ihre
Kindprozesse geordnet beenden und einsammeln sowie ihre Endpunkte vor dem
Aufräumen der Testverzeichnisse entfernen. Die bisherige Frist von fünf Sekunden
und die fehlgeschlagene Abnahme bei erzwungenem Prozessgruppen-Cleanup bleiben
erhalten. Ein unbeschäftigter konfigurierter Worker darf ein leeres Journal
haben: Seine Live-Identität belegt keine ausgeführte native Transaktion. Ein
Katalogszenario enthält einen Originalfall und kann nur einen Slot verwenden.
Native Szenarien mit mehreren Fällen, CPU-Skalierung, Speicherbilanz und die
vollständige Profilabnahme brauchen daher jeweils eigene Messnachweise.

### Triage der Abruf-Tests

Module hinter `ON_DEMAND_TESTS` laufen nie in der Standard-Suite mit 100 Fällen
und können deshalb unbemerkt kaputtgehen. `make test-on-demand-triage` führt
jedes dieser Module einmal aus, jedes in einem eigenen Kindprozess mit Timeout,
und schreibt `summary.json` und `summary.md` unter `ON_DEMAND_TRIAGE_OUTPUT`
(Standard `TEST_STORAGE_ROOT/on-demand-triage`). Es braucht `CONNECTOR_ROOT` und
`CONNECTOR_REVISION`; viele Module erwarten zudem das Framework unter dem Pfad
`modules/ModSecurity-test-Framework` des Connectors. Alle Kindprozesse teilen
die Speicherwurzel des Laufs, damit Unix-Socket-Pfade, die Tests darunter
binden, so kurz bleiben wie in einem Lauf außerhalb der Triage. Jeder
Kindprozess erhält ein eigenes `TMPDIR` und `RUNNER_TEMP` unter dem
Ausgabeverzeichnis, das deshalb innerhalb der Speicherwurzel liegen muss:
Werkzeuge, die Ausgaben nur unterhalb der Speicherwurzel annehmen, prüfen auch
temporäre Testverzeichnisse. Jeder Test wird so eingeordnet:

| Kategorie | Bedeutung | Nächster Schritt |
| --- | --- | --- |
| `passed` | Der Test lief und war erfolgreich. | Keiner. |
| `environment_missing` | Übersprungen, `BLOCKED`/`NOT_EXECUTABLE`, oder auf diesem Host fehlt ein Werkzeug, ein Recht, eine historische I12-Evidenzwurzel oder ein Pfad außerhalb beider Checkouts. | Voraussetzung bereitstellen, wo der Test zählt. |
| `stale` | Ein Import, ein Name, ein Quelltext oder eine Datei in einem der Checkouts existiert nicht mehr. | Test gegen die aktuelle Quelle reparieren oder löschen. |
| `failed` | Jeder andere Fehler, ein Assertion-Fehler, ein Timeout oder ein abgestürzter Kindprozess. | Untersuchen; das kann eine echte Regression sein. |

Der geplante Workflow `on-demand-triage.yml` führt denselben Runner nachts gegen
beide master-Stände aus: Er klont den Connector-master, hängt den
Framework-Checkout als losgelösten Worktree am Submodulpfad ein und lädt danach
die Zusammenfassung hoch. Der Lauf dient der
Triage: Er blockiert keinen Pull Request, gehört nicht zur Standard-Suite, und
ein Eintrag `passed` ist kein Runtime-Nachweis. `ON_DEMAND_TRIAGE_JOBS` begrenzt
die parallelen Kindprozesse.

## Ergebnisintegrität und hostspezifische Verträge

Live-Nachweise binden Lauf, Fall, Request und Quellrevision. Hostnachweise
verlangen zusätzlich eine eindeutige Hosttransaktion. Ein Request-Beleg begrenzt
das erfasste Logintervall. Fremde oder mehrdeutige Transaktionen dürfen den Fall
nicht anreichern.

Ein abgeschlossener Request mit gültigem abgeschlossenem Beleg kann eine reine
Clientbeobachtung `request_bound` mit `transaction_id: null` und
`promotion_allowed: false` liefern. Beobachteter Clientstatus und
Interventionsstatus bleiben getrennt. Schreibfehler, fehlende Pflichtzeilen und
leere vorgeschriebene Ergebnismengen lassen den Lauf scheitern. Ausgeführter
Envoy-Traffic bleibt nach Assertion-Fehlern sichtbar, einschließlich Probes vor
dem ersten Katalogfall.

Apache führt doppelte Header vor der Beobachtung durch den Adapter zusammen.
Der explizite Regelmaterialisierer `apache-native` erhält den ursprünglichen
Wire-Fall, HTTP 200, Regel `1100504` und ihre Audit-Assertion und dokumentiert die
Anpassung. Historische artefaktgebundene Overrides behalten ihre Anforderungen.

Die beiden intern injizierten NGINX-Zeigerfehler verlangen HTTP 500,
`phase1_error`, `MSCONN_EVENT_CONNECTOR_ERROR` und `reason=connector_error`.
Fehlerhafte Clienteingaben behalten HTTP 400 und ihren Protocol-Error-Typ.

Geschützte Broker authentifizieren die geschützte Parent-Basis und ihren exakten
Framework-Gitlink vor der Auswahl privilegierten Testcodes. Vom Gate verlangte
Parent-Pfade bleiben authentifizierte Einstiege. Privilegierte Runner
behandeln Framework-Inhalte des Kandidaten als unvertrauenswürdig. Fehlende
Voraussetzungen des geschützten Hosts bleiben Blocker.

## Integration und Nachweise

Die Clean-Pair-CLI prüft standardmäßig eine committete Connector-Revision gegen
ihren eingetragenen Framework-Gitlink. Beide Quellrepositories müssen die
gewählten Gitobjekte enthalten. Die CLI erzeugt saubere lokale Checkouts,
prüft die erforderlichen Schnittstellen, ruft Parent
`test-framework-integration-probe` auf und validiert das zugelassene Ergebnis
des Common-Headertests. Sie benötigt Git, Make, kompatibles Python, `cc`
und vorhandenen privaten externen Ausgabespeicher. Sie nutzt committete Quellobjekte.

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1
```

Eine explizit gewählte Entwicklungsrevision zeichnet `mode: development` und
`standard_combination: false` auf:

```sh
PYTHONSAFEPATH=1 PYTHONPATH="$FRAMEWORK_ROOT:$FRAMEWORK_ROOT/connector_suite" \
"$FRAMEWORK_PYTHON" -P -m modsecurity_test_framework.connector_integration \
  --connector-source "$CONNECTOR_ROOT" --framework-source "$FRAMEWORK_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" --output-root "$EXTERNAL_OUTPUT" \
  --python "$FRAMEWORK_PYTHON" --profile h1 \
  --development-framework-revision "$(git -C "$FRAMEWORK_ROOT" rev-parse HEAD)"
```

Ein erfolgreicher Prüflauf belegt die Repository-Schnittstelle für den tatsächlichen
Common-Fall. Gehosteter Lifecycle und geschützte Gates benötigen passende
Hostnachweise. Belege in privatem externem Speicher halten. Kundennutzdaten und
Zugangsdaten aus versionierten Aufzeichnungen ausschließen.

Den Framework-Commit vor der Aktualisierung abhängiger Connector-Gitlinks und
vollständiger Workflow-SHA-Referenzen veröffentlichen. Den Framework-PR vor
seinem abhängigen Connector-PR unter der jeweils geltenden Nutzerfreigabe und
den erforderlichen Gates integrieren.

Change Records unterscheiden ausgeführte Prüfungen, Fehler, Blocker und nicht
ausgeführte Prüfungen. Frühere Migrationsstände, Paarbelege und Scannerinventare
stehen im [historischen Guide](https://github.com/Easton97-Jens/ModSecurity-test-Framework/blob/3ee3ac86a76e4b732a366bd3c72ca3e9213f0216/docs/connector-test-suite.de.md).

## Traefik-Rust-Wasm-SDK-Belege

Die ausdrückliche Untersuchung `traefik-rust-wasm-api` beschreibt der
[Native-Runner-Guide](../connector_native_tests/README.de.md#ausdrückliche-traefik-rust-wasm-api-untersuchung).
Die versionierte Rust-Fixture und unabhängig geprüften echten Host-Belege decken
ausgehende Unix-/TCP-Callbacks, Binärdaten, Pufferung/First-Byte-Verhalten,
Frist-/Protokollfehler, physischen HTTP-Abschluss und eigenes Cleanup ab. Sie
weisen null native WAF-Transaktionen aus. Diese Trennung gilt auch für die
Connector-Migrationschecklisten: Eine erfolgreiche SDK-API-Untersuchung schließt
weder native Middleware noch Go-Ersatz oder P3/P4 im Antwortstrom ab.

`test-common` wählt neun Komponenten-Schutztestmodule ausdrücklich aus, darunter
25 SDK-API- und20 neue NGINX-H2-Kontrollen. Die gemeinsame Auswahl enthält150
Schutztests und besteht1553 ohne Parent-Umgebung. Der benannte Schritt setzt
jetzt ausdrücklich ON_DEMAND_TESTS=1; zuvor konnte der SDK-Testloader ausbleiben. Die echten Traefik-Lanes bleiben ausdrücklich anzustoßen;
sie ergänzen weder das Standardfallinventar noch ändern sie YAML-Alterwartungen.

### Nativer NGINX-TLS-HTTP/2-Stand, 2026-12-24

Die neue ausdrückliche Framework-Lane `nginx-rust-native-h2` verwendet die vier
geschützten Stock-Module Mainline1.31.11/Stable1.30.9 nur lesend, mit tatsächlichen
ELF-Erzeugern Rust1.90.0/Stable1.100.1 und nativem SDK3.0.19. Echte1548–1551 und
unabhängige1552 bestehen72 HTTP/68 native Transaktionen/324 Originalereignisse.
Je Lauf18/17/81, zwei anfängliche und zwei Ersatz-Worker mit UID/GID65534; acht
der16 beobachteten Worker führen native Transaktionen aus. Acht verifizierte
TLS1.3-/ALPNh2-Verbindungen liefern acht tatsächliche Strict-/Default-Off-
RST_STREAM-Code2-Frames. Unbeeinträchtigter gleichzeitiger Verkehr, Folgeanfrage
derselben Verbindung nach Strict-Reset, vollständige Safe-Antwort, P1/P2/P3-Deny,
HEAD, deaktivierter Bypass, vier offene Streams, Reload und ungezwungener Exit
samt Ressourcen-/Schlüssel-Cleanup bestehen.

Originale Wire-Belege enthalten Antwort-SHA256/-Länge/-Status und ursprüngliche
Stream-Abschlüsse. Vertrauenswürdige Host-URI-/Verbindungs-/Worker-Einträge ordnen
diese unveränderten Native-IDs, Common-Hashes/-Sequenzen/-Phasen und genau einem
normalen Cleanup zu. Frischer Preflight im tatsächlichen Root-Master-/Worker-/
Pfadkontext, echte DSO-/SDK-Maps, Host-/Compiler-/Artefakt-/Eingabe-Hashes und
Quellenbindung vor/nach Lauf bestehen. Der erste Native1546 führte18 Anfragen
physisch aus, scheiterte aber am abschließenden Query-Join, weil Native Query-
Strings korrekt schwärzt. Fehlbeleg und Kandidatenquellen bleiben erhalten.
Eindeutige synthetische Pfadkomponenten korrigieren die Fixture-Zuordnung;
native Schwärzung und strikte Prüfung bleiben erhalten. Aus dem physischen
Client-Reset wird kein natives Transport-Abbruchereignis abgeleitet.

Parent-Rust bleibtbc36454f mit209 eingefrorenen Quell-/Lock-Dateien und160
ausgewählten Paketen; Framework-Kandidat runtimeef51d8a8 plus ausdrücklich
gehashter gemeinsamer WireClient. Der Helfer ergänzt nur HEAD und ausdrücklichen
Request-Content-Type; Standard-Kodierung bleibt erhalten. Abschließende1553
besteht150 Schutztests in neun CI-Modulen, darunter20 neue H2- und25 bestehende
SDK-Kontrollen; bestehende H2-Helfer1545 bestehen27. Der benannte CI-Schutzschritt
setzt jetzt ON_DEMAND_TESTS=1, damit sein SDK-Loader läuft. Der erste gemeinsame
Legacy-Schutztestimport ohne Parent-Kontext scheiterte1543 und bleibt erhalten;
getrennte Läufe im korrekten Kontext bestehen. Generator1554 erfasst9444
verfügbare Definitionen/741 Quellen, keine9444 ausgeführten WAF-Fälle. Standard80
Selektoren/100 Fälle, alte YAML-Fälle/Regeln/Erwartungen, Release-Tupel, Fallback-
Host, Parent-Framework-Gitlink und MRTS-Pin bleiben erhalten.

Die begrenzte synthetische H2-Fixture belegt weder H3/QUIC, Client-Abbruch/
Upstream-Reset, große/langsame Bodies, allgemeines Streaming/Last/Speicher noch
vollständige Legacy-/C-Differenz-/Konfigurations-/Fehler-/Fuzz-/Mutations-/Versions-
oder Profilabnahme. Der quellenqualifizierte6d570be1/b61835bc-Kandidat bleibt von
späteren Veröffentlichungsständen und deren exakter CI getrennt. Normale
getrennte Framework-/Parent-Veröffentlichung, aktuelle CI und beide gepflegten
PR-Rücklesungen werden gesondert erfasst. Vollständige Abnahme0/10.


## Originale Apache-P3-Quellauswahl und Evidenzgrenze (2026-12-29)

Der Framework-Caller ergänzt nur den unveränderten Singleton
`tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml`:
GET `/no-crs/response-header`, originales `X-Modsec-Upstream: block`, Regel
`1100201`, `response_headers` / `phase3`, Deny und HTTP 403. Die Shared-API für
Origin-Responseheader ist ausdrücklich und standardmäßig deaktiviert; Apache
aktiviert ihren begrenzten Materialisierer nur für diese genaue Originalauswahl.
Originale Preamble und effektive Regeln werden gehasht, und die vollständige
originale Response-/Request-/Erwartungs-/YAML-/Regelbindung bleibt geprüft.
Bestehende Body-/Audit-Assertions und Normalizer werden nicht ersetzt; das
P3-YAML erhält keine erfundene Audit-Assertion. Erforderlicher Origin-Request
und Readiness bleiben getrennte Beobachtungen.

Die fünf bisherigen Definitionen einschließlich des bereits gepufferten
P2-Baseline-Falls und beider Pass-Singletons behalten ihren Geltungsbereich.
Es entsteht kein zusätzlicher P2-/P4-Singleton und keine automatische
Matrixauswahl. V1s vollständige Shared-/Apache-Auswahl mit 48 Unitmethoden
bestand. V2s gezielter Metadatentest scheiterte zuerst an `None`; danach bestand
das vollständige Apache-Modul mit 27 Methoden bei identischen Testbytes.
Shared22 und seine Quell-/Testbytes sind unverändert und wurden in V2 nicht
wiederholt. Diese Quellergebnisse qualifizieren keinen echten P3-Host:
Status **NOT_RUN**, Prefork Stable **NO_GO** bis zu Roots getrennter Finanzierung
und Freigabe nach Envoy. Die vollständige Profilabnahme bleibt 0/10.

Die offiziellen Autoren aktualisieren nur zwei bestehende Rust-Digests und
die beiden Testquellenrecords des Archivs: 10271 verfügbare Definitionen /
769 Quellen, neun neue Unitdefinitionen gegenüber der Basis mit 10262.
Verfügbarkeit bedeutet keine Ausführung. Die Registry-Mitgliedschaft bleibt
320 Parent- + 128 Framework-Pfade, 14 Zeilen x 448, 13 Core- + ein Offline-Fall.
Alle 523 Default-Bindungen wurden vor der Aktualisierung aufgelöst, ohne
Schnittmenge mit den vier Quelldateien; Default-Bytes und 75 Selektoren /
98 Fälle bleiben unverändert. Produktpins, Updater-Helfer, Parent-Gitlink und
MRTS bleiben unverändert. Siehe die
[nativen Callerhinweise](../connector_native_tests/README.de.md) und den bestehenden
[Rust-Workspace-Change-Record](../reports/audits/change-records/CR-20261222-rust-workspace-support.de.md).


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

## Quellenstand nach SPOP-Entfernung, 2026-12-29

SPOP ist aus aktiver Ausführung und Auswahl entfernt; natives HAProxy-HTX bleibt
eines von neun kanonischen Profilen. Vollständige Abnahme bleibt **0/9**. Die alte
HAProxy-CRS-Zelle ist bis zu einer eigenen echten HTX-CRS-Qualifikation nicht
verfügbar. Alte SPOP-Ergebnisse oder Defaultfälle werden nicht übertragen.

Das aktive Legacy-Inventar wählt70 Zeilen /92 Fälle mit1015 Offlinezeilen
/2364 Fällen. Die Fallobergrenze bleibt100. Der getrennte Rust-Vertrag behält
13 Kernzeilen plus eine Offline-Überlaufzeile. Sein Quellabschluss umfasst311
Parentpfade plus124 Frameworkbindungen,435 Indizes je Zeile.16 originale native
extrahierte Definitionen bleiben erhalten;53 SPOP-Definitionen sind entfernt.
Dies sind Auswahl-/Quellfakten, keine Hostbelege. Frühere datierte Checkpoints
behalten ihre damaligen Zähler, Quellpaare und Beleggrenzen.
