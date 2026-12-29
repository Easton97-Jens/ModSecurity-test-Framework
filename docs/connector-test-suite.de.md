# Test-Ownership und Framework-Schnittstelle

**Sprache:** [English](connector-test-suite.md) | Deutsch

Das Framework besitzt Common- und Connector-Tests, Fixtures, Fehlermodule,
Testadapter, Auswahl und Inventare, Bereitstellung, Orchestrierung, Erfassung,
Korrelation, Validierung und Reportgeneratoren. Dazu gehören Prüfungen der
Connector-Makefiles, Workflows und Repository-Verträge.

Der Connector besitzt produktiven Common- und Connector-Code, Module, Services,
Response-Companions, Konfiguration, Build-Abhängigkeiten, Installation,
Paketierung und Deployment. Root-/Komponenten-Make-Targets und CI-Einstiege
rufen das gepinnte Framework auf. Die Produktpfade sind Apache, NGINX, HAProxy HTX und gepatchtes lighttpd. Produktive Regelauswahl verlangt eine explizite Regeldatei.

Die Abhängigkeit verläuft Connector → Framework. Das Framework besitzt kein
Connector-Submodule. `tools/MRTS` hat eine eigene gepinnte Quell- und Integrationsgrenze.

## Quellen- und Auswahlverträge

`TEST_ROOT` wählt den Framework-Checkout. `CONNECTOR_ROOT` wählt den
Produktcheckout, und `CONNECTOR_REVISION` muss seinem exakten Git-HEAD entsprechen.
`CONNECTOR_TEST_PROFILE` wählt das Profil. `CONNECTOR_TEST_OUTPUT_ROOT`
muss außerhalb beider Checkouts mit vertrauenswürdigen Vorfahren ohne Symlinks
bereits existieren. Connector-Tests weisen fehlende oder ungültige Produkteingaben
ab. Reine Framework-Selbsttests verwenden ihren eigenen Quellkontext.

Auswahlautorität ist
`connector_suite/config/testing/active-cases.json`. Die Inventarzulassung weist
mehr als 100 Standardfälle ab. Die aktuellen Standard- und On-Demand-Zahlen
stehen im gewählten Inventar. Definitionen, ausgewählte Fälle, Ausführungen und
beobachtete Läufe sind unterschiedliche Größen. Ein Wiederholungsversuch gehört
zum selben Fall. Archivierte Einträge verlangen explizite On-Demand-Auswahl.

### Beobachtetes Host-Verhalten priorisieren

Das standardmäßige No-CRS-Inventar enthält je Host zwei Smoke-Fälle:
eine erlaubte und eine blockierte Anfrage. NGINX nutzt das native H1-Modul
über den normalen isolierten Host-Runner. Das ist getrennt von der
geschützten NGINX-Exact-Head-Suite für den Log-Callback. Im Parent-Checkout
wählt `make test-no-crs` den No-CRS-Lauf aus,
`make test-host-smoke` nur die vier Smoke-Ausführungen mit Anfragen und
`make runtime-smoke-nginx` nur die beiden NGINX-Fälle. Der reine Host-Lauf
prüft nach einem Einzelfehler die verbleibenden Hosts weiter; die Regeln
für Fehler und übersprungene Tests bleiben unverändert. Beides ist kein
Nachweis für P2–P4 oder Produktionsreife.

Der native Gesamtlauf ist eine Abnahme, kein Smoke-Bericht. Er verlangt eine
frische Lauf-ID und alle vier unterschiedlichen nativen Connectoren. Ein fehlender,
nicht ausgeführter, übersprungener, blockierter, abgebrochener oder veralteter
**Pflichtfall** verhindert die Abnahme. Nach den Host-Läufen werden die
kanonischen Nachweise und der gemeinsame Vier-Connector-Kern geprüft.
Nicht gewählte Katalogeinträge und historische Berichte bleiben getrennt
und zählen nicht als Abdeckung dieses Laufs.

Zwei interne Prüfungen bleiben verfügbar, laufen aber nicht mehr im
Standard: eine synthetische HAProxy/SPOP-Beobachtung und das historische
Konfigurations-Ledger. Im oben beschriebenen Connector-Kontext
lassen sie sich mit `--on-demand --execution offline.haproxy-spop-observation`
bzw. `--on-demand --execution offline.configuration-ledger` auswählen.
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
Ausgabe. Quellrouten von Make, CI/Actions, Python, nativem C/C++, Go und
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
| `environment_missing` | Übersprungen, `BLOCKED`/`NOT_EXECUTABLE`, oder auf diesem Host fehlt ein Werkzeug, ein Recht, eine private Evidenzwurzel oder ein Pfad außerhalb beider Checkouts. | Voraussetzung bereitstellen, wo der Test zählt. |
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
leere vorgeschriebene Ergebnismengen lassen den Lauf scheitern.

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

## Regressionsrouten für gehaltene Antworten

Die kompilierten Spezialmodule `test_runtime_response_observation_policy`,
`test_nginx_native_intervention_chain`, `test_nginx_native_logging` und
`test_nginx_response_transport_cancel` führen ausgewählte tatsächliche
Produktfunktionen mit kontrollierten Native-/Stdio-/Host-Schnittstellen aus.
Die Response-Policy-Fixture erfasst wirklich serialisiertes JSONL samt
Transportstatus null und erhält große/ausgenommene/ungültige/native
Fehlerkontrollen. Die Abbruch-Fixture verlangt unabhängige Host-Transportbelege,
erhält frühere native Ursachen und erfindet keine Responsephasen für Cleanup.

Diese Module ausdrücklich mit `ON_DEMAND_TESTS=1` sowie ausgewählten
Connector-/Frameworkpfaden und Revisionen aufrufen. Das maßgebliche
Standardinventar bestimmt weiterhin alle Standardausführungen und Fälle;
das generierte Archiv beschreibt Spezialtests, ohne sie zu aktivieren.
Kompilierte Schnittstellentests ersetzen keine physischen H1/H2/H3-Nachbar-,
Backend-Isolations- oder Lastprüfungen auf passenden echten Hosts.

## Native Held-Response- und Request-Spool-Laufzeitrouten

Der optionale Framework-Runner startet einen frischen eigenen Loopback-Host aus
übergebenen kompatiblen Binärdateien; er installiert oder baut keinen Proxy.
Das geprüfte Framework-Python, beide Roots/Revisionen, `PYTHONPATH`,
`VERIFIED_RUN_ROOT` und der SDK-Bibliothekspfad werden über den bestehenden
Ausführungsvertrag gesetzt. Die Ausgabe muss ein neues Verzeichnis unter dem
geprüften externen Root ohne Symlink-Vorfahren sein. Apache und NGINX benötigen
den vorhandenen Root-Master-/Nicht-Root-Worker-Preflight. Private Logs bleiben
für Worker gesperrt; Apaches Worker besitzt seinen eigenen Ereignissink.
Bestehende Ausgaben werden nie gelöscht. Exit 77 bedeutet Voraussetzung blockiert.

```sh
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector nginx --host-binary "$NGINX_BINARY" --module "$NGINX_MODULE" \
  --output "$VERIFIED_RUN_ROOT/held-nginx-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector apache --host-binary "$HTTPD_BINARY" --module "$APACHE_MODULE" \
  --modules-dir "$HTTPD_MODULES_DIR" --output "$VERIFIED_RUN_ROOT/held-apache-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_held_response_run \
  --connector haproxy --host-binary "$HAPROXY_BINARY" \
  --output "$VERIFIED_RUN_ROOT/held-htx-run-1"
"$FRAMEWORK_PYTHON" -P -B -m modsecurity_test_framework.runners.native_request_spool_run \
  --host-binary "$HAPROXY_BINARY" --curl "$HTTP2_CURL" \
  --output "$VERIFIED_RUN_ROOT/htx-spool-run-1"
```

Die Held-Route prüft Safe/Strict/Off über H1, Originalbody und Safe-Folgeanfrage
auf demselben Socket. Der rohe H2-Beleg hält einen bekannten Nachbarrequest am
Backend: Safe beendet beide Streams und eine Folgeanfrage auf derselben
Verbindung; Strict muss die physische Verbindung ohne Held-Header/-Body
schließen. RST_STREAM, GOAWAY oder Timeout allein reichen nie. Frische isolierte
Regelereignisse müssen Modus, EOS, Held-Zustand und sichtbaren Status bestätigen.
H1 wird vor H2 erfasst; getrennte Transaktions-IDs binden beide Aktionen. EOF
oder Reset mitten im H2-Frame ergibt keinen erfolgreichen Held-Schließbeleg.

Die HTX-Route verwendet fest `tune.bufsize=65536`: Content-Length/Chunked-Replay
mit 32 KiB, 96 KiB, 512 KiB und 2 MiB; gehaltener Präfix vor P2; kein Backend-
Zugang vor Allow/nach Deny; Trailer, 100-continue, zwanzig Halbabschlüsse, H2,
Disconnect-/408-Cleanup, ungelinkte 0600-CLOEXEC-Spool-Dateien und gesunde
Folgeanfrage. Jede Wiederholung hat einen eigenen Requestpfad. Ein Backend-
Fence nach Deny verlangt die eigene aktuelle Anwendungskennung in einer
Bestätigungsantwort und prüft dann den gesamten Verbindungszähler; auch ein Connect ohne Header bleibt sichtbar.
Das korrelierte P2-Ereignis ist eine Engine-Entscheidung ohne
beobachtete Hostaktion. Tatsächlicher Client-403 und fehlender Backendzugang
liefern den separaten Hostnachweis. Receipts enthalten Binär-/Runnerhashes,
ausgewählte Basisrevisionen und Kontrollergebnisse.

Sechzehn Negativmethoden in `test_native_held_response.py` ergänzen vierzig
ausdrücklich aufgeführte Funktionsfälle im autoritativen Inventar. Die gesamte
Standardauswahl umfasst sechsundsechzig Ausführungen/einhundert expandierte
Fälle am unveränderten Hundert-Fälle-Limit. Bestehende Common-/Quick-CI-
Routen wählen sie aus demselben Inventar; kein automatischer On-demand-Bypass
wird ergänzt. Diese Methoden können keinen Host zertifizieren. HTTP/3, native
Response-Fehler, CRS, Stabilität, Leistung und die nicht privilegierte lighttpd-
Namespace-Route benötigen jeweils eigene Nachweise. Diese Runner ersetzen
keinen blockierten lighttpd-Launcher durch Root oder einen anderen Connector.
