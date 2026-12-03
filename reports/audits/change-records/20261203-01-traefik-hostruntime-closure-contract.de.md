# Traefik-Hostruntime- und Abschlussvertrag

**Sprache:** [English](20261203-01-traefik-hostruntime-closure-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-01-traefik-hostruntime-closure-contract |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |
| Issue oder Pull Request | Dieser Record erfasst lokale Vorbereitung vor PR-Delivery; aktueller PR-/CI-Status steht in GitHub und Abschlussbericht |
| Lieferstand | Lokale Vorbereitungsvalidierung vor PR-Delivery; aktueller PR-/CI-Status steht in GitHub und Abschlussbericht |

## Motivation und Problemstellung

Der kanonische No-CRS-Hostruntime-Writer verlangt ausdrückliche Belege für
Prozess, Konfiguration, Readiness, Interaktion, Ergebnis und Cleanup. Die
Traefik-Producer und der Collector bewahrten bisher kein vollständig gebundenes
Objekt bis zum Finalizer. Bestandene ausgewählte Fallzeilen konnten deshalb mit
einem blockierten Hostruntime-Record zusammenfallen.

Der vollständige Chat07-Abschluss benötigt außerdem eine geschlossene Sollmenge
über Hostvarianten, Modi, Protokolle und Fixtures. Das Nutzerkriterium
`NOT_EXECUTED=0` gilt für dieses vollständige Abschlussbündel. Teilprofil-Läufe
behalten ihre bisherige wahrheitsgemäße Auswahlsemantik.

## Betroffene Komponenten und Sicherheitsgrenzen

Diese Framework-Änderung umfasst die Native- und klassischen MRC1-Traefik-
Smoke-Runner, `collect-no-crs-source.py`, `no_crs_baseline.py`, den gemeinsamen
Validator `lifecycle/traefik_hostruntime.py`, das kanonische Ergebnisschema, `run-no-crs-baseline.sh`, aktive Quellbindungen und deren gezielte
Tests. Die neuen Dateien `chat07_closure.py` und
`chat07-traefik-obligations.json` definieren einen eigenen Vollabschlussvertrag.

Die Vertrauensgrenze ist die Übernahme roher Hostbeobachtungen in kanonische,
begrenzte Metadaten. Parent-Connectorimplementierung, Parent-Gitlink-Lieferung und
MRTS sind getrennte Grenzen. Dieser Framework-Diff ändert sie nicht. Der
Framework-Gitlink im Parent bleibt unverändert; MRTS bleibt read-only.

## Akzeptanzkriterien

- Die sechs Hostruntime-Dimensionen nur aus tatsächlichen Lifecycle-
  Beobachtungspunkten veröffentlichen und an kanonischen Lauf, Parent-/Framework-
  Revision, Hostprofil, Auswahl, Modus und Protokoll binden.
- Native-Erfolg folgt erst nach Prozessende, Join des Upstreamthreads, privatem
  Socket-Cleanup und Cleanup der temporären Workspaces. Klassische
  MRC1-Evidenz folgt auf Teardown sowie Sentinel-/First-Byte-Prüfung.
- Fehlende, doppelte, unsichere oder widersprüchliche Collector-Metadaten
  abweisen. Ein positives Evidenzflag darf seinen erforderlichen
  Detailbeobachtungen nicht widersprechen.
- Die gebundene Evidenz durch Finalizer und geschlossenes Ergebnisschema
  erhalten; fehlende Evidenz verhindert weiter einen Hostruntime-PASS.
- Den vollständigen Abschluss gegen seine ausdrückliche Sollidentitätsmenge und
  unabhängig vorgegebene Parent-/Framework-/MRTS-Pins prüfen. Ungelöste
  Producer-Zuordnungen, fehlende Belege, alte Pins und verpflichtendes
  `NOT_EXECUTED` verhindern den Abschluss.

Dies sind Akzeptanzkriterien für Vertrag und Instrumentierung. Echte erneute
Hostläufe und die abschließende Vollabnahme bleiben offen.

## Untersuchte Alternativen

Das Umbenennen fehlender Ausführungszustände würde Evidenzlücken verbergen. Eine
`full_catalog`-Ausführung als alle Varianten, Modi und Protokolle zu behandeln,
würde unterschiedliche Hostidentitäten vermischen. Historische Receipts unter
neuen Revisionen wiederzuverwenden, würde die Provenienz aufheben. Der gewählte
Ansatz erhält die Teilläufe und ergänzt eine gebundene Lifecycle-Projektion sowie
einen eigenen geschlossenen Vollabschlussvalidator.

## Implementierungsentscheidung

Native behält seinen Upstreamthread und verschiebt den kanonischen Erfolg bis
nach abgeschlossenem Cleanup. Native und klassisches MRC1 versuchen bei einer
Exception jeden eigenen Teardownschritt unabhängig; ein Cleanupfehler verhindert
PASS. MRC1-Threadstart, Konfigurationsstaging und Konfigurationshash-Lesen sind
durch Teardownbehandlung geschützt. Native-Cleanup nach partiellem Setup und
MRC1-Markerfehler nach Cleanup schlagen mit einem FAIL-Receipt geschlossen fehl.
MRC1 erhält alle acht Diagnosefälle und projiziert genau sechs kanonische
Case-IDs, sechs passende Transaktions-IDs und Zählung 6. Der gemeinsame Validator
akzeptiert die tatsächliche Producerausgabe und weist ungültige oder fehlende
Fälle ab. Beide Producer schreiben sechs ausdrückliche Boolesche neben
begrenzten `hostruntime_observations`. Der Collector lässt genau
einen passenden Traefik-Producer mit bekannten Feldern, variantenspezifischen
Detailmengen und konsistenten positiven Flags zu. Collector und Finalizer
verwenden dieselbe exakte variantenspezifische Prüfung in
`lifecycle/traefik_hostruntime.py`. Der Finalizer prüft die kanonische Identität
und weist direkte Native-/MRC1-Einreichungen mit widersprüchlichen positiven
Flags vor der Projektion der sechs Dimensionen nach `hostruntime_evidence` ab;
das Ergebnisschema erlaubt nur diese bekannten booleschen Properties.

Die Shell-Orchestrierung exportiert dieselbe ausdrückliche Identität an
Producer und Collector. Das gemeinsame Modul `traefik_hostruntime.py` ist in
`connector_suite/source-map.json` mit passendem aktivem Inventardigest
registriert. Aktive Quelldigests werden aktualisiert, ohne das automatische
Auswahlbudget von 100 Fällen zu erweitern; der repositoryeigene Check
`update-inventory-bindings.py --check` besteht.

Das erste Abschlussregister enthält 456 ausdrückliche Pflichtidentitäten mit
`mapping_state=unresolved`. Der Validator prüft die vollständige Sollmenge,
Revisions- und Rulesetbindung, Receipt-Hashes und erforderliche Belegdimensionen.
Strukturdispositionen werden gegen ausdrückliche Bedingungen und Receipts
geprüft. Die ungelösten Zuordnungen verhindern bewusst einen echten
Abschluss-PASS. Eine als `reviewed` bezeichnete Zeile erhält aus selbst
bescheinigten Receipts weder PASS noch strukturelles N/A: Ohne echten
Proof-Adapter bleiben beide Dispositionen BLOCKED. C-API-Nullpointer-/Count-
Pflichten verwenden die Belegebene `contract-c-api`. Der Validator hält
`production_ready` und `full_matrix_ready` auf false.

## Geänderte Dateien und Tests

Die Implementierung ändert die beiden Traefik-Runner, Collector,
Shell-Orchestrator, kanonischen Finalizer, kanonisches Ergebnisschema und aktive
Inventar-Quellbindungen. Gezielte Runner-, Collector-, Finalizer- und Shelltests
decken Cleanup-Reihenfolge, falsche oder fehlende Identität, fehlende Dimensionen,
widersprüchliche Beobachtungen und ungültige Metadaten ab. Die
Abschlussvertragstests verwenden synthetische Contract-Fixtures und prüfen
Vollständigkeit der geschlossenen Menge, doppelte Zeilen, alte Pins,
fehlende/falsche Belege, Artefaktmanipulation und Strukturdispositionen. Diese
Fixtures sind Unit-Testdaten und liefern keine Hostruntime-Attestierung.
Direkte Finalizer-Tests prüfen widersprüchliche Native- und MRC1-Lifecycle-Details.

Der repositoryeigene Generator `update-test-archive.py` erneuert nach den
Inventar-/Source-Map-Änderungen
`connector_suite/reports/testing/test-selection-archive.generated.json`. Sein
`--check` besteht. Dieses englisch/deutsche Record-Paar und die gepaarten
Indizes dokumentieren den Meilenstein.

## Befehle und Ergebnisse

Der Hauptagent beobachtete die folgenden lokalen Prüfungen während der
Vorbereitung im veränderlichen Framework-Worktree. Das Producerergebnis mit 80
Tests umfasst die finale MRC1-Diagnose-/Kanonik-Fallprojektion sowie die
Setup-/Postcleanup-Fehlerkorrekturen. Diese Prüfungen sind keine
Validierungsreceipts für einen committeten Folge-SHA.

| Befehl oder Verfahren | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Gezielte Native-/klassische MRC1-Producer-Cleanuptests mit kurzem externem `TMPDIR` | 0 | 80/80 Tests nach den finalen Producer-Integrationskorrekturen bestanden | Lokaler Worktree `t07-full-closure-20261203` |
| Gezielte Collector-Helper und direkte Finalizer-Gegenbeispiele | 0 | 24/24 Tests bestanden: 22 Collector-Tests und zwei Finalizer-Tests | Derselbe lokale Worktree |
| `python -m unittest discover -s tests/no_crs -p test_no_crs_baseline.py -q` | 0 | 96/96 Tests in 208,429 Sekunden bestanden | Derselbe lokale Worktree |
| Explizite No-CRS-Shellumgebungstests mit On-demand-Auswahl | 0 | 6 Tests bestanden | Derselbe lokale Worktree |
| `python -m unittest discover -s tests/no_crs -p test_chat07_closure.py -q` | 0 | 10/10 Tests bestanden | Derselbe lokale Worktree |
| `python -m modsecurity_connector_ci.lib.active_test_inventory --check` | 0 | Abschließende Inventar-Admission mit 100 aktiven und 2630 On-demand-Fällen nach den Producer-Cleanup-Fixes bestanden | Derselbe lokale Worktree |
| `make check-documentation` | 0 | Framework-Dokumentationsgate vor diesem Record-Update bestanden | Derselbe lokale Worktree |
| `update-inventory-bindings.py --check` | 0 | Repositoryeigener Source-Map-/Inventar-Bindungscheck bestanden | Derselbe lokale Worktree |
| `update-test-archive.py --check` | 0 | Generiertes Testauswahlarchiv entspricht seinem repositoryeigenen Generator | Derselbe lokale Worktree |
| `gitleaks dir --redact=100` auf dem gemeinsamen Modul | 0 | Lokaler Scan des gemeinsamen Moduls meldet keine Leaks | Derselbe lokale Worktree |
| `sh -n connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh` | 0 | Shellsyntax bestanden | Derselbe lokale Worktree |

Alle Befehle verwenden den konfigurierten Framework-Interpreter, ausdrücklichen
Checkout-Kontext, RTK-Wrapper und externe temporäre/Ausgabewurzeln. Der finale Implementierungs-Diffcheck bestand. Dokumentations- und
Secrets-Prüfung sind nach diesem Record-Update zu wiederholen.

### Lokaler Kandidat zur PR232-/PR220-Integration

Dieser lokale Kandidat verbindet den veröffentlichten PR232-Stand `05a6e1a2de249d18e3fb05f356f8226772ebd84f` mit dem veröffentlichten PR220-Stand `414d5b34d543606544535e25e797c5f24c1b6cd2`. Er erhält beide Collector-/Finalizer-Zweige, baut das kanonische Ergebnis einmal auf und bewahrt beide geschlossenen Hostruntime-Schemaformen unter einem `anyOf`. Die Traefik-Statusprüfung verwendet denselben Beobachtungsvalidator wie die Finalisierung; HAProxy-Receipt-Prüfung und SPOP-Observer-Beschränkungen bleiben wirksam. Die Inventarvereinigung enthält 537 Bindungen, beide zusätzlichen Quellen bei denselben 73 Offline-Einträgen und die Receipt-Quelle bei den vorhandenen zwölf aktiven Einträgen. Die Auswahl bleibt bei 80 Ausführungen/100 Fällen.

Mit Framework-Python 3.15.2 bestanden 16 gezielte Tests: sechs Traefik-Collector-Prüfungen, zwei HAProxy-Collector-Prüfungen, zwei vorhandene Traefik-Projektionen, ein neuer kanonischer Traefik-Schema-/Status-Roundtrip mit Ablehnung manipulierter Daten, zwei HAProxy-Finalizer-/Writer-Prüfungen und drei SPOP-Retention-Prüfungen. Der Roundtrip verwendet synthetische Fixtures und qualifiziert keinen lebenden Host. Dies ist ein lokaler Integrationskandidat, kein Merge in den aktuellen master und keine Veröffentlichung. Vor Auslieferung bleiben frische Masterintegration, gehostete CI und SonarQube Cloud Pflicht; der separate Chat07-Sicherheitsnachtrag liegt außerhalb der Änderungen dieses Kandidaten.

## Sicherheitsauswirkung

Diese Änderung verstärkt Evidenzübernahme und Ressourcen-Cleanup. Sie
zertifiziert keine Connectorsicherheit und behebt keine
Parent-Produkt-Schwachstelle. Negativtests prüfen fehlende Identität, fehlenden
Cleanup, widersprüchliche positive Flags, unsichere Metadaten, alte Pins und
veränderte Artefakte. Die erforderlichen Secrets-Scans führt der Hauptagent aus;
Unteragenten stellen keine Sonar-Anfragen. Ein Gitleaks-Fehlalarm auf der
Quellmapping-Zeile wurde durch eine Layoutänderung ohne Regelunterdrückung
behoben. Der lokale redigierte Scan des gemeinsamen Moduls meldete keine Leaks;
dieses Ergebnis belegt keinen gehosteten PR-Gate-Status.

## Dokumentation und Runtime-Evidenz

Dieser gepaarte Change Record ist die Leserdokumentation für den
Vertragsmeilenstein. Für diesen Folgeworktree wird kein neuer echter Hostlauf
behauptet. Historische Receipts mit Bindung an Parent `b1128971` / Framework
`b9d8d8b6` bleiben historisch und behalten ihre ursprünglichen Revisionen. Sie
werden nicht in die aktuellen Parent- oder Framework-master-Revisionen umbenannt.

## Nicht ausgeführte Prüfungen

Frische Native-/klassische MRC1-Hostläufe, ein vollständiges revisionsgleiches
Chat07-Bündel mit `NOT_EXECUTED=0`, direkter terminaler Observer-ACK-Empfang und
CRS-P3/P4-Abdeckung sind noch nicht verifiziert. Gehostete Folge-PR-Workflows,
SonarCloud-Quality-Gates auf dem exakten aktuellen Head, Dokumentationsprüfungen
nach diesem Record-Update und Lieferreview waren beim dokumentierten lokalen
Vorbereitungsmeilenstein noch offen. Der aktuelle Lieferstatus steht in GitHub
und Abschlussbericht.

## Einschränkungen und Restrisiko

Die beim Producerreview gefundenen zusätzlichen Native-/MRC1-Cleanup-Lücken
und die MRC1-Diagnose-/Kanonik-Fallanzahlinkonsistenz sind behoben und durch die
finalen 80 gezielten lokalen Tests abgedeckt. Der gemeinsame Validator akzeptiert
die tatsächliche MRC1-Producerausgabe und weist ungültige sowie fehlende Fälle
ab. Die Validierung dieser Pfade mit echten Hosts bleibt offen.

Alle 456 Vollabschluss-Producer-Zuordnungen sind ungelöst. Register und Validator
machen diese Lücken ausdrücklich sichtbar; sie liefern weder die fehlenden
Producer noch echte Hostreceipts. Bestehende Profil-Capabilitygrenzen,
Modus-/Protokollabdeckung, ACK-Beobachtung, CRS-Phasenabdeckung und abschließende
Collector-/Hostabnahme benötigen weiterhin Implementierung oder
Ausführungsevidenz. Produktionsreife oder vollständige Matrixreife wird nicht
behauptet.

## Finaler Diff- und Review-Status

Dieser Record erfasst lokale Vorbereitungsvalidierung vor PR-Delivery. Der
aktuelle PR-/CI-Status steht in GitHub und Abschlussbericht. Parent-PR #501 ist
eine getrennte Änderung in Parent-Verantwortung und liefert diese
Framework-Arbeit nicht aus. Die oben genannten lokalen Prüfungen bestanden zum
dokumentierten Meilenstein. Spätere Änderungen erfordern Abgleich, abschließende
Secrets-/Diff-/Dokumentationsprüfungen, Bindung des finalen Commits sowie
CI-/SonarCloud- und Hostabnahme auf dem aktuellen Head.

### CI- und Sonar-Nacharbeit für PR #232

Die CRS-Synchronisationsfixture kopiert jetzt `connector_suite/` zusammen mit den
übrigen Framework-Quellen. Damit ist der gemeinsame Hostruntime-Validator auch
im isolierten Checkout verfügbar. Bestehende Blöcke für Register, Identität,
Setup-Cleanup, Ergebnisabschluss und Diagnoseregeln sind aufgeteilt, um die
gemeldete kognitive Komplexität zu reduzieren. Die gemeldeten Dictionary- und
Assertion-Formen sind ohne Änderung ihrer Entscheidungen korrigiert.

Die Chat07-Root-Traversierung prüft jetzt jede POSIX-Verzeichniskomponente vor
dem Öffnen ausdrücklich. Slash, NUL und Traversierungskomponenten werden
abgewiesen; Leerzeichen, Unicode und wörtliche Backslashes bleiben unterstützt.
Der Descriptor-Cleanup behandelt auch `ValueError`: Im bisherigen Code blieb
der aktuelle Verzeichnisdescriptor offen, wenn ein Root mit NUL-Zeichen
`os.open` erreichte. Drei gezielte Regressionstests prüfen gültige Namen,
Traversierungs-/Symlink-Abweisung und die Schließung aller geöffneten
Descriptoren nach ungültiger Eingabe. Die bestehende Descriptor-Traversierung
ohne Symlink-Folgen bleibt erhalten.

Unter Python 3.15.2 bestanden alle 13 Chat07-Tests, die korrigierten
CRS-Fixturetests und beide direkten Native-/MRC1-Hostruntime-Projektionstests.
Der erste gezielte Lauf mit 123 Tests meldete drei Fehlschläge und einen Fehler
in drei unveränderten Native-Tests; dieselben Ergebnisse reproduzierten sich
mit dem ursprünglichen Runner-Code. Sie hängen von lokalen Unix-Socket-Rechten,
Verzeichnisidentität und den Rechten gemeinsamer temporärer Verzeichnisse ab.
Ein anschließender Lauf mit 43 Tests meldete zwei Unix-Socket-Berechtigungsfehler;
die übrigen Tests bestanden. Diese Läufe sind keine vollständige Suite-PASS-Aussage.

Der Nutzer hat lokales RTK und lokalen Sonar für diese Nacharbeit ausgenommen.
Frische gehostete CI- und SonarCloud-Prüfungen bleiben für den resultierenden
PR-Head erforderlich. Es werden weder neue Hostruntime-Evidenz noch ein
abgeschlossener Chat07-Vollabschluss behauptet.

### Prüfung der master-Integration

Framework-master `4113b27f` ist in diese Nacharbeit integriert. Die kanonischen
Generatoren gleichen Inventar und Archiv ab und erhalten dabei alle 80 aktiven
Ausführungen und 100 ausgewählten Fälle. Die Apache-Off-Proof-Validierung und
First-Byte-Diagnoseerfassung aus master bleiben gemeinsam mit der
Native-/MRC1-Hostruntime-Projektion des PR erhalten. Acht bestehende
Quellbindungen erhalten aktualisierte Hashes.

Der zusammengeführte Stand bestand 41 gezielte Tests unter Python 3.15.2 für
Chat07-Root-Validierung und Descriptor-Cleanup, Native-/MRC1-Cleanup und
Projektion, Apache-Off-Proof-Identität, Inventarpflege, First-Byte-Diagnoseerfassung
und Exit-Priorität sowie die CRS-Synchronisationsfixture. Beide Prüfungen der
kanonisch generierten Dateien, die Prüfung des No-CRS-Katalogs mit 169 Fällen,
die Framework-Vertragskatalogprüfung, Shell-Syntaxprüfung und alle vier
Dokumentationsprüfungen bestanden. Diese lokalen Prüfungen ersetzen weder die
geforderten gehosteten CI- und SonarCloud-Gates auf dem aktuellen Head noch
belegen sie neue Hostruntime-Evidenz.

### Unabhängige Chat07-Artefaktautorität

Der aktuelle Integrationsbezug für Framework-master ist
`41550612021f2141d1c7b7a400299dd12a5a9e23` einschließlich der geprüften
HAProxy-Receipt-Änderungen aus PR #220. Der vorbereitete Kandidat erhält das
kombinierte HAProxy-/Traefik-Verhalten von Collector, Schema und Finalizer.

SonarCloud markierte neun Findings auf PR-Head
`05a6e1a2de249d18e3fb05f356f8226772ebd84f` als behoben; S8707 blieb beim
Öffnen des Chat07-Roots offen. Chat07 verlangt jetzt ein unabhängig
konfiguriertes `BUILD_ROOT` als Artefaktautorität. Diese Autorität und der
ausgewählte `--artifact-root` verwenden die bestehende rein lesende
`approved_runtime_root`-Validierung. Das ausgewählte Verzeichnis muss der
Autorität entsprechen oder darunter liegen; ähnlich benannte
Geschwisterverzeichnisse werden abgewiesen. Dabei gilt die vorhandene Policy
für externe Roots, Eigentümer, Rechte und konfigurierte Runtime-Anker.

Damit wird der CLI-Vertrag enger: Aufrufer müssen `BUILD_ROOT` getrennt
konfigurieren und das ausgewählte Artefaktverzeichnis innerhalb dieses
autorisierten Bereichs ablegen. Leerzeichen, Unicode und wörtliche Backslashes
bleiben darin gültig. Der geprüfte Pfad geht in den bestehenden Descriptor-Walk
ohne Symlink-Folgen; die Prüfung relativer Artefaktpfade, regulärer Dateien,
Größenlimits und SHA-256-Bindung gilt weiter. NUL-Eingaben werden vor dem Öffnen
eines Verzeichnisses abgewiesen; Fehler beim Öffnen schließen weiterhin alle
erworbenen Descriptoren.

Alle 17 Chat07-Tests bestanden unter Python 3.15.2, einschließlich fehlender
Autorität, äußerer Roots und Geschwisterpräfixe, Symlink-Abweisung, unterstützter
POSIX-Namen, NUL-Abweisung und Cleanup nach `OSError` sowie `ValueError`.
Die kanonischen Inventar- und Archivprüfungen und alle vier
Dokumentationsprüfungen bestanden. Chat07-Tests bleiben retained/on-demand;
aktive Auswahlen bleiben unverändert. Der neu veröffentlichte Head benötigt
weiterhin ein eigenes gehostetes CI- und SonarCloud-Ergebnis einschließlich
null offener neuer Findings. Zusätzliche Hostruntime-Evidenz wird nicht behauptet.
