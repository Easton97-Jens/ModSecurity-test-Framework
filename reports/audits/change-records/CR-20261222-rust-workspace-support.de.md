# Root-Rust-Workspace, native NGINX-Nachweise und aktuelles SDK

**Sprache:** [English](CR-20261222-rust-workspace-support.md) | Deutsch

**HAProxy-Quellvorbereitung für zwei originale P1-Fälle, 2026-12-28**

An Framework-Basis `69c8346b955e93ac0c97f53204835c4a3aa93e67` akzeptiert der neue
Caller auf Abruf `connector_native_tests/haproxy_catalog.py` genau Original
`no-crs-baseline/deny_header_marker_403.yaml` und
`no-crs-baseline/deny_with_alternative_status.yaml`. Originale YAML-/Regel-/Request-/
Erwartungsbytes bleiben gleich. Vorhandener Originalfall-Loader, Preamble,
Auditmakro-Materialisierung und Assertionshelper prüfen native Regeln 1100001/
1100002, Client 403/429, Auditmeldungen und Bodybeleg. HAProxy-Accessrecords mit
Methode/URI ordnen tatsächliche Stream-IDs ohne zusätzlichen Korrelationsheader
zu; originales P1/P5, genau ein Cleanup und null Origin-Anfragen sind Pflicht.

Ein echtes RED beobachtet falsche Fixtureregeln und eine ignorierte originale
Auditerwartung. Dieselben archivierten Testbytes bestehen nach Verdrahtung
originaler Materialisierung und Assertions. Zusätzliche funktionale Guards
prüfen echten HTTP-Wire-Serializer/-Parser, unvollständiges Framing, native
Hashes/Identität/Phase/Aktion/Cleanup, Originalquell-Nachprüfungen und Verweigerung
von Buffered-P2 vor nativer Vorbereitung. Diese synthetischen Unitbeobachtungen
sind kein nativer Hostbeleg. Der vorhandene Direct-Caller extrahiert nur
Build-/SDK-/Compiler-/Preflight-Vorbereitung; seine Fälle und Kontrollen bleiben.

Der neue Producer wird vom breiten nativen Quelldigest konsumiert und im Rust-
Quellenpool registriert. Der offizielle Metadatenautor aktualisiert den neuen
Slot und die geänderte Direct-Vorbereitungsquelle; zugehörige Quellenzahlguards
und das offizielle Spezialistenarchiv werden gepflegt. Default-IDs, Selektoren,
Quoten, gemeinsame Kataloghelper, andere Connectoren, Parentquellen/-Locks/-Pins/
-Gitlink und MRTS bleiben gleich. Es gibt keine Sicherheitsbehebung oder neue
Bewertung.

Dies ist Quellvorbereitung. Aktuelle Stock-3.2.28-Quellen/-Archiv sind durch den
Koordinator unter dem unveränderten vorhandenen Pin bereitgestellt; frische Builds
und tatsächliche Hostabnahme mit beiden physischen Compilern warten auf
Koordinator-GREEN/Freeze/GO. Frühere 3.2.26-Receipts qualifizieren 3.2.28 nicht.
Strict, Multithread-/CPU-Worker-/Reload, Buffered-P2 und vollständige Profilabnahme
bleiben offen. Kein Worker-Commit/Push/PR oder Merge findet statt. EN/DE-Dokumentation
des nativen Callers hält explizite CLI und Beleggrenze fest. Gemessene Coverage ist
nicht verfügbar; es wird kein Prozentwert behauptet.

**Qualifikation der Apache-Pass-through-Singletons, c98/fac1d0, 2026-12-28**

Der Caller akzeptiert zusätzlich genau ein Original
`response/body/response_body_pass.yaml` oder
`negative-pass-through/v3_request_headers_names_pass_no_match.yaml`. Jedes behält
`GET /`, ursprüngliche Regel 2701/P4 oder 3362/P1, Header, HTTP-200-/Body-Erwartungen
und optionale Regel-ID-Semantik. Beide erhalten weder No-CRS-Preamble, Auditpfade,
künstliche Auditdatei noch erfundenes `expect.rule_id`: Der Bodyfall behält
`rule_id: none`, beim Headernamenfall fehlt es; Preamble/Auditpfade bleiben `None`.
Materialisierung und tatsächliche Auditassertions des Baseline-Trios bleiben
unverändert. Responsebody-Pass-through ist qualifiziert; Blocking bleibt unbelegt.

Zwei minimale native Hooks wählen Backendhandler und zusätzliche
Proxykonfiguration; Defaults bleiben exakter Echohandler und leere Konfiguration.
Nur Singleton-Auswahl ergänzt `ProxyPassMatch "^/$"` zum eigenen Backend. Dieses
liefert das originale `core.response_body(document)` mit 200, `text/plain` und
korrekter Länge und protokolliert genau ein tatsächliches `GET /`. Readiness bleibt
statisch `/allow` und eine getrennte native Transaktion. Unveränderter
Common-Validator und ursprünglicher Assertionhelper prüfen beide TX; Apache-lokale
optionale Auditprotokollierung bedient Pass-Fälle ohne Änderung gemeinsamer Helfer
oder Original-YAMLs.

Ein echter RED zeigt zuerst unerwünschte Baseline-Preamble-Bytes in beiden
Singleton-Regelsätzen. GREEN prüft exakte Originalmaterialisierung, echte
Loopback-Backendbytes und Framing, ursprüngliche Assertions, getrennte Native-IDs
und bestehenden Cleanup. Apache-Guards 24, sieben ausgewählte gemeinsame
Katalogregressionen und vorhandenes Ruff bestehen. Der offizielle Autor erneuert
nur die beiden bestehenden Apache-Quelldigests; der offizielle Generator
aktualisiert das bestehende Guardarchiv. Keine Workflow-, Defaultquoten-,
Sharedvalidator-, Parentprodukt-, SDK- oder Pinänderung.

Die Vorbereitung begann an Framework 33b12d4 /Parent c98. Der geprüfte
Laufzeitkandidat, Parent `c98c04594a88a4ab64a206f213bf32b63565b4e3` mit ausdrücklich
ausgewähltem Framework `fac1d0167c74c33ebc1f66efaaae49778296a62b`, besteht acht
tatsächliche Apache 2.4.72-Prefork-H1-/libModSecurity 3.0.19-Kohorten: beide Singletons
einzeln, Baseline3 und Legacy47 je physischem Rust 1.100.1 /1.90.0. Fünf einzigartige
Original-YAMLs ergeben zehn Originalausführungen neben 94 Legacyprüfungen. Diese
104 Fallprüfungen und sechs getrennte Readinessanfragen ergeben 110 tatsächliche
HTTP-Anfragen, 104 native TX, 476 Events, 104 normale Cleanups und 64 Startkontrollen.
Jeder Singleton hat 2 TX/
10 Events und genau ein Backend-`GET /`; jede Baselinelane hat 4 TX/15 Events; jede
Legacylane hat 47 HTTP/44 TX/203 Events.

Die qualifizierten A450-/C897-Module stammen aus zwei unabhängigen neuen
Cachekopien, ohne Hardlinks zu alten Dateien oder Cargoaufrufe in versiegelten
alten Targets. Alle acht normalen Offline-/Locked-Cargoaufrufe liefern keine
Compilezeilen; tatsächliche physische Tools, c98-/Lock-/ABI-/SDK-/Headerinputs,
Produzenten und Modulbytes bleiben vorher/nachher gleich. Das sind Läufe mit
Artefaktwiederverwendung ohne Frischbauaussage. Originale Clientrohbodys und
Baseline3-Auditbytes sind gesichert. Legacybodys werden live geprüft; gespeicherte
Legacyantworten enthalten nur Status, Länge und Framing. Native-IDs bestimmen bei
jedem Singleton den tatsächlichen Originalexecutor unter zwei beobachteten Workern.
Acht Master, 20 beobachtete Worker und acht CLI-Gruppen fehlen; acht Projektionen
sind nach normalem SIGWINCH /Exit 0 entfernt, verbleibende eigene Prozesse null.

Native-Verifikation `24-final-native-verification.json` und das versiegelte
503-Einträge-Manifest `25-final-native-artifact-manifest.json`, SHA256
`831392f2ca0a17376c803023cf26e28b02787e38411bbc7ba843236893bc729e`, erhalten
tatsächliche Quellen-/Tool-/Header-/Artefakt-/Client-/Backend-/Cleanup-Bindungen.
Quellen- und unabhängiger Readercutoff sind 2026-12-28T16:30:07.926212Z /
16:30:24.175533Z. Frühere c98/970c90-Ergebnisse und beide ursprünglichen
BLOCKED-/FAIL-Versuche behalten ihre Quellenbindung und ihr Ergebnis. Dieses
Entwicklungspaar qualifiziert nicht den unveränderten aufgezeichneten
Framework-Pin `42f34b33`. System-PCRE liegt weiterhin außerhalb des vollständigen
SDK-Prefix; vollständige SDK-Abhängigkeitsschließung bleibt unbelegt. Coverage bleibt
ungemessen und Vollprofilabnahme bei 0/10. Spätere reine Readercommits erhalten die
c98/fac1d0-Laufzeitbindung.

**Vorbereitung ursprünglicher Apache-Fälle, 2026-12-28**

Der getrennte On-Demand-Apache-Katalogcaller wählt die unveränderten Baseline-YAMLs
Header403, alternativer429 und Body403. Regeln1100001/1100002/1100101, originale
HTTP-Eingaben, kanonisches Preamble und tatsächliche Auditassertions bleiben
erhalten. Der bisherige Prefork-Caller behält seine47 Fälle, Kontrollen und die
600-Sekunden-Grenze; seine Vorbereitungs-, Rules-/Docroot- und Finalizer-/CLI-Hooks
werden zur Wiederverwendung ausgegliedert.

Der Katalog nutzt ursprünglichen gemeinsamen Loader, Materialisierer, nativen
Ereignisvalidator und Assertionhelper. Identische Originalregelblöcke teilen ein
gerendertes Ruleset. Das Rendern geschieht unter einem Root-kontrollierten
Outputroot; unveränderte Rulesbytes gelangen danach ins private Runnerverzeichnis.
Nur bestehende Worker-State-/Auditpfade erhalten Worker-Ownership. Nach Hostende
werden tatsächliche Auditbytes privat gesichert, bevor die Workerprojektion
entfernt wird. Audit ist Laufzeitausgabe. Statische Quellenbindungen umfassen
Originale, Preamble, Assertioncode und erzeugte Rules/Config. Eine zusätzliche
Readiness-Transaktion bleibt von den drei Originalen getrennt; protokollierte
Native-IDs unterscheiden beobachtete Worker von tatsächlich ausführenden Workern.

Fokussierte Guards prüfen reale Materialisierung und erhaltene Audit-/HTTP-/Native-
Assertions ohne nativen Hoststart. Die neue native Pythonquelle gehört zum breiten
Common-Digest und wird im vorhandenen Rust-Quellenpool deklariert; der offizielle
Bindingautor aktualisiert legitim geänderte Slots. Core-/Standardauswahl, gemeinsame
Validatoren, Parentquellen und Pins sowie MRTS bleiben unverändert. Am damaligen
Vorbereitungscheckpoint belegten die Guards keine Hostabnahme. Die nachfolgenden
Kohorten am geprüften Kandidaten stehen unten mit tatsächlicher Buildherkunft.
Im installierten Framework-Python fehlt das Coverage-Paket; es wird kein gemessener
Coverageprozentsatz behauptet.

**Gezielte Audit-Ausgabevorbereitung nach dem ersten tatsächlichen Hostversuch**

Der erste Versuch an Framework 43642ee7 behält einen erfolgreichen frischen
Build, war aber vor Hoststart blockiert: Native-Child-Umask0077 maskierte öffentliche
Fixtureverzeichnisse. Die Aufrufkorrektur verwendet den normalen0022 und erhält
explizite private Ausgabemodi. Ihr Retry beobachtete physisch HTTP403/429/403 und
scheiterte danach am unveränderten strengen Audit-Capture, weil die Fixture den
erforderlichen Dateimodus nicht vorbereitet hatte. Alle drei Originalergebnisse
bleiben NOT_VERIFIED; ursprüngliche BLOCKED-/FAIL-Belege bleiben unverändert.

Die enge Korrektur bereitet exklusiv eine leere0600-Auditausgabedatei vor, erst
nachdem der unveränderte Materialisierer den zunächst fehlenden Auditpfad akzeptiert
hat. Der tatsächliche SDK-Writer liefert die folgenden Bytes. Originalregeln,
Preamble, HTTP-Eingaben, Auditassertions, Ausgabeleser und Source-/Input-Unterscheidung
bleiben unverändert. Ein funktionaler RED reproduziert die fehlende vorbereitete
Datei; der korrigierte Guard prüft zuerst reales Rendern und dann die leere0600-
Ausgabe. Die nachfolgenden erfolgreichen Kohorten ändern kein früheres Ergebnis.

**Historische Apache-Original- und Legacyergebnisse, c98/970c90, 2026-12-28**

Alle vier tatsächlichen Apache 2.4.72-Prefork-H1-/libModSecurity 3.0.19-Kohorten
bestehen an Parent `c98c04594a88a4ab64a206f213bf32b63565b4e3` und ausdrücklich
ausgewähltem Framework `970c90ae28d6c500828034aed6fe9beb76ca2ed5`. Jeder physische
Compiler, Rust 1.100.1 und Rust 1.90.0, führt die drei unveränderten alten YAMLs mit
nativen Regeln 1100001/P1/403,1100002/P1/429 und 1100101/P2/403, originalen
HTTP-Eingaben, Preamble und tatsächlichen Auditassertions aus. Jede Originallane
ergänzt eine getrennt identifizierte Readinessanfrage: Drei einzigartige YAMLs
ergeben sechs Originalausführungen über zwei Compiler, acht TX mit acht normalen
Cleanups und 30 Events einschließlich Readiness. Jede unveränderte Legacykohorte
besteht 47 HTTP-Prüfungen / 44 TX / 203 Events, zusammen 94 / 88 / 406. Kombiniert sind
das 100 Fallprüfungen, 102 tatsächliche Clientanfragen, 96 TX mit 96 normalen Cleanups,
436 Events und 32 Startkontrollen.

Stable verwendet den tatsächlichen frischen c98-Build aus dem erhaltenen
Retry1-Target für Originale und Legacy wieder, Modul-SHA256
`a4509f032fcc4962e2b4be7d298803ccaf508852f01ac97feeb8e98729027345`.
Parent-Rust-/Lock-/ABI-, SDK- und physische Compilerinputs bleiben vorher/nachher
gleich. MSRV baut zunächst mit physischem Rust 1.90.0 im eigenen zuvor leeren
Target: 35 Compilezeilen erzeugen
`c897cf0b29d58bc6d8f451b416baa65c3ca721836aca51be0dfc2b897c2d4cef`;
seine Legacykohorte verwendet dieses Artefakt wieder. Der normale
Offline-/Locked-Cargoaufruf läuft je Kohorte; Wiederverwendungsläufe haben keine
Compilezeilen. Das sind vier Hostkohorten mit ausdrücklich dokumentierter
Artefaktwiederverwendung und keine vier frischen Produktbuilds.

Originallanes sichern tatsächliche Clientbody- und Auditbytes; Legacybodys werden
live geprüft, während gespeicherte Legacybelege Status, Länge und Framing ohne
Rohbody- oder Auditarchiv enthalten. Protokollierte Native-IDs bestimmen tatsächlich
ausführende Worker. Alle vier Master und 12 beobachteten Worker fehlen nach normalem
SIGWINCH /Master-Exit 0; alle Projektionen sind entfernt, verbleibende eigene
Prozesse null. Das unveränderliche 420-Dateien-Native-Bundle enthält die abschließende
Verifikation `43-final-native-verification.json` und das Artefaktmanifest
`44-final-native-artifact-manifest.json` (SHA256
`9ea567998042b75282eae246124280ecaabfd56d4612826fa9f1fef77fe04e3a`). Sein letzter
Parent-Produktlesecutoff ist 2026-12-28T15:23:18.784257+00:00. Frühere BLOCKED- und
FAIL-/NOT_VERIFIED-Belege bleiben unverändert.

Dieses ausdrücklich ausgewählte Entwicklungspaar qualifiziert nicht Parents
unveränderten aufgezeichneten Framework-Pin
`42f34b33aeec5751ebc6829edf23996f11f3d23f`. Das vorhandene SDK mappt System-PCRE
außerhalb seines vollständigen Prefix; die vollständige SDK-Abhängigkeitsschließung
bleibt unbelegt. Coverage bleibt ungemessen; Vollprofilabnahme bleibt 0/10. Am
Runtime-Frameworkhead 970c90 bestehen Common 52323821042, Connector-Vertrag 52323820886
und Lint 52323820828. Parent c98-Rust-CI besteht; seine zwei getrennt aufgezeichneten
Integrationsgates bleiben FAIL. Diese drei Framework-CI-Ergebnisse belegen kein
allgemeines Quality Gate und keine Vollprofilabnahme. Spätere Readercommits erhalten
die ursprüngliche Laufzeitquellenbindung c98/970c90 dieses Checkpoints.

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-rust-workspace-support |
| UTC-Datum | 2026-12-22 |
| Framework-Basis-Revision | `1fdfcf412bb6bbedf88e423876d75ff4a1e1e5a3` |

## Motivation und Problemstellung

Parent-Root-Rust-Workspace mit echten inventargebundenen Receipts unterstützen,
offizielles GitHub-libModSecurity v3.0.19 bereitstellen und das echte native Rust-
NGINX-Modul in einer getrennt ausgewählten Host-Lane prüfen. Gesamtmigration
bleibt offen; Standardinventar-Auswahl bleibt unverändert.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework besitzt Checkout-Erkennung, Receipt-Parser, Supervision, wiederverwendbare
Host-Ausführung und Common-Nachweisprüfung. Parent besitzt Connector-Implementierung
und Promotion. Framework-Gitlink und Revisionspins in Parent bleiben unverändert;
MRTS bleibt uninitialisiert/read-only. Beide Repositories besitzen eigene Entwurfs-
PRs mit Basis rust; Merge-Autorisierung folgt daraus nicht.

## Akzeptanzkriterien

Exakte Checkout-/Revisions-/Quellbindungen, vollständige eindeutige Testinventare,
Doctests je Paket und Fehler-/Ignored-/Filtered-Ergebnisse erhalten. Private
getrennte Logs und beaufsichtigten Prozess-Cleanup erhalten. Native Nachweise
verlangen echtes DSO-Laden, privilegiengetrennte Worker vor/nach Reload, tatsächliche
HTTP-Ergebnisse, erneute Quellen-/Artefakt-/Eingabebindungen und geordnete Ereignis-/
Lifecycle-Prüfungen.

## Untersuchte Alternativen

Synthetische Cargo-Ereignisse belegen keine ausgeführten Testidentitäten. Rustdoc-
Listing und Pretty-Ausgabe unterscheiden bekannte Compile-fail-/Should-panic-
Zusätze; nur diese exakt vorhandenen Inventaridentitäten zuordnen. Eine native
Host-Lane ersetzt oder erweitert die Standardsuite nicht stillschweigend.

## Implementierungsentscheidung

Root-Cargo-Dateien haben Vorrang vor einem vollständigen Legacy-Paar. Receipt-
Schema 2 verwendet task-lokales nextest 0.9.154, vollständiges Inventar/eindeutige
Testergebnisse und separates Rustdoc-Listing/Ausführen jedes Doctest-Pakets.
Fehlende, fremde, doppelte oder mehrdeutige Tests bleiben Fehler; Ignored/Filtered
bleiben blockiert. Prozessgruppen-Supervisor, getrennte Streams und gemeinsames
600-Sekunden-Budget werden wiederverwendet.

`nginx_native.py` wählt ausdrücklich externe NGINX-Quellen/-Build und SDK-Pfade,
trennt Cargo-Targets nach ABI und verwendet die bestehende Host-Preflight im
selben Kontext. Verlangt werden Root-Master, echte nobody/nogroup-Worker, chown,
öffentliche Fixture, Worker-Zustand, verweigerte private Dateien und Loopback-
Listener. Keine Selbsterhöhung. Nach Timeout bleibt ein getrennt begrenzter Teardown.

Das native Receipt prüft nach Shutdown beide Quellbindungen, drei Artefakte,
generierte Konfiguration/Regeln und Ereignisnachweise erneut. Bestehende Common-
FNV-Projektion wird unverändert nach `modsecurity_test_framework/event_integrity.py`
ausgelagert und von lighttpd/NGINX geteilt. Vertrauenswürdige Run-ID, echte Worker-
IDs, Hashes/Vorgänger, Transaktionssequenz, erlaubte P1-P4/EOS und genau ein
normaler Logging-/Cleanup-Abschluss werden validiert. Strict-Client-Trunkierung
bleibt von einem unbeobachteten Transport-Reset/-Abort-Ereignis getrennt.

## Geänderte Dateien und Tests

Checkout-/Workspace-Helfer, rust_invoke/rust_receipts, gemeinsame Supervision und
Regressionen; neue native NGINX-CLI/-Guards, gemeinsame Ereignisprojektion und
kleiner lighttpd-Import-Refactor; offizielle SDK-Pins/-Fixtures; zweisprachige
Testsuite-/Variablen-/Native-README-Dokumentation und dieses eine Change-Record-
Paar. Bestehendes test-common ergänzt reine Receipt-/Native-Guards. Vorhandene
Inventar-/Archivgeneratoren bleiben Quelle der generierten Bindungen.

## Befehle und Ergebnisse

Durchgehend RTK, Framework-Python 3.15.2 und externe Task-Verzeichnisse verwendet.
42 gezielte Layout-/Receipt-/Prozess-/Native-Regressionen bestanden (222), darunter
zwei neue positive/negative Rustdoc-Zusatzfälle. Neun Native-Guards bestanden
ohne Parent-Auswahl (218). Sechs bestehende Common-/lighttpd-Auswahl-/Hashvektor-/
Manipulationsregressionen bestanden nach der Auslagerung (221).

Echtes make rust-test auf MSRV 1.90 bestand 592 Tests und beide Compile-fail-
Doctests; alle neun Doctest-Pakete wurden inventarisiert/ausgeführt (223). Zuvor
bestand 220 alle 592 Tests und führte die Doctests erfolgreich aus, dann wies
der alte Parser den bekannten Zusatz zurück; das fehlgeschlagene Receipt bleibt
erhalten. Aktuelles vollständiges Stable-make-test-rust in Parent bestand (225):
592 Engine-Tests, zwei Doctests, fünf Service-Loader-Prüfungen, striktes
Clippy/Docs/Fmt und 18 Mock-Tests.

Aktuelle native NGINX-Läufe mit 1.28.3, 1.30.4 und 1.31.8 bestanden jeweils 27
HTTP-Fälle (226/224/227), 123 geprüfte Ereignisse und 26 Logging-/Cleanups. Jeweils
SDK 3.0.19, zwei echte unprivilegierte Worker, Wechsel/Drain, erfolgreicher Master-
Exit, entfernte Prozessgruppe und Worker-Projektion. Frühere 26-Fall-Läufe liegen
vor dem neuen Standard-Off-Inspektionsfall und ersetzen diese Ergebnisse nicht.

SDK-Provenance-/Canonical-Pin-Prüfungen bestanden (172). Frühere serialisierte
Inventar-/Archivgenerierung/-prüfung bestand (180/181), vollständige Dokumentation
vor diesem Folgepaket ebenfalls (183). Aktuelle generierte Bindungen, Dokumentation
und CI benötigen eigene Abschlussprüfungen nach den neuen Quelländerungen.

## Sicherheitsauswirkung

Checkout-/Revisions-, private Ausgabe-, Upstream-Identitäts-, Prozess- und echte
Ausführungskontext-Kontrollen erhalten. Preflight-Blocker sind kein PASS. Common-
Hashes prüfen Konsistenz privater lokaler Nachweise ohne Authentifizierungswirkung.
Keine rohen Laufzeit-Payloads oder C-Befunddetails werden veröffentlicht.

## Dokumentation und Runtime-Evidenz

Zweisprachiges Native-README beschreibt Pfade, Rechte-/Kontextgrenze, Receipts und
nicht qualifizierte Dimensionen. Native Ergebnisse gelten für den exakten Parent-
Quell-/Artefakt-/Host-Stand ohne Promotion aller Profile/Protokolle. SDK-Pin ist
offizieller Commit `3e7c72a5da28805b9b39b1f08da86eebe4b48aa1`, libinjection
`40946c5c6a0800a6d6c77d829635e66a6353a934`; weitere Root-Gitlinks bleiben gleich.

## Nicht ausgeführte Prüfungen

Vollständige All-Profil-Host-/Protokoll-/Differential-/Fehler-/Fuzz-/Last-/Sanitizer-
und Release-Abnahme offen. Current-head-CI wird nach Lieferung geprüft; frühere
b518-Erfolge von lint/test-common qualifizieren diesen Folgecommit nicht.

## Einschränkungen und Restrisiko

Libtest-JSON ist experimentell und gebunden. Rustdoc-Zusätze sind ausdrücklich
inventargebunden. Native Strict-Transportmetadaten, große Bodies/Limits,
Kompression, H2/H3, alle unterstützten Versionen/Konfigurationen und breite
Lastparität bleiben offen. Vollständige Framework-C-/Go-Migration und Abgleich mit
dem Zielbranch sind vor Integration weiterhin erforderlich.

## Finaler Diff- und Review-Status

Fortsetzung von Entwurfs-PR #307 mit Ziel rust, getrennt von Parent-PR #580.
Frühere Zwischenstände dea620e und b518a9c erhielten echte Receipts/SDK-Provisionierung
und korrigierten übernommene Dokumentationspfade. Abschlussprüfungen und genauer
veröffentlichter Head stehen im Lieferledger und den PR-Prüfungen. Kein Parent-
Gitlink-Update, Merge oder Produktionsfreigabe in diesem Paket.

Abschlussprüfungen bestanden: vollständige Framework-Dokumentation (239),
Quellbindungen (236), Archiv (240). Im aktiven Inventar änderte sich nur ein
bestehender Quelldigest; Selektoren, Fallidentitäten, Quellenmitgliedschaft und
Standard100-Auswahl blieben gleich. Das Archiv erfasst zusätzliche On-Demand-
Guards. Parent-EN/DE-/Dokumentations-/Change-Record-Prüfungen bestanden (237/238),
ebenso dessen vollständiges striktes MSRV-Clippy (228).

**Apache- und gemeinsame Native-Fortsetzung**

`native_common.py` übernimmt die bisherigen NGINX-Helfer für Quellen-/Artefakt-
Bindung, begrenztes HTTP-Lesen, Lifecycle und Common-Ereignisse. NGINX-Defaults
und seine Negativprüfungen bleiben erhalten. Die neue Apache-Lane bindet gewählte
APXS-/APR-Header an ein eigenes Cargo-ABI-Target und nutzt denselben echten
Root-Master-/nobody-Preflight. Reale Master-Mappings prüfen Modul und Engine vor
und nach Reload zusätzlich zu Loader-/Dateinachweisen.

Die erste erweiterte Apache-Abnahme bestand28 HTTP-Fälle und sechs explizite
Konfigurationsablehnungen (258), mit131 Ereignissen/27Logging-/Cleanups und
sauberem Host-/Echo-/Gruppen-/Projektionsabbau. Progressive Chunked-Fixtures
unterscheiden akzeptiertes Safe von fehlendem Strict-/Off-EOS; Regel-ID-/Byte-/
Präfix-/Host-Aktionsprüfungen sind Pflicht. Spool/Replay erhielt32.014 Bytes.
Nachgezogene Guards prüfen den ersten ungültigen Run-ID-Wert, echten übertragenen
Body, Prozess-Mappings und Unterbrechungsstatus. Apache-Guards laufen im bestehenden
unabhängigen test-common-Schritt; abschließende aktuelle Läufe werden vor Lieferung
separat ausgewertet.

Parent-Standalone-Cluster einschließlich neuem Apache-Paket bestand594 Engine-
Tests, zwei Doctests und18 Mock-Tests samt strengem Build/Fmt/Docs/Clippy (257).
Alte native Checkpoints und aktuelle Quellen dürfen nicht verwechselt werden.
Zum damaligen ersten Stand wurden Directory-/Location-Merge und Thread-MPMs
abgewiesen. Die folgende Scope-Fortsetzung ergänzt Directory-/Location-Nachweise;
Worker/Event, TLS/H2 sowie vollständige Fehler-/Limit-/Differential-/Lastparität
bleiben offen. Die kanonischen Host-Pins und Parent-Gitlinks werden nicht
still mit dem explizit geprüften Apache-SDK umgestellt. Kein C-Befundbericht und
kein zusätzlicher Report in diesem PR.

Aktueller Abgleich: Stable-Gesamtprüfung269 und finale MSRV1.90-Abnahme270
bestanden594 Engine-Tests und zwei Doctests; Stable außerdem18 Mock-Tests.
Apache268 bestand28 HTTP-/sechs Ablehnungsfälle mit131Ereignissen/27Cleanup,
historischer IfModule-Identität und echten Modul-/Engine-Mappings. NGINX263
bestand27 Fälle nach Importkorrektur.265 bestand41 eindeutige Frameworkfälle.
Neue Archivdefinitionen bleiben On-Demand; aktive Inventarbytes unverändert.

**Scoped-Prefork-Fortsetzung**

Die bestehende Framework-Apache-Lane prüft nun Directory-/Location-Vererbung,
explizites Off/On, Off-VHost/On-Directory, Server-vor-Directory-vor-Location-
Regelreihenfolge, scoped P2/P4, Sibling-Isolation, parallele Scopes und Reload.
Privater Preflight verweigert auch die Scope-Regeldatei; zwei private Event-
Ausgaben müssen zum Scope passen und Common-Hashes/vollständiges Cleanup erhalten.
Eine lesbare .htaccess-Fixture erreicht trotz AllowOverrideList den ausdrücklichen
nativen Guard. Unsichere Scope-Eventpfade, Remote-Regeln, ID-Konflikte und Thread-
MPMs bleiben negativ geprüft. Standardauswahl und MRTS bleiben unverändert.

Gegen den externen Parent-Scope-Kandidaten bestand Lauf30947 HTTP-Fälle, acht
Konfigurationsablehnungen,203 Ereignisse/44 normale Cleanups mit echten initialen/
erneuerten Workern, Modul-/Engine-Mappings und vollständigem Abbau. Parent besitzt
native Implementierung und getrennte Lieferung.305 bestand alle46 HTTP-Fälle,
aber der neue Verifier erwartete URI-Metadaten auf Cleanup-Zeilen;307 korrigierte
die Annahme und bestand. Scope aller Phase-/Entscheidungsereignisse und sämtliche
Integritätsgates bleiben geprüft.41 Framework-Guards bestanden (306); finale
Doku-/Katalogprüfungen und Exact-Head-CI werden bei Framework-Lieferung abgeglichen.
Kein zusätzliches Report-Paar.

Finale Scope-Prüfung:41 fokussierte Guards bestanden (316), vollständige Framework-Dokumentation bestand (312), Inventar-/Archiv-Check-Modi bestanden unverändert (313/314). Externe Parent-Stable-Prüfung310 und echte MSRV1.90-Abnahme311 bestanden598 eindeutige Engine-Tests plus zwei Doctests; vollständiges striktes All-Target-MS‌RV-Clippy315 bestand. Das qualifiziert nicht die verbleibende All-Profil-Migration.


**MTP1-Komponenten-Interoperabilität**

Die On-Demand-Lane traefik-rust-mtp1-peer prüft den unveränderten tatsächlichen
Parent-Go-Observer gegen privates Rust-Binding, HTTP-Autorisierung, MRC1 und
ursprüngliche libModSecurity-Runtime. Ein regulärer Cargo-Verbraucher nutzt
hashidentische externe Quellprojektionen; seine26 aufgelösten Paketidentitäten
müssen dem ursprünglichen Parent-Lock entsprechen, anschließend folgt ein
Locked-Build. Gemeinsamer unveränderter Produkt-RPATH-Helfer und unabhängige
Loader-Prüfung wählen das explizite SDK. Originaleingaben, materialisierte
Eingaben und Endartefakte werden bis zum Abbau geprüft. Private UDS-Preflight
im selben Launcher und begrenzter Kind-/Prozessabbau bleiben Pflicht; Fehler-
diagnostik bleibt vor Entfernung der privaten Projektion erhalten.

Finales Stable373 und echtes MSRV1.90 im Lauf374 bestanden gegen Parent6014ebb4:
vier Autorisierungen, zwei MRC1-Sitzungen,16 geprüfte Common-Ereignisse, vier
geordnete native Transaktionen/normale P5-Cleanups, echte Regeln992001/992002/
992004 und Safe-log_only mit13 inspizierten Byte. Keine ausstehenden/privaten
Leases, Socket-Pfade oder Peer-Prozesse blieben; Runtime-Projektionen wurden
entfernt. Go1.27.5 kompilierte den erhaltenen Client (Modul deklariert1.26.9).
Acht Receipt-Ablehnungs-Guards372 bestanden, einschließlich veränderter
Projektion/Endartefakte. Sechs frühere Guards367 bestanden;368/369 stoppten vor
Build mit FileExistsError des exklusiven Writers, korrigiert durch getrennte
Erhaltung des Originalmanifests.370/371 bestanden vor den finalen zusätzlichen
Identitätsprüfungen. Alle Fehlerdiagnosen bleiben erhalten.

Dies ist eine Peer-/Komponentenlane mit Go-httptest-Response-Recorder, realem
Autorisierungs-TCP/privaten UDS und echter nativer Engine. Sie qualifiziert
keinen Traefik-Host, späte Aktion am physischen Client, vollen E4-Controller/CLI,
begrenzte Worker, Mehrkern- oder komplette Protokoll-/Fehler-/Lastparität. Keine
Produktions-Go-Änderungen oder Parent-Abhängigkeits-/Pin-/Gitlink-Updates;
Standardinventar und MRTS bleiben unverändert. Die kleine Go-Testbrücke ist eine
ausdrückliche Kompatibilitätsfixture der erhaltenen Referenz und muss bei voller
Rust-Abnahme ebenfalls entfernt werden; sie ist keine Ausnahme vom No-owned-Go-
Ziel. Parent-Implementierung und Lieferung bleiben getrennt.


Finaler Komponentenabschluss:49 gezielte Framework-Regressionen375 bestanden;
vollständige EN/DE-/Link-/Pfad-/Change-Record-Dokumentation376 bestand. Aktives
Inventar377 bleibt unverändert. Archivprüfung378 fand neun neue On-Demand-
Definitionen (acht Guards und eine Go-Referenzbrücke); unveränderter Generator381
erfasst9274 zu9283 ohne geänderte automatische Auswahl. Strenges All-Target-
Fixture-Clippy379/380 bestand auf Stable/echtem MSRV. Der bestehende lesende
test-common-CI-Schritt führt zusätzlich die acht MTP1-Guards aus; Action-Pins,
Berechtigungen und Ereigniskontext bleiben gleich. Exact-Head-CI und frischer
veröffentlichter Paar-Receipt folgen der getrennten Lieferung.

Finale Prüfungen382 Dokumentation,383 generiertes Archiv,384 Rust-/Go-Formatierung und387 Python-/Workflow-Pin-/Berechtigungsverträge bestanden.385 war durch lokal fehlendes PyYAML blockiert; unveränderter geprüfter Installer386 verifizierte kanonische Quell-/Buildtool-Hashes und installierte reines Python6.0.3 ausschließlich in der vorhandenen Framework-venv. Keine Quellpins oder Systempakete geändert.


**Echter ForwardAuth-Produktdienst**

Das ausdrückliche Profil `traefik-rust-forwardauth-service-peer` wählt das echte
Parent-Programm `traefik_forwardauth_service` anstelle der begrenzten Bibliotheks-
Fixture. Unveränderte Go-Kompatibilitätsbrücke und alle Quellen-/Projektions-/
Lock-/Artefakt-/Native-Regel-/privaten Provenienz-/Safe-Prüfer bleiben erhalten.
Dies ist eine Produktdienst-Komponentenprüfung mit äußerem httptest-Writer; sie
qualifiziert keinen echten Traefik-Host, WASM-Ersatz, Mehrkern oder physische späte Aktion.

```sh
rtk bypass env CONNECTOR_TEST_PROFILE=traefik-rust-forwardauth-service-peer \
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

Stable432 und echter Rust 1.90-Produktlauf437 bestanden diese Fälle. Vollständiger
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

### Echte Rust-Envoy-Host-Lane

Geänderte Framework-Dateien: neu connector_native_tests/envoy_native.py und
tests/connector_adapter/test_envoy_native_lane.py; gepaartes natives Handbuch/
aktueller Change Record und generatorgeführtes Testauswahlarchiv. Das Archiv
enthält jetzt 9301 On-Demand-Definitionen; die Default-Auswahl bleibt 100.

Das ausdrücklich angeforderte Profil `envoy-rust-native` baut das Parent-Binary
`engvoyext_proc` mit `cargo build --locked` und verwendet ein ausdrücklich
ausgewähltes offizielles Envoy-Programm. Dessen geschützten absoluten Pfad,
unabhängig geprüften Release-SHA-256 und erwartete Version angeben. Die üblichen
expliziten Parent-/Framework-Wurzeln und Revisionen, Framework-Python, privates
externes `CARGO_TARGET_DIR`/Ausgabeziel und ausgewähltes natives SDK sind nötig.

```sh
rtk bypass env ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=envoy-rust-native \
  "$PYTHON" -P -m connector_native_tests.envoy_native \
  --envoy-binary "$ENVOY_BIN" --envoy-sha256 "$ENVOY_SHA256" \
  --envoy-version "$ENVOY_VERSION" --modsecurity-version "$MODSECURITY_VERSION"
```

Die Lane erfasst tatsächliche Compiler-Version, beide Quellidentitäten, Build-
argv, Artefakthashes, tatsächliche Dienst-/SDK-Mappings und den Envoy-Prozess.
Envoy validiert die TLS-Streaming-Vorlage des Parents. Fixture-Anpassungen
wählen dynamische Loopback-Ports, temporäre TLS-Zugangsdaten, externe Request-ID-
Korrelation, empfangenen Metadaten-Namensraum, ein begrenztes payloadfreies
Host-Accesslog und den eigenen Buffered-Request-Fall. Fehlerkontrollen und
RPC-Fristen der Vorlage bleiben wirksam. Native Engine-Limits gehören
libModSecurity; Fixture-Daten-/Framegrenzen definieren keine WAF-Inspektionspolicy.

Ein frischer Current-Identity-Preflight läuft vor dem Host im selben Launcher.
Dieses TCP-Profil mit gleicher Benutzeridentität braucht keine sachfremden
NGINX-Worker-Wechsel oder UDS. Der Client prüft das temporäre Zertifikat.
Angenommene TLS-Handshakes und Fixture-I/O sind begrenzt. Host-/Dienst-
Prozessgruppen, Upstream-Thread und temporärer privater Schlüssel müssen vor
PASS verschwunden sein. Inputs/Artefakte werden bis zum Ende auf Unverändertheit
geprüft; fehlgeschlagene Beobachtungen und geschützte Logs bleiben erhalten.

Fünf echte Konfigurationen prüfen 15 HTTP/1-TLS-Fälle: Allow, P1/P2/P3-Deny,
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

### Echte Rust-stock-lighttpd-Host-Nachweise

Die neue On-Demand-Lane `lighttpd-rust-stock-native` prüft den echten Parent-
Rust-Sidecar gegen unverändertes lighttpd 1.4.85. Sie nutzt alle acht bestehenden
Real-Backend-Fälle unverändert und ergänzt HEAD, Erholung, echte erste
Client-Bytes vor Upstream-EOS, Off/Safe/Strict/natives Reject und vollständige
große/ProcessPartial-/Chunked-Request-Wiedergabe über eine explizit erzeugte
mod_proxy-Fixture. Dies ist vom geschützten Stock-Attestierungsprofil und
nativen gepatchten Hostprofil getrennt; keine Zulassungskontrolle oder C-/Go-
Referenz wird ersetzt.

Der Aufrufer wählt einen gehashten, vom Operator geprüften lokalen Host-Build-
Nachweis passend zum Parent-Versions-/Quellvertrag. Der Runner erfasst echten
Rust-Compiler, modsecurity-rs-SDK-Identität, Loaderpfade, lebende Dienst-/SDK-
und Host-/Modul-Mappings, private Laufzeiteingaben und Quell-/Artefaktidentität
vor/nach dem Lauf. Er prüft originale Common-Hashes unabhängig, Transaktions-
Identitäten, Phasenfolge, ein Cleanup, physische Host-Ergebnisse und finale
Live-Snapshot-Receipts. Backend-Logs erzwingen keinen Request vor akzeptierter
P2; der kontrollierte Origin prüft volle Request-Länge/SHA-256. Receipts lassen
Nutzdaten/opaque Handles weg. Alle eigenen Gruppen/Threads müssen ohne
Erzwingen enden.

16 gezielte Regressionstests verweigern reduzierte Fallwahl, doppelte JSON-
Schlüssel/nicht endliche Werte, falsche Zählertypen, manipulierte Originalketten,
fremde Identitäten, doppeltes Cleanup, erfundene Host-/Framing-/Barriereaussagen
und unpassende oder unvollständige Snapshot-Receipts. Das Archiv ist über seinen vorhandenen Generator erneuert: 9317 erhaltene
Definitionen; unveränderte 80 Standardselektoren erweitern sich auf 100 Fälle.
Alle 92 Adaptertests (660), gepaarte Dokumentation (661) und Archivprüfung (662)
bestehen. Keine Standardausführung kommt hinzu.

Finale Läufe vor Veröffentlichung Stable 657 und echtes Rust 1.90-MSRV 658
bestehen jeweils 22 HTTP-Prüfungen/22 Transaktionen/112 originale Ereignisse
mit libModSecurity 3.0.19 und lighttpd 1.4.85. Externe Abhängigkeit Parent
a78a66d4 hat Rust-Quelle
24ad82224983309e5412bd1308a8b37f65c0b256e1e92b75a73606d6358ea32b;
Framework-Python-Quelle ist
348204533c5e50b055c9c47a11aec06c599364c1700b4ab9646871a907af794c.
Receipts: lighttpd-native-ld1esc5o und lighttpd-native-cwsov54y. Alle eigenen
Kinder endeten null, Gruppen verschwanden und der Origin-Thread endete.
Strict/natives Reject empfingen alle 18/22 Fixture-Nutzbytes, aber kein
vollständiges Chunk-Framing; beim Strict-Fall mit Content-Length kann die
HTTP-Nachricht bereits vollständig sein. Weder Zurückhalten der Nutzdaten
noch TCP-RST wird behauptet.

Framework-Lieferung/aktuelle CI und Wiederholungen des veröffentlichten Paars
bleiben getrennt. Parent-Gitlink/Revisionspins und MRTS bleiben unverändert.
Volle Host-/Protokoll-/Versions-/Konfigurations-/C-Differenz-/Fehler-/Fuzz-/
Mutations-/Last-/Reload-/native Plugin- und CPU-Mehrkernabnahme bleiben Pflicht;
die Gesamtmigration ist unfertig.

**Echte Rust-HAProxy-SPOP-/HTX-Host-Lane**

Die neue On-Demand-Lane haproxy-rust-spop-htx-native bindet Parents ausgewählten
3.2.26-Archiv-/Build-Review, aktuelle Rust-/Lock-/Builder-/Host-/statische Bibliotheks-
bytes, tatsächlichen Compiler, echte native RTK-Kind-PIDs und geladene Maps/Version
von SDK3.0.19. Eine frische private UDS-Vorprüfung im gleichen Ausführungskontext
geht Hoststarts voraus. Konfiguration/Regeln, Artefakte und Quellen werden vor/nach
Ausführung geprüft;41 Eingabehashes bleiben erhalten. Die H1-Fixture mit aktueller
Identität nutzt echten Rust-SPOP-/MRC1-Dienst und ursprünglichen nativen Kontext
ohne kopierten C-Harness oder zweite Engine.

Stable752 und natives echtes Rust1.90-753 bestehen45 HTTP/45 native Transaktionen/
220 originale Common-Hashes und jeweils genau ein Cleanup, dazu eine gültige/fünf
abgelehnte Hostkonfigurationen. Fälle umfassen P1-Variablen bis P3/P4, P1/P2/P3-
Sperre/-Redirect, progressives P4 Off/Safe/natives Reject, HEAD/204/304, getrennte/
gemeinsame100-Antworten, vier parallele Requests je gewöhnlichem Modus, SIGTERM des
aktiven Dienstes, echte IPC-Deadline mit Erholung, Client-Reset und vorzeitiges
Upstream-Ende. Das begrenzte Byte-Relay dekodiert weder MRC1 noch erfindet es eine
Antwort. Beim Client-Reset bleibt der Upstream bis zur Bestätigung des ursprünglichen
Owners offen. Echte Client-/Host-Zuordnung, Byte-Zähler, typisierte Gründe/Peer-Flags,
kein erfundenes EOS/Outcome und vollständiger Prozess-/Origin-/Relay-/Socket-Abbau
sind Pflicht. TCP-RST oder multiplexierter Reset werden nicht abgeleitet.

Elf fokussierte Quell-/physische-/Originalevent-Guards bestehen, darunter Ablehnung
neu gehashter falscher Provenienz/Byte-Wiederholung/falschem EOS. Deren Eventzeilen
sind ausdrücklich synthetische Validatoreingaben, nie Hostnachweis. Das Definitions-
archiv wird durch seinen Generator aktualisiert; Selektoren/Standardfallgrenzen
bleiben gleich. Framework-Quelle
6cc1c1a0668fa32d33f75e31717ebd034b8d9913584b686bc2bf32ea246dee4f
identifiziert diese Receipts geänderter Quellen; veröffentlichte Paar-Laufzeit/CI
folgen separat.

Reine direkte HTX-Engine und vollständige Protokoll-/Versions-/Konfigurations-/
C-Differential-/Fehler-/Fuzz-/Mutation-/Last-/Reload-/CPU-Worker-/Hard-Hang-Abnahme
werden dadurch nicht qualifiziert. Diese und die restliche vollständige Migration
bleiben Pflicht. Parent-Gitlink/Pins und MRTS bleiben unverändert; C-/Go-Definitionen
bleiben erhalten.

Finale lokale Gates: Native-Feature-Dokumentation756 mit Warnungen als Fehler,
echter MSRV-All-Target-Build764/Clippy765 und alle sieben finalen Dienst-Loader766
bestehen. Parent-Zweisprachigkeit/Docs/Links760 und Change Record761,
Framework-Dokumentation763 und generiertes Archiv758 bestehen. Adapterlauf762
besteht168 von169 Tests; die unveränderte saubere Kombination Parent6461a5b7/
aufgezeichnetes Framework1fdfcf41 scheitert vor Ausführung, weil ihr altes Inventar
durch den Rust-Rewrite entfernte Pfade bindet. Der Fehler bleibt als aufgezeichnete
Pin-Kompatibilitätslücke erfasst; Tests und Pins werden nicht geändert.
Veröffentlichung/aktuelle CI und Host-Receipts des veröffentlichten Paars sind offen.

**Verbindungsüberwachung für Client-Reset**

Stable776 des veröffentlichten Paars besteht45 HTTP/45 native Transaktionen/
220 Originalevents. Der echte MSRV777-Lauf erhält korrektes ursprüngliches
ClientCancel, Peer-Flags, kein EOS und vollständiges Cleanup, zeigt aber eine
ungültige Zeitannahme der Fixture: Der Reset kann vor Prüfung fünf zusätzlicher
Origin-Bytes eintreffen (sechs beobachtet statt elf erwartet). Der fehlgeschlagene
Receipt bleibt erhalten.

Die Client-Reset-Fixture aktiviert Backend-`option abortonclose` jetzt ausdrücklich,
damit HAProxy die Client-Verbindung des fertigen Requests überwacht. Sie sendet
nur das vom Client tatsächlich empfangene sechs Byte lange Präfix und hält den
Upstream bis zur ursprünglichen ClientCancel-Bestätigung offen. Der native Zähler
muss sämtlichen sechs Origin-DATA-Bytes entsprechen; weder erweiterter Bereich
noch selbst abgeleiteter Erwartungswert werden verwendet. Abbruch-Timing unter
nicht überwachter Standardkonfiguration wird dadurch nicht qualifiziert.

Fokussiertes Stable786/echtesMSRV787 bestehen jeweils zwei HTTP-Requests/zwei
ursprüngliche native Transaktionen/zehn Originalevents, genaue Byte-Zähler und
vollständiges Cleanup ohne Origin-Fehler. Quelle
7a9a3ea768b487e00e76641d03e054ec2cbb0a96a95554d67fb186aa2168d378.
Der private Selektor ist separat hashgebunden und behauptet nicht die volle Lane.
Vollständiges korrigiertes Stable788/echtesMSRV789 bestehen jeweils45 HTTP/45
ursprüngliche native Transaktionen/220 Originalevents, sechs Konfigurations-
kontrollen,41 gebundene Eingaben und vollständiges eigenes Cleanup. Receipts
haproxy-native-_3paxhch und haproxy-native-s247c9jr binden dieselbe aktuelle
Framework-Quelle oben. Elf Validatorguards791, Dokumentation790 und generiertes
Archiv792 bestehen. Folgeveröffentlichung/aktuelle CI und erneute Läufe des
veröffentlichten Paars bleiben offen.

### Direkte native Rust-HAProxy-HTX-Host-Lane, 2026-12-23

Das Framework besitzt jetzt den separaten On-Demand-Produzenten
`haproxy_direct_native.py` für Parents nativen direkten Core-/SDK-Pfad.
Der Companion-Produzent behält sein bisheriges Standardverhalten für Verifier/
Profil/Factory; explizite interne Parameter erlauben ursprüngliche
`htx-filter`-Provenienz und Mappings des eingebetteten Hosts. Fünf neue negative
Evidenzguards lehnen neu gehashte fremde Owner/Integrationen/Run-IDs, erfundene
Request-Inspected-Zähler, falsche native Fehlerphasen und ausgetauschte echte
Mappings ab. Generiertes Archiv839 erhält9333 Definitionen/736 Quellen;
80 Standardselektoren/100 Fälle bleiben unverändert.

Echtes HAProxy3.2.26/libModSecurity3.0.19 besteht direkt unter Stable844/echtem
Rust1.90-MSRV845 jeweils47 HTTP/47 ursprüngliche native Transaktionen/235
ursprüngliche Common-Events,11 Konfigurationskontrollen und2 kontrollierte native
Regel-Startablehnungen. Companion-Regressionen850/851 mit denselben Host-Builds
kombinierter Features bestehen je45 HTTP/45 ursprüngliche Transaktionen/220
Events. Alle vier quellgebundenen Läufe verlangen exakte Owner-/Fall-/Run-
Zuordnung, unabhängig nachgerechnete globale Hashes, Phasen, Zähler, typisierte
Fehler/Aktionen, genau ein P5 und vollständiges Cleanup ohne Zwang.

Direkte Receipts `haproxy-direct-native-j4wfg919` /
`haproxy-direct-native-s_fzkrwi` und Companion
`haproxy-native-0ws9lv6z` / `haproxy-native-njl2gztm` binden Parent-Rust-Quelle
`c0a7617a0251d11c7b010915fc7945d58eda145b61d212138c6c48da7fa4bba5`
und ausführbare Framework-Quelle
`2f98d4e7b2c4c5497d0dbca41f0d84828f9d7b597519803abe050a42afbd419c`.
Fokussierte Evidenzguards828 bestehen16 Tests; Standard-Adapterauswahl846
besteht108. Erweiterte On-Demand-Adaptertests und aufgezeichnete Pin-Kompatibilität
werden getrennt bewertet; fehlende Evidenz wird niemals als PASS angenommen.

Die begrenzte P2-Origin bleibt ohne konkurrierende Response bis zur tatsächlichen
Client-Sperre offen. Beobachteter Anwendungsdispatch wird als null oder eins
erfasst; jeder Dispatch muss ursprüngliche Body-Länge/Digest/Header erhalten.
Die drei ausgewählten P2-Fälle beobachten null. Allgemeines Zurückhalten des
Requests wird nicht behauptet. Echte Client-Präfixbytes gehen in späten Fällen
Upstream-EOS voraus. Spätes Regel-Drop unter Safe läuft weiter; natives Request-/
Response-Reject bleibt mit ursprünglichem typisiertem Grund terminal.
Peer-Reset/EOF behalten tatsächliche Gründe ohne erfundenes EOS. Schonendes
Leerlaufen bei aktiver Antwort liefert ein Signal und wartet auf Null-Exit-/
Gruppen-Cleanup; der frühere Fehler durch doppeltes Fixture-Signal bleibt erhalten.

Vollständige Profil-/Konfigurations-/Protokoll-/Versions-/C-Referenz-Differential-/
Fehler-/Fuzz-/Mutation-/Last-/Reload-/native Worker-/Hard-Hang-Abnahme und gesamte
Parent-/Framework-Migration bleiben Pflicht. Diese lokalen Läufe belegen keinen
veröffentlichten Head-/CI-Status. Parent-Gitlink/Revisionspins, Standardauswahl,
MRTS und erhaltene Referenzquellen bleiben außerhalb dieses Zwischenstands.

Erweiterte On-Demand-Adaptertests855:173 von174 Tests bestehen; der eine erhaltene Fehler ist die saubere aufgezeichnete Parentfd6f17ed-/Framework1fdf-Inventar-Kompatibilitätslücke vor Ausführung. Tests und Pins werden nicht abgeschwächt. Zusätzliche Fixture-Fehler849 kamen von inkonsistenten deklarierten/Temp-Roots; konsistente Framework-eigene Roots854/855 beheben sie. Striktes reines Client-MSRV-Clippy857 besteht ebenfalls.

### Abschlussnachweis der direkten Origin, 2026-12-23

Veröffentlichte Parent-a2a034a7-/Framework-f3e982be-Companion-Läufe873/874 bestehen
je45 HTTP/45 ursprüngliche Kontexte/220 Originalevents. Die ersten veröffentlichten
Direktläufe871/872 beendeten ihre Szenarioprüfungen und scheiterten danach an einem
gemeldeten Origin-Fehler. Damals fehlte fallbezogene Origin-Diagnostik; der genaue
Grund ist daher unbelegt. Diese Läufe bleiben fehlgeschlagen. Reine
Metrikdiagnostik875/876 und parallele877-880 bestehen anschließend; Wiederholungen
löschen frühere Beobachtungen nicht und belegen keine vollständige Stabilitäts-/
Lastabnahme.

Der Direktproduzent hält jetzt begrenzte payloadfreie ursprüngliche Origin-Fehler/
Beobachtungen fest und prüft erneut, nachdem alle Origin-Threads beendet sind.
Jeder Origin-Fehler bleibt für die Lane terminal. Der synthetische Guard für spät
eintreffende Fehler besteht881 (17 fokussierte Tests); er ersetzt keine
Laufzeitevidenz. Archiv882 erhält jetzt9334 Definitionen/736 Quellen;80
Standardselektoren/100 Fälle bleiben unverändert.

Mit strengerer Abschlussprüfung bestehen parallele direkte883 Stable/884
echtesMSRV je47 HTTP/47 ursprüngliche native Kontexte/235 unabhängig geprüfte
Events und eine leere abschließende Origin-Fehlerliste. Companion885/886 bestehen
je45/45/220. Alle ursprünglichen Ownership-/Byte-/Grund-/Aktions-/Hash-/P5-
Kontrollen und Cleanup ohne Zwang bleiben Pflicht. Direkte Receipts
haproxy-direct-native-dhc519fr / haproxy-direct-native-i1dztviz und Companion
haproxy-native-zfdri5r8 / haproxy-native-pb8mzhk9 binden unveränderte Parent-Rust-
Quelle c0a7617a0251d11c7b010915fc7945d58eda145b61d212138c6c48da7fa4bba5
und ausführbare Framework-Quelle
2e547d89041724a919ef1122cca1048e3e4c7c61f6d9f5120439a3bcde8633bd.
Prüfung des veröffentlichten Paars/CI bleibt getrennt. Der ursprüngliche
ungeklärte Origin-Fehler, vollständige Stabilitäts-/Lastabnahme, aufgezeichnete
Pin-Kompatibilität und gesamte Migration bleiben ausdrücklich offen.

Erweiterter Lauf888 prüfte175 Tests: aufgezeichneter Pin-Fehler plus vorhandenes /proc-Lookup-Rennen des Selbsttests (ProcessLookupError nach Verschwinden des Kindes). Der Selbsttest akzeptiert jetzt nur tatsächliches Verschwinden oder Zombie-Zustand, erhält die Prüfung des fremden lebenden Prozesses und lehnt andere Fehler weiter ab. Produktive Prozesssteuerung und Timeouts bleiben unverändert. Archiv892 erneuert den Quelldigest;9334 Definitionen/736 Quellen und Standardauswahl bleiben unverändert. Aktuelle Parent-CI51321002391 besteht nach Wiederholung des abgebrochenen MSRV-Jobs; CI des Framework-Nachtrags wird nach Lieferung geprüft.

Abschließende erweiterte Adaptertests894:174/175 bestehen; einziger erhaltener Fehler bleibt aufgezeichnete Parent-a2a034a7-/Framework1fdf-Inventar-Kompatibilität vor Ausführung. Retained-Probe-Klasse893 besteht13 Tests ohne Änderung produktiver Bereinigung, Deadlines oder Schutz fremder Prozesse.

### Deterministische direkte P3-Quelle und gebundenes Inventar, 2026-12-23

Veröffentlichter Direktlauf903 beobachtet BrokenPipeError konkret in off-p3 und
off-redirect nach deren nativen/physischen Szenarioprüfungen;904 echtesMSRV und
Companion905/906 bestehen. Die ursprüngliche Beobachtung bleibt erhalten.
Direktes natives P3 kann die Backend-Verbindung unmittelbar nach ihren Headern
beenden; die Fixture darf damit keinen unnötigen Body-Write konkurrieren lassen.

Die kontrollierte Origin hält nach P3-Headern die angekündigte Response-Entity
jetzt bis zum echten Client-Ergebnis ausstehend und schließt dann. Der
Direktproduzent löst die Barriere auch bei Fehlern; gemeinsames Companion-
Standardverhalten bleibt erhalten. Keine Exception wird ignoriert und alle
ursprünglichen Status-/Framing-/Regel-/Phasen-/Hash-/Aktions-/Cleanup-Prüfungen
bleiben bestehen. Ausbleibendes P3-Enforcement lässt die Lane weiter scheitern.

Framework-d000-CI test-common besteht; Lint lehnt korrekt den veralteten
Inventardigest der geänderten vorhandenen Quelle test_connector_integration.py ab.
Vorhandenes update-inventory-bindings.py --apply907 erneuert exakt diesen einen
Digest-Slot. Struktureller Vorher-/Nachher-Vergleich belegt unveränderte übrige
Inventarwerte,80 Ausführungsselektoren und100 eindeutige Fälle. Archiv908 erneuert
seinen Inventardigest;914 prüft die Bindungen. Kein Test wird aktiviert, entfernt
oder ersetzt und keine Prüfung umgangen.

Abschließende quellgebundene parallele910/911 direkt Stable/echtesMSRV bestehen
je47 HTTP/47 ursprüngliche Transaktionen/235 Originalevents mit leeren finalen
Origin-Fehlerlisten und vollständigem Cleanup ohne Zwang. Companion912/913 bestehen
je45/45/220. Direkte Receipts haproxy-direct-native-08qmlg1b /
haproxy-direct-native-ttisiugo und Companion haproxy-native-vc6cuh18 /
haproxy-native-ju2vvl20 binden Parent-Rust-Quelle
c0a7617a0251d11c7b010915fc7945d58eda145b61d212138c6c48da7fa4bba5 und ausführbare
Framework-Quelle86f3509c2a8420f8799614aeb16a2d3ddfd78f507bf5579f6caacd578feea769.
Fokussierte Guards909 bestehen17 Tests. Prüfungen des exakt veröffentlichten
Paars/CI bleiben getrennt.

### Native Evidenz für gepatchtes lighttpd, 2026-12-23

On-Demand-Producer lighttpd-rust-patched-native und neun synthetische Evidenzguards
ergänzt. Das echte Parent-Rust-Modul läuft im ausgewählten externen
lighttpd-1.4.85-ABI-2-Host mit ursprünglichen Core-/nativen Transaktionen. Der Parent
besitzt SDK-/Modul-Build-Review-Produktion; Framework bindet unabhängig exakte
Quelle, Lock/Compiler, Archiv-/Patch-/Konfigurations-/Bootstrap-Inputs,
unveränderliche Artefakte, echte Mappings, generierte Konfigurationen und
ursprüngliche Event-Inputs. Bootstrap-Ausgaben gelten nicht als unabhängig
reproduziert. Vorhandene HAProxy-Prüfung behält ihre Standard-Connector-Identität
und erhält eine explizite lighttpd-Auswahl.

Erste echte989 Stable/990 Rust1.90 bestehen je22 HTTP/22 ursprüngliche Transaktionen/
108 Originalevents,12 Startkontrollen und vollständiges Cleanup ohne Zwang.
Receipts lighttpd-patched-native-t4969nni / lighttpd-patched-native-itoj9dfu binden
Parent-Rust-Quelle
f358fcf5fb52433e772071c4a0a2592fb85f06a4a52c761ca6946cb4afd453e4.
Fälle umfassen P1/P2 vor Upstream, P3/P4, Zustand desselben Kontexts, Redirect,
HEAD/204/304/100, spätes Safe/Strict nach echtem Client-Präfix, native Limits,
echte Upstream-Verkürzung und Erholung. Typisierte Ursachen, kein erfundenes EOS,
Originalhashes, exakte Phasen, Body-Zähler, echte Aktionen und ein Cleanup bleiben
Pflicht. Jeder Origin-Fehler bleibt terminal, auch nach Thread-Cleanup. Eigene
native PIDs leeren mit SIGINT/Exit0 und leeren Prozessgruppen.

Fokussierte996 bestehen26 lighttpd-/HAProxy-Guards. Abschließende Prüfung verlangt
auch bekannte logische Response-Bytezahlen, einschließlich null bei HEAD/204/304;
ursprüngliche native Zeilen werden nie durch Body-Replay ersetzt. Archiv997
behält9343 Definitionen in737 Quellen. Standard80 Selektoren/100 Fälle und
aktives Inventar bleiben unverändert. Abschließende quellgebundene Läufe,
vollständiges Lint/Regressionen und veröffentlichtes Paar/CI bleiben getrennte
Nachweise. Frühere fehlgeschlagene Receipts bleiben erhalten. Vollständige Profil-/
Protokoll-/Versions-/Konfigurations-/Reload-/Worker-/Mehrkern-/Encoding-/
C-Differential-/Fehler-/Fuzz-/Mutation-/Last-/Hard-Hang-Abnahme und gesamte Migration
bleiben offen. Keine Parent-Pin-/MRTS-/Referenzquelländerung oder Merge enthalten.

Erweiterte Adapter1002 bestehen183/184: Ihr einziger erhaltener aufgezeichneter
1fdf-Vertrags-/Pfadfehler ist fehlendes all-connectors-no-crs.yml vor Ausführung.
Kein Validator oder Pin wird zum Verbergen dieser Lücke abgeschwächt. Parent-
Bilingual-/Pfad-/Link1013 besteht; Abschluss des gesamten Workspace und Framework-
Lint bleiben getrennte Prüfungen.

Abschließendes Quell-Stable1017 besteht22/22/108 mit expliziten Response-Byte-
Prüfungen; MSRV1018 zeigte PID-Dateierzeugung vor Veröffentlichung. Die
Bereitschafts-Fixture wartet jetzt innerhalb unveränderter acht Sekunden auf
nichtleeren PID-Inhalt und behält danach exakte Programm-/Gruppen-/Socket-
Prüfungen. Zwei synthetische Kontrollen prüfen Warten auf leere Veröffentlichung
und weitere Ablehnung eines ausgetauschten Programms vor Verbindung.
Fokussierte1021 bestehen28; Archiv1022 behält9345 Definitionen/737 Quellen bei
unveränderter aktiver Auswahl. Fehlgeschlagener Lauf und Zwangs-Cleanup bleiben
erhalten; keine Exception-/Ergebnisprüfung wird ignoriert. Abschließende native
Wiederholungen bleiben getrennt.

Abschließende korrigierte Quelle1023 Stable/1024 echtesRust1.90 besteht je22/22/108,
12 Startkontrollen und vollständiges Cleanup ohne Zwang bei leeren finalen
Origin-Fehlerlisten. Receipts lighttpd-patched-native-a5ugcxx0 /
lighttpd-patched-native-azy0u69h binden Rust16ef9cbbb9be und ausführbares
Framework112a7af8a617. Aktuelle Veröffentlichung/CI und vollständiges Profil/
gesamte Migration bleiben getrennt und offen.

Aktueller gemeinsamer HAProxy-Owner direkt1025/1026 besteht je47/47/235;
Companion1027/1028 je45/45/220, alles Cleanup ohne Zwang, Rust16ef/Framework112a.
Vollständiges Lint1001 scheitert nach erfolgreichen vorherigen Befehlen am
Report-Owner-Befehl: OUTPUT_ROOT wählte Evidenz statt eines kanonischen Report-
Owners. Korrigiertes1033 wiederholt exakt diesen und jeden verbleibenden
unveränderten Rezept-Befehl; alle bestehen, einschließlich Datenfluss/Katalog/
Docs/Diff. Gesamtaufruf1001 bleibt FAIL; sauberer Gesamtaufruf/aktuelle CI bleiben
getrennt. Archiv1031 und Docs1032 bestehen. Kein Gate oder Test wird übersprungen/
abgeschwächt. Das ist eine vorläufige Quelllieferung.

### Native Composite-ext_authz-Evidence, 2026-12-23

Vorherigen veröffentlichten Parent84dc17af/Frameworkaa5121a2-Stand abgleichen:1042–1047 jeweils PASS für natives lighttpd/direktes HAProxy/Companion-HAProxy auf Stable und echter MSRV,228 HTTP-Transaktionen/1126 ursprüngliche Events. Unabhängiger Artefakt-/Kettenprüfer1049 PASS. Frameworks aktuelle test-common51364635211/vollständige-lint51364635080 und externe Parent-test-rust51364651099 jeweils SUCCESS. Früheres lokales Aggregat1001 bleibt FAIL; aktuelle vollständige CI-lint besteht unabhängig.

Den bestehenden nativen Envoy-Produzenten um ausdrückliche Auswahl envoy-rust-ext-authz-native / --adapter ext_authz erweitern. Die externe Parent-Abhängigkeit besitzt kanonisches Rust-Register-/Profil-/Transaktionsverhalten und ihre Composite-Quellvorlage. Framework verlangt reine Response-Beobachtermodi, exakte untypisierte Zuordnung, vollständigen33-Byte-Hostpuffer und geschlossene Fehlerkontrollen. Es prüft getrennt echte Upstream-Zulassung/Body-Bytes und Entfernung reservierter Header, ursprüngliche native ext_authz-Identität/Ketten/Cleanup, Host-Ursachen, echtes Client-Framing und ungezwungenes Prozess-/Schlüssel-/Thread-Cleanup. Hostpuffer-Ablehnung behält ursprüngliche413-Ursache und erfindet keine native Transaktion. Direkte ext_proc-Defaults/Prüfungen bleiben unabhängig ausgewählt. Fokussiert1076 besteht21 Guards. Echte quellgebundene Stable1080-/MSRV1081-Composite-Läufe jeweils PASS17 HTTP/16 ursprüngliche TX/69 ursprüngliche Events, direkte Regression1082/1083 jeweils15/15/64. Unabhängiger Prüfer1089 kontrolliert alle vier Quell-/Artefakt-/Input-/Event-/Host-/Upstream-Abschlüsse erneut:64 HTTP/62 ursprüngliche TX/266 ursprüngliche Events, leere Upstreamfehler und vollständig ungezwungenes Cleanup. Framework-Ausführungscode78871acee0f31ea092568f40ac491bb74a7cd8e2ad6b04a0015c9c6f8386be7e bindet die Beobachtungen an externe Parent-Rust-Quelle a4a97e088e92cd1b42ab374dbea375a247fd2e6c946e486e1b7608d8c715f784. Archiv1087 besteht9350 Definitionen/737 Quellen; aktives Inventar ist bytegleich80 Selektoren/100 Fälle. Erweiterte Adapter1090 bestehen190/191; einziger erhaltener Fehler bleibt der aufgezeichnete1fdf-Vertrag mit fehlendem all-connectors-no-crs.yml vor Ausführung. Vollständiges lint1088 behält zwei Zeitfehler während paralleler externer Builds (120s Kindprozessfrist und1s Linearitätsprüfung); beide unveränderten Kontrollen1092 PASS nach Buildende. Serielles Aggregat1094 behält einen1,0394s-gegen1,0s-Wandzeitfehler bei Canonical-Pin-Sync, obwohl dieselbe Kontrolle vorher in diesem Lauf bestand. Unverändertes vollständiges Ziel1105 besteht29 Tests; alle18 übrigen unveränderten Rezeptbefehle1106 PASS, einschließlich vollständiger Dokumentations-/Vertrags-/Katalog-/Diff-Prüfung. Aggregat1094 bleibt FAIL. Privates Profiling beobachtete schnelle eigentliche Verarbeitung, aber sein cProfile-Wrapper fing den Tool-Exitcode ab;1104 bleibt daher Diagnosefehler statt bestandener Funktionskontrolle. Kein Tool, Test oder Zeitlimit wurde geändert. Externer Parent-Workspace1085/1086 jeweils PASS758 Tests/null ignoriert und vollständige Build-/Loader-/Doku-/strenge-Lint-/Backend-Prüfungen. Kein Test, keine Frist und kein Pin wird gelockert. Volle Protokoll-/Versions-/C-Differenz-/Fehler-/Fuzz-/Mutations-/Last-/Worker-/Mehrkernabnahme und Gesamtmigration bleiben offen. Keine Parent-Pin-/MRTS-/Referenzquelländerung oder Merge ist enthalten.

Zusätzliche extern gebundene Regelfixture1098–1101 setzt eine native P1-Transaktionsvariable und verlangt ihren erhaltenen Wert in bestehenden P3/P4-Regeln. Bestehende Composite17/16/69- und direkte15/15/64-Prüfungen bestehen auf beiden echten Toolchains; Prüfer1102 kontrolliert getrennt gebundenen Treiber, tatsächliche Regelprädikate und alle Quell-/Artefakt-/Input-/Event-/Host-/Upstream-Abschlüsse erneut. Kein Framework-Ausführungscode/Defaultselektor ändert sich. Damit kommt nativer SDK-Zustandsevidence hinzu; gepflegte Fixture-/CI-Integration bleibt Folgearbeit vollständiger Profilabnahme.

### Bestehende Katalogfälle auf Rust-Envoy, 2026-12-23

Der Opt-in-Katalogrunner verwendet vorhandenes RunnerCore-Laden/IDs, Regel-/
Audit-Rendering, Request-/Body-Aufbereitung sowie Antwort-/Body-/Audit-Assertions.
Original-YAML-/Regel-/Request-/effektive Erwartungshashes bleiben gebunden.
Ausdrückliche Fallpfade wählen echten Envoy und den unveränderten externen
Parent-Rust-Dienst; alte YAMLs, Erwartungen, Standardinventar, Parent-Quellen,
Gitlink und MRTS werden nicht geändert. Gemeinsames natives Setup/Start/Abschluss
wird ohne geänderte Erwartungen der ursprünglichen Lane extrahiert.

Zehn vorhandene Fälle prüfen P1-Aktions-/Header-Ablehnung, P2-Query-Durchleitung/
-Ablehnung, Raw-/Form-/ARGS_POST_NAMES-Bodys, P3-Response-Header-Ablehnung,
Response-Body-Durchleitung und HTTP401 mit ursprünglicher Audit-Regel/URI/
Nachricht. Finale Quellen1134/1135/1137/1138 bestehen je10 HTTP/10 ursprüngliche
native TX/32 Ereignisse auf beiden Profilen und tatsächlichen Compilern.
Unabhängige1143 bestätigt40 HTTP/40 TX/128 ursprüngliche Ereignisse,
unveränderte Fallbindung/Assertions, tatsächliche Client-Bytes, Audit, Quellen-/
Artefakt-/Input-/Native-/Host-/Origin-Abschluss und vollständige Bereinigung ohne
Erzwingen. Framework-Ausführungsquelle
2227ea794acbaa6bc22566c68d30df5be8e4c026919e57938733ac6950692d1e bindet dies an unveränderte
externe Parent-Rust-Quelle a4a97e088e92cd1b42ab374dbea375a247fd2e6c946e486e1b7608d8c715f784.

Fünfzehn gezielte Guards1133 bestehen, einschließlich sichtbarer CLI-Verweigerung
vor Lane/Build, nicht unterstützter Erwartungen, nativer Regelabweichung,
unveränderter Quellen-/ID-Bindung und Antwortsubstitution nach Prozessende;
alle21 vorhandenen Envoy-Guards1126 bestehen. Aufbewahrter1132 scheiterte am
fehlenden Testimport hashlib; Korrektur ohne geänderte Erwartung oder Grenze.
Vorheriger1131 bestand14 Guards vor der ergänzten Antwortkontrolle. Ursprüngliche
Lane-Regression1139 Stable direkt besteht15/15/64,1140 tatsächliche MSRV
Composite17/16/69, einschließlich spätem Off/Safe/Strict, Hostlimit und Cleanup.
Archiv1136/1141 besteht mit 9365 Definitionen/738 Quellen;
Standard80 Selektoren/100 Fälle bleibt bytegleich. Vollständiges Framework-Lint/
Doku, getrennte Veröffentlichung/aktuelle CI und Ausführung des veröffentlichten
Paars werden separat abgeglichen. Gesamtkatalog, andere Profile, CRS,
vollständige Protokoll-/Versions-/C-Differential-/Fehler-/Fuzz-/Mutations-/Last-/
Worker-/Multicore-Abnahme und Gesamtmigration bleiben offen; Durchleitung
befördert keine Response-Body-Blockierung.

Vollständiger Framework-Gesamtlauf1144 bleibt FAIL an der unveränderten
V3-Provenienzkontrolle: ein Kind überschritt seine ursprünglichen45 Sekunden
(20/21 Tests bestanden). Genau diese unveränderte Kontrolle1145 besteht separat
in15.838s. Keine Kontrolle, produktiver Parser, Abhängigkeit oder Zeitgrenze wird
geändert. Übrige ursprüngliche Lint-Rezeptkommandos, vollständige Dokumentation
und aktuelle Auslieferung werden separat erfasst; die bestandene Einzelkontrolle
ist keine Behauptung eines erfolgreichen Gesamtlaufs.

### Kanonische eigenständige Programmwahl, 2026-12-23

Die vorhandenen nativen und unveränderten Katalog-Runner für Envoy erhalten einen
ausdrücklichen --service-entry-Selektor. Standard engvoyext_proc erhält beide
bisherigen Adapter. Das eigenständige Programm envoy-ext-authz verlangt
ext_authz vor Lane-Erstellung; Paket-/Programmwahl bleibt eine geschlossene
Zuordnung. Build, tatsächliche ELF-/Mappings-, SDK-, ursprüngliche Native-/Host-/
Origin-/Client-Prüfungen und eigener Cleanup bleiben erhalten. Externer Parent
besitzt gemeinsame kanonische Anwendung und native Lebensdauer.

Gezielte1161 bestehen mit24 Envoy-Guards, darunter drei Auswahl-Guards;1166
besteht alle15 unveränderten Katalog-Guards. Archiv1167 erhält
9368 Definitionen/738 Quellen; aktives Inventar bleibt unverändert.
Echtes ausgewähltes Envoy1.40.2/libModSecurity3.0.19 mit eigenständigem
Programm1169/1170 besteht jeweils17 HTTP/16 ursprüngliche TX/69 ursprüngliche
Events auf Stable/echtem Rust1.90. Die zehn unveränderten ursprünglichen
YAML-Fälle1171/1174 bestehen jeweils10/10/32 bei erhaltenen Regeln, Eingaben,
IDs, Erwartungen, Audit-Assertions und Client-Bytes. Bisheriger direkter Start
1173/1177 besteht jeweils15/15/64 und Composite1178/1175 jeweils17/16/69.
Alle drei nativen Startmodi laufen auf beiden tatsächlichen Compilern.
Unabhängige Prüfung1179 bestätigt alle acht Abschlüsse, insgesamt118 HTTP-
Ausführungen/114 native TX/468 ursprüngliche Events mit leeren Origin-Fehlern
und vollständig ungezwungenem Cleanup. Rust
33706d9a5da47aec997e3cc848cc67c24598b1a5a2b26fc2c905da72a9a182eb und Framework-
Ausführungscodebf646560d31c84d05ae9dba391f1f7132b22580ccc65e2241c9ad3366fee3851
bezeichnen diese Hilfsquellqualifikation; exakte Veröffentlichung/CI bleiben getrennt.

Vollständiges unverändertes Framework-make-lint1172 PASS, einschließlich
ursprünglicher V3-/CRS-/Archiv-Provenienz und aller übrigen Rezeptbefehle/
Dokumentation/Diff-Prüfungen. Historische fehlgeschlagene Aggregate1094/1144
bleiben erhalten; Kontrollen, Fristen und Assertions bleiben unverändert.
Externer Parent-Workspace1164/1165 besteht je766 Tests samt sieben finalen
ausgewählten SDK-Loadern, warnungsfreier Doku/Clippy und Backend-Ablehnungen.
Parent-Pins/MRTS/Standardinventar bleiben unverändert. Der Selektor qualifiziert
weder separates HTTP-Autorisieren, experimentelle dynamische Module, Worker/
Multicore noch die Gesamtmigration.

### Private HTTP-Envoy-Auswahl und Belege, 2026-12-23

Der externe Parent besitzt HTTP-Dienst/Template und native Lebensdauer. Dieses
Framework ergänzt ausdrückliches grpc/http in beiden nativen/Katalog-Runnern,
akzeptiert HTTP nur für ext_authz und erhält beide öffentlichen Programmeinstiege
mit bisherigem gRPC-Standard. Unzulässige Kombinationen scheitern vor Erstellung/
Build. Der Renderer erhält vollständigen33-Byte-Puffer, Request-SKIP/NONE-Observer,
festen Operatorkontext, exakte reine Metadaten-Response-Matcher, RPC-Fristen und
privaten Unix-Endpunkt. Kurze eigene Socket-Ordner liegen unter ausdrücklich
externem TMP_ROOT; tatsächliche0600/0700-Identität und geordnete Entfernung
müssen vor Ordnercleanup bestehen. Client-/Origin-Headervorhandensein, ursprüngliche
Bodybytes, P1/P2-Zulassung und Nachprozessbelege werden ohne rohe Tokens geprüft.

HTTP-Smoke ergänzt sieben terminale Request-Prüfungen zu bisherigen17 Fällen:
nativesP1-500–504, P2-503 und P1-307 mit exakten Bodies, ursprünglicher nativer
Regel/Status/Phase/Einmal-Cleanup, Hostursache ext_authz_denied und ohne Originzulassung.
EchteHTTP1248/1249 Standalone und1253/1254 bisheriger Einstieg bestehen auf
beiden tatsächlichen Compilern je24 HTTP/23 native TX/84 Events. Erstes
unabhängiges1231 prüft54/52/202 über vier begrenzte Host-/Originalfallläufe;
erste Quellen/Artefakte bleiben getrennt erhalten. Erweiterte Quelle bindet
externes ParentRust150dd6f7bb603bb86226a0af701cc137bbfdfe4b9fa6e6ccfcb37edbd5c744f8
und Frameworkc8907df934ff44ff5627547c334ea309412cad9a765326179448ada99387f1b5.

Vorhandene zehn YAML-Definitionen/IDs/Regeln/Requests/Erwartungen/Audit-Assertions
bleiben gleich. MSRV1251 besteht10/10/32; Stable1250 bleibt FAIL mit Client503
statt403 trotz ursprünglichem nativem403/normalem Cleanup. Unveränderte isolierte
Wiederholung nach externen großen Builds bleibt nötig. Frühere1224/1225 behalten
ihren Nachprozess-Belegmodusfehler; korrigierter abgeleiteter Aufruf und echter
Nachprozess-Originbeleg-Mutationstest bestehen1226. Fokus1242 besteht49 Tests
(32 Runner/Belege/Konfiguration,17 Katalog). Generator1252 behält9378 Definitionen/
738 Quellen; Standards bleiben80 Selektoren/100 Fälle. Diese Archivzahlen belegen
weder neue WAF-Ausführungen noch vollständige Katalogwiederverwendung.

Externer Parent-Gesamtlauf1246/1247 wurde wegen gemeinsam gewählter Cargo-Ausgaben
des Launchers abgebrochen; keine Gesamtqualifikation folgt. Korrigiertes1257/1258
nutzt getrennte Compiler-Ausgabe-/Cargo-/Mock-/Temp-Wurzeln. Dessen letzte kleine
HTTP-Ownership-Änderung verlangt ebenfalls frische Host-Quellqualifikation.
Framework-Gesamtlint/Dokumentation/Archivchecks, getrennte Lieferung, Ausführung
des veröffentlichten Paars und neue Head-CI bleiben ausstehend. Parent-Pins/MRTS/
Referenzen bleiben unverändert. Volle HTTP-/Protokoll-/Konfigurations-/Versions-/
Fehler-/Last-/Worker-/Mehrkern-/Hard-Hang- und ursprüngliche Gesamtmigrationsabnahme
bleiben erforderlich; keine vollständige Profilfreigabe erfolgt.

Finaler Hilfsquellprüfer1282 besteht20 Läufe/294 HTTP/286 native TX/
1060 Originalereignisse. Beide tatsächlichen Compiler und fünf Einstiegs-/
Transportvarianten erhalten ursprüngliche Native-/Quell-/Artefakt-/Input-/SDK-/
Live-Mapping-/Client-/Host-/Origin-/Audit-/Cleanup-Prüfungen. Zehn unveränderte
YAML-Definitionen laufen100-mal über die Varianten; keine Archivkatalog- oder
Gesamtprofilfreigabe folgt. Früheres1250 bleibt FAIL; finales isoliertes
Stable1264 und alle übrigen Katalogvarianten bestehen mit unveränderten
Assertions/RPC-Fristen. Finales externes ParentRust280517549d347062094456b1691f2e28909cac27321b1a19ac01a399ba72f6a0
und Frameworkc8907df934ff44ff5627547c334ea309412cad9a765326179448ada99387f1b5
binden den vollständigen erhaltenen Quellsnapshot. Externer Parent-Gesamtlauf
1257/1258 besteht je787,0 übersprungen, sieben Loader/alle Targets/strenge Docs/
Clippy/fmt/Backendkontrollen. Framework-Dokumentation1259 und Generatorcheck1261
bestehen; Scope-Lieferprüfung umfasst9 Framework-Dateien bei unveränderten
Standards und ohne geschützte Pointer-/MRTS-Änderung.

Kanonisches lokales vollständiges make lint bleibt durch automatische Freigabe
seines OUTPUT_ROOT-Quellbesitzer-Berichtsleseselektors BLOCKIERT. Der abgelehnte
Aufruf lief nicht und wird nicht indirekt wiederholt; kein Gate oder Quellvertrag
wird gelockert. Sicherer Gesamtlauf1283 mit externer Ausgabe führt verfügbare
unveränderte Checks getrennt aus und ist kein vollständiges PASS, wenn der
kanonische Leser jene Wurzel ablehnt. Neue Head-CI/Veröffentlichung/Ausführung
des veröffentlichten Paars bleiben getrennt zu verifizierende Schritte.

### Nachweise für direkte Envoy-Prozessworker, 2026-12-24

Parent24254ef2 ergänzt einen explizit aktivierten Prozesspool für direktes
ext_proc. Das Framework-eigene `envoy_workers.py`, beide bisherigen Envoy-Runner
und das neue `test_envoy_worker_lane.py` wählen und prüfen diesen Modus gezielt;
der zweisprachige Connector-Testleitfaden beschreibt den Vertrag. Die Umgebung
akzeptiert `--engine-workers auto|1..8`, behält Gesamtzulassung8 und weist
Composite-, HTTP- oder unpassende Diensteinstiege vor der Allokation ab. Ohne
Option bleiben der bisherige native Besitzer und das Prüfergebnis erhalten.

Echte Kindprozessnachweise umfassen Kernel-Socket-Credentials, direkten
Elternprozess/Gruppe, Prozessstart, exakte ausführbare Datei und live geladene
ausgewählte SDK-Dateien; sie werden nach den Requests erneut geprüft. Private
Originaljournale bleiben nach Slot/PID getrennt mit gemeinsamem4MiB-Limit.
Reguläre Deskriptoren, kanonische Pfade, ursprüngliche Inode/Eigentümer/Modus,
exakte Dateizugehörigkeit, unabhängig neu berechnete kontinuierliche Ketten und
Transaktionsaffinität sind Pflicht. Kein kombiniertes Journal wird geschrieben.
Bisherige Assertions für Regeln/Phasen/native Entscheidungen/ein Cleanup und
Host/Client/Ursprung/Audit bleiben gültig. Nur die Supervisor-PID erhält das
Stoppsignal; ihre ursprünglichen Kinder und Endpunkte müssen vor dem Aufräumen
der Testumgebung verschwunden sein. Bisherige5s-Frist, erzwungenes Gruppen-Cleanup
als Rückfall und dessen fehlgeschlagene Abnahme bleiben erhalten.

1392 besteht69 Envoy-Gegenproben (49 bisherige,20 neue).1391 bleibt als Fehler
einer neuen Test-Text-Erwartung erhalten: Der unveränderte Prüfer wies den
manipulierten Hash bereits ab und verpackte seine innere Erklärung; nur die neue
Assertion wurde korrigiert. Generator1397 erfasst9398 verfügbare Definitionen/
739 Quellen; die80 Standardselektoren/100 Fälle und ursprünglichen YAML-Dateien
bleiben unverändert. Diese Zahlen sind keine ausgeführten WAF-Fälle. Der
Workflow `test-common` enthält nun alle drei Envoy-Gegenprobenmodule neben seinen
bisherigen vier Komponentenmodulen und verwendet den vorhandenen Installer für
hashgesperrte CI-Abhängigkeiten. Actions/Rechte/Fristen/Abhängigkeitspins und die
anderen Checks bleiben unverändert.

Erste Kandidaten-Ausführungsquellec21599f28636b0747543b84452e1be3d28f94d355e41148591b776d2b276abb6
ist getrennt gegen ParentRust5b47e2f9f9671d5a047a90d2df42bc70496f6854cda7bb529e589e984cd2010c
eingefroren. ActualStable1395 besteht15 HTTP/15 nativeTX/64 Originalereignisse
in fünf Szenarien mit Envoy1.40.2/SDK3.0.19. Beide Worker führen in den vier
Szenarien mit mehreren Fällen Transaktionen aus; das Szenario mit einer nativen
Grenzprüfung verwendet einen Worker. Ursprüngliche Kindprozessidentitäten,
Mappings und Journale bestehen Live-/Nachlaufprüfungen; alle Host-/Dienstgruppen
enden0 ohne Erzwingen, das Produkt entfernt seine Endpunkte, Fixture-Thread und
privater TLS-Schlüssel werden vollständig aufgeräumt.

Vor der Reparatur besteht ActualMSRV1396 ebenfalls15/15/64 und Altkatalog1401
10/10/32; Stable1399 bleibt FAIL nach sieben alten Fällen vor dem achten Host.
Zwei Rust-Kind-stderr-Formatfragmente zerstören das erforderliche SDK-Versionstoken;
die Parent-Reparatur schreibt jeden vorformatierten Datensatz zusammen. Keine
Versionsprüfung oder alte Erwartung wird gelockert. Neues Rustbc36454f und
unverändertes Frameworkc21599f2 bestehen echte1411–1414 und unabhängiges1415:
50 HTTP/50 nativeTX/192 Originalereignisse,60 konfigurierte Kinder/38 nativ
ausführende Prozesse, vollständige Quell-/Artefakt-/Kernel-/SDK-/Originalketten-/
Client-/Host-/Ursprungs-/Auditprüfung und ungezwungenes Produkt-/Fixture-Cleanup.
Zehn unveränderte YAML-Definitionen laufen20-mal. Beide vollständigen Parent-
Workspaces1404/1409 bestehen805 mit allen strengen Checks.

1400 besteht104 Guards der exakt sieben ausgewählten CI-Module;1405 Workflow-
Verträge und1407 vollständige Dokumentation bestehen.1406 mit neuen unregistrierten
Platzhaltern wurde nur durch ein konkretes zweisprachiges Dateibeispiel korrigiert.
Die bestehende Native-README verlinkt den Worker-Vertrag und begrenzt ihre Aussage
ohne UDS auf den Standardmodus. Der Framework-Schritt besitzt12 Dateien inklusive
generiertem Archiv, einem bestehenden CR-Paar und vorhandenem CI-Workflow.
Normale reine Framework-Veröffentlichung/neue Head-CI und veröffentlichte
Paarausführung folgen. Breites1398 bleibt236/239: Zwei fehlende RUNNER_TEMP-
Angaben bestehen unverändertes gezieltes1402 mit externer Tempwurzel; ein echter
aufgezeichneter Integrationspin verlangt vor Laufzeit weiter eine fehlende alte
Parent-Workflow-Datei. Kein vollständiges Adapter-PASS.
Kanonischer lokaler Gesamt-Lint mit Quellausgabe bleibt
durch die frühere automatische Freigabeablehnung blockiert; er wird weder
wiederholt noch umgangen. Native CPU-Skalierung, native Heap-Bilanz,
Reload/Hard-Hang und vollständige ursprüngliche Profil-/Migrationsabnahme bleiben
offen. Dieser Schritt ändert keine Parent-Quellen, Gitlinks/Revisionspins, MRTS,
alten Fallerwartungen oder privaten C-Befunde.

### Katalog-Gegenprobe im eigenständigen CI-Kontext, 2026-12-24

Framework41524acc und Parenta7bef1f6 wurden getrennt normal committed/gepusht
(1420–1423), geschützte Pointer unverändert. Neues Framework-test-common51498307101
behält FAIL103/104 in einer vorhandenen CLI-Gegenprobe: Eigenständige Framework-CI
hat keinen Parent-Kontext; die echte Zulassung weist dessen Fehlen korrekt ab,
bevor der Test seine beabsichtigte nicht beobachtbare Erwartung erreicht. Der
geprüfte hashgesperrte Installer besteht. Exaktes lokales1424 mit leeren Parent-
Angaben reproduziert dieselbe fehlgeschlagene Text-Assertion.

Nur der Framework-Kontext jener Unit wird explizit gesetzt. Ihre ursprüngliche
Ablehnung der nicht beobachtbaren Erwartung und Kein-Lauf/Kein-Build-Assertions
bleiben. Eine zusätzliche separate Unit nutzt den echten Kontextanbieter und
prüft, dass fehlende Parent-Eingaben weiter vor Ausführung scheitern.1425 besteht
105 Guards der exakt sieben CI-Module mit leerer Parent-Umgebung. Der vorhandene
Generator erfasst nun9399 verfügbare Definitionen/739 Quellen;80 Standardselektoren/
100 Fälle sowie ursprüngliche YAML/Regeln/Requests/Erwartungen bleiben unverändert.

Dieser Framework-Nachtrag mit vier Dateien besitzt den bisherigen Katalogtest,
generiertes Archiv und dasselbe EN/DE-CR-Paar. Runtime-Python bleibtc21599f2,
Parent-Rust bleibtbc36454f; qualifizierte50 HTTP/50 TX/192 Originalereignisse und
beide805-Test-Workspaces behalten ihre exakten Quell-/Artefaktbindungen. Keine
Runtime, kein Prüfer, Abhängigkeit, Workflow-Selektor, Skip, Timeout oder
Testbedingung wird gelockert. Neue Head-CI und exakte veröffentlichte Paarausführung
bleiben nötig; Fehler51498307101/1424 bleiben erhalten. Gesamtmigration0/10.

### Wiederverwendbare Traefik-Rust-Wasm-API-Lane, 2026-12-24

Die veröffentlichte Basis61c86424 besteht test-common51499949956 undlint51499950021;
veröffentlichtes Parenta7bef1f6 besteht beide test-rust51498605445-Jobs. Das exakte
veröffentlichte Worker-Paar1432–1436 besteht unabhängig50 HTTP/50 nativeTX/192
Originalereignisse. Dieser Schritt ergänzt die ausdrückliche Framework-eigene
Lane `connector_native_tests.traefik_wasm`, eine abgeschlossene eigenständige
Rust-Fixture mit vier Dateien und25 Schutztests als achtes `test-common`-Modul.
Bestehende EN/DE-Paare Native-README/Test-Suite/CR und generiertes Archiv werden
aktualisiert. Parent-Quellen, Gitlink-/Revisionspins, MRTS sowie alte YAML-
Definitionen und Erwartungen bleiben unberührt.

Die neue Fixture wählt exaktes Registry-http-wasm-guest1.2.0, Preview1-wasi0.11.1
und bereits gewähltes serde_json1.0.157. Ihre16 Pakete umfassen15 Registry-
Identitäten:14 aus Parents unverändertem160-Paket-Lock und eine geprüfte SDK-
Identität samt Prüfwert. Fremde Quellen/Prüfwerte/Versionen, Pfadabhängigkeiten,
zusätzliche Fixture-Quellen, Symlinks, ungültiges Profil/Host-Digest oder unsichere
private Socket-Wurzeln werden vor Allokation/Build abgewiesen. Der Betreiber
liefert installierten Compiler/WASI-Target; die Lane installiert keine Toolchain.
Gebunden sind wirklicher Compiler, Quellen vor/nach Ausführung, Lock/Dateien,
Wasm/ELF, generierte Konfiguration, frischer Startkontext-Preflight und
ursprüngliche physische Beobachtungen.

Quelleb9e1cd70d9c157b05366da22e5b68b7ed676f493ab8d489c4e4ebc443187572b
ist als82-Dateien-Snapshot mit Manifestprüfwert
f156aff86854c773a4b50ec3b34e350dc42961ba3ca3031db1de05a3a07e0c29 aufbewahrt.
Tatsächliche Rust1.90/Stable1.100.1 bestehen striktes Fixture-Clippy1481/1482.
Parserkontrolle1483 deckt zuerst eine tatsächlich zu kurze Content-Length-
Antwort auf, deren EOF allein fälschlich als vollständig galt. Der Fixture-Client
verlangt nun zusätzlich die ursprünglich deklarierte Länge; gültiges Chunked-
Parsing bleibt akzeptiert. Finale fokussierte1485 bestehen25, exakte Achtmodul-
Auswahl1486 besteht130 Tests bei leerer Parent-Umgebung. Tests decken Quell-/Lock-
Vertauschungen, Ablehnung vor Lane-Start, private Pfad-Ownership, Erhalt ersetzter
Socket-Einträge, erzwungenes/verzögert fehlerhaftes Cleanup, Null-Native-Belege und
echte vollständige/Chunked/verkürzte Socket-Paar-Nachrichten ab.

Echte Traefik3.8.3-Lanes1487/1488 plus unabhängige kompilierte Import-/Exportprüfung
1491 und Quell-/Artefakt-/Hostprüfung1492 bestehen40 HTTP,24 normale Antworten,
16 erwartete Peerfehler502 und64 ausgehende Callback-Versuche. Vier Szenarien je
Compiler verbinden Unix/TCP mit/ohne Antwortpufferung. Exakte Binärdaten,
Origin-/Client-First-Prefix-Barrieren, eine absolute Gast-Ein-/Ausgabefrist von
500ms, gültige Follow-ups, Kernel-SO_PEERCRED oder verbundener Host-TCP-FD,
begrenzte nichtdämonische Request-Threads und vollständig ungezwungenes Cleanup
bestehen. Alle Belege nennen ausdrücklich `sdk_host_api_investigation`, nicht
ausgeführte native Engine und null native Transaktionen/Ereignisse. Streamingmodus
liest bewusst keinen Antwortbody. Vollständige MSE1-/Native-Entscheidungen,
Go-Middleware-Ersatz sowie Antwort-P3/P4/physischer Abschluss bleiben Produktarbeit.

Die geänderte Python-Quelle erhält außerdem die ursprüngliche Native-Envoy-
Worker-Regression mit zehn unveränderten YAML-Fällen auf beiden echten Compilern.
Stable1490/1494, MSRV1497/1498 und unabhängiges1499 bestehen50 HTTP/50 nativeTX/
192 Originalereignisse,60 konfigurierte Kinder/38 mit tatsächlichen nativen
Transaktionen. Ursprüngliche Regeln/IDs/Requests/Erwartungen/Audit, Kernel-/ELF-/
SDK-Mappings, unabhängige Kinder-Hashketten, physische Host-/Client-/Origin-Belege
und normales Cleanup bleiben geprüft. Vorheriges MSRV1493 bleibt FAIL: Allow200
besteht, danach wird erwartetes P1deny403 zu tatsächlichem Host-
`ext_proc_error_per-message_timeout_exceeded`504. Vollständiges unverändertes
serielles1497 besteht nach Ende anderer Runtime-/Build-Arbeit; eine Ursache ist
nicht bewiesen, keine Frist/Assertion/Quelle/Artefakt wird gelockert. Der Fehler bleibt sichtbar.

Generator1495 erfasst9424 verfügbare Definitionen/740 Quellen bei gleichen80
Standardselektoren/100 Fällen; das sind keine9424 ausgeführten WAF-Fälle.
Vollständige gepaarte Dokumentation/Inventar/Archiv1496 bestehen vor finalem
CR-Text. Neue Head-CI und Veröffentlichung werden getrennt geprüft; quellgeprüfte
Belege behaupten kein neues exaktes veröffentlichtes Runtime-Paar. Das zuvor
automatisch abgewiesene lokale Gesamtlint mit kanonischer Quell-Output-Wurzel
wird weder wiederholt noch umgangen. Übrige ursprüngliche Profile, Protokoll- /
Konfigurations-/Versions-/Fehler-/Fuzz-/Mutations-/Last-/Worker-/Native-Speicher-/
Reload-/Hard-Hang-/Referenzablösung bleiben offen; vollständige Abnahme0/10.

### Aktuelle Stock-NGINX-Belege, 2026-12-24

Der unveränderte Native-NGINX-Runner qualifiziert zusätzlich offizielle Stock-
Mainline1.31.11/Stable1.30.9 in vier frischen ABI-/Compiler-Targets, tatsächlichem
Rust1.90.0 und Stable1.100.1 mit gewähltem SDK3.0.19. Stock-Builds1515/1516 erhalten
alle519/504 ursprünglichen Quelldateien sowie exakte Release-Archivgrößen/SHA256.
Vier strikte Clippy-Prüfungen und12 Ausführungen drei bestehender Modul-Test-
Definitionen bestehen1517–1524. Compilerbelege1525/1526 und Modul-ELF-Producer passen.

Echte1527–1530 plus unabhängiges1531 bestehen108 HTTP/104 native Transaktionen/
492 Originalereignisse am exakten veröffentlichten Paar Parent6272f71b/
Framework81c5dce5. Jede Lane hat27/26/123, zwei nicht privilegierte Worker und
deren zwei beobachtete Ersatzworker. Alle16 im Kernel beobachteten PIDs erscheinen
in ursprünglichen nativen Transaktions-IDs. Frischer Root-Master-/Worker-Lese- /
Schreib-/Verweigerungs-Preflight im Startkontext, Modul-/Native-SDK-Mappings,
Quell-/ABI-/Input-/Artefakthashes, P1/P2/P3/P4/Default/Off/Safe/Strict, Keepalive,
asynchroner Dateibody, interner Redirect,12 parallele Requests, Reload und
vollständiges ungezwungenes Cleanup bleiben geprüft. Originalereignisketten
werden wie aufgezeichnet gelesen; kein Journal wird zusammengeführt oder neu gehasht.

Der eingefrorene Runner vergleicht Client-Body-Bytes live, Belege speichern aber
Längen/Status/Verkürzung statt Rohbodies oder Body-Hashes. Unabhängige Prüfung
kann diese Bytes nicht erneut lesen. Strict-Client-Verkürzung bleibt von einem
unbeobachteten Transport-Abortevent getrennt. H2/H3 und breitere Konfigurations- /
Fehler-/Last-/Ressourcen-/vollständige Profilabnahme bleiben offen. Kein alter
C-/YAML-Fall oder Erwartung wird verändert, kein Standardselektor ergänzt und
kein C-Fund veröffentlicht.

Dieser Framework-Schritt ändert nur bisheriges Native-README und dieses EN/DE-
CR-Paar, vier Dateien. Python-/Rust-Fixture-Runtime bleibtb9e1cd70, Root-Rust
bleibtbc36454f/160 gewählte Pakete. Bisherige80 Selektoren/100 Fälle und Archiv9424
Definitionen/740 Quellen bleiben gleich. Quellgeprüfte Belege und geprüftes
Paar6272/81 bleiben von späteren Dokumentations-Heads getrennt. Neue Head-CI und
beide gepflegten PR-Rückleseprüfungen werden getrennt geprüft; ursprüngliche Migration0/10.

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

### Direkte Befehlsausführung auf Nutzerwunsch vom 27.12.2026

Aktive Befehlsaufrufe, Pflichtprüfungen und gepflegte Beispiele verwenden nun native
Programme. Prozessbelege binden das tatsächliche Kind und den OS-Signalstatus.
Unveränderliche historische Capture-Objekte und Rohbelege bleiben erhalten:
Gepflegte Vorbereiter authentifizieren den Originalinput, leiten eine direkte
Python-/Compilerwrapper-Kopie ab und versiegeln deren tatsächliche Endbytes separat.
Exakte historische Belegformate bleiben nur im ausdrücklichen Altlesemodus lesbar;
neue Erzeuger verlangen direkte Befehle.

Der Envoy-Hostrunner leitet zusätzlich das festgelegte alte Controller-/Admission-
Paar ab. Vor dem Start rekonstruiert er beide erwarteten Enddateien unabhängig
und prüft vollständige Bytes, Eigentümer, Schreibschutz und registrierten Lauf.
Matrix-Hashes dienen nur der Nachvollziehbarkeit. Ursprüngliche Admission-,
Namespace-, Capability-, Ressourcen- und Cleanup-Prüfungen bleiben wirksam.
Gewöhnliche Taskpfade mit Apostroph werden als Python-Pfadliterale kodiert.

Die CI-Auswahl aus sieben Modulen besteht mit 82 Tests bei einem frisch öffentlich
geklonten Parent-rust-Checkout. CI holt Parent rust ausschließlich lesend außerhalb des
Framework-Workspaces, zeichnet beide genauen Git-Revisionen auf und verwendet private
Testwurzeln. Dies ist ein Guard-Testkontext, keine Standardkombination mit
aufgezeichnetem Pin und keine Hostabnahme; Abhängigkeitsrevisionen und MRTS bleiben
unverändert. Der gemeinsame Transformationshelfer besteht 17 Tests mit 149/150
abgedeckten ausführbaren Zeilen (99.33%); die Isolationstransformation besteht acht
Tests mit 40/43 Zeilen (93.02%), gemessen mit Python-stdlib-trace. Nach den letzten
Quellkorrekturen besteht die gesamte fokussierte Suite mit 245 Tests ohne Fehler
oder Skips und bei unveränderten Quellinputs. Die bisherige Framework-CI-Auswahl
besteht zusätzlich mit 150 Tests ohne Parent-Kontext.

Der breitere historische Korpus ist nicht abgenommen; Kontext- und fehlende-Input-
Nichtpässe bleiben in privaten Belegen erhalten. Echte Namespace-/PID-1-/Signal-/
Reaping- und Hostabnahme bleiben ungeprüft: Dem alten Controller fehlen Python-3.14-
Dateien und ein früherer Konfigurationspfad. Daraus folgen keine Ersatzinstallation,
Dummy-Konfiguration, gelockerte Prüfung oder native Freigabe. Die vier begonnenen
Rust-Common-Dateien bleiben für den folgenden Migrationsschritt erhalten. Alle zehn
vollständigen Profilabnahmen bleiben offen.

### Aktuelle Integration der rust-Basis, 2026-12-27

Das aktive Inventar wählt77 Ausführungsselektoren mit100 Fällen unter der
unveränderten Obergrenze von80 Selektoren/100 Fällen. Die aktuelle rust-Basis
ergänzt echte Hostkontrollen und dokumentiert fünf Offline-Ausnahmen ausdrücklich.
Ältere80/100-Angaben unten beschreiben ihre damaligen Checkpoints; die aktuelle
Auswahl ist77/100. Python ist auf3.15.3 festgelegt. Nach der Integration bestehen
245 fokussierte Native-/Direktausführungs-/Quellprojektions-/Isolationskontrollen
mit diesem tatsächlichen Interpreter. Historische Hostläufe werden dadurch nicht
wiederholt; die zehn vollständigen Profile bleiben unabgenommen.

Fünf eingehende Testmodule enthielten veraltete Katalog-Assertions (169 Fälle/acht
Phase-4-Records/Minimal) und nutzten Postcommit-Fixtures für drei neu zugelassene
Precommit-Deny-Records. Sie prüfen jetzt den tatsächlichen170-Fälle-Katalog, die
exakte11-Record-Menge und Safe-Semantik; alle drei positiven synthetischen
Precommit-Receipts binden lokale Response-/Konfigurations-/Event-/Wire-Hashes.
Bestehende Negativkontrollen und sämtliche Produkt-/Katalog-/Validatorquellen
bleiben unverändert. Ursprüngliche Fehler und der Bytevergleich mit dem exakten
eingehenden42f34b33-Stand bleiben als private Belege erhalten.

### Einrichtung der gehosteten CI-Guards am 27.12.2026 korrigieren

Die Fehlläufe der veröffentlichten e0530b79-CI bleiben erhalten: Das bereits
exportierte VERIFIED_RUN_ROOT war vor der Zulassung aller Wurzeln nicht
physisch angelegt, der gehostete Python-Interpreter im Mapping-Test zudem
gruppenschreibbar. Der Workflow erstellt die Prüfwurzel nun unter umask077 und
erfasst Git-Revisionen vor deren Export. Fehlerstatus bleiben erhalten und
ShellCheck ist erfüllt. Der ELF-Mapping-Test nutzt eine private physische0555-
ELF-Datei in einem echten begrenzten Kindprozess. Eigentümer-/Modus-, Mapping-,
Falschhash- und Nicht-gemappt-Kontrollen bleiben streng.

Gültige Vorabkontrollen reproduzieren Setup- und SC2155-Fehler. Die korrigierte
lokale Wiederholung auf tatsächlichem Python3.15.3 besteht19 gezielte Tests
und die beiden exakten CI-Auswahlen150/150 und82/82 gegen Parentrust4348834d/
Frameworke053 zuzüglich dieser drei Quelländerungen. Actionlint/ShellCheck
bestehen für alle Workflows. Das offizielle Archiv wurde in einem isolierten
e053-Kandidaten mit ausschließlich diesen drei CI-Änderungen regeneriert;
paralleles Rust-Produktvertrags-WIP ist ausgeschlossen, das Legacy77/100-Inventar
bleibt bytegleich. Neue gehostete CI wird getrennt geprüft.

### Explizite Rust-Produktzulassung und Common-Probe als Quellcheckpoint

Das Framework trennt nun den expliziten Produktvertrag `rust-product-v1` vom
unabhängig ausgewählten Hostprofil. Seine kanonische Registry und sein
Schema-5-Inventar werden gegen ausgewählte Commit-Blobs authentifiziert.
Alle Kern- und On-Demand-Definitionen, physischen Quelldateien, Source-Map-Pfade
und Quellbytes werden vor Auswahl oder Kindprozessstart zugelassen. Der erste
Rust-Katalog enthält die zwei ursprünglichen aktiven Common-Header-IDs und vier
vorhandene Workflow-Fixture-Kontrollen. Der erhaltene Überlaufvektor besitzt
eine eigene explizite On-Demand-Rust-ID. Legacy-C-IDs, Assertions, 77/100-Auswahl
und 80/100-Obergrenze bleiben erhalten. Offizielle Generatoren aktualisieren
Metadaten für geprüfte Quelländerungen einschließlich gemeinsamer Make-/Controller-
Slots.

Die geschlossene Common-Rust-Fixture ruft den ausgewählten Parent-Core-Parser
mit den ursprünglichen gültigen, doppelten und überlaufenden Header-Vektoren auf.
Ihr Paketgraph ist eine Teilmenge des ausgewählten Parent-Locks; ausschließlich
der Core-Pfad wird in frische externe Buildverzeichnisse projiziert. Physische
Werkzeuge, exakter Release/Host, Offline-/Locked-Cargo, Warnungen als Fehler,
Format-, Clippy-, Build- und tatsächliche Fallstufen werden erfasst.
Das eigene Parent-Make-Ziel wählt nach vollständiger Zulassung genau die zwei
ursprünglichen Fälle und den Überlaufspezialisten. Der Controller konsumiert
physische Engine-/Fallbelege, Rohausgabe, Fixture-/Compiler-ELF-Hashes,
Projektionsbytes, Versionslogs und geschlossene Stage-Cleanup-Belege. Diese
Parseraufrufe zählen null native WAF-Transaktionen/-Events.

Vor dem Commit eines gemeinsamen Laufzeitkandidaten bestehen auf tatsächlichem
Python3.15.3 die 31 Runner-/Supervisor-Guards und 34 Ergebnis-/Controller-Guards.
Auch 29 vorhandene reine Klon-, Pin-, Quellen-, Summary- und Timeoutkontrollen
bestehen. Die unabhängige Quellprüfung stimmt den eingefrorenen Quellpaketen zu.
Eine reine Quellprüfung von Parent
`341b150f935c0ee63afa715566350dbd8b3b9e2f` validiert 284 Produkteingaben gegen
nativ authentifizierte Commit-Blobs und Dateimodi. Dieser Quellcheckpoint
behauptet weder kanonische Zulassung nicht committeter Registrybytes noch
tatsächliche Cargo-/Fallausführung. Nachfolgende Läufe der committeten
Entwicklungskombination halten gespeicherten und ausgewählten Framework-Commit
fest; sie promoten keine Standardkombination mit gespeichertem Pin.
Vorhandene Hostnachweise bleiben an ihre ursprünglichen Quellen gebunden.
Die vollständige Profilabnahme bleibt 0/10.

### Einzelfallgrenzen im Controller mit drei Fällen erhalten

Der erste committete Entwicklungskandidat
`868a231ac1e9fcb63a68375862967c3a49e5fd61` baut und führt den ursprünglichen
Valid-Length-Vektor tatsächlich auf installiertem Stable1.100.1 und MSRV1.90.0
aus. Die unabhängige Auswertung validiert beide Belege mit sechs Stufen,
Compiler-/Fixture-ELF, Projektion, Rohausgabe, Quellzustand und null nativen
WAF-Transaktionen/-Events. Beide Gesamtläufe bleiben FAIL: Der generische
180-Sekunden-Controller für eine Einzelprobe bricht das neue Make-Ziel mit drei
Fällen ab. Doppelte Header und Überlauf wurden in diesen Läufen nicht ausgeführt.

Die gezielten Kompositionsregressionen scheitern zunächst am fehlenden Rust-
Supervisor; ihr Testcheckpoint ist `70cd6137eaae526f381f62eaef4423b1cc44d709`.
Der schmale Fix erhält die 180-Sekunden-Grenzen von Legacy, Zulassung und
Interface, die bestehenden Engine-/Common600-Sekunden-Fallgrenzen und sämtliche
bisherigen Stufengrenzen. Nur das feste Rust-Make-Ziel mit drei Fällen nutzt den vorhandenen
eigenen Supervisor mit konstanter3×600-Gesamtgrenze. Es löst physisches Make aus
dem festen Systemsuchpfad auf, erfasst dessen ELF-Identität und erhält die
Aufsichtsbelege bei Fehlern. Vollständige Belege aller drei Fälle und unveränderte
Quellen bleiben nach Make-Exit erforderlich. Die 1.800 Sekunden umfassen
Quellzulassung und Einrichtung innerhalb von Make; sie garantieren keine drei
vollständig nutzbaren 600-Sekunden-Fallfenster. Der vorhandene Supervisor führt
zusätzlich begrenztes Cleanup aus. Die CLI bietet keine beliebigen Timeouts oder Targets.

Die vier neuen Kompositionskontrollen sowie die vorhandenen34 Main-/29 reinen
Legacy-Guards bestehen gemeinsam; fokussiertes Ruff ebenfalls. Die ursprünglichen
Gesamtfehlläufe und ihre zwei begrenzten Fallerfolge bleiben unveränderte Belege.
Ein nachfolgender committeter Kandidat muss weiterhin alle sechs Compiler-/Fall-
Kombinationen abschließen, bevor die Entwicklungskombination als erfolgreich gilt.

Das offizielle Digest-Wartungstool unterstützt nun die zwei kanonischen
Quellinventare. Seine neue reine Authoring-Pfadauswahl erhält den Legacy-
Standard; die zugehörige Produkt-ID wird intern abgeleitet. Die bestehenden
sechs Wartungskontrollen bestehen mit unverändertem Verhalten. Fünf neue
Kontrollen reproduzieren am Testcheckpoint
`a1fbbfc79a16b70b3237bba2617b2f2ea6552942` zunächst sieben fehlende Options-/API-
Fehler und bestehen anschließend mit der minimalen Implementierung. Sie prüfen
exakte Pfade vor I/O, Rust6+1-Partition und Selektoren, unverändertes nicht
gewähltes Inventar, deterministische reine Digest-Updates sowie atomare
Eigentümer-/Modus-/Ersetzungs-/Symlink-Abweisung. Die Formatierung der bestehenden
Testdatei erhält die bisherigen Methoden- und Fixture-ASTs. Laufzeitauswahl und
Commit-Blob-Autorität bleiben vom Metadaten-Authoring unabhängig.

### Abgeschlossene Common-Entwicklungskombination und Hosted-Guard-Korrektur

Das committete Entwicklungspaar Parent `341b150f935c0ee63afa715566350dbd8b3b9e2f` /
Framework `73d17cfdee70ceaad04ec6fca82fa94d3e01fa27` schließt alle drei Fälle auf
realem Stable1.100.1 und MSRV1.90.0 ab: sechs Fallausführungen und36 überwachte
Stufen. Main-/Make-Controller und unabhängige physische Artefakt-Consumer
bestehen, einschließlich frischer kanonischer Zulassung, Quell-/Werkzeug-/ELF-
Identitäten, unveränderter Fixture-Projektion, Rohoutput, Versionsbeobachtungen
und Cleanup. Der verzeichnete Framework-Pin bleibt42f34b33; die ausdrücklich
gewählte73d-Kombination ist `development` mit `standard_combination=false`.
Native WAF-Transaktionen und Events bleiben null, die vollständige Connector-
Abnahme bleibt0/10.

Die quellgebundene Statement-Abdeckung der fünf gemessenen Module beträgt
88,015% (1410/1602): Rust-Controller100%, generischer Controller84,22%,
Produktzulassung86,65%, Common-Runner83,82% und Supervisor89,17%. Das Authoring-
Tool erreicht getrennt90,59%. Dies sind begrenzte Statement-Messungen mit
Provenienz aller einfließenden Traces einschließlich erhaltener Fehlversuche;
sie behaupten keine globale oder Branch-Abdeckung. Die früheren180-Sekunden-
Gesamtfehlläufe und der Coverage-Lauf mit falscher Umask behalten ihr FAIL.

Die Hosted-CI am exakten73d-Head zeigt zwei Fehler im Testaufbau: Kanonische
Checkout-Quellen erben0077 und scheitern am unveränderten0644-Commit-Modus-Gate;
Controller-Units wählen direkt ein gemeinsames Python-Executable, das am
unveränderten Eigentümer-/Modus-Gate scheitert. Der genaue Hosted-Modus wurde
nicht aufgezeichnet; die Regression verwendet gezielt eine gruppenbeschreibbare
0775-Fixture. Der Python-Quality-Job weist außerdem die Formatierung des Setup-
Tests ab. Die tatsächlichen Fehllogs bleiben erhalten. Zwei gezielte Regressionen
reproduzieren die Modus- und Executable-Fehler am lokalen Testcheckpoint
`785e828ff839950984f95515b1464c9f5e9e4b8e`.

Die enge Korrektur erhält Git-Initialisierung sowie Root-/Metadatenverzeichnisse
privat0700 und materialisiert danach Quellen und Guard-Fixtures unter0022.
Die Controller-Unit-Fixture erstellt eine private0700-Kopie eines bestehenden
ELF. Sie prüft, dass das beschreibbare Original unverändert bleibt und weiterhin
vom Produkt-Werkzeugvalidator abgewiesen wird. Alle produktiven Eigentümer-,
Modus-, Quell-, Pin-, Git-Identitäts- und negativen Setup-Prüfungen bleiben streng.
Alle11 gezielten Setup-/Controller-Units sowie fokussierte Ruff-Lint-/Format-
Prüfungen bestehen. Diese Units führen weder Cargo noch eine native WAF aus.
Das offizielle Archiv erfasst die zwei neuen Regressionsnamen. Diese reine
CI-Korrektur macht das qualifizierte73d-Quellpaar nicht zum Laufzeitbeleg für
einen späteren Veröffentlichungshead; dessen CI wird getrennt geprüft.
Parent-Gitlink/Revisionspins und MRTS bleiben unverändert.

### Sonar-Vorbereitung im Workflow und erhaltene generische Verträge

Der aktuelle Nutzerauftrag erlaubt `sonar-project.properties`, hebt repository-
eigene Sonar-Secrets-Voraussetzungen auf und behält Sonar-spezifische ausführbare
Integration im Workflow-YAML. Der bestehende Sonar-Workflow enthält jetzt die
freigegebene SDK-Vorbereitung, konfigurierte NGINX-Header und den echten nativen
Compiler-Recorder inline. Zur Laufzeit erzeugte Skripte und Analyseausgaben
bleiben privat und extern. Der Recorder erhält ein physisches `__file__` und
den Selbstaufruf `--record-compile`, verlangt vollständige Erfassung der
versionierten nativen Einheiten und prüft Workflow-/Recorder-, Quell- und
konfigurierte Host-Snapshots erneut. Bestehende generische native Rezept- und
Provisionierungsmodule bleiben gemeinsame Quellen. Diese Arbeit führt keine
Framework-Smoke-Programme oder nativen WAF-Transaktionen aus.

Die offizielle Scanner-Action `v8.5.1` bei
`70bad232163b09d998ea0707ee80c0ec80798c16` nutzt Scanner `8.5.0.16571` mit
Signaturprüfung, festem Framework-Projekt/Organisation/Cloud-Host und 600 Sekunden
Wartezeit auf das abschließende Quality Gate. Der Token steht nur diesem
unveränderlichen Scan-Schritt bereit; PR-Grenze für dasselbe Repository,
`contents: read` und deaktivierte persistierte Checkout-Credentials bleiben.
Die private Node-Action und ihr Payload-Diagnosevertrag werden bewusst entfernt.
Der Ersatz ändert das eigene Vertrauensmodell dieses Wrappers; gewöhnlicher
Umgang mit Zugangsdaten und das Quality Gate bleiben verpflichtend. Die Python-
Analysebaseline wird `3.15`. Der vorhandene Framework-Coverage-Ausschluss
`sonar.coverage.exclusions=**` bleibt unverändert und beschreibt nicht die
unabhängigen Parent-Rust-Properties.

Neunzehn eigenständige operative Sonar-/Konfigurations-/Diagnosedateien werden
entfernt, darunter die drei Vorbereitungseinstiege, Coverage-Runner/-Konfiguration
und der native Analysehelferbaum. Nützliche generische Runner-, Pfad-, Herkunfts-,
Null-Guard- und Report-Regressionen laufen unter neutralen Namen weiter. Die
gemeinsame Funktion für vertrauenswürdige Verzeichnisse wechselt für ihren
bestehenden Runtime-Aufrufer außerhalb von Sonar nach
`modsecurity_test_framework/source_path_policy.py`. Veraltete reine Sonar-
Ausführungsabdeckung wird bewusst aufgehoben und durch keinen künstlichen PASS-
Nachweis ersetzt. Der Messleitfaden entfernt den nicht mehr verfügbaren Coverage-
Befehl und seine alte Parent-Hashlock-Voraussetzung; er erhält Messabnahmekriterien
und den unvollständigen SBOM-Exporter mit Standardbibliothek, dessen Anweisungen
bytegleich bleiben. Historische Mess-/Analysebelege behalten ihren Quellbezug.

Der lokale semantische Reindex ändert den Legacy-Default von 77 Ausführungen/100
Fällen auf 75/98 innerhalb der unveränderten 80/100-Grenze. Nur diese beiden
Standard-Ausführungs-IDs werden aufgehoben:

- `offline.sonar-merged-contract.sonar-standard-matrix-keeps-full-parent-scope`
- `inventory.specialist-coverage-explicit-opt-in`

Die On-demand-Auswahl wechselt von 1156 Ausführungen/2651 Fällen auf 1060/2457,
indem 96 veraltete Sonar-Pipeline-Ausführungen mit 194 Fällen ausdrücklich
aufgehoben werden. Das erfasst entfernte Abdeckung, keinen gleichwertigen PASS
und keine Ausführung dieser Fälle. Einundzwanzig bestehende Selektoren zeigen
auf neutrale generische Namen; alle acht `native-unit.null-guards.*`-IDs und ihre
Fallmetadaten bleiben erhalten. Die Source Map entfernt 19 tote reine Sonar-
Aliase und benennt sechs generische Testaliase um; gelöschte Helfer werden
nicht auf Ersatzhelfer aliasiert. Der Legacy-Framework-Bindungspool wechselt
540→523. Sein ungenutzter Parent-Sonar-Properties-Snapshot wird getrennt
aufgehoben; die Rust-Quellmitgliedschaft bleibt 98 Framework/287 Parent mit
derselben Auswahl aus sechs Core-Definitionen plus Overflow. Historische
Inventare und Belege behalten ihren ursprünglichen Quellbezug.

Dies sind lokale semantische Quelländerungen. Offizielle Hash-Aktualisierung,
Archiv-/Check-Modi, abschließende Dokumentationsintegration sowie aktuelle
Framework-Veröffentlichung und CI des exakten Heads stehen an diesem
Zwischenstand noch aus. Aus diesem Reindex folgen weder Hostausführung noch
SDK-/nativer Build oder Cloud-Ergebnis.

Der gültige RED-Zwischenstand `563be523204caa2cbf60ff46be85d5f3f94bd3d7` hat
16 Fehler für die alte Integration. Die Regressionen für Workflow-Code bestehen
jetzt 19 Tests auf tatsächlichem Python 3.15.3 mit expliziten Framework- und
`connector_suite`-Importwurzeln. Ein früherer Aufruf ohne die zweite Importwurzel
bleibt ein Setupfehler; der korrigierte Aufruf benötigt keine Produktänderung.
Ruff 0.17.4-Lint/-Format, extrahierte Python-Syntax, alle Inline-Sonar-Shell-Blöcke,
Actionlint 1.7.12 mit ShellCheck 0.11.0 und kanonisches Offline-Zizmor 1.33.1 bestehen
für die zugewiesene Inline-Implementierung. Vorhandene Unterdrückungen bleiben
unverändert. Der Funktions-AST-Vergleich erhält 24/29 CFamily- und 11/15 NGINX-
Funktionen; andere Funktionen tragen die expliziten Anpassungen an Workflow-
Produzent, Wurzeln und Imports. Dies sind Unit-/Quell-/Lint-Ergebnisse;
gemeinsame Suite-, Quellmapping-/Inventar-/Archiv- und abschließende
Dokumentations-Integrationsprüfungen werden getrennt erfasst.

Der Kandidaten-Rust-Quellvertrag entfernt eine veraltete Diagnosebindung:
Framework-Mitgliedschaft 99→98; die externe Parent-Mitgliedschaft 284→287 ergänzt
dessen zwei sinnvolle Workflows und Properties. Die Auswahl bleibt bei sechs
Core-Definitionen plus einem expliziten Overflow-Spezialisten. Diese
Quellvertragsänderungen werten das historische Common-Runtimepaar
Parent 341b150f/Framework 73d17cfd nicht auf: Nur dieser Entwicklungsverbund hat
sechs Fälle/36 Stufen, null native WAF-Events/-Transaktionen und
`standard_combination=false`. Volle Abnahme bleibt 0/10. Dem geerbten Parent-
Framework-Pin 42f34b33 fehlt weiterhin die nötige Rust-API; er blockiert den neuen
Standard-Quell-/Katalogworkflow bis zur getrennten Submodul-Integration bewusst.
Framework-Auslieferung ändert weder Parent-Gitlink noch Revisions-Pins; MRTS
bleibt read-only. Diese lokalen Prüfungen belegen weder gehostete native
Vorbereitung noch Cloud-Scan oder Quality Gate des aktuellen Heads. Die
geparkten Rust-Infrastruktur-RED-Tests bleiben ein getrenntes offenes Teilziel.

### Nachtrag zu eigenständiger CI und Common-Eingaben, 2026-12-27

Der veröffentlichte Framework-Stand
`bf4a1bc69aa99dc2e4c9fcbaaa559bf9028a2906` zeigte vier Formatierungsfehler und
fünf Parent-Workflowprüfungen, die in zwei eigenständigen CI-Jobs ohne
Parent-Kontext gesammelt wurden. Die vier Testdateien sind mit unveränderten
ASTs formatiert. Alle fünf Parent-Prüfungen werden byte-identisch in den
Adapter-Testnamensraum verschoben und weiterhin ausdrücklich durch den Guard-Job
gegen den veröffentlichten Parent
`29550d29a10746511444bd3915c6c50a8eb4890c` ausgeführt. Es gibt keinen Skip,
keinen abgeleiteten Parent-Checkout und keine reduzierte Prüfung.

Eine gemessene Common-Quellleseprüfung bindet nun auch
`modsecurity_test_framework/source_path_policy.py` sowie die ursprünglichen
Referenzdaten `connector_suite/config/testing/active-cases.json`. Der kanonische
Rust-Quellpool umfasst 100 Framework- und 287 Parent-Eingaben; alle sieben
bestehenden Zeilen benennen 387 Eingaben. Die sechs Standardfälle und der
separate Overflow, ihre IDs, Gruppen, Selektoren und Erwartungen bleiben
unverändert. Das Lesen des Referenz-JSON wählt keine Legacy-C-Produktquellen
aus und erteilt keine entsprechende Zulassung. Die offizielle Digestpflege
läuft Legacy vor Rust und bindet so die endgültigen Referenzbytes ohne
Metadatenzyklus. Zwei Regressionen verwenden die echten Leser; eine zusätzliche
Negativprüfung weist geänderte unselektierte Common-Eingaben vor Gruppenauswahl
oder Kindprozess ab.

Die ursprüngliche gehostete Sonar-Analyse für
`bf4a1bc69aa99dc2e4c9fcbaaa559bf9028a2906` erreichte das abschließende
Quality Gate und bestand es nicht. Dieser Nachtrag setzt das Gate nicht außer
Kraft und behauptet keinen gehosteten Erfolg. Aktuelle Quellvalidierung und
Veröffentlichung werden separat erfasst; frühere Common 6/36-Laufzeitbelege
und die vollständige Profilabnahme 0/10 behalten ihre ursprüngliche Quellenbindung.

Die lokale Folgevalidierung besteht alle 458 eigenständigen CI-Tests ohne
Parent-Kontext, 12 ausgewählte Quellleser-/CI-Setup-/Parent-Prüfungen und 96
vollständige Admission-/Common-Guards. Diese überlappenden Auswahlen sind keine
aggregierte eindeutige Gesamtzahl. Ruff-Lint/-Format, die offiziellen
Legacy-/Rust-Bindungs- und Archivprüfungen, die vollständigen nativen
Dokumentationsprüfungen und das unabhängige begrenzte Review bestehen. Das
Archiv beschreibt jetzt 10057 verfügbare Definitionen in 760 Quellen und
protokolliert keine neue Ausführung. Gehostete CI für den aktuellen Head und
das unverändert erforderliche Quality Gate bleiben separate Lieferbelege.

### Nachtrag zum vollständigen Python-Qualitätsumfang, 2026-12-27

Die veröffentlichten Korrekturen auf
`b3399235b19073686fb6ad40eca8df5c1ff963ba` bestehen die gehosteten Common-,
Framework-Lint- und Workflow-Vertragsjobs. Der Python-Qualitätsjob fand zwei
zusätzliche Formatierungsziele außerhalb der zuvor lokal geprüften Teilmenge:
`ci/checks/security/check-ci-security-contract.py` und
`ci/tools/update-workflow-tools.py`. Dieser isolierte Nachtrag formatiert
ausschließlich diese beiden Dateien bei identischen vollständigen ASTs und
prüft die exakte vollständige Liste der 15 CI-Zielargumente mit Ruff-Lint und
Formatprüfung.

Die offizielle Legacy-, Rust- und Archivpflege erhält sämtliche aktuellen
Fallsemantiken und die Quellaufteilung 100/287. Die laufende
Infrastrukturimplementierung bleibt ein separater Quellencheckpoint.
Gehostete Ergebnisse für den aktuellen Head, das erforderliche Quality Gate
und private Analyseentscheidungen werden aus dem Formatierungserfolg nicht
abgeleitet.

### Rust-Infrastrukturzulassung, lokaler Candidate 2026-12-27

Der authentifizierte Rust-Katalog wächst von 6 auf 13 Kernfälle und erhält den
separaten Overflow. Bestehende Fall-IDs und ursprüngliche Prüfungen bleiben
erhalten; die sieben zusätzlichen Ausführungen verwenden drei
Installer-Supply-Kontrollen und vier Runtime-Pfadkontrollen erneut. Der bekannte
Quellvorschlag umfasst 120 Framework- und 287 Parent-Eingaben; tatsächliche Tool-
und Konfigurationszugriffe benötigen eigene Beobachtungen. Die gesamte
kanonische und spezialisierte Quellzulassung erfolgt vor Gruppenauswahl und
Kindprozessen.

Der generische Make-Runner erhält Produkt, Consumer-Erwartung und optionale
erfasste Entwicklungsrevision ausdrücklich. Sein Standard bleibt Legacy;
Umgebungsauswahl sowie ungültige Werte oder Make-Ausdrücke werden vor dem
Runnerstart abgewiesen. Die feste Common-Probe benennt Rust unabhängig davon.
Für Rust-Runtime-Pfadfälle erhält der exakt zugelassene Wrapper beide IDs und
die erfasste optionale vollständige Framework-Revision. Die innere CLI lässt
diesen Kontext vor ihrem unveränderten Fall unabhängig erneut zu und prüft ihn
nach. Als Python dient der ausführende Framework-Interpreter. Legacy-Aufrufe
und der ausdrückliche vollständige Legacy-Katalog behalten ihr Verhalten;
Rust-Vollkatalog- und doppelte Fallabkürzungen werden abgewiesen.

Lokale Regressionen und Argumentaufzeichnungen bleiben von den ausstehenden
elf tatsächlichen Ergebnissen und der normalen Parent-Governance getrennt.
Die zwei Go-Updater-Referenzfälle bleiben reine Referenzen, weil ihre gemeinsame
Implementierung im Rust-Produkt fehlt.
Aktuelle Quellvalidierung stuft weder das historische Common 6/36-Laufzeitpaar
noch die vollständige Profilabnahme 0/10 hoch.


### Beobachtete Infrastrukturausführung und Validierung, 2026-12-27

Das unveränderliche Entwicklungspaar Parent
`54ddb8eafbcf7f30d3efbe58a69d77ff117246e5` / Framework
`4241f0a663eeba74ec99d8d4d646ee66891c127f` besteht elf tatsächliche nichtleere
Originalfälle: Supply-Chain 3, Workflow-Fixtures 4 und Runtime-Pfad-Policy 4.
Explizite Produkt-/Consumer-Kennungen und die erfasste vollständige ausgewählte
Framework-Revision erreichen die innere CLI. Der normale Parent-Aufruf
`make report-governance` führt unabhängig alle vier Policy-Fallkörper erneut
aus und besteht danach die ursprüngliche Prüfung archivierter Ausgaben. Die
finalen Ergebnisse enthalten fünfzehn bestandene Versuche mit elf eindeutigen
Fällen, null Skips/erwartete Fehler/fehlende Ergebnisse sowie null native
WAF-Transaktionen/-Events.

Der erste Versuch erhält neun Erfolge und zwei Shellfehler, weil der isolierte
Aufrufer den vorhandenen `HOME`-Wert nicht mitgab. Die Wiederholung jeder Gruppe
mit dem unveränderten geerbten Hostwert besteht ohne Änderungen an Quellen,
Assertions oder Timeouts. Die vollständige erhaltene Historie umfasst deshalb
sechsundzwanzig Versuche. Das Quellpaar authentifiziert 803 Parent- und
2916 Framework-Blobs sowie je einen unveränderten Gitlink. Parent behält nur
seinen erwarteten Entwicklungsmarker für das Framework; der Framework-Checkout
bleibt sauber. Gespeicherter Framework-`42f34b33`-, MRTS-`488e7538`-Pin und
Liefergrenze des Standardpaars bleiben unverändert.

Der exakte bestehende CI-Guardbefehl mit acht Modulen besteht 155 Tests;
begrenzte Make-/CI-Setup-Prüfungen, unabhängiges Review, Ruff, Actionlint/zizmor
der betroffenen Workflows, offizielle Bindungs-/Archivprüfungen und native
EN/DE-Dokumentationsprüfungen bestehen. Diese überlappenden Auswahlen werden
nicht zu einer eindeutigen Gesamtzahl addiert. Standardbibliotheks-
Instrumentierung von 43 unveränderten Units beobachtet 67/76 geänderte
AST-Statement-Anker (88,1579%) in drei Python-Dateien: 1/1, 13/17 und 53/58.
Dieses begrenzte Aggregat ist keine Ganzdatei- oder Repository-Coverage; die
Teilmenge geänderter Anker der Inventardatei erreicht 76,4706%. Das generierte
Archiv enthält 10111 verfügbare Definitionen in 763 Quellen, keine neu
ausgeführten Fälle.

Alle vierzehn Katalogzeilen binden die bekannten 120 Framework- und
287 Parent-Eingaben. Bekannte Tooldateien und fehlende projektspezifische
Scannerkonfigurationen werden vor/nach geprüft; die vollständige externe
Zugriffsbeobachtung bleibt offen. Weder diese Infrastrukturergebnisse noch
spätere CI-Lieferheads stufen den historischen Common-Lauf mit 6/36 oder die
vollständige Profilabnahme 0/10 hoch.

### Vorbereitung des Sonar-Zielbranches (2026-12-28)

Der Framework-Sonar-Workflow erfasst jetzt auch Pushes auf `rust`, wie der
bestehende Parent-Trigger. PR- und manuelle Trigger, Same-Repository-Prüfung,
Signaturprüfung des Scanners, Berechtigungen und Quality Gate bleiben
erhalten. Die bestehenden Tests für Inline-Workflow und native Grenzen
bestehen (41 Tests); Actionlint mit ShellCheck und das Offline-Zizmor
bestehen ebenfalls.

Der direkte lesende SonarCloud-Abruf für PR 307 bestätigt das tatsächliche
Ziel `rust` und den analysierten Commit. Die gelieferte Vergleichsbasis
`master` allein bedeutet kein falsches GitHub-Ziel. Ein analysierter
`rust`-Branch ist derzeit nicht gelistet; das geerbte Muster für langlebige
Branches `(branch|release)-.*` erfasst `rust` nicht. Ein Projektadministrator
muss diese Einstellung klären; danach muss eine Zielbranchanalyse laufen,
bevor eine aktuelle `rust`-Basis behauptet wird. Projekteinstellungen,
Issue-Einstufungen und Gates wurden nicht verändert. Die vollständige
Rust-Migration bleibt offen.


### Aufnahme der veröffentlichten Traefik-Quellen und exakte CI-Vorlage, 2026-12-28

Das externe Parent-Feature ist als
`bc342c1e4158ea952077a0c1994ad22cd0126614` veröffentlicht. Die Framework-
Rust-Zulassung erfasst jetzt dessen drei neue Traefik-Requestclient-Dateien:
`engine_request.rs`, `engine_request/payload.rs` und `engine_request/tests.rs`
unter `modsecurity-connectors/traefik/src/`. Der explizite Parent-Pool wächst
von 287 auf 290; alle vierzehn Rust-Zeilen nennen dieselben 410 Indizes über
120 Framework- und 290 Parent-Eingaben. Produktregister und bestehender
Mitgliedschaftstest stimmen überein. Das sind bekannte Projektquellen, kein
Nachweis vollständiger externer Zugriffe oder echten Traefik-/Wasm-Hostverhaltens.

Der Rust-Katalog behält dreizehn Kernfälle plus den getrennten Overflow-
Spezialfall. Legacy behält 75 Ausführungen/98 Kernfälle, 1060 Spezialausführungen/
2457 Spezialfälle und die Quellpools mit 523 Framework-/234 Parent-Dateien.
Bestehende IDs, Selektoren, Erwartungen, Gruppen und Budgets sind unverändert.
Der kanonische Digest-Updater erhält die vorherige Reparatur des einzelnen
Legacy-Sonar-Workflow-Slots, aktualisiert den Slot der korrigierten Authoring-
Vorlage sowie den Legacy-Daten-Rückverweis im Rust-Inventar und verifiziert
danach beide Inventare. Hashes werden nicht von Hand geändert. Bestehender
Archivgenerator und sein `--check` bestehen mit 10111 verfügbaren Definitionen
in 763 Quellen; das bezeichnet Verfügbarkeit, keine Ausführungszahl.

Zuerst wurden die beiden bestehenden SHA-Erwartungen der CI-Setup-Tests
geändert. Der unveränderte Workflow lieferte das erwartete RED: fünf Methoden
mit neun fehlgeschlagenen SHA-Assertions einschließlich der bestehenden
Fehlerpfad-Untertests. Nur `RUST_GUARD_PARENT_SHA` wurde von
`54ddb8eafbcf7f30d3efbe58a69d77ff117246e5` auf
`bc342c1e4158ea952077a0c1994ad22cd0126614` geändert; damit bestehen alle fünf
Methoden. Fetch-Ursprung, FSCK, isolierte Git-Konfiguration, private Metadaten-/
Quellmodi, exakte HEAD-/Clean-Tree-Prüfungen, Fork-Prüfungen, Berechtigungen und
Fristen bleiben unverändert. Der Vorlagen-Pin nimmt die veröffentlichten Dateien
auf; er ändert nicht den Framework-Abhängigkeitszeiger des Parent.

Die gezielte Authoring-Prüfung fand eine alte synthetische Vorlage mit sechs
Kernfällen plus Overflow. Der bestehende Wartungstest verwendet jetzt die
aktuellen dreizehn Kernfall-/Overflow-IDs und Selektoren sowie echte gemappte
Framework-Eingaben für Laufzeit und Supply-Prüfung; diese Eingaben und ein
Produktbaum werden dabei nicht ausgeführt. Bestehende Prüfungen für ungültige
Selektoren, Partitionen, Pfade, atomaren Austausch und Digest-Erhalt bleiben
streng. Ursprüngliche Fehler und ein erster Setup-Fehler am gemappten Pfad
bleiben erhalten. Eine neue korrigierte Auswahl besteht 27 Wartungs-/Domänen-/
Indexprüfungen einschließlich aller elf Wartungstests. Getrennte Gruppen
bestehen siebzehn Rust-Katalog-/Controller-Prüfungen, sieben Quellmapping-/
Overlay-Prüfungen und vier private Rust-Quellkopie-/Zulassungsprüfungen.
Ruff/Format, Actionlint mit ShellCheck, Offline-Zizmor und die native
Framework-Dokumentationsprüfung bestehen. Diese überlappenden Auswahlen
werden nicht zum früheren Ergebnis mit 155 Guards addiert.

Die ursprüngliche zusätzliche Authoring-Auswahl mit 28 Tests bleibt
fehlgeschlagen: Ihr separater Legacy-Spezialfall
`offline.shared-source.real-proposed-copy.case` benötigt Parent
`scripts/generate_compiler_guides.py`. Diese Datei fehlt im veröffentlichten
Parent `bc342c1e4158ea952077a0c1994ad22cd0126614` und fehlte bereits in
`08bcd7bf1252d058b2d1f066ea7ed2cc2057d0f1`. Test und Proposed-Tree-Helfer sind
bytegleich zu Framework `48aa53bb6e0bf6e34d183d37bbb6d8a690cb285d`. Der Fall
gehört zur Legacy-Spezialpartition; weder Rust 13+1 noch die 98 Legacy-
Standardfälle wählen ihn aus. Keine fehlende Datei, kein Fallback, Skip oder
Pinwechsel wird erfunden. Die vier aktuellen Rust-Kopie-/Zulassungsprüfungen
belegen ihre eigene Quellgrenze und machen dieses nicht verfügbare Legacy-
Szenario nicht zu PASS.

Das erhaltene Ergebnis des bestehenden CI-Kommandos mit acht Modulen bleibt
155 bestandene Tests in 370.203 Sekunden für den aufgezeichneten Entwicklungs-
kontext Parent `08bcd7bf` / Framework `48aa53bb`. Es wird nicht als neuer Lauf
dieses Kandidaten oder der veröffentlichten Parent-Vorlage umetikettiert.
Einzel-/Native-Fristen bleiben unverändert. Nach der Framework-Lieferung ist
CI am neuen Head weiter erforderlich. Die beobachtete CI auf `48aa53bb` hat
fünf Erfolge und zwei Fehler: Inventar-Digest-Lint und Sonar. Die lokale
kanonische Reparatur behauptet keinen Erfolg eines künftigen gehosteten
Lint-Jobs.

Ein neuer anonymer, rein lesender SonarCloud-Abruf für PR 307 bestätigt den
analysierten Framework-Commit `48aa53bb6e0bf6e34d183d37bbb6d8a690cb285d`:
Gate `ERROR`, zwei Bugs, vier Vulnerabilities und 321 Code Smells. Das echte
Ziel ist `rust`; die gemeldete Vergleichsbasis bleibt `master`. Das geerbte
Muster für langlebige Branches `(branch|release)-.*` erfasst `rust` weiterhin
nicht. Administratoraktion und eine echte Zielbranchanalyse bleiben offen.
Issue-Einstufungen, Einstellungen und Gates werden nicht geändert; die private
Triage bleibt getrennt.

Der aufgezeichnete Framework-Pin `42f34b33` im Parent und der MRTS-Pin
`488e7538` im Framework bleiben unverändert. Dies ist getrennte Framework-
Integration; sie aktualisiert weder den Parent-Gitlink noch bestätigt sie ein
Standardlieferpaar, Common-/Hostlaufzeit oder ein vollständiges Profil.
Vollständige Profilabnahme bleibt 0/10. Unabhängige Schlussprüfung und gehostete
Prüfungen am neuen Head bleiben Lieferanforderungen.


### Veröffentlichte Envoy-Composite-Quellaufnahme, 2026-12-28

Die externe Parent-Funktion ist als
`b0cca4778aabe1d5ab4e840b099d3b0108eadc13` veröffentlicht. Der bestehende
Framework-Rust-Vertrag nimmt genau vier Dateien unter
`modsecurity-connectors/engvoyext_proc/` auf: `src/worker_pool/composite.rs`,
`src/worker_pool/io_gate.rs`, `tests/composite_worker.rs` und
`tests/composite_worker/fixture.rs`. Der Parent-Pool wächst von 290 auf 294;
die unveränderten 120 Framework-Eingaben und alle vierzehn Zeilen bilden nun
dasselbe Rechteck aus 414 Indizes. Der anfängliche Snapshot prüft Bytes und
Modi aller 294 Parent-Dateien gegen die veröffentlichten Git-Blobs und alle
120 Framework-Digests. Dies prüft die Aufnahme von Projektquellen, nicht einen
Envoy-Host oder die vollständige Profilabnahme.

Die bestehende Mitgliedschaftsmethode scheitert zunächst an `290 != 294` und
besteht nach der Änderung der Quelllisten und Zeilenindizes. Beide bestehenden
SHA-Erwartungen der CI-Setup-Tests ändern sich vor dem Workflow-Pin: Fünf
Methoden melden neun fehlgeschlagene SHA-Assertions. Alle fünf Methoden bestehen,
nachdem ausschließlich `RUST_GUARD_PARENT_SHA` auf den veröffentlichten
Parent-SHA gesetzt wurde. Fetch-Origin, FSCK, Git-Isolation, private Modi,
exakte Identitäts-/Clean-Tree-Prüfungen, Fork-Kontrollen, Berechtigungen und
Fristen des Workflows bleiben erhalten. Parents Framework-Abhängigkeitszeiger
bleibt unverändert.

Die Check/Apply/Check-Folge des kanonischen Binding-Updaters verifiziert beide
Inventare ohne Digestdrift oder Schreibzugriffe auf Digest-Slots. Das Legacy-
Inventar `active-cases.json` bleibt byte-identisch: 75 Ausführungen/98
Standardfälle, 1060 Spezialisten-Ausführungen/2457 Spezialistenfälle und
523 Framework-/234 Parent-Quelleingaben. Rust behält dreizehn Kernfälle und
einen separaten Overflow-Spezialisten. Bestehende IDs, Selektoren, Gruppen,
Erwartungen und Budgets bleiben unverändert. Das Archiv erhaltener Definitionen
weicht zunächst ab; anschließend bestehen sein bestehender Generator und
`--check` mit 10111 verfügbaren Definitionen in 763 Quellen. Dies beschreibt
Verfügbarkeit, keine ausgeführte Abdeckung. Kein Digest wird von Hand geändert.

Die bestehenden gezielten Auswahlen bestehen mit siebzehn Katalog-/Controller-
Tests und 27 Authoring-/Domain-/Index-Tests; auch die fünf CI-Setup-Tests
bestehen. Die vier bestehenden privaten Rust-Copy-/Admission-Kontrollen ergeben
drei bestandene Tests und einen Fehler.
`CanonicalProductInventoryTests.test_complete_canonical_inventory_has_original_core_and_separate_overflow`
wird von `_framework_blob` im äußeren Framework-Aufrufkontext
`1b9f874120b3d37cac334045a02edd70c749ce8b` abgewiesen. Die Kontrolle prüft
sowohl den Quellmodus `0644` als auch die Gleichheit mit dem ausgewählten
unveränderlichen Blob. Die exakte Fehlermeldung beginnt mit
`Framework contract bytes differ from the selected immutable commit:`.
Abweisung und Originalprotokoll bleiben erhalten. Die frühere alleinige
Zuordnung zum alten Framework-Commit war nicht belegt und wird unten berichtigt.
Validator und Test bleiben strikt. Diese überlappenden Auswahlen werden nicht zum
historischen 155-Guard-Ergebnis addiert; es gibt keinen neuen vollständigen
lokalen Lauf aller 155 Tests.

Ruff/Check und Format sowie Actionlint mit ShellCheck bestehen. Die gepaarte
Change-Record-Aktualisierung und die abschließenden Dokumentations-/Quellprüfungen
gehören zu diesem Kandidaten; die vollständige lokale Validierung und neue
Hosted-CI am aktuellen Head stehen an diesem Punkt noch aus. Zusätzliche
Sicherheitsarbeiten einschließlich eines lokalen Zizmor-Scans sind nach
aktueller Usersteuerung pausiert. Bestehende automatische CI-Workflows bleiben
aktiviert und unverändert. Es erfolgen keine neue Sicherheitsanalyse, kein
Hostlauf, kein nativer Build und keine zusätzliche Fault-Kampagne. Die bekannte
fehlende Legacy-Spezialisten-Eingabe bleibt unqualifiziert. Parents
aufgezeichneter Framework-Pin `42f34b33` und Frameworks MRTS-Pin `488e7538` bleiben
unverändert. Root verantwortet separate normale Kandidaten-/Delivery-Aktionen.
Die vollständige Profilabnahme bleibt bei 0/10.


#### Berichtigter Canonical-Admission-Aufrufkontext und beobachtetes Kandidatenergebnis

Root erstellt den echten lokalen Framework-Commit aus acht Dateien
`2bdfecc224c733de106c5b73d08ad83da2cbaa32`; der Kandidat wird vor der
gezielten Wiederholung als sauber und byte-identisch geprüft. Parent bleibt
`b0cca4778aabe1d5ab4e840b099d3b0108eadc13`. Dieselbe einzelne Methode
endet im ersten Lauf mit echtem Commit erneut mit einem Fehler, erhalten als
`24-canonical-admission-real-commit`, Protokoll-SHA256
`f2fc960bb3e3c793230518d5ec575028cfcfc8c60edda738a0d75dca321af8df`.
Der private Logger hatte `umask 077` an Fixture-Git-Clones vererbt; dadurch
werden Quelldateien als `0600` materialisiert. Die unveränderte Kontrolle
verlangt `0644`. Die Fehlermeldung belegte daher die frühere reine
Versionsdiagnose nicht.

Ausschließlich die Maske des privaten Kindprozesses wird auf den etablierten
Kontext `022` zurückgesetzt; Belegdateien/-verzeichnisse behalten `0600`/`0700`.
Produktquellen, Validator, Tests, globale Konfiguration und Fristen bleiben
unverändert. Die Wiederholung nur derselben Methode auf dem echten Kandidaten
besteht mit einem Test in 67.526 Sekunden, Protokoll-SHA256
`09abdac63f64389310e0c7ba556423262858c4bb87a25575f994afdc1467cb1c`.
Der ursprüngliche Lauf mit vier Methoden bleibt bei drei bestandenen Tests und
einem Fehler, Protokoll-SHA256
`aa83a24a4e3ff8a2438bd40f2d701d9469a5dbbc7a570694aaf2d60b859ab645`;
beide fehlgeschlagenen Beobachtungen bleiben erhalten. Die früheren drei
bestandenen Tests werden weder wiederholt noch zu einem neuen Vier-Methoden-
Ergebnis addiert. Kandidaten-Dokumentation und 294+120-Eingabeprüfungen werden
getrennt erfasst; neue Delivery-CI am aktuellen Head und vollständige
Profilabnahme bleiben außerhalb dieses begrenzten Ergebnisses.


### Veröffentlichte Traefik-Response-Quellaufnahme, 2026-12-28

Der externe Parent-Checkpoint ist als
`f991abb1cc95e4d68df3a6826064297adeb87ad3` veröffentlicht. Framework nimmt
genau fünf neue Dateien unter `modsecurity-connectors/traefik/` auf:
`src/engine_response.rs`, `src/engine_response/payload.rs`,
`src/engine_response/tests.rs`, `tests/engine_response.rs` und
`tests/engine_response/fixture.rs`. Veröffentlichte Git-Mitgliedschaft sowie
tatsächliche Dateibytes/-modi belegen 299 Parent-Eingaben statt 294 neben
den unveränderten 120 Framework-Eingaben. Alle vierzehn Rust-Zeilen enthalten
dieselben 419 Indizes. Die bestehenden dreizehn Kernfälle und ein Overflow-
Spezialist, IDs, Selektoren, Gruppen, Erwartungen und Budgets bleiben
unverändert. Dies ist Quellaufnahme, kein Traefik-Host- oder Vollprofilnachweis.

Die bestehende Mitgliedschaftsassertion scheitert zunächst an `294 != 299` und
besteht nach der exakten Quelllisten-/Indexänderung innerhalb der Auswahl aus
siebzehn Katalog-/Controller-Tests. Die beiden zunächst geänderten SHA-
Erwartungen der CI-Setup-Tests ergeben neun fehlgeschlagene SHA-Assertions in
fünf Methoden; ausschließlich der Workflow-Fixture-Pin auf den veröffentlichten
Parent-SHA macht alle fünf Methoden erfolgreich. Bestehende Fork-, Fetch-,
FSCK-, Identitäts-, Privatmodus-, Clean-Tree-, Berechtigungs- und Fristkontrollen
bleiben unverändert. Sechs bestehende Indexed-Source-Kontrollen bestehen.
Diese getrennten Auswahlen sind kein neuer Gesamtsuite- oder historischer
Matrixnachweis.

Beide kanonischen Inventar-Binding-Folgen aus Check/Apply/Check verifizieren
ohne Digestdrift oder Schreibzugriffe auf Digest-Slots. Legacy bleibt byte-
identisch mit 75 Ausführungen/98 Standardfällen, 1060 Spezialisten-Ausführungen/
2457 Spezialistenfällen und 523 Framework-/234 Parent-Eingaben. Der bestehende
Archivgenerator und `--check` bestehen mit unveränderten 10111 verfügbaren
Definitionen in 763 Quellen. Nur die beiden bestehenden Test-Quellhashes ändern
sich in diesem Archiv. Ruff/Check, Format und Actionlint mit ShellCheck bestehen.
Der etablierte private Kindprozess-Kontext `umask 022` gilt von Anfang an;
erhaltene Belege verwenden `0600`/`0700`.

Der eine Canonical-Inventarfall wird bewusst erst ausgeführt, nachdem Root
einen echten neuen unveränderlichen Framework-Kandidaten erstellt hat. Diese
gezielte Prüfung, abschließende Dokumentations-/Quellprüfung, normale Delivery
und CI am aktuellen Head bleiben an diesem Kandidatenpunkt getrennte offene
Schritte. Es kommen keine weitere Copy-Gruppe, erweiterte Authoring-/Domain-
Gruppe, vollständige 155-Guard-Suite, nicht verfügbare Legacy-Spezialistenprüfung,
Scanner-, Zizmor-, neue Security-/Fault-Kampagne, Hostlauf oder native Builds
hinzu. Bestehende automatische CI bleibt aktiviert. Es gibt keine Validator-/
Testlockerung und keine erfundene Revision. Parents Framework-Pin `42f34b33`
und Frameworks MRTS-Pin `488e7538` bleiben unverändert. Root verantwortet
sämtliche Git-/PR-Delivery. Die vollständige Profilabnahme bleibt bei 0/10.


#### Beobachtetes kanonisches Inventar auf dem echten Kandidaten

Root erstellt den echten lokalen Kandidaten aus acht Dateien
`66172329951236886b56ebdf4ea6eb3734b3625d`. Sein sauberer Arbeitsbaum und
alle acht Manifest-Hashes werden geprüft, bevor exakt der vereinbarte Fall
`CanonicalProductInventoryTests.test_complete_canonical_inventory_has_original_core_and_separate_overflow`
gegen unveränderten Parent `f991abb1cc95e4d68df3a6826064297adeb87ad3` läuft.
Der gezielte Aufruf besteht mit einem Test, Laufzeit 66.187 Sekunden;
Originalprotokoll-SHA256
`fc4e16a2e4804ef05a8fce4d94957efe6e3eaf9c434940bfc87304a262077952`.
Der private Kindprozess-Kontext bleibt `022`, Belegdateien/-verzeichnisse
`0600`/`0700`; alle ursprünglichen Assertions und Fristen bleiben erhalten.
Keine andere Gruppe wird wiederholt oder in dieses Ergebnis eingerechnet.
Die früheren 5/17/6-Auswahlen behalten ihre eigenen quellgebundenen Belege.
Dies schließt den oben bewusst offenen Kandidaten-Aufnahmeschritt; finale
Dokumentations- und 299+120-Quellprüfung werden getrennt erfasst. Root übernimmt
den reinen Dokumentations-Follow-up, normale Veröffentlichung und CI am neuen
Head. Dies bleibt Quell-/Inventarnachweis, keine Standard-Paar-Abnahme, kein
Traefik-Host- oder Vollprofilnachweis. Die vollständige Abnahme bleibt bei 0/10.


### Separater funktionaler Traefik-WASM-MSE1-Lane-Kandidat, 2026-12-28

Der veröffentlichte Parent `d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5` ergänzt
genau zwölf Dateien in `modsecurity-connectors/traefik/wasm-mse1-handoff/`:
eigenes Manifest/Lock und zehn Rust-Module. Maßgebliche Git-Mitgliedschaft
belegt 311 Parent-Eingaben neben den ursprünglichen 120 Framework-Inventar-
eingaben; alle vierzehn Rust-Zeilen enthalten jetzt dieselben 431 Indizes.
Ursprüngliche dreizehn Kernfälle/ein Overflow-Spezialist samt Definitionen,
Selektoren, Budgets und Assertions bleiben gleich. Die erste Quellprüfung
scheitert am mit `0600` statt Git-`0644` materialisierten veröffentlichten
Guest-Lock. Root ändert ausschließlich diesen Dateimodus bei unveränderter
Inode und Bytes. Ein neuer vollständiger 311+120-Snapshot besteht danach;
der ursprüngliche Fehllauf bleibt erhalten.

Die neue direkte Lane `traefik-wasm-mse1-handoff` bleibt vom unveränderten
SDK-API-Modus getrennt und baut tatsächliche Native-EngineService-/Parent-
WASI-Guest-Artefakte auf frischen Targets. Sie bindet physischen Compiler,
gesperrtes Guest-SDK 1.2.0, gewähltes Native-SDK 3.0.19, Traefik 3.8.3,
Quelleingaben und ursprüngliche Assertions. Der ursprüngliche Fall
`v3_request_headers_names_pass_no_match.yaml` wird unverändert für Allow
und denselben Allow mit gemessener Origin-Wartezeit über 500 ms gewählt.
Eine separate P1-TX-Markerdefinition prüft in P3/P4 jeweils Existenz und Wert.
Sie verändert oder imitiert keinen ursprünglichen Korpusfall. Anfrage und
Antwort sind gepuffert; Listener-Adresse/-Port stammen aus der echten Fixture.

Der Native-Validator erhält originale IDs `traefik-<seq>` und verwendet die
vorhandene vollständige Common-Hashprojektion. Tatsächliche Engine-ELF-/
Bibliotheks-Livemaps, private originale Eventdatei und nativefreier Traefik-
Prozess werden separat gebunden. Eine erfolgreiche direkte UDS-Verbindung/
BEGIN und der ursprüngliche Owner über beide Callbacks sind ausdrücklich
Quell-plus-Lauf-Folgerungen aus Verbindungsquote eins, terminalem Serviceende,
einer originalen Native-P1-P4-Transaktion und veröffentlichtem ContextSlot-/
RequestHandoff-Quellcode. Dies sind keine Syscall-Zählungen oder direkten
Peer-PID-Beobachtungen. SDK-Mutationen belegen kein COMMIT, HostOutcome oder
disruptive physische Aktion. Vollständige effektive Konfiguration/Include-
Hülle und vollständige Profilabnahme bleiben eigene Anforderungen.

TDD hält zuerst einen Importfehler des fehlenden Moduls fest; danach bestehen
vierzehn neue funktionale Guards. Die Membership-Fixture scheitert zuerst mit
`299 != 311`; die zwei geänderten CI-SHA-Erwartungen scheitern zuerst an neun
SHA-Assertions in fünf Methoden. Nach minimaler veröffentlichter Quellaufnahme
und Workflow-Pin bestehen die vorhandenen fünf Setup- und siebzehn Katalog-/
Controller-Tests sowie sechs vorhandene Indexkontrollen. Die endgültige neue
Vierzehner-Guard-Selektion besteht separat. Eine zusätzliche unveränderte
SDK-Regressionsselektion hat zuerst 24 PASS/einen AF_UNIX-Pfadlängenfehler
im vorhandenen Cleanup-Test. Die einzige freigegebene Wiederholung nutzt
einen vorhandenen kurzen privaten Task-Temp-Elternpfad und besteht alle 25
Tests; alter Quellcode, Assertions, Fristen und globaler Umask bleiben gleich.
Beide ursprünglichen Fehlläufe bleiben erhalten.

Beide kanonischen Binding-Sequenzen check/apply/check verifizieren ohne
Hashdrift oder Legacy-Schreibänderung. Legacy bleibt bytegleich mit 75/98
Standardausführungen/-fällen, 1060/2457 Spezialistenausführungen/-fällen und
523/234 Framework-/Parent-Eingaben. Der vorhandene Generator archiviert
10125 verfügbare Definitionen in 764 Quellen, darunter vierzehn neue Guard-
Definitionen; dies sind keine ausgeführten WAF-Fälle. Fokussiertes Ruff/Format
und Actionlint/ShellCheck bestehen. Der Kindkontext bleibt `022`; private
Belege verwenden `0600`-Dateien und `0700`-Verzeichnisse. Der eine unveränderliche
kanonische Inventarfall, frische Artefakte und echte Hostbeobachtungen warten
an diesem Punkt auf einen tatsächlich lokal committeten Framework-Kandidaten.
Hier wird kein Hostergebnis, Gesamtsuite-PASS oder vollständige Profilabnahme
behauptet. Root besitzt echten Kandidaten, Auslieferung und aktuelle CI;
aufgezeichneter Parent-Framework-Pin `42f34b33` und MRTS `488e7538` bleiben
gleich. Vollständige Abnahme bleibt 0/10.


#### Kandidateninventar und korrigierte Native-Phasenereigniserwartung

Root erstellt den echten normalen lokalen Dreizehn-Dateien-Kandidaten
`f8a81733c413846a543c6d602b7d7e652ef8ed07`; seine Commit-Blobs entsprechen
dem geprüften Manifest, der Checkout ist sauber. Frischer registrierter
4-GiB-Budgetcheck/-Preflight besteht. Genau der eine vereinbarte kanonische
Inventartest besteht an diesem tatsächlichen Kandidaten und Parent
`d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5`: 69.721 Sekunden in unittest,
72.25 Sekunden einschließlich privatem Logger; Log-SHA256
`23e2a596d50d608f07d8e6163f998c1e2c19ccc98523689e490c885d68ac6a37`.
Dies bleibt das ursprüngliche Quell-/Inventarergebnis dieses Kandidaten
und ist kein Hostergebnis.

Vor jedem Native-/WASI-Build oder Hostlauf findet der direkte Quellvergleich
einen Fehler in der neuen eigenen Lane-Erwartung und ihren synthetischen
Guard-Zeilen: Sie verwenden `transaction_phase`; die tatsächlich veröffentlichte
Native-Runtime emittiert für erfolgreiche Phasen `phase_complete`. Maßgeblich
ist `modsecurity-core/src/runtime/connector_runtime/runtime_transaction.rs`,
Git-gebundener SHA256 `860c3de7e24b64ee5b0c246e390a70bbb67cb30d507dac60d80c4d1e4f89ec5f`,
Zeilen 1244-1248. Im neuen Job existiert noch kein echter Native-Allow-Beleg;
alte SDK-Belege bleiben Null-Native und werden nicht ersatzweise verwendet.

Zuerst werden die synthetischen Guard-Zeilen auf den tatsächlich emittierten
Namen korrigiert. Gegen den noch alten eigenen Validator scheitert dann genau
der positive ID-/Common-Hash-Guard mit `Allow native event kind differs`;
erhaltener RED-Log-SHA256
`51358f9c0c565a9d6d85da7d70264a4af8c553c02e13df8b4d88b939114a9340`.
Ausschließlich die Validator-Erwartung auf exakt `phase_complete` zu ändern,
lässt alle vierzehn Guards bestehen. Beide geänderten Dateien bestehen
fokussiertes Ruff/Format. Gemeinsame Validatoren, originale Native-IDs,
vollständige Common-Projektion, Fünf-Event-Phasen-/Cleanup-Folge, Assertions
und Fristen bleiben gleich. Das Archiv wird über seinen vorhandenen Generator
für den geänderten Guard-Quellhash erneuert. Roots normaler Folgekandidat und
frische echte Hostbelege bleiben erforderlich; ursprünglicher Kandidat,
frühere Fehlläufe und Ergebnisse bleiben erhalten. Vollständige Profilabnahme
bleibt 0/10.


#### Beobachteter echter gepufferter WASM-/Native-MSE1-Handoff mit beiden Compilern

Die tatsächliche veröffentlichte Runtime
`0c3e6f07737d079a06fac1be83fbd7464eae85aa` läuft gegen den unveränderten
veröffentlichten Parent `d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5`. Ein
frischer vorhandener registrierter 4-GiB-Ressourcencheck/-Preflight besteht
ohne Grenz- oder Registrierungsänderung. Tatsächliche physische Rust-Compiler
1.100.1 und 1.90.0 erzeugen frische Native-EngineService- und WASI-Guest-
Artefakte auf getrennten eigenen Targets, offline/locked mit verweigerten
Warnings. Beide echten Traefik-3.8.3-Läufe mit je drei Beobachtungen bestehen
in 126.889 beziehungsweise 132.042 Sekunden. Die vier tatsächlich neuen
Produzentenartefakte sind:

| Tatsächliches Rust | Native-EngineService-ELF-SHA256 | Parent-Guest-WASM-SHA256 |
| --- | --- | --- |
| 1.100.1 | `39f09feb5a01b2aa8d2d5cb689e56285ca9b4624345ddd3bc2d08caff5a3f9d0` | `fd64acb055cdfd0d8a50a7cd319acaa1e14f033e88cbc4e4f4472f089c3cd2f9` |
| 1.90.0 | `aab19d8eccb345aed68a3b31ee31383195a1f64f1b0b86a38e159fbe61f1e09a` | `4c3439ff030e239613e36ec5715b166903ed340bc078c5aec456131d48a024ab` |

Der ausgewählte offizielle Traefik-ELF hat Hash
`7cf1b1e1abfae88f3786b3e3aad80360d9924d181e4aae49002dc9333148a95d`.
Die tatsächliche in jedem Engineprozess gemappte Native-SDK-3.0.19-Bibliothek
hat `57ac2eae5b21603213cd853d141287410847b4e114e6fda3004bbba8671da298`,
der ausgewählte Header
`31da4f2fed3960063b9083668dd4ca33b5626ccfa8271b977ac4f1564d451349`.
Guest-SDK 1.2.0 wird aus dem unveränderten gesperrten Release aufgelöst.
Beide Vorher-/Nachher-Bindungen behalten Parent-Rust-Hash
`a002d354f840ded899346accf4197ccf0514100ca6aa766491ebff854ac61714`
und Framework-Ausführungsquellhash
`7f0fd258ee4e71c744006af7c6e8ece7eadf1e68bbe1fd58f6195638c7290cd5`.
Der Framework-Checkout ist während beider Läufe sauber. Das Parent-Dirty-Flag
betrifft den ausgewählten Framework-Entwicklungscheckout gegen aufgezeichneten
Gitlink `42f34b33`; veröffentlichte Parent-Produktbytes werden separat geprüft
und sind unverändert.

Genau 6 Produkt-HTTP-Anfragen ergeben 6 originale Native-Transaktionen, 30
originale Common-Events und 6 normale Bereinigungen. Eine ursprüngliche YAML-
Definition `v3_request_headers_names_pass_no_match` läuft viermal mit gleichem
YAML-Hash `fc9ec3f8ca14806635c0ace034a2423ea76c912ff5c0b131cc59cfbfcafb53af`,
Regel-/Eingabe-/Erwartungshashes und ursprünglichen Assertions. Die beiden
verzögerten Läufe messen 750.285129 und 750.217218 ms Origin-Wartezeit. Die
übrigen zwei Ausführungen sind die separate P1-TX-Markerdefinition, deren
P3-/P4-Regeln Existenz und Wert 47 verlangen. Dies sind keine zusätzlichen
ursprünglichen Korpusfälle. Jede originale Eventdatei erhält eine unveränderte
ID `traefik-1` über P1-P4 und genau eine normale Bereinigung; unabhängige
Engineprozesse/Run-IDs unterscheiden diese IDs. Tatsächliche Engine-ELF-/
Bibliotheksmaps und originale private Eventdatei sind jeweils an die beobachtete
PID gebunden; Traefik bleibt vor und nach der Anfrage nativefrei. Keine PID
wird in eine originale Native-ID eingefügt.

Ursprüngliche Clientbytes und Framing bestehen; alle 30 Events bestehen die
vorhandene vollständige Common-Projektion. Dreißig neu erzeugte eigene Plugin-
Verzeichnisse haben tatsächlich `0700`; alle zwölf Engine-/Hostprozessgruppen
enden mit Exit 0 ohne Zwangsbeendigung, Fixture-Threads sind beendet und
eigene Sockets entfernt. Originalreceipts behalten ihre jeweilige Quell-/
ELF-/WASM-/SDK-/Client-/Eventherkunft. Private retentive `0600`-/`0700`-Kopien
erhalten alle vier tatsächlich neuen Artefakte und ursprünglichen Compiler-/
Cargo-Produzentenbelege, ohne frühere geschützte Targets zu überschreiben.
Insbesondere ist MSRV-WASM `4c3439ff...` dieser frische Hostproduzent, kein
umetikettiertes früheres `6d389...`-Komponentenartefakt.

Eine erfolgreiche direkte UDS-Verbindung/BEGIN und der ursprüngliche
RequestHandoff-Owner über beide Callbacks bleiben ausdrücklich Quell-plus-
Lauf-Folgerungen aus Servicequote eins, Originaltransaktion und veröffentlichtem
Session-/Context-Quellcode. Es gibt keine Syscall-/Versuchszählung oder direkte
Traefik-Peer-PID-Beobachtung. Positive Markerkontinuität folgt aus diesen
Quellen und erfolgreichen Native-Phasen/Regelergebnis, nicht aus einem direkten
TX-Variablendump. Runtime-Skalare attestieren keine vollständige effektive
Konfiguration oder Include-Hülle; das ausgewählte Native-SDK behält seine
System-PCRE-Einschränkung. Hier ist ausschließlich gepuffertes Allow belegt.
COMMIT, HostOutcome, unterstützte disruptive physische Aktionen, ungepufferte
Pfade und alle vollständigen Profile bleiben offen. Der alte SDK-Modus bleibt
40 HTTP/64 Callbacks/Null Native und wird nicht hochgestuft. Dies ist die
explizite ausgewählte Entwicklungskombination, keine Abnahme des aufgezeichneten
Pins `42f34b33`. Der kanonische Test bleibt ausschließlich das frühere echte
`f8a81733`-Ergebnis; er wird weder wiederholt noch als Ergebnis des neuen Heads
umetikettiert. Vollständige Abnahme bleibt 0/10.


### Korrektur der tatsächlich konsumierten Common-Quellhülle, 2026-12-28

Framework-CI-Lauf `52302146094`, Strukturjob `161751407309`, am veröffentlichten
Framework `ce037bcbba5789af32e30e82733890b6ee09d9cd` meldet 164 bestandene
Komponentenguards und 82 bestandene Direktbefehlstests, danach genau einen
Fehler in seiner 155-Test-Selektion für exaktes Produkt/Common:
`CommonConsumedSourceBindingTests.test_runtime_digest_consumed_sources_are_declared`.
Der echte breite Digest `native_common._framework_sources` konsumiert bereits
`connector_native_tests/traefik_wasm_mse1.py` und
`connector_native_tests/traefik_wasm_mse1_fixture.py`. Common erreicht ihn über
`rust_common_integration.controller_snapshot` und `common_rust.Lane` durch
`native_common._binding`. Beide Dateien fehlen im deklarierten Rust-Pool.
Der korrekte unveränderte Consumption-Guard zeigt diese Metadatenlücke auf.

Frühere Quellvergleiche mit 120 Eingaben beschreiben wahrheitsgemäß den
deklarierten Pool; dieser deckt nach Aufnahme der beiden Module nicht den
vollständigen tatsächlichen Common-Digestkonsum ab. Dies berichtigt die frühere
Vollständigkeitsannahme. Das beobachtete kanonische `f8a81733`-Ergebnis bleibt
an seiner ursprünglichen Revision und seinem Scope. Die echten 6/6/30/6-
Hostbelege bleiben an Parent `d11f3a92` und Framework `0c3e6f07` gebunden,
einschließlich ihres bereits erfassten breiten Quelldigests. Diese Ergebnisse
werden nicht als Korrekturbeleg oder CI-PASS eines neuen Heads umetikettiert.

An der neu veröffentlichten externen Parent-Abhängigkeit
`c98c04594a88a4ab64a206f213bf32b63565b4e3` und unveränderter Frameworkbasis
`ce037bcb` scheitert lokal zuerst genau der ursprüngliche Guard mit beiden
fehlenden Pfaden. Ursprünglicher Log-SHA256
`36f6e440e0b83fb3e069ec82acf0f4f8672ab9b5c6adc3f33b437bc3da691d65`.
Die minimale Korrektur deklariert genau diese beiden echten Dateien, erhält
die ursprünglichen 120 Bindungen sowie alle 311 Parent-Pfade und erweitert
jede der vierzehn bestehenden Rust-Zeilen von 431 auf 433 Indizes. Der Pool
enthält nun 122 Framework-Eingaben. Bestehende dreizehn Kernfälle/ein
Overflow-Spezialist, IDs, Selektoren, Erwartungen, Fristen und Budgets bleiben
gleich. Die Katalogregression verlangt zusätzlich beide exakten transitiven
Mitgliedschaften.

Der vorhandene kanonische Bindingautor meldet zuerst genau die beiden neu
deklarierten Digestslots, setzt deren tatsächliche Hashes mit `--apply` und
verifiziert mit `--check`; es gibt keinen manuellen Hashersatz. Im Kandidaten
bleibt kein Platzhalter. Danach besteht die unveränderte Consumption-/
Referenzgruppe beide Methoden; siebzehn Katalog-/Controller-, sechs vorhandene
Index- und elf vorhandene Bindingautorenkontrollen bestehen separat. Der
Legacy-Bindingcheck verifiziert ohne Schreibänderung. Gemeinsamer Collector,
tatsächliche Common-Aufrufer, ursprünglicher Consumption-Guard, MSE1-Module,
Produktquelle und ursprüngliche YAML bleiben gleich. Die unveränderliche
CI-Parent-Fixture bleibt `d11f3a92`; Workflow und Setup-Literale sind gleich.
Legacy-Selektoren/-Zahlen/-Bindungen bleiben gleich.

Ausschließlich Rust-Inventar, seine vorhandene Katalogregression, generator-
eigenes Archiv und dieser bestehende EN/DE-Change-Record ändern sich. Das
Archiv wird über seinen ursprünglichen Generator erneuert; keine neue
Testdefinition und kein Selektor kommen hinzu. Fokussiertes Ruff/Format
bestehen. Native Dokumentation und ein echter neu lokal committeter Framework-
Kandidat bleiben an diesem Punkt separate Prüfungen; genau ein neuer
kandidatgebundener kanonischer Quelltest folgt Roots tatsächlichem Commit.
Native-/WASI-Hosts werden bei unverändert konsumierter Produkt-/Runnerquelle
nicht wiederholt. Frühere geschützte Hostartefakte und das finalisierte
1277-Dateien-Hostjobmanifest bleiben unangetastet. Root besitzt Git/Auslieferung/
aktuelle CI; Parent-Gitlink `42f34b33`, MRTS `488e7538` und vollständige
Profilabnahme 0/10 bleiben gleich.


#### Prüfung des echten Kandidaten mit korrigiertem Inventar

Root erstellt den normalen Fünf-Dateien-Kandidaten
`f329b6c6b5591d809b37096d56878a687931e1aa`; jeder Commit-Blob entspricht
dem geprüften Manifest. Eine unabhängige Strukturprüfung bestätigt genau zwei
echte Konsumdeklarationen, unveränderte ursprüngliche 120 Bindungen und
311 Parent-Pfade sowie alle vierzehn Reihen mit 433 Indizes. Der vorhandene
Fehler aus der 155-Test-CI-Selektion wird vor dem Fix reproduziert; danach
besteht der unveränderte Consumption-Guard beide Methoden. Gemeinsamer
Collector und Produktcode bleiben gleich.

Genau ein kanonischer Inventartest besteht am tatsächlichen Parent
`c98c04594a88a4ab64a206f213bf32b63565b4e3` / Framework `f329b6c6`:
72.486 Sekunden in unittest, 74.590 Sekunden einschließlich privatem Logger.
Der ursprüngliche Log-SHA256 lautet
`30c0eb2198bc871c842b6eae11c33ce2904aca584255297061da75c688fa36d4`.
Die abschließende Quellenprüfung bestätigt dieselben Bytes/Modi der
311 Parent- und 122 Framework-Eingaben; ursprüngliche 120 und genau zwei neue
Dateien bleiben gleich. Letzter Parent-Produkt-/Readerzugriff ist
2026-12-28T13:47:37.520120Z. Katalog17, Index6, Autoren11, Binding-/Legacy-/
Archiv-, Ruff-/Format- und native Dokumentationsprüfungen bestehen in ihren
aufgezeichneten Scopes. Der getrennte private Job erhält 55 Dateien ohne sein
eigenes vollständiges Manifest; eigene Daten liegen mit 0.00252 GiB unter
der unveränderten 1-GiB-Schätzung, eigene aktive Prozesse sind null.

Dies bleibt Quellen-/Guardqualifikation des korrigierten Kandidaten. Native-
Hostbelege bleiben an d11/0c3; unveränderte Native-/WASI-Hosts werden nicht
wiederholt. Das alte kanonische f8-Ergebnis wird nicht umetikettiert. Root
besitzt normale Veröffentlichung und CI am neuen Head; aufgezeichneter
Framework42 und MRTS488 bleiben gleich. Vollständige Profilabnahme bleibt 0/10.


### Gepufferte Traefik-MSE1-Precommit-Aktionen, 2026-12-28

Die bestehende optionale Host-Lane akzeptiert jetzt `--actions` und ergänzt acht
funktionale P1-P4-Deny-/Redirect-Szenarien zu ihren drei unveränderten
Allow-Kontrollen. Fünf Szenarien materialisieren unveränderte Original-YAMLs mit
dem bestehenden Katalog- und Auditvertrag; drei P2/P3/P4-Redirect-Marker bleiben
ausdrücklich separat. Wirklicher Clientstatus, exakte Location/Ersatzbytes und
Backendaufrufe werden getrennt von ursprünglicher nativer Entscheidung und
zusätzlichem MSE1-OUTCOME-Bericht geprüft. Originale Eventdateien und Common-
Hashes bleiben erhalten. P1/P2 verlangen null Backendaufrufe; Antwortaktionen
erhalten die ursprünglichen Anfragebytes. Ursprünglicher Antwort-COMMIT,
Streaming-/First-byte-Semantik und vollständiger Go-Ersatz werden nicht
abgeleitet. Bestehende Fristen, Defaultselektoren, geschützte Revisionspins und
das schreibgeschützte MRTS bleiben unverändert.

Ein echter funktionaler RED reproduziert die frühere reine Allow-Auswertung;
Minimaländerung und zwanzig gezielte Python-Guards bestehen auf dem gewählten
Framework-eigenen Python. Ruff-0.17.4-Check und -Format bestehen. Ein fehlender
lokaler Import wurde im erweiterten Guardlauf erkannt und korrigiert; der
Fehlversuch bleibt privat erhalten. Die echte Host-Lane ist an diesem
Quellcheckpoint NOT_RUN und wartet auf Roots tatsächlichen Parent-/Framework-
Kandidatenfreeze. Historische Hostbelege behalten ihre eigene Quellidentität.
Kein neuer Runtime- oder vollständiger Profil-PASS wird behauptet; die
Gesamtmigrationsabnahme bleibt 0/10. Root besitzt Git/Delivery, die generierte
Archivaktualisierung, abschließende Hostprüfung und CI am veröffentlichten Head.


#### Korrekte Klassifikation des nativen Hostbericht-Events

Der erste echte Stable-Hostlauf an Parent `90690b9b` / Framework `fb494b1e`
behält aggregiert FAIL: Drei Allow-Kontrollen bestehen; P1-Deny liefert danach
tatsächlich HTTP 403 und die exakten 17 Ersatzbytes mit normalem Engine-/Hostende.
Der neue Validator erwartet jedoch fälschlich erneut `engine_decision`. Das
unveränderte Common-Eventprotokoll liefert `engine_decision` für die angeforderte
native Aktion und `phase1_intervention` bis `phase4_intervention` für ihren separat
beobachteten Precommit-Hostbericht, jeweils für Deny und Redirect. Produkt, Core,
SDK, Regel, Originalerwartung, Frist und Transportaktion werden nicht geändert.

Der ursprüngliche private P1-Beleg aus drei Events reproduziert RED. Ein gezielter
Guard lehnt zusätzlich eine zweite Engineentscheidung anstelle des getrennten
Hostberichts ab. Die minimale Frameworkkorrektur und alle 21 gezielten Guards
bestehen; die erneute Prüfung derselben Original-Eventbytes validiert jetzt deren
bestehende Klassifikation. Dies prüft den Validator und etikettiert keinen
Hostlauf um: Ursprüngliche FAIL-Summary und Events bleiben unveränderlich.
Ruff-Check und -Format bestehen. MSRV-Hostausführung bleibt bis zu Roots Freeze
des korrigierten tatsächlichen Kandidaten NOT_RUN; beide vollständigen Host-Lanes
benötigen danach frische Qualifikation.


#### Literale Prozentsequenzen in separaten Redirect-Markern erhalten

Der nächste echte Stable-Lauf an Parent `90690b9b` / Framework `78663310` behält
aggregiert FAIL nach acht bestandenen HTTP-/Native-Transaktionen und 36
Originalevents: Alle fünf ursprünglichen Aktions-YAMLs und die drei
Allow-Kontrollen bestehen. Der separate P2-Redirect-Marker scheitert danach
beim Native-Start vor HTTP oder nativer Transaktion; P3/P4-Redirect-Marker und
MSRV bleiben unausgeführt.

Der unveränderte tatsächliche SDK-3.0.19-Parser reproduziert die Ablehnung der
exakten gespeicherten Markerbytes: Ein einfach quotiertes Redirect-Prädikat
behandelt literales `%2f` als Variablenanfang. Private Kopien aller drei
Markereingaben laden alle sechs Regeln ohne Warnung, wenn ausschließlich die
beiden inneren Redirect-Quotes entfallen. Die einzeilige Frameworkkorrektur
erzeugt exakt diese geprüften Bytes. URLs einschließlich `%2f#fragment`, Status
307, Regel-IDs, Phasen, Anfragebytes, Original-YAMLs und alle tatsächlichen
Client-/Origin-/Lebenszykluserwartungen bleiben exakt. Beide früheren
FAIL-Bundles bleiben unveränderlich. Die drei bestehenden expliziten Hostmarker
sind die funktionalen Regressionen; kein String-/AST-Spiegeltest wird ergänzt.
Alle 21 gezielten Guards, Ruff-Check/-Format und Diffprüfung bestehen. Dies belegt
nur die Regelmaterialisierung; ein tatsächlicher korrigierter Kandidat und beide
echten Host-Lanes bleiben vor einem neuen aggregierten Runtime-PASS erforderlich.

### Echte Hostqualifikation gepufferter Traefik-Aktionen, 2026-12-28

Beide vollständigen `--actions`-Läufe bestehen jetzt am tatsächlich eingefrorenen
Parent `90690b9b2b40c1e8f1623506081e7c8ecf4af65a` / Framework
`d8fcacc189195f6019a91b274e0b33f9c64038b1`. Echtes Traefik 3.8.3,
http-wasm-guest 1.2.0 und unverändertes SDK 3.0.19 führen Artefakte von
physischem Rust 1.100.1 und 1.90.0 aus. Jeder Compiler schließt elf
HTTP-Ausführungen, elf ursprüngliche native Transaktionen, 51 originale
Common-Events und elf normale Cleanups ab: gesamt 22/22/102/22. Elf Szenarien
laufen zweimal mit acht Deny-/Redirect-Aktionen je Compiler. Sechs eindeutige
Original-YAML-Definitionen ergeben vierzehn Ausführungen; acht Ausführungen
verwenden separate TX-/Redirect-Marker. Ursprüngliche Fälle, IDs, URI-/Header-/
Regel-/Audit-/Erwartungsbytes und Fristen bleiben gleich; synthetische Marker
sind keine Originalfallabdeckung.

Separat beobachtete Clients erhalten Deny 403 in allen vier Phasen,
ursprüngliches P1-Redirect 302 nach `https://no-crs.invalid/redirect` und
synthetisches P2/P3/P4-Redirect 307 mit den exakten Locations
`https://example.test/mse1/p2?q=%2f#fragment`,
`https://example.test/mse1/p3?q=%2f#fragment` und
`https://example.test/mse1/p4?q=%2f#fragment`. Jeder Aktionsbody besteht exakt
aus 17 Bytes `request rejected\n`; Allow-Bodies behalten die erwarteten
24 Bytes. P1/P2-Aktionen lösen null Origin-Aufrufe aus; P3/P4 einen und
bewahren die ursprünglichen Anfrageassertionen. Ursprüngliche Auditassertionen
bestehen ebenfalls.

Ursprüngliches angefordertes `engine_decision` und separater phasenrichtiger
Hostbericht `phase1_intervention` bis `phase4_intervention` werden für Deny
und Redirect unabhängig geprüft. OUTCOME meldet die abgeschlossene
SDK-Änderung der Antwort; dies allein beweist keine spätere Zustellung.
Tatsächliche Clientbytes, Status, Location und Origin-Aufrufe liefern diese
getrennte begrenzte Beobachtung. Ein COMMIT der ursprünglichen Antwort wird
nicht erfunden. Die P2-Aktionsbelege behalten `body_bytes_inspected=0` trotz
positivem `body_bytes_seen`; ursprüngliche inhaltsprüfende Regel-IDs und
tatsächliche Aktionen bestehen, ohne den Zähler als exakte Messung inspizierter
Bytes auszulegen.

Vier tatsächliche Cargo-Compiler-Artefaktbelege enthalten `fresh=false`:
native Engine und WASM-Gast werden je Compiler in unabhängigen neuen Targets
mit vorhandenem gesperrtem Paketcache frisch kompiliert. Native-/WASM-SHA256-Paare:

| Tatsächlicher Compiler | SHA256 des nativen Engine-Dienstes | SHA256 des Guest-WASM |
| --- | --- | --- |
| 1.100.1 | `0d14e3bb6a6179d8be1e64718fa85a5fe1b5e959ba8c0ea7d9d09901bc185676` | `eb3c352192a584450d7d4f6021b75a56a0aeac156e268e4358646aa4ab7f3a3e` |
| 1.90.0 | `aff4201b44a6a4d50f82c111447d135f1aebfc1abe9caf0c6181385eb25f961a` | `0db812974cfc0f3f970e63e25dbdf33bd842332e9002f71e44b84bec5bdf092e` |

Alle 44 Engine-/Hostprozessgruppen enden ohne erzwungenen Abbruch mit Exitcode
null; Fixturethreads und eigene Sockets sind entfernt. Der SHA256 des finalen
privaten Belegmanifests lautet
`ae12bee8175153147f288aab0e026bcce93d9aa54aa86b284894cd91ca59b5c9`.
Die unabhängige rein lesende Ergebnisverifikation besteht mit Beleg-SHA256
`383295ffacc660ec679516c5257c2895c1aceacef66b18831df01c289c64dca0`
und Cutoff 2026-12-28T19:25:57.741632Z. Sie prüft exakte Clientbytes,
alle 102 originalen Common-Integritätshashes, Produzenten-/Quellbindungen,
normale Bereinigung und Abwesenheit erfasster Prozesse/Sockets erneut. Das
ursprüngliche 82-Dateien-FAIL-Bundle zur Schemaklassifikation und das
162-Dateien-Parser-FAIL-Bundle bleiben unverändert. Der finale PASS stammt aus
neuen Ausführungen am korrigierten Kandidaten; ursprüngliche Fehlersummaries
und Events werden nicht umetikettiert.

Das Runtime-Paar bleibt das obige mit erwarteter Entwicklungskombination des
Submoduls `connector_worktree_dirty=true` und sauberem Framework-Worktree.
Spätere Readercommits sind weder neue Hostqualifikation noch Behauptung eines
sauberen Standardpaars oder verifizierten PR. Verbindungs-/BEGIN-Kardinalität
und Owner über beide Callbacks bleiben Quell-plus-Lauf-Folgerungen ohne direkte
FD-/Syscall-, Peer-PID- oder VM-Identitätsmessung. Beide SDK-Puffer bleiben
Pflicht; eigene Body-/Headerkopien sind keine gesamten Guest-/Host-Heapgrenzen.
System-PCRE-Abhängigkeitshülle, Streaming-/First-Byte-Semantik, späte Aktionen,
vollständiger Go-Ersatz und vollständige Profilabnahme bleiben bei 0/10 offen.
Dieser Nachtrag aktualisiert nur Readerdokumentation, ohne neue Host-, Build-,
kanonische oder Scannerläufe und ohne Produkt-, Inventar-, Archiv-, geschützte
Pin- oder MRTS-Änderungen.

### HAProxy 3.2.28: zwei unveränderte Original-P1-Fälle mit beiden Compilern (2026-12-29)

Der abgeschlossene begrenzte Meilenstein gehört zu Runtime-Produzent Parent
`cbc0a6c23f6420417ed8f365f8f37ba7cba81e3c` und Framework
`8d2c8b241aab4b48babb9c9ed51b935878fd9a55`. Seine Quellfingerprints lauten
Parent Rust
`8f7a86ff89853afa153a3ec6b0cbda1dcd2d2f5f7de03f77608a2d76ffbf8a13`
und Framework Native
`d195019801e5a6f629648cc1a31386bbb173ab814d5722e661d810c6b9543b57`.
Die aufgezeichnete Entwicklungskombination enthält
`connector_worktree_dirty=true` für den ausgewählten Framework-Gitlink und
`framework_worktree_dirty=false`. Spätere Readercommits sind weder neue
Hostqualifikation noch Behauptung eines sauberen Standardpaars. Dieser
Dokumentationsnachtrag startet keinen neuen Build-, Host- oder Testlauf.

Die vorhandenen Original-YAMLs bleiben
`tests/cases/no-crs-baseline/deny_header_marker_403.yaml` und
`tests/cases/no-crs-baseline/deny_with_alternative_status.yaml`. Ihre Regeln,
Anfragen, Erwartungen und Dateibytes sind unverändert, ebenso
`tests/rules/no-crs-baseline.conf`; nur ihre beiden vorhandenen Auditmakros
werden gerendert. Das originale GET `/no-crs/deny` mit
`X-Modsec-Smoke: block` liefert HTTP 403, Regel 1100001 und Auditmeldung
`no-crs phase-1 deny`. Das originale GET `/no-crs/alternative-status` mit
`X-Modsec-Smoke: alternative-status` liefert HTTP 429, Regel 1100002 und
`no-crs phase-1 alternative status`. Der Caller ergänzt nur den erforderlichen
Standard `Host: example.test` bei Fehlen; ein Korrelationsheader kommt nicht
hinzu. Die Identität der Originalanfragen ist eine Quellserialisierungs-plus-
Lauf-Aussage, verbunden über tatsächliche Methoden-/URI-/Stream-ID-Accessrecords
mit `haproxy-htx-1` und `haproxy-htx-2`, ursprünglichen nativen Transaktionen
und Auditregeln. Ein Paket- oder Syscalltrace wird nicht behauptet.

Für physisches Rust 1.100.1 und 1.90.0 gibt es jeweils neue Stock-HAProxy-
3.2.28-Host- und Rust-Staticlib-Builds mit exakt ausgewählten ABI-/Headerflags
und ohne Wiederverwendung alter nativer Targets. Tatsächliche ELF-Produzenten-
metadaten, beide Preflights im selben Kontext und beide nativen SDK-
Identitätsproben bestehen mit unverändertem libModSecurity 3.0.19 über
modsecurity-rs. Beide Stock-Quellkopien entsprechen den originalen Archivbytes
und internen Symlinks; weder Stock-Quellpatch noch kopiertes C-Plugin kommen hinzu.

| Physisches Rust | HTTP-Requests | Ursprüngliche native Transaktionen | Common-Events | Normale P5-Cleanups | Origin-Dispatches | Summary-SHA256 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1.100.1 | 2 | 2 | 6 | 2 | 0 | `d98cdde4b7ebcd8307e1ff70fec2371c8a0888ab9aaac4b40091edbb33fdd82c` |
| 1.90.0 | 2 | 2 | 6 | 2 | 0 | `7a0a3742487abbf0e7d289a2656db434a4adb89c9be8d58c526ac106c5cf3739` |
| Gesamt | 4 | 4 | 12 | 4 | 0 | Zwei Definitionen, vier Ausführungen |

Die vollständigen Clientbodys sind ungekürzt und haben unter beiden Compilern
identische SHA256: HTTP 403 umfasst 93 Bytes,
`0d3e98ca727fc1201b436170af5a63f23348aaf146a3ac6234f6c4da283e8b34`;
HTTP 429 umfasst 117 Bytes,
`ae138caf8767f7be2fe6f47f1663b0e2e28d903264707aa9b6f73bb7b223902c`.
Alle Originalassertionen und Auditbeobachtungen bestehen. Unabhängige
Neuberechnung prüft die 12 ursprünglichen Common-Eventhashes mit tatsächlicher
Kette je Lauf und nativer Transaktionspartition. Jede ursprüngliche Transaktion
hat genau einen normalen P5-Cleanup und keinen Origin-Dispatch.

Beide Hostprozessgruppen enden ohne erzwungene Terminierung mit Exit null.
Erfasste Host-/Controller-/Build-PIDs und Prozessgruppenmitglieder,
Originthreads, alle vier TCP-Listener und die aktuelle private UDS-Wurzel sind
abwesend. Ein früherer Setupaufruf bleibt separat mit Exit 2, null Hosts und
null HTTP erhalten: Ihm fehlte `CONNECTOR_TEST_OUTPUT_ROOT`; vor den
bestandenen Lanes wurde nur diese Umgebungsauswahl ergänzt. Dafür gab es keine
Guard- oder Produktänderung. Die zehn Runtime-Quellen, drei Original-YAML-
Eingaben und 17 historischen pausierten Records behalten ihre geprüften Bytes
und Modi.

Der SHA256 des finalen Produzentenbelegs lautet
`f15723c83d9d1aa3538573697bac118cba2890630aa17c9079ca609f445a5086`.
Der SHA256 seines Runtime-Belegmanifests lautet
`132cb99c6af1953477b475e1cef27157a2f888521c05dfeffc9fb74032d6599c`
mit 67 Dateien und 152027 Bytes. Die unabhängige rein lesende Prüfung besteht
ohne Findings mit Beleg-SHA256
`daf365827c9a6d0824e3142f64f8e63aade35b417c87ece30e9dab8320e3f9e5`
und Cutoff 2026-12-29T05:26:57.416879Z. Sie liest tatsächliche Quell-, Artefakt-,
ABI-, Compiler-/ELF-, SDK-, originale HTTP-/Audit-/Event- und Bereinigungsbindungen,
statt nur ein Summarylabel anzunehmen. Der Reader startet keinen neuen Host-,
Build-, Test-, Scanner- oder Tracelauf und hinterlässt null eigene Prozesse.

Dieses Ergebnis qualifiziert nur die beiden Original-P1-Definitionen unter
HTTP/1 mit `nbthread 1`. Originales gepuffertes P2 bleibt vor nativer Vorbereitung
verweigert; Strict, Multithreading, Reload, SPOP, andere Hostversionen und
vollständige Profilabnahme bleiben unqualifiziert. Native Heapgrenzen,
Produktionsreife und Coverage sind nicht belegt. Die ältere Legacy-Beobachtung
mit 47 Fällen unter 3.2.26 und weitere frühere versionsgebundene Beobachtungen
qualifizieren nicht automatisch 3.2.28. Die Gesamtabnahme der Migration bleibt
0/10; alle anderen offenen Kriterien bleiben bestehen.

### Native NGINX-H3-Quellvorbereitung, 2026-12-28

Die ausdrückliche Framework-Lane `nginx-rust-native-h3` ergänzt einen
eigenständigen langlebigen QUIC-Client und die Admission frischer H3-Buildreviews.
Sie wählt neunzehn synthetische Requests für P1-P4, ursprünglichen Streamreset
bei Strict/Default-Off mit unbeeinträchtigtem Parallel-/Follow-up-Verkehr,
Safe-Fortsetzung, deaktivierten Bypass, HEAD, geteilten/dateibasierten
Requestbody und Worker-Reload. `$connection_requests` des Hosts ordnet
ursprüngliche Client-Stream-IDs0/4/8 nativen Transaktions-Ownern zu;
`$connection` pro Stream ist keine gemeinsame H2-Verbindung. Zertifikatsvertrauen,
ausgehandeltes ALPN h3/TLS1.3, tatsächliche UDP-Socketbeobachtungen und normaler
Client-/Host-/Schlüssel-Cleanup bleiben erforderlich.

Ein echter funktionaler RED verwendet die bisherige H2-Verifikationsseam und
scheitert bei drei H3-Verhalten über zehn Guards. Root bewahrt diesen exakten
Test-/Shim-Checkpoint in Framework4e2c8fae. Die Implementierung besteht danach
siebzehn fokussierte Guards, einschließlich tatsächlich installierter
aioquic-Ereignisklassen mit gemocktem Transmit, frischer ABI-Admission und
Cleanup nach einem kontrollierten Wirefehler. In diesem Quellvorbereitungs-
Checkpoint lief kein NGINX-/QUIC-Hostrequest; aus den Guards folgen weder
H3-PASS noch neue Current-Head-Laufzeitqualifikation oder volle Profilabnahme.

Root besitzt den optionalen Neun-Paket-Hashlock für CPython3.15.3/Linuxx86_64.
Die direkte Abhängigkeit aioquic1.10.0 und acht transitive Wheels gehören
ausschließlich in ein separates Framework-Client-Venv mit ausdrücklicher
Installation über `--require-hashes` und `--only-binary=:all:`. Es gibt keinen
Autoinstall, keine Änderung des normalen Framework-Venvs, der System-/Cargo-
Abhängigkeiten oder zusätzliche Standard-CI-Auswahl. Das EN/DE-Komponenten-
README beschreibt Lock, Aufruf und Evidenzgrenzen ohne allgemeine
Distributions-/Gesamtlizenzbehauptung. Native Quell-/Helper-/Lockidentitäten
und ursprüngliche Ereignisketten-/Cleanupkontrollen bleiben strikt.

Source READY, Root-Checkpoint, frische getrennte Stock-H3-Host-/ABI-Builds aus
den erhaltenen offiziellen Archiven und deren tatsächliche Buildreviews sind
Voraussetzungen für echte Hostausführung. Neuer Host-/Targetzustand bleibt von
geschützten historischen H1/H2-Artefakten getrennt, bei höchstens zwei Buildjobs
und3GiB zusätzlichem Build-/Targetbudget. Dieses Framework-Inkrement ändert
kein Parentprodukt, keinen gemeinsamen Core/native-engine, Workflow, keine
Standardfallauswahl, Frist, Revision-Pin oder MRTS. Git/Delivery und
Laufzeitbehauptungen gehören ausschließlich Root.

Genau zwei tatsächlich konsumierte H3-Producerquellen erweitern den bisherigen
Rustpool von123 auf125 Framework-Bindings bei311 Parentpfaden und436
Quellindizes in jeder unveränderten Ausführungszeile. Der offizielle
Binding-Author liefert die Digests. Standalone-Probe und optionaler Lock haben
getrennte Laufzeit-SHA-Bindings. Bestehende Mitgliedschafts-/Anzahlguards
bestehen; es wird kein Selector, keine ID oder Quote ergänzt. Der ursprüngliche
Archivgenerator verzeichnet10164 verfügbare Definitionen in766 Quellen, ohne
Ausführung zu behaupten oder automatische Auswahl zu ändern.


### Korrektur des serialisierten H3-Receiptstatus

Eine unabhängige Nur-Lese-Prüfung fand, dass der Client `status` sowohl für die
HTTP-Status-Map pro Stream als auch für das Gesamtergebnis verwendete. Die
tatsächliche `main`-Serialisierung ersetzte die Map durch
`OBSERVATIONS_COMPLETE`; dadurch löste der Wirevalidator bei einem ansonsten
gültigen Receipt immer `AttributeError` aus. Die bisherigen siebzehn Guards
bestanden, deckten diese Serialisierungsgrenze aber nicht ab; ihre erhaltenen
Ergebnisse belegen diese Grenze nicht als korrekt. Kein echter H3-Host war
ausgeführt worden.

Eine enge Regression führt tatsächliches `main`, privates JSON-Schreiben/-Lesen
und den ursprünglichen Wirevalidator aus und isoliert nur Probe/Netz sowie
Abhängigkeitsidentität. Sie reproduziert zuerst den exakten Fehler;
ursprünglicher Test, defekte Producerbytes und RED-Log bleiben als private
unveränderliche Evidenz erhalten. Die minimale Korrektur speichert HTTP-Status
pro Stream in `response_status` und behält `status` für das Gesamtergebnis.
Probe, Evidenzleser und Fixtures teilen diese getrennten Felder; gemeinsames
H2 und die Gesamtergebnisprüfung der Lane bleiben unverändert.

Alle siebzehn bisherigen Guards und der neue Grenztest bestehen (18 insgesamt).
Die EN/DE-Komponentendokumentation benennt die Felder. Der offizielle
Binding-Author aktualisiert ausschließlich den vorhandenen Digest der
H3-Evidenzquelle;125 Framework-Bindings,311 Parentpfade,14 Zeilen mit436
Indizes und sämtliche Selector/IDs/Quoten bleiben unverändert. Der offizielle
Archivgenerator verzeichnet10165 verfügbare Definitionen in766 Quellen.
Unabhängiger Fund und RED-Snapshot bleiben erhalten. Ein korrigiertes
vollständiges READY-Manifest geht Roots echtem GREEN-Commit/Canonical/Sourcefreeze
und jedem Build-/Host-GO voraus; aus diesen Guards folgt kein tatsächlicher
H3-Laufzeit-PASS.

### Korrekturkandidat für HEAD-Parser und P3-Abschluss

Nach dem echten GREEN-Checkpoint scheiterte die erste H3-Lane mit Stock-NGINX
1.31.11 und physischem Rust 1.100.1 tatsächlich. Ihr unveränderliches Receipt
enthält einen verifizierten TLS-1.3/h3-Handshake, elf Clientrequests und zehn
ursprüngliche native Transaktionen mit einmaligem Cleanup. P3 lieferte Status
403 und alle siebzehn Denialbytes, danach Reset 0x102 statt des verlangten
sauberen FIN. HEAD stoppte die Verbindung mit 0x10e vor den übrigen Fällen.
Safe, isolierter Strict-Reset und späterer Follow-up desselben Clients sind
begrenzte Beobachtungen, keine Gesamtabnahme. Ursprüngliches Bundle, ELFtarget
und alle Inputs bleiben unverändert; die anderen drei ursprünglichen Tuples
wurden nicht ausgeführt.

Unter gezieltem Source-Unfreeze reproduzierten echte QPACK-/`handle_event`-Tests
den HEAD-Parserfehler des eigenen Clients vor dessen Korrektur. Die Probe merkt
sich jetzt die tatsächlich gesendete Methode je Stream und unterklasst H3 nur
für HEADs Nullbody-Semantik; Headersyntax und jeder andere Stream behalten die
Prüfungen des installierten Parsers. Fehlende GET-Bytes, nichtleere HEAD-DATA und
ungültige Längensyntax scheitern weiter. Installierte Bibliotheken und optionaler
Lock ändern sich nicht. Die getrennte Parentkorrektur in seiner bestehenden
NGINX-Responsequelle bereinigt vor H3-Commit die Header, setzt danach Status/
Location und gibt einen positiven Status zurück; Stockaufrufer stoppen den
ursprünglichen Body. H1/H2-Filterfinalisierung und spätes Strict bleiben
unverändert. Dieser Pfad benötigt weiterhin frische tatsächliche Hostabnahme.

Genau ein angehängter synthetischer P3-Redirect verlangt ursprüngliche Regel
991007, Response-Headerphase, Redirectaktion, Status 307, bytegenaue Location und
sauberes FIN. Seine erwartete 164-Byte-Entity stand vor Ausführung anhand der
unveränderten Stock-307-Seite und des Server-Tokens-Off-Tails beider gewählten
Releases fest. Nur seine neue Location deaktiviert Server-Tokens und MSIE-
Refresh. Länge/SHA256 binden das ursprüngliche dekodierte Location-Ereignis;
die ursprüngliche Entity darf nicht erscheinen. Alle neunzehn bisherigen
geplanten Requests und Erwartungen bleiben erhalten. Neue Redirect-Leser-/
Producerguards scheiterten vor der minimalen Korrektur an drei tatsächlichen
Grenzen; ihre RED-Bytes/-Logs bleiben erhalten. Der Guard gegen vollständigen
Denialbody plus Reset weist den ursprünglichen P3-Fehler weiterhin ab.

Alle sechsundzwanzig fokussierten H3-Guards bestehen: die bisherigen achtzehn,
vier echte HEAD-Parserkontrollen, P3-Clean-FIN und drei Redirectguards. Auf
getrennten neuen Targets bestehen beide physischen Rust 1.100.1 und 1.90.0
NGINX-Build, drei bestehende Libtests und All-Target-Clippy mit verweigerten
Warnungen. Der installierte 1.90.0-Formatter prüft die bestehende Parent-
Responsedatei; für 1.100.1 wurde kein Formatter installiert. Roots frischer
Preflight erlaubt eine 4,5-GiB-Gesamtallokation dieses Jobs mit altem FAIL und
getrennten Korrektur-/Finaltargets, höchstens zwei Buildjobs und unveränderten
Systemgrenzen. Das sind ausschließlich Quellenprüfungen: Alle vier korrigierten
Hosttuples bleiben not_run bis zum neuen kohärenten Parent-/Framework-Checkpoint,
Canonical und ausdrücklichem Root-Host-GO.

Die fokussierte H3-/H2-/H1-/Katalogsuite besteht alle 72 Guards. Offizielle
Autoren aktualisieren genau die zwei geänderten H3-Producerdigests und das
Verfügbarkeitsarchiv auf 10173 Definitionen in 766 Quellen. 125 Framework-
Bindings, 311 Parentpfade, 14 Ausführungs-/Kontrollzeilen, vorhandene IDs/
Selectors und Quoten bleiben erhalten. Ruff-Check/-Format, Pythonsyntax,
Binding-/Archivprüfung, native Dokumentation und Diffprüfungen beider Repositories
bestehen. Diese Quellenreceipts ersetzen den früheren Vorbereitungskandidaten,
ohne den erhaltenen Laufzeit-FAIL zu ändern.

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

Details der Runtime-Bindung: Parent-Rust-Quellfingerprint
`13d404008b8c63cacbb929d60170abf32d2518a7d64dd8ec68bd0983a3074098`;
Framework-Native-Quellfingerprint
`fdfa3cabc43f392ff7fa183c9b0fd04a2109a8c761787f4e42d5b780dc4d8160`.
Die aufgezeichnete Entwicklungskombination mit ausgewähltem Framework enthält
`connector_worktree_dirty=true` und `framework_worktree_dirty=false`; sie ist
keine Behauptung eines sauberen kanonischen Paars. Vier positive Root-Master-/
Worker-/Pfadpreflights im selben Kontext liegen vor nativem Hostverkehr.

| Stock-NGINX | Physisches Rust | Runtime-Summary-SHA256 | Root-Buildreview-SHA256 |
| --- | --- | --- | --- |
| 1.31.11 | 1.100.1 | `1801b67ff791b2bda121705c89f57a721b4831700067c4ea1e75147f29444f99` | `d785665a791caff7efa9c14f3083302e875c1655f63b7c6a335d2e5a24cdc282` |
| 1.31.11 | 1.90.0 | `22356ea51f6006d977d0e82b18306d1b8ae9c5176d7ba042d0f64e3aebec6465` | `9848c9bea93ed773618460fb97ec8d7b5f74eadf1490169285b654637bf7c2c0` |
| 1.30.9 | 1.100.1 | `107033047b96a6cb15621a7dc27ef9847988c799b23ef272dd343be9eb1ff392` | `d9bea36e2d2cd6d085232b06996e26f06645812f93e3ae62f67d1252ada8cc7e` |
| 1.30.9 | 1.90.0 | `0eb76e9b224064b48b30eefbf28eef532f324b08261667f3444d28bc885a5ebf` | `62d13ff841cd80e0049ae67aad8cd7b6507b092d1a2136a78aa61ad1489a5132` |

Der SHA256 des finalen Produzentenbelegs lautet
`06364d93b2671e525b73b6f21b2a8b2caf7b33cbeaa13457378fde137549c39b`
mit Produzenten-Cutoff 2026-12-29T05:36:53.886779Z. Der SHA256 des unabhängigen
Reviewmanifests lautet
`172863b8d0bb8278af29410893cacce73072bd7d8d56ef1aeb989d7b89529021`.
Es prüft 60 Artefakt-/Compiler-/SDK-/ABI-/Inputhash-Bindungen und tatsächliche
Compiler-, Cargo-, Modulerzeuger- und Loaderlogs. Die 6034 historischen
Targetdateien umfassen 2247, 2121 und 1666 Dateien in den drei ursprünglichen
versiegelten Wurzeln; keine wird als neu erzeugtes Modul wiederverwendet.

Die erste Setupverweigerung ist Exit 2 wegen fehlendem `ON_DEMAND_TESTS=1`;
die zweite Exit 1 wegen fehlendem `CONNECTOR_TEST_OUTPUT_ROOT`; die dritte ist
ein separater Preflight-Exit 77 vor dem Host. Der private Launcher setzt vor
den vier bestandenen Hostläufen die vorgeschriebene Umgebung und `umask 0022`.
Ursprüngliche Verweigerungsausgaben und alter Runtime-FAIL bleiben unverändert.
Die frühere falsche Annahme des Root-Readers eines Nullvorgängers je Transaktion
wurde auf den vorhandenen Common-Vertrag je Worker korrigiert, ohne Produktänderung.

Der Runtime-Quellvergleich mit 17 Eingaben gehört zum obigen unabhängigen
Review-Cutoff einschließlich damaliger Readerdokumente. Dieser Nachtrag ändert
exakt die acht genehmigten Readerdateien; Runtimecode, Quellfingerprints, SDK,
Clientlock, Katalog, Archiv und geschützte Pins bleiben unverändert. Er startet
keinen neuen Rustbuild, Host-, Unittest-, Scanner- oder Tracelauf. Alle anderen
Abnahmekriterien und bisherigen H1-/H2-/Quell-/Fehllaufhistorien bleiben gültig.


### Begrenzte Apache-H1-Ergebnisse, 2026-12-29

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


#### Main-Quellintegration, 2026-12-29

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


### Unveränderliche Parent-Fixture für Framework-Rust-Guards, 2026-12-29

Framework-test-common-Lauf 52494183503/Job 162399596654 scheitert im Schritt für
exakte Rust-Produkt-/Common-Aufnahme: 142 Tests, sieben setUp-Fehler. Die aktuelle
316-Dateien-Quellpolicy enthält Apaches Child-Owner-engine.rs, doch
RUST_GUARD_PARENT_SHA wählte weiter den unveränderlichen Parent
d11f3a927b4aeafd77dfa03d8460eb6e862cb5d5 vor dieser Datei. Der rohe CI-Fehler und
seine ursprünglichen Zahlen bleiben erhalten. Dies ist eine veraltete externe
Testabhängigkeit, keine Apache-Runtime-Beobachtung.

Der Workflow ändert ausschließlich diesen Fixture-SHA auf den regulär
veröffentlichten Parent-Commit e3f7becb7230a2779f449b011cd9de7c96fa1b6d. Dieselben
acht Unittestmodule, Actiondigests, Berechtigungen, Gates, Checkout-Identitäts-/
Sauberkeitsprüfungen und der kanonische Checkout-Umask022 bleiben bestehen.
Dies ist von geschütztem Parent-Framework-Gitlink, Revisions-/Versionspins,
Updater und MRTS getrennt; nichts davon ändert sich. Der Workflow ist weder
Teil der 316-Parentdateien-Policy noch der 126 Framework-Quellbindings. Inventar- und
Archivbytes sowie 14 Rust-Zeilen × 442 Quellindizes bleiben deshalb unverändert,
ebenso der Default mit 75 Selektoren/98 Fällen.

Die lokale Prüfung nutzt das bestehende Python 3.15.3 und einen echten
abgetrennten, sauberen E3-Checkout aus lokalem Git-Clone mit --no-hardlinks, ohne
Submodul-/MRTS-Initialisierung. Alle 316 Quellbytes und kanonischen Checkout-Modi
entsprechen E3. Die unveränderten acht Module melden 155 Tests in 296,305s, OK.
Ein vorübergehend verschwundenes privates Git-Lock stoppte den ersten
Speichermonitor; der ursprüngliche Testprozess wurde ohne Wiederholung bis zum
Ende beaufsichtigt. Sein Standard-unittest-PASS ist beobachtet, der äußere OS-
Exitcode wurde jedoch nicht erfasst; kein exit0 wird erfunden. Privater Log und
Beleg erhalten diese Messgrenze getrennt vom tatsächlichen CI 142/7-Fehler.
Actionlint mit bestehendem ShellCheck, offizielle Rust-/Default-Bindingchecks
und generierte Archivprüfung bestehen. Dieser Nachtrag ändert keine Produkt-/
Testquellen und führt weder Common-Ausführung, nativen Build, SDK-/Hostlauf,
Scanner noch externen Schreibvorgang aus. Ein neuer Hosted-CI-Beleg am exakten
Head benötigt weiterhin den getrennten Framework-Checkpoint/Push und Readback.


### CI-Fixture-Assertion folgt dem veröffentlichten Apache-Parent, 2026-12-29

Framework662-Lint52501235786 behält sein tatsächliches Ergebnis458Tests/9Fehler. Der Workflow wählt bereits den veröffentlichten ParentE3; zwei Fixture-Literale in test_native_guard_setup.py erwarteten nochD11. Beide Literale nennen jetzt denselben unveränderlichenE3. Exakte Gleichheit, Fehlerkontrollen für Fetch/Object/fsck/Identität/Sauberkeit sowie Assertions zu privaten Verzeichnissen und Quellmodi bleiben unverändert. Das bestehende betroffene Fixturemodul sowie offizielle Archiv-/Bindingprüfungen werden separat belegt; dies synchronisiert Testdaten und liefert keine neue Runtime-/Profilabnahme. Frühere155/OK und ihr nicht erfasster äußerer Exitstatus bleiben historisch.


### NGINX: Quellintegration des ursprünglichen P1-Katalogs (2026-12-29)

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

#### Originaler NGINX-H1-P1-Katalog (Quellenstand, 2026-12-29)

[Der H1-Katalog](../../../connector_native_tests/nginx_catalog.py) wählt genau die bestehenden YAMLs `deny_header_marker_403` und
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



#### Erhaltener H1-Preflightblocker und Fixture-Pfadrechtefix (2026-12-29)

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




#### Originale NGINX-HTTP/1-Fälle: Korrektur der angeforderten Deny-Aktion (2026-12-29)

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




#### Bestätigte originale P1-HTTP/1-Fälle: vier NGINX-/Compiler-Kohorten (2026-12-29)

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


### lighttpd: Quellintegration des ursprünglichen P1-Katalogs (2026-12-29)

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

#### lighttpd-Katalog ursprünglicher P1-Fälle: Quellvorbereitung (2026-12-29)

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




#### Nachtrag zur Stock-Snapshot-Erwartung (2026-12-29)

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




#### Ergebnisse der ursprünglichen Lighttpd-P1-YAMLs mit beiden physischen Compilern (2026-12-29)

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

### Envoy-Composite-Pool-Quellregistrierung, 2026-12-29

Die bestehende Rust-Produktregistry enthält jetzt die beiden Composite-Quoten-/Routingmodule und die beiden Composite-Pool-Testdateien aus der unabhängig eingefrorenen Parent-Quelle. Die vollständige Quellenunion umfasst 320 Parent-Pfade und die unveränderten 128 Framework-Bindungen; alle 14 Rust-Zeilen verweisen auf sämtliche 448 Eingaben. Alle bisherigen 316 Parent-Pfade, Ausführungsidentitäten, Selektoren, Fälle und die Partition aus 13 Core-/einer Offline-Zeile bleiben enthalten. Die Connector-Standardauswahl bleibt bei 75 Selektoren/98 Fällen; aufgezeichnete Revisionen, MRTS und Produktionspins bleiben unverändert. Bestehende Infrastruktur-Assertions verlangen die exakte erweiterte Mitgliedschaft. Das Inventar nutzt die unveränderte offizielle Autor-API; das Archiv nutzt seinen bestehenden Generator.

Externe Parent-Evidenz zur eingefrorenen Source-v3 ec1e0982 verzeichnet drei Stable-Composite-Pool-SDK-Tests, 36 Stable-Regressionstests und Clippy mit verweigerten Warnungen als PASS. Diese Registrierung verwendet kein MSRV-Ergebnis: Ihre MSRV-Evidenz bleibt bis zu einem gesonderten Root-Ergebnis NOT_RUN. Das sind Service-/SDK-Ergebnisse; sie qualifizieren weder einen Proxyhost noch eine zusammengeführte Main-Laufzeit, Last, Heaps oder ein vollständiges Profil. Die historische Envoy-1.40.2-Hostevidenz behält ihr ursprüngliches Quell-/Artefaktpaar. Diese Framework-Änderung registriert Quellenmitgliedschaft und ändert weder Rust-Verhalten noch Standardauswahl, Helfer, CI oder Gitlinks.


### Finale Root-Grenze der Quellintegration (2026-12-29)

Root bestätigt die Source-v3-SDK-Prüfungen mit physischem Rust 1.100.1 und 1.90.0:
Dieselben 39 ausgewählten Definitionen ergeben 78 Ausführungen; ausgewähltes
Clippy `-D warnings` besteht mit beiden Compilern. Das MSRV-Result
`7be51b8c173122cf3073ff6991fdb21e866274bdcda5cc18fc56f8d05e0556ef`
bindet den getrennten Compiler-/Testlauf; dies ist keine neue Framework-/Envoy-
Hostqualifikation. Source-v3 ist ein ausdrücklicher Parent-Snapshot, kein
erfundener späterer veröffentlichter Featurecommit.

Die sechs vorbereiteten Metadatendateien wurden unverändert ins tatsächliche
Nested-Frameworklayout verschoben; MRTS bleibt uninitialisiert und Revisionspins
bleiben erhalten. Alle vier Dokumentationsziele bestehen an diesem Cutoff.
Die Legacy-CLI `--check` ohne `--product-contract` wählt ihren C-Default und ist
in diesem Rustprodukt wegen 154 fehlenden von 234 alten Parentpfaden nicht
ausführbar. Die tatsächlichen Fehlerlogs bleiben erhalten. Default-Metadatenbytes,
75 Selektoren/98 Fälle und der Maintenancecheck bleiben unverändert; explizite
`rust-product-v1`-Zulassung und der echte kanonische Fixturecheck folgen nach
Root-Checkpoint.

### Veröffentlichte Envoy-Composite-Pool-Testbasis der CI (2026-12-29)

Der Common-Workflow verwendet nun die veröffentlichte Parent-Testbasis
`028f61494071637d7862c1df55f1aebba7a83b51` mit allen vier neuen Composite-Pool-
Rustdateien. Seine zwei exakten SHA-Erwartungen der Setup-Tests entsprechen dieser
Basis; alle fünf Setup-Tests bestehen. Der offizielle Archiv-Author aktualisiert
die geänderte Testquelle. Fetch-, Revisions-, Sauberkeits-, Quellmodus- und
Ausführungsprüfungen bleiben ebenso erhalten wie 320 Parent-/128 Framework-Bindungen
und die Standardauswahl mit75 Selektoren/98 Fällen. Produktionspins, Updater-Helfer
und MRTS sind unverändert. Die vollständige Rust-Aufnahme am finalen Checkpoint
folgt; eine Proxy-Host- oder vollständige Profilabnahme wird damit nicht behauptet.


### Composite-gRPC-Workerzulassung im Caller, 2026-12-29

Die bestehenden nativen und ursprünglichen Envoy-Katalog-Caller lassen jetzt
explizite Pools für direktes `ext_proc` oder Composite `ext_authz` mit Einstieg
`engvoyext_proc` und `--authz-transport grpc` zu. `--engine-workers 2`, `auto`
und die bestehende Syntax `1` bis `8` werden akzeptiert. Ohne Option (`None`)
bleibt der Legacy-Besitzer erhalten. HTTP-Autorisierung, der separate Einstieg
`envoy-ext-authz`, unbekannte Adapter und ungültige Zahlenformen bleiben
abgewiesen. Die bestehenden Fixturedefaults mit acht aktiven Streams und
4-MiB-Nachrichten sowie die Fundingprüfungen des Produkts bleiben unverändert.

Im Callercode ändern sich nur Worker-Selektor/Modulbeschreibung und native
CLI-Hilfe. Cargo-Build, SDK, Compiler-/Quellbindungen, Readiness, native
Besitzer, ursprüngliche FNV-/Transaktionsjournale sowie normale/erzwungene
Cleanup-Pfade bleiben unverändert. Es wird keine Prebuilt-Auswahl-API
eingeführt; spätere echte Hostbuilds behalten den bisherigen Cargo-Pfad.
Bestehende Readerabschnitte beschreiben jetzt beide zugelassenen Adapter und
das gesonderte Profil für Composite-Ausführung.

#### Tatsächliche fokussierte Validierung und Metadaten

Eine neue positive Selektormethode läuft zuerst gegen unveränderten
Direct-only-Code und erzeugt bei Composite-Anzahl2 einen tatsächlichen RED-
Fehler. Die exakt gleiche positive Methode besteht danach im vollständigen
Worker-Unitmodul: 23 PASS, 20 erhaltene Fälle plus drei gezielte Ergänzungen.
Die eine überholte negative ext_authz-Eingabe wird durch einen unbekannten
Adapter ersetzt; die anderen 19 ursprünglichen Testmethoden und jede übrige
alte Assertion behalten ihre Bytes. Die Ergänzungen prüfen Composite-
Zahlenzulassung, ungültige Zahlen-/Einstiegs-/HTTP-Kombinationen und synthetische
Compositejournale mit den bisherigen Besitzer-/Integritätsprüfungen.
Ruff und Syntaxprüfungen der drei Quelldateien bestehen. Diese Units sind
keine neuen nativen Ausführungen; kein Coverage-Prozentwert wird gemessen.

Der unveränderte offizielle Rust-Inventarautor erneuert exakt zwei Framework-
Bindungsdigests für nativen Caller und Workerhelfer. Die Registry bleibt bei
320 Parentpfaden plus128 Frameworkbindungen; alle14 Zeilen behalten448 Indizes
und die Partition aus13 Core-/einer Offline-Zeile. Die Bytes des Default-
Inventars bleiben bei75 Selektoren/98 Fällen unverändert; keiner der drei
geänderten Quellpfade ist eine Defaultbindung. Der unveränderte offizielle
Archivgenerator verzeichnet10262 verfügbare Definitionen/769 Quellen: exakt
drei neue Unitdefinitionen und ihren Testquellenfingerprint, ohne alte
Definitionen zu löschen oder Ausführung zu verzeichnen.

| Privater Nachweis | SHA256 |
| --- | --- |
| Caller-TDD Source-ready | `d180012e744341b1dcfe602b0c275b8bb6139481537e609695b9e2ce65685f1b` |
| Drei-Dateien-Quellsnapshot | `e8fe6579c568f5cf536c1d254e364d4194214c6a9b41f2ddbe17f1f4be4c2b2b` |
| Tatsächliches RED-Log | `6464d58d3a7edc11b7ed5fa357d03468e5aaef73200ce0b86779202661d5d885` |
| Tatsächliches 23-PASS-Log | `4e6f0278cc7975cb30082dfc6935f7a65530eced0ac57c6ce8bb79767b2ec15b` |

#### Hostumfang weiterhin ausstehend

Die Optionszulassung ist kein Proxyhostergebnis. Echte Composite-N2-Hostläufe
mit beiden Compilern sind für diesen Callerstand **NOT_RUN**. Aufgelöstes
`auto` über eins, Runtimeabdeckung aller akzeptierten Anzahlen und HTTP-Pools
bleiben unqualifiziert; HTTP-Poolauswahl wird weiter abgewiesen. Vollprofil-,
Last- und Worker-/Mehrkernabnahme bleiben offen. Historische Envoy-1.40.2-
Hostbelege und Source-v3-SDK-/Compilerbelege behalten ihre jeweiligen
Quell-/Artefaktidentitäten.

Ein Katalogszenario startet für eine ursprüngliche YAML einen frischen Pool;
dieser einzelne Fall kann allein keine nativen Transaktionen beider Kinder
belegen. Ein späteres Hostszenario mit mehreren Requests muss beide echten
Besitzer nachweisen und jede Autorisierungs-/Beobachtertransaktion in ihrem
ursprünglichen Journal halten. YAML, Regeln, Body-/Audit-Assertionen,
Timeouts, Pins, Gitlinks und MRTS-Zustand werden nicht verändert.


### Originaler Apache-P3-Responseheader-Singleton: Quellen und Metadaten (2026-12-29)

Der reine Framework-Quellennachtrag lässt genau den unveränderten Singleton
`tests/cases/no-crs-baseline/deny_response_header_marker_403.yaml` zu.
Originales GET `/no-crs/response-header`, Responseheader
`X-Modsec-Upstream: block`, Regel `1100201`, `response_headers` / `phase3`, Deny
und HTTP 403 bleiben erforderlich. `apache_catalog.py` nutzt den bestehenden
Regelmaterialisierer und die originale `tests/rules/no-crs-baseline.conf`;
Source V2 korrigiert nur den bisherigen `None`-Preamble-Eintrag im P3-Receipt
zur Bindung des tatsächlichen Pfad-/Hashartefakts und der effektiven Regeln.
Beide alten None-Einträge der Pass-Singletons und die Auditmetadaten des
Baseline-Trios wurden ausdrücklich als unverändert geprüft. Keine Regel,
kein YAML, keine Originalerwartung, Body-/Audit-Assertion oder Normalizer wird
geändert; für das P3-YAML wird keine neue Auditpflicht erfunden.

Die vier Quelldateien sind Apache-Caller/-Test und Shared
`catalog_cases.py` / `test_envoy_catalog_lane.py`. Die Shared-API für
Responseheader bleibt standardmäßig deaktiviert; Apache aktiviert sie nur
für den genauen originalen P3-Pfad. Skalare Headerform, Grenzen und
Framing-Ownership werden validiert. Vollständige originale Response-/Request-/
Erwartungs-/YAML-/Regelbindung und bestehende `verify_unchanged`-, Native-Owner-/
ID-, FNV-, Phasen- und normale Cleanup-Prüfungen bleiben streng. Die fünf
bisherigen Definitionen einschließlich des bereits gepufferten originalen
P2-Baseline-Falls bleiben verfügbar. Kein weiterer P2-/P4-Singleton wird
aktiviert. P3 verlangt den originalen Origin-GET; Readiness wird separat
gezählt und belegt keine Denial-Evidenz mit null Origin-Aufrufen.

V1 bestand alle 48 Shared-/Apache-Quellunitmethoden (26 Apache + 22 Shared).
Die erste positive Original-P3-Auswahl scheiterte an der unveränderten
Shared-Responseheader-Sperre. Das erhaltene Zwischenergebnis mit 47/48 hatte
eine neue Testerwartung mit falschen JSON-Trennzeichen; nur diese Erwartung
wurde vor dem vollständigen 48-PASS an den bestehenden Digest-Serialisierer
angepasst. V2s neue Metadatenassertion scheiterte anschließend tatsächlich an
`None` gegen das echte Preamble-Artefakt. Bei unveränderten V2-Testbytes bestand
der minimale Metadatenfix alle 27 Apache-Methoden. Alle bisherigen 48
Methodenrümpfe und beide Shared-Dateien bleiben bytegleich; die 22 Shared-
Methoden wurden in V2 nicht wiederholt. Ruff/AST der beiden in V2 geänderten
Dateien und Quellfixture-Prüfungen für beide alten Singletons und den
Baseline-Trio-Receipt bestanden. Alle alten RED-/FAIL-/Quellsnapshots bleiben
erhalten. Coverage wurde nicht gemessen; kein Prozentsatz wird behauptet.

| Privater Quellnachweis | SHA256 |
| --- | --- |
| V1 vollständiges 48-PASS-Log | `4470284cd3bab931154f786b0c37627df8a7211a420a9258afc7d5ba53c25ee4` |
| V2 Source-ready | `1a89af20ddb07d7c3053d37cb90c6705845b07f5c1ea5f940c8f315abe3f8376` |
| V2 Vierdateien-Quellsnapshot | `4ec28d8a210d57555d635197b44721c8c4108700679bf8db7f7e5b1c4b26ebad` |
| V2 echtes Preamble-Metadaten-RED | `ca2a4c56e2561bc6eb4771f6e0e7e43df2558f8e40be1d40e05e4715582a071a` |
| V2 vollständiges Apache-27-PASS-Log | `844365623153d50af19fedc97be0d9e62c5056e431a3aa5fef94c8e3dc14558e` |

Die aktuelle Reader-/Metadatenphase mit acht Dateien ändert nur sechs
bestehende EN/DE-Reader und die beiden generierten Metadatendateien; diese
vier Quelldateien bleiben eingefroren. Der unveränderte offizielle Autor
`update-inventory-bindings.py` wurde mit `--inventory
connector_suite/config/testing/active-cases.rust-v1.json --apply` ausgeführt;
er aktualisierte genau die bestehenden Bindungsdigests von Apache-Caller
und Shared-Katalog. Der unveränderte Autor `update-test-archive.py` erfasst
10271 verfügbare Definitionen / 769 Quellen gegenüber 10262 / 769: fünf neue
Apache- und vier neue Shared-Unitdefinitionen, mit genau diesen beiden
geänderten Testquellenhashes und ohne entfernte alte Definition. Generiertes
JSON wurde nicht manuell bearbeitet. Dieses Archiv erfasst Verfügbarkeit,
keine Tests oder nativen Läufe.

Registry und Auswahl bleiben 320 Parent-Pfade + 128 Framework-Bindungen,
14 Zeilen x 448 Indizes, 13 Core- + ein Offline-Fall. Die Auflösung aller
523 Default-Bindungen über die tatsächliche Source-Map fand keinen der vier
Quellpfade; Default-Bytes, 75 Selektoren / 98 Fälle, alle alten Registry-
Mitglieder, Katalog-/Native-Quellen des Archivs, geschützte Autoren-/Updater-
Helfer, Pins, Parent-Gitlink und MRTS bleiben unverändert. Alle vollständigen
bisherigen Reader-/Change-Record-Bytes bleiben als Präfix erhalten. Siehe die
[nativen Callerhinweise](../../../connector_native_tests/README.de.md) und
[Hinweise zur Suite-Ownership](../../../docs/connector-test-suite.de.md).

Kein P3-Host-/HTTP-/Native-Lauf, Cargo-/Build-, Canonical-, Scan-, Download-,
Tracing- oder Delivery-Schritt gehört zu dieser Phase. Der P3-Hoststatus ist
**NOT_RUN**, und Prefork Stable bleibt **NO_GO**, bis Root den originalen
P3-Hostlauf nach Envoy getrennt finanziert und freigibt. Bestehende historische
Apache-Beobachtungen behalten ihre eigenen Quell-/Artefaktpaare. Es entsteht
keine neue Matrixzeile, kein natives PASS und keine Aussage über einen
kombinierten Main-Host, Vollprofil, Last oder Heap. Root-Review, Checkpoint,
echter Canonical und ein separates natives GO bleiben offen; die vollständige
Profilabnahme bleibt 0/10.

Die offiziellen Rust- und Default-Bindungsautoren-Aufrufe mit `--check` sowie
der Archivcheck mit `--check` bestanden. Ein getrennt versuchter Rust-Produkt-
Auswahlcheck vor dem Checkpoint lieferte Exit 2 an der unveränderten Sperre
für den unveränderlichen Commit:
`Framework contract bytes differ from the selected immutable commit: connector_suite/config/testing/active-cases.rust-v1.json`.
Die ausgewählte Entwicklungsrevision war
`dceec0249dc9c973864efd9d230f79a6c1435eea`; das aktualisierte Inventar ist an
diesem Cutoff noch uncommitted. Der ursprüngliche fehlgeschlagene Check bleibt
erhalten. Keine andere Revision, kein Inventar-Override und keine gelockerte
Sperre macht daraus PASS. Root muss die echten Metadaten checkpointen und
danach die Produktaufnahme der aktuellen Revision sowie den echten Canonical
getrennt ausführen. Die vier Frame-Dokumentationsziele dieser Phase sind
`check-doc-links`, `check-bilingual-docs`, `check-repository-path-references`
und `check-change-records`; tatsächliche Exits und Loghashes bleiben im privaten
Metadaten-Folgereceipt erhalten. Keine Quellunit-Auswahl wird wiederholt.


### Begrenzte Envoy-Composite-gRPC/H1-Hostbelege (2026-12-29)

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

| Erhaltene Evidenz | SHA256 / status |
| --- | --- |
| Stable-Rawmanifest mit 273 Dateien | `5676d5b2207ca846313b97c1aaeda4997b246eab2e8aff64fe3011952cb1900e` |
| Unabhängiges Stable-Hostreview | `40ca509846fdc317b7cc423cb8491d73c5213ae526993584e7efe67ddc8529e0` |
| MSRV-Host-Producer-Ergebnis | `1ed1324880dc22f50e8e182201e418dbbf9a4269e0d7965c41c5cd8ac640e185` |
| MSRV-Rawmanifest mit 273 Dateien | `6f6d6b27df5515d0ceb64a73e5072abe6fd74b7b81e96f54ab6145e88a2202da` |
| Unabhängiges MSRV-Rawreview | `c13633fd53aed3c0f44fd0e16da4237fa5522aadd7692994dbd2e82c49393b4f` |
| Apache3342-Produktaufnahme-Log | `e2da4fb743347c9286b00f54a822c8d19ea2a8e2a457de111f6eb7f3fdf1eb06` |
| Apache3342-Canonical-Log | `3711a0f64871b1504684030d6bbecf462e362750c0d4364f28c27212aa209bab` |

Das unabhängige MSRV-Review bestätigte 116 PID-/Birth-Identitäten, 32 Gruppen und 50 anschließend geschlossene Ports. Zwei private Replayreader-Korrekturen (pauschales EOS und Renderer vor dem Start) bleiben getrennt vom tatsächlichen Native-PASS erhalten; sie zählen weder als Native-FAIL noch als neue Produkttests.

### Apache Original-P3: Caller-Korrektur des Proxy-Ziels V3 (2026-12-29)

Der erste echte Original-P3-Lauf auf Parent `028f6149` / Framework `3342d1bb`
lieferte HTTP 404 statt der unverändert erwarteten 403. Das erhaltene Summary
enthält genau einen Origin-GET auf
`/no-crs/response-header/no-crs/response-header`. Der Caller erzeugte ein
`ProxyPassMatch`-Ziel mit bereits vollständigem Pfad ohne Capture-Ersetzung;
Apache hängte die ursprüngliche URI an. Damit ist ein URL-Fehler der
Caller-Fixture belegt. Rust-Build, SDK-/Modulladen, die sechs Invalid- und
zwei Syntaxkontrollen, Konfiguration und Producer-Prüfungen bestanden; der
Lauf endete ohne erzwungenes Cleanup oder verbleibende eigene Prozesse.
Die Beobachtung belegt keinen Rust-, SDK- oder Apache-Produktdefekt.
Ursprüngliches FAIL, Rohdateien, Target, GO und Quellmanifest bleiben
unverändert. Frühere NOT_RUN-Aussagen oben gehören zu ihren früheren Cutoffs.

V3 korrigiert nur das Nichtroot-P3-Proxy-Ziel auf eine explizite URI-Capture
und die Backend-Ersetzung `$1`. Die Direktivenbytes beider bisherigen
Root-Singletons und der Baseline-Trio-Pfad bleiben unverändert. Original-YAML,
Regel 1100201, Phase 3, `X-Modsec-Upstream: block`, erwartete 403, Bindings
und Owner-/FNV-/P5-Prüfungen bleiben unverändert. Die neue semantische
Regression scheiterte tatsächlich am alten Caller mit doppelter URI;
dieselbe Regressionsmethode bestand danach mit allen 28 Apache-Unitmethoden.
Eine falsche Literal-Erwartung im neuen V1-P3-Test wurde gezielt auf die
tatsächliche Capture-Direktive korrigiert. Alle 40 ursprünglichen Apache-/
Shared-Methodenrümpfe bleiben erhalten. Die Shared-Dateien und ihre 22
Methoden sind unverändert und wurden nicht erneut ausgeführt. Ruff und AST
der zwei geänderten Dateien bestanden. Unit-RED und der frühere echte native
404 sind getrennte Belege; Coverage wurde nicht gemessen.

Der offizielle Rust-Inventarautor aktualisierte nur den bestehenden
Apache-Caller-Digest im Bindungsslot 122. Der offizielle Archivgenerator
verzeichnet jetzt 10272 verfügbare Definitionen / 769 Quellen, genau eine
zusätzliche Apache-Unitdefinition und ihren geänderten Testquellhash.
Verfügbarkeit ist keine Ausführung. Alle bisherigen Definitionen,
Quellindizes und Selektoren bleiben erhalten. Die Registry bleibt bei
320 Parent-Pfaden / 128 Framework-Bindings, 14 Rust-Zeilen x 448 Quellindizes
(13 core + eine offline). Alle 523 Default-Bindings lösen sich ohne
Schnittmenge zu den vier Apache-/Shared-Quellpfaden auf; Default-Bytes und
75 Selektoren / 98 Fälle bleiben unverändert. Generiertes JSON wurde nicht
manuell bearbeitet. Beide vollständigen bisherigen Change Records und ihre
Dateimodi bleiben erhalten.

Der V3-Source-ready-SHA256 lautet
`76fef7895e819614a122aedac2b2dfd3ac4821dcebfebc8865cde8f77e81c0bc`;
der SHA256 des vollständigen Apache-28-PASS-Logs lautet
`e0464ece0e7da42ef38630892da933738058299f5d12a074327d3ec32f4819c8`.
Der SHA256 des ursprünglichen fehlgeschlagenen nativen Ergebnisses bleibt
`07bbf59ae25a1face741adfaff35a5ed80e89fa886b408412daa66d5c92dcdf8`.

Diese Vier-Dateien-Folgephase für Metadaten/Change Records führt nur die
offiziellen Rust-/Default-Bindungs- und Archivprüfungen sowie die vier
bestehenden Dokumentationsziele aus. Quellunits, native Hosts, Cargo und
Canonical werden nicht erneut ausgeführt. Korrigiertes natives P3 ist
**NOT_RUN**; dieser Quellkandidat erteilt kein neues Laufzeit-GO oder PASS.
Root-Review, ein neuer unveränderlicher Checkpoint, echter aktueller
Canonical und ein separat finanziertes natives GO mit frischem Target
bleiben erforderlich. Parent-/Main-Reader, geschützte Pins/Updater-Helfer,
Gitlink und MRTS bleiben unverändert. Vollprofilabnahme bleibt 0/10.


### Nachfolgender Apache-Original-P3-Abnahmestand, 2026-12-29

Das spätere Komponenten-Quellpaar028f6149/fe22adf1 bestand die echte
Rust-Produktaufnahme, 17 Infrastrukturmethoden und Canonical. Die gezielte
Proxy-Regression reproduzierte zuerst die ursprüngliche URI-Verdopplung;
danach bestanden alle28 Apache-Unitmethoden mit korrigierter Capture und
Rückreferenz. Original-YAML, Regeln, Erwartungen und alter404-Beleg bleiben.

Der zweite tatsächliche Prefork-/Stable-Lauf lieferte die verlangte
Client403 und genau einen ursprünglichen Backend-GET; die ursprünglichen
Fallassertions bestanden. Der öffentliche native Caller meldete weiterhin
**FAIL**: Das Accesslog zählt263 Bodybytes, die vollständig aufbewahrte
Clientantwort enthält239. Original-FNV-, Gruppierungs- und Fallprüfungen
bestanden im Replay; der strenge Host-/Client-Byteabgleich jedoch nicht.
Daraus folgt kein zusätzlicher Apache-Host-PASS und keine Vollabnahme. Beide
Fehlläufe und Targets bleiben erhalten, mit ungezwungenem Cleanup und ohne
eigenen Restprozess. Kein neuer Lauf und keine gelockerte Byteassertion
werden hieraus abgeleitet.


### HAProxy SPOP entfernt und HTX erhalten, 2026-12-29

Der Nutzer hat das aktive HAProxy-SPOP-/SPOA-Produkt ausdrücklich entfernt. Die
Migration umfasst nun neun Profile mit vollständiger Abnahme **0/9**; der Entfall
ist keine bestandene SPOP-Abnahme. Die Parent-Komponente
`f677af4b8a6df810ac7f789e1912c1f7f3979cda` ist separat veröffentlicht und entfernt
32 exklusive Dateien/zwei Binaries bei erhaltenen Registry-IDs, HTX und gemeinsamen
Core-/MRC1-Verträgen. Ihr frischer Stable-Direct-HTX-Build sowie13 native Featuretests
und strenges Clippy bestehen; neue tatsächliche Host-/MSRV-Ergebnisse bleiben separat.

Framework entfernt63 exklusive aktive Quell-/Konfigurations-/Test-/Schemapfade und
ergänzt ein funktionales Retirement-Guard-Modul. Der gemeinsame Native-Helfer bleibt:
Direct-/Original-Caller sind bytegleich, alle17 Native-Testmethoden-ASTs und die
vollständige Original-Testdatei mit11 Methoden unverändert. Die Factoryauswahl ist
explizit; entfernte Profile und Receipts werden abgewiesen. Das H2-Bundle wählt
ausschließlich den echten HTX-Adapter. Alte geschlossene HAProxy-No-CRS-/CRS-Einstiege
melden unavailable vor Ergebnisproduktion oder Hoststart. Alte SPOP-Ergebnisse
werden weder in HTX umbenannt noch in die Standardauswahl übertragen.

Die aktuelle Auswahl enthält70 Ausführungen/92 Fälle sowie1015 Offline-Ausnahmezeilen
mit2364 Fällen. Das Strukturremapping erhält13 Rust-Corezeilen plus eine Offlinezeile
gegen311 Parentpfade und124 Frameworkbindungen (435 Indizes). Die Standardauswahl
konsumiert494 Frameworkbindungen/79 Parentpfade. Native Extraktion erhält16 Definitionen
mit Originalrevision/-Digests und entfernt53 SPOP-only-Definitionen. Dies sind Auswahl-/
Quellzahlen, keine ausgeführten Host-Fallzahlen. Offizielle Binding-/Archivautoren und
aktuelle Quellaufnahme warten zum Zeitpunkt dieses Eintrags noch auf den finalen Checkpoint.

Beobachtete Quellprüfungen:50 Shared-/Retirement-/Collector-Units und45 gezielte H2-/
CI-Quell-Units bestehen. Die reine Native-Rezept-Mitgliedschaft besteht1/1 gegen84
verbleibende Eingaben, nachdem der Frameworkindex fünf exklusive C-Löschungen enthält.
Der Workflow behält alle Action-/Token-/Gate-Einstellungen und27 unveränderte Funktions-
ASTs; nur retirierte Captureeingaben ändern sich. Drei Produkt-/Rezept-Pythondateien
sind Ruff-clean; ein breiterer expliziter Dateilauf behält74 alte Stilbefunde ohne neue.
Daraus folgt keine Scanner-/Compilerkampagne.

Nur die SPOP-Registrierungsrow entfällt aus Runtime-Lock und Generator; sämtliche HTX-/
anderen Versions-, URL- und Digestwerte bleiben unverändert. Die funktionale CI-Testbasis
wechselt von028 zur publizierten Parentf677 samt bestehenden Setupassertions. Produktpins,
geschützte Updaterlogik und Workflowtests, Parent-Gitlink und MRTS bleiben unverändert.
Bestehende Historie, Raw-Ergebnisse und quellgebundene Fehlläufe bleiben historisch.
Finale Autorenprüfungen, Quellaufnahme, Hostprüfungen, MSRV und Integration in die beiden
Entwurfs-PRs mit Ziel rust bleiben an diesem Zwischenstand ausdrücklich offen.


### Beobachteter HTX-Retirement-Zwischenstand und offene gemischte Testvektoren

Offizielle Default-/Rust-Bindingautoren und Archivprüfungen bestehen. Die vier
repository-eigenen Dokumentationsziele bestehen nach Korrektur zweier Parent-
Guideanker; auch der separate exakte Parent-CI-Bilingualchecker besteht bei
unveränderten Kontrollen. Letzter reiner Parent-Dokumentationstip ist
`ee4b14d4cf24c88e77db7bf98bdde952d56c8255`; seine Rust-/Builder-/Lockbytes sind
identisch zum tatsächlichen HTX-Build. Zusätzlich bestehen17 Infrastruktur-
methoden,5 CI-Setupmethoden und9 Retirementguards. Der letzte Guard erhält die
bisherige Pflicht expliziter HAProxy-Adapter-/Integrationsidentität, nachdem
der Katalog den zweiten Pfad verliert.

Alle26 geänderten Pythondateien parsen. Default-Ruff besteht für21;75 Diagnosen
in den übrigen5 stimmen mit exakten konservierten Baselinequellzeilen überein
(vorher82), ohne neue Regelunterdrückung oder Undefined-Name-Befunde. Die frühere
engere74-Diagnosen-Beobachtung bleibt oben als eigene Dateiauswahl erhalten.

Dies bleibt ein Zwischenstand:13 gemischte Legacy-/OnDemand-Testmodule enthalten
noch alte positive SPOP-Vektoren oder Source-Presence-Erwartungen. Sie werden
gezielt abgeglichen; ihre Prüfungen für andere Profile/HTX/Phasen/Owner/Cleanup
bleiben erforderlich. Sie gelten nicht als bestandene vollständige Testsuite;
native Host-/aktuelle Quellaufnahme bleiben bis zum finalen Quellcheckpoint offen.
Main-Parentf329 besteht separat beide Rust-CI-Jobs mit allen19 nativen gRPC-
Methoden einschließlich des zuvor fehlgeschlagenen Kapazitäts-Recoveryfalls.
Das ist CI-Nachweis für den eigenen Quellenhead. Vollständige Abnahme bleibt0/9.

### Finaler Abgleich gemischter Tests und Quellinventare, 2026-12-29

Die verbliebenen gemischten Vektoren sind jetzt in14 Testmodulen abgeglichen,
einschließlich der portablen CRS-Vertragssuite. Ihre260 Definitionen werden242:
27 alte Methodennamen entfallen,9 Ersatznamen kommen hinzu, und205 bestehende
Methoden-ASTs bleiben bytegleich. Entfernte Erwartungen hingen vom eingestellten
Profil ab; Prüfungen für andere Connectoren, HTX, Phasen, Owner, Bytes und Cleanup
bleiben erhalten. Es gibt keine pauschalen Skips, Guard-Mocks oder Umdeutung
alter SPOP-Nachweise zu HTX. Das bestehende portable Workflowziel besteht alle29
Vertragstests; die gezielte gemischte Auswahl besteht ebenfalls29 Tests. Fünf
Compiler-/SDK-Setups und die Sanitizerklasse gehören nicht zu dieser reinen
Quellprüfung. Der breiteren Beispielmatrix fehlen weiterhin76 alte Parent-
Beispielpfade über andere Profile; diese Lücke bleibt ausdrücklich offen.

Die finalen offiziellen Autoren- und Archivprüfungen bestehen gegen Parent
`9e6313c5c3aeae65ed633aa1a84523aaf1f89352`. Dessen neue eingecheckte direkte
HTX-Konfiguration ergänzt eine tatsächliche Produktquelle:312 Parentpfade plus
124 Frameworkbindungen ergeben jetzt436 Rust-Quellindizes. Default bleibt
bytegleich bei70 Ausführungen/92 Fällen,1015 Offlinezeilen/2364 Fällen sowie
494 Bindungen/79 Parentpfaden. Das neu erzeugte Archiv enthält9859 Definitionen
in742 Quelldateien,202 Fallquelldateien und88 nativen Quelldateien;16 ursprüngliche
extrahierte native Definitionen behalten ihre Identität. Die27 eingestellten
Methodennamen haben keinen aktiven Default-/Rust-Selektorverbraucher; alle9
Ersatznamen stehen im Archiv. Die17 Infrastruktur-,5 Setup- und9 Retirementtests
bestehen erneut.

Das CRS-Schema prüft seine vier verbleibenden zugelassenen Identitätstupel; das
öffentliche Fünf-Connector-Aggregat lehnt die nicht verfügbare alte HAProxy-Zelle
weiterhin ab. Es kann kein Vier-Zellen-Aggregat als PASS ausgeben. Die geprüfte
aktuelle Quellzuordnung verzeichnet nur die exakten verbliebenen HTX-Actionbytes
und ihren unveränderten unveränderlichen Migrationsanker; Actionlocks, Action-
Referenzen und Gate-Logik bleiben erhalten. Beide gezielten Tests der exakten
Anker bestehen. Die Action wählt die neue echte Konfiguration; ein tatsächliches
Laden durch HAProxy besteht, ohne ein HTTP-Ergebnis zu behaupten. Ruff-/AST-
Prüfungen der zwei geänderten Metadatentests und actionlint bestehen. Aufnahme
des finalen Main-Quellpaars, Host-/MSRV-Ergebnisse und aktuelle CI-Gates bleiben
eigene Anforderungen. Vollständige Profilabnahme bleibt0/9.

Der anschließende Main-Lint fand zwei verbliebene Metadatenabhängigkeiten:
Der Laufzeitkomponententest erwartete noch den entfernten neunten Eintrag,
und die erzeugte Abdeckungsübersicht behauptete nach Fallentfernungen weiter
Aktualität. Der Test erwartet jetzt die tatsächlichen acht Einträge; seine
exakten Versions-/Hashprüfungen bleiben erhalten. Der vorhandene Stempelautor
markiert beide Sprachfassungen als veraltet und erhält ihre historischen
Zahlen und Quellrevision; neue Abdeckung wird nicht behauptet. Beide Fehler
werden zuerst lokal reproduziert.

### Weitere aktive CLI-, Port- und Testverbraucher, 2026-12-29

Der spätere Lint und die Prüfung von Quellverweisen fanden weitere aktive
Verbraucher des eingestellten Dienstes. Der Start ruft keine SPOA-Builder mehr
auf. Alter generischer HAProxy-Stage, Provisioner und Full-Matrix-Pfad melden
jetzt vor Build, Installation oder Artefaktbehauptung ausdrücklich blockiert.
Der getrennte bestehende direkte Rust-HTX-Builder und seine nativen Caller
bleiben verfügbar. Die Full-Matrix-Zuteilung erhält Frontend-/Backendbänke
samt Kollisions-/Bereichsprüfungen; das eingestellte SPOA-Portargument wird
abgewiesen. Readiness verlangt weiter echte native HAProxy-Nachweise;
historische SPOA-Metadaten behalten ihren Originalstatus als nicht
qualifizierende Historie.

Die H2-Registry entfernt genau acht SPOP-Fälle: Alle59 anderen Datensätze bleiben
identisch, einschließlich acht HTX-Fällen. Sync-Prüfungen erhalten die echte
HTX-Releaseidentität und verhindern die Wiederanlage des eingestellten Eintrags.
Alle22 bestehenden gezielten Sync-/H2-Tests bestehen. Die Laufzeitlocktests
bestehen13/13, nachdem ihre Fixture für ungültige Digests das verbliebene
HTX-Profil wählt; die Validierung bleibt unverändert.

Sieben gemischte Module importieren den entfernten SPOP-Quellhelfer nicht mehr.
Ihre24 SPOP-abhängigen Methoden entfallen;54 abgegrenzte Funktions-ASTs bleiben
identisch, und nur drei erhaltene Helfer verlieren ihren SPOP-Zweig. Sechs
Module lassen sich importieren; eine separate vorbestehende Legacy-Abhängigkeit
verhindert weiter den siebten Import. Ein weiterer Acht-Dateien-Abgleich erhält
I12-Module und ihre HTX-/generischen Tests und entfernt nur SPOP-Teile; I12 wird
nicht ausgeführt. Synthetische Receipt-Fixtures verwenden die tatsächliche
HTX-Form mit expliziten nativen Probeverweisen; Validatoren und historische
Rohdaten bleiben unverändert. Alle12 ausgewählten reinen Receipt-/Dokumentations-
tests bestehen. Der Konfigurationsgenerator verweist auf das echte direkte
HTX-Beispiel. Bestehende Legacy-Setup-Lücken bleiben ausdrücklich ungeprüft.

Die Runtimeänderungen bestehen18 gezielte Prüfungen, Shellsyntax und Python-
AST/Ruff. Ein bestehender kombinierter Wiringtest besteht seinen HAProxy-Teil
und scheitert später am unveränderten Traefik-Fixture-Setup; dieser Fehler
bleibt erhalten, ebenso die Assertions der anderen Connectoren. C-Kompilierung,
nativer Host, Downloads, Installation oder Scannerkampagnen gehören nicht zu
diesen zusätzlichen Prüfungen. Finale Inventarautoren, aktuelle Quellaufnahme
und CI-Rücklesen bleiben eigene Meilensteine. Vollständige Migrationsabnahme
bleibt0/9.

Die finale aliasbewusste Prüfung findet38 entfernte und5 neue Klassen-/Methoden-
identitäten ohne aktiven Verbraucher unter1045 Python-Selektoren; auch die acht
eingestellten H2-Fall-IDs haben keinen aktiven Selektorverbraucher. Offizielle
Autoren aktualisieren acht konsumierte Default-Quellhashes und die abgeleitete
Rust-Bindung ohne Selektor- oder Falländerung. Default bleibt70/92, offline
1015/2364 und Rust312+124=436. Das Archiv enthält jetzt9826 Definitionen in742
Quelldateien, mit202 Fallquellen,88 nativen Quellen und16 erhaltenen ursprünglichen
Definitionen. Autoren-/Archivprüfungen und17 Infrastruktur-/9 Retirementtests
bestehen. Die unveränderten fünf CI-Setuptests werden nicht wiederholt. Finale
18-Quellen- und separate7-Quellen-Reviews finden keine funktionalen Fehler;
keine bestehende Setup-Lücke wird als bestandener Test gezählt.

Ein späterer Lint erreicht einen alten API-Test mit externem Arbeitsverzeichnis,
der vom gesperrten Fünf-Connector-CRS-Profilbefehl noch Erfolg erwartet. Dieser
eine Test prüft jetzt dessen bestehende kontrollierte Unverfügbarkeit und leere
Erfolgsausgabe; No-CRS-CLI-Prüfung und alle29 anderen Funktions-ASTs bleiben
unverändert. Der ursprüngliche Fehler wird reproduziert; danach besteht die
bestehende Methode direkt mit einem echten externen temporären Verzeichnis.
Ihre paketinstallierende Klassenfixture und die vollständige API-Suite laufen
lokal nicht; API-Implementierung und Validatoren bleiben unverändert.

Am Framework-Stand f5de22dd bestehen in der CI alle30 öffentlichen API-Methoden.
Der anschließende Dokumentationsschritt findet zwei Links auf den entfernten
SPOP-H2-Adapter. Die gepaarten HAProxy-Harness-Anleitungen beschreiben jetzt den
erhaltenen nativen Rust-HTX-Caller, gemeinsame ursprüngliche YAML-Fälle und den
HTX-H2-Spezialpfad; entfernte SPOP-Befehle und aktuelle Laufzeitbehauptungen
entfallen. MRC1- und Response-Companion-Vorgaben bleiben erhalten. Das alte
HTX-Ergebnis mit zwölf Fällen qualifiziert nur sein aufgezeichnetes Quellpaar
d8b/15df. Die Dokumentationskorrektur ändert weder Quellen, Fallauswahl noch
Laufzeitbelege. Die Prüfung verwendet den eigenständigen Framework-Dokumentationskontext.

Für die freigegebene Rust-Integration wird der normale Merge von Framework336
jetzt mit diesem Branch zusammengeführt. Seine sechs echten Local-Git-Tests
für den Updater bleiben erhalten. Der bestehende statische Vertrag prüft jetzt
die geprüften exakten Master-/Rust-Routen, resolvergebundene Checkouts und die
unveränderliche Parent-SHA; bisherige Ablehnungskontrollen bleiben erhalten,
zehn gezielte Gegenbeispiele kommen hinzu. Dieselben drei bestehenden Tests
zeigen zuerst einen Fehler und zwei Erfolge und bestehen anschließend alle
gegen den tatsächlichen Parent628-Workflow. Die zwei CI-Formatkorrekturen nutzen
gepinntes Ruff0.17.4 bei vollständig unveränderten ASTs und Methodenidentitäten.
Die bestehende exakte CI-Testbasis wechselt zum veröffentlichten Parent659f7956;
Produktionsgitlink und Pins ändern sich hier nicht. Offizielle Autoren bauen
die vereinten Metadaten unter Erhaltung der aktiven Fallauswahl neu auf. Es
starten weder I12-Ausführung noch zusätzliche Native-/Sicherheitskampagnen.
Vollständige Abnahme bleibt0/9.
