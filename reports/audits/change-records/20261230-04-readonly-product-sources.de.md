# Change Record

**Sprache:** [English](20261230-04-readonly-product-sources.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261230-04-readonly-product-sources |
| UTC-Datum | 2026-12-30 |
| Framework-Basisrevision | `421221daff5987e164bb1a748e7fd9ff01e68c10` |
| Issue oder Pull Request | Funktionale Folgekorrektur zu Updater-Lauf `52703584694`; die Auslieferung übernimmt der Integrator. |
| Framework-Basisrevision des Apache-/MTP1-Checkpoints | `d9ece1676ca8766dd72dc4cec9593259ff8a6095` |
| Umfang der Apache-Fortsetzung | Funktionale Apache-Migrationsfortsetzung; separate Parent-Responseänderung. |
| MTP1-qualifizierte Parent-Revision | `02034754fe3927d92836903bed8fa230c722e186` |
| MTP1-qualifizierte Framework-Revision | `09af377d815a7fa4bce955a19997c822cd91ed71` |
| Konsolidierter Draft-Pull-Request | #345, Basis `rust`; die Auslieferung übernimmt der Integrator. |
| Isolierte CI-Parent-Testbasis | `5c513addd5d6b3616d7f2bb5c0d740fbd295fdee`; ersetzt altes `9ce07cd2` nach 146er-CI mit 4 Assertions-/8 Setupfehlern wegen fehlender neuer Quellen und alter Sonar-Konfiguration. Nur 3 SHA-Literale ändern sich; bestehende 5 Setuptests und Ruff PASS. Produktpins und alle Guards bleiben gleich. Nachfolgende gehostete c56-CI:146Tests/8Setupfehler, weil5c513 die fünf neuen NGINX-Pfade fehlen. Genau drei weitere CI-/Test-SHA-Literale wählen jetzt den veröffentlichten Parent1064c09d57a9bff3aadb779c19247e619bf56c72; alle fünf bestehenden Setuptests und Ruff PASS, jedes andere Workflow-/Testbyte erhalten. Separater TLS-Handshake-Timeout der Python-Quality bleibt ohne Installer-/Timeout-/Dependencyänderung protokolliert. |
| Paketabgleich der Common-Fixture | Anschließende CI: 159 Tests, 1 Failure/1 Error wegen alter libc-/rustix-Einträge. Nur deren Versionen/Prüfsummen auf den unveränderten gewählten Parent-Lock abgeglichen (4 Zeilen); alle 16 Fixturepakete/14 Registrypakete/15 Parentidentitäten samt aufgelösten Dependencies geprüft. Beide betroffenen bestehenden Tests PASS; Guards und Testquelle gleich. |
| Originale Event-/JSON-Qualifikation | Parent `9ef44f6b`, geprüfter Merge `6898583b`: tatsächliche CI mit Rust 1.90.0/1.101.0 besteht je alle 569 Coretests und vier neue Methoden mit 36 Originalbedingungen; alle vier geprüften Quellen bytegleich mit eingefrorenem Port. Passende C-Fixture/ein Rezept entfernt; Original bei Framework `dad7b7c9`. Echter Git-Index-Gleichheitscheck nach Staging PASS81; alle übrigen Inventurassertions erhalten. |
| Gemeinsamer Originaltest-Aufruf | Exakte Acht-Namen-Liste ersetzt bisherige Vier-Namen-Auswahl. Dieselben eingefrorenen neun Tests: RED10 Assertions/0Errors/Skips, danach GREEN9/0Failures/Errors/Skips; Shellsyntax, AST und Ruff PASS. Neuer tatsächlicher Cargo-Aufruf, ganzer alter Common-Pfad und manuelles Python-JSON-Decoding bleiben NOT_RUN. Autoren behalten 316+124 Inputs/13 Core+1 Offline; Archiv9895 Definitionen/744 Quellen/85 native Quellen, kein Laufzeitnachweis. |

Dieser eine Record erfasst die Framework-Entwicklungsserie: Readonly- Produktquellzulassung, Apache-Caller für leere Antworten und originale P2/P4- Fälle, den Rust-MTP1-Peer, Quellmitgliedschaftspflege und qualifizierte Stilllegung von Common-Tests. Parent-Implementierungen und -Qualifikationen sind externe Abhängigkeiten; Parent-Gitlinks, Pins und MRTS bleiben außerhalb dieser Framework-Änderung.

Status: `IN_PROGRESS`; vollständige Profilabnahme `0/9`. Dieser bestehende Record erfasst auch das MTP1-Inkrement und das qualifizierte Resource-Smoke-Retirement.

Checkpointabschnitte behalten ihre ursprünglichen Quellpaare, Zählstände, Fehler und Evidenzgrenzen. Wörter wie „jetzt“, „offen“ und `NOT_RUN` beschreiben den jeweiligen Checkpoint; spätere Qualifikationen stehen getrennt. Sie machen aus einem früheren Fehler kein PASS und belegen keinen Runtime-Lauf des konsolidierten HEAD.

## Motivation und Problemstellung

Der Updater erreichte die isolierte Produktquellzulassung, konnte den geliehenen Git-Checkout unter der Validator-UID jedoch nicht lesen. Bereinigte Git-Umgebungen entfernten die geerbte Repository-Ausnahme; der Dateileser setzte außerdem Root oder die aktuelle UID als Owner voraus. Der ausgewählte Kernel-Readonly-Checkout benötigt explizite Kompatibilität bei unveränderter Quellidentität und unverändertem Verhalten beschreibbarer Checkouts.

Der Apache-Spezialist ergänzt einen GET mit leerer Antwort und Response-Body- EOS vor finalem Commit; HEAD hat andere Semantik. Für separate Parent- Responseänderung und Framework-Caller liegen jetzt gebundene echte Prefork/H1-Ergebnisse vor.

Die MTP1-Component-/Service-Lane benötigte zuvor Go-Testpeer und Parent-Go- Observerquellen. Das Inkrement ersetzt diesen Testausführungspfad durch Rust mit vorhandenen MTP1/MRC1-Codecs. Es ist kein produktiver Middleware-Ersatz und keine tatsächliche Traefik-Hostbeobachtung.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework verantwortet `modsecurity_test_framework/connector_integration.py`, `modsecurity_test_framework/product_contracts.py` und `tests/connector_adapter/test_readonly_product_sources.py`. Parent-Quellen, Gitlinks, Pins und MRTS liegen außerhalb dieser Framework-Änderung.

Framework besitzt Apache-Caller/-Tests und die fünf MTP1-Dateien unten. Parent besitzt separates Apache-Outputfilterverhalten und produktive Connectoren. Hier ändern sich kein Parent-Quelltext/Gitlink, Produktionspin oder MRTS-Quelltext. Root entfernte lokal nur die jetzt qualifizierte Go-Testfixture; die historische Referenz bleibt unten erhalten. Produktive Go-Middleware gehört nicht zu diesem Retirement. Das getrennte Resource-Limit-Smoke-Retirement unten betrifft nur Framework- Fixture-/Katalogquellen und ergänzt keine Hostqualifikation.

## Akzeptanzkriterien

Die zwei positiven Borrowed-Readonly-Fälle müssen bestehen; beschreibbare fremde Checkouts und ein abweichender Dateiowner bleiben abgewiesen. Bestehende Dateimodus-, Single-Link-, No-Follow-, Größen-, Vorher-/Nachher- Identitäts- und vollständige Snapshot-Prüfungen bleiben erhalten. Standardfälle und Selektoren bleiben unverändert; die vier neuen Tests sind explizite Spezialisten.

Alle 47 Apache-Standardprüfungen erhalten. `--empty-p4-precommit` ergänzt genau einen GET mit HTTP 403, null gesehenen/geprüften Originalresponsebytes, echtem EOS, drei falschen Commitflags bei nativer Entscheidung, einer Original- transaktion und bestätigter ausgeführter Ablehnung. Client-/Access-/Worker-/ Cleanup- und Eventintegritätsprüfungen erhalten. Originalentity und erzeugte Ablehnungsseitenbytes sind getrennte Beobachtungen.

Für MTP1 typisiertes Framing, originale native Entscheidungen/Owner/Events/P5, geschlossene Quellprojektion, Prüfungen aufgelöster Lockpakete und Cleanup bewahren. RED3 im aktuellen Checkout und dieselben drei Tests unter GREEN13 beobachten; zehn alte Methoden und Guards erhalten. Echte Rust-Units/Builds/ Clippy und Component-/Serviceläufe müssen vor Go-Retirement den Ersatz qualifizieren.

## Untersuchte Alternativen

Wiederhergestellte geerbte globale Git-Einstellungen würden den separat bereinigten nativen Tree-Pfad nicht abdecken. Beliebige fremde Owner würden den ausgewählten Checkout falsch beschreiben. Die Implementierung verwendet stattdessen den bestehenden exakten Root- und Kernel-Readonly-Kontext.

HEAD ersetzt keinen GET vor Commit, ein Regelmatch keinen bestätigten Hosteffekt. Versteckter Go-Fallback würde die Testabhängigkeit nicht ersetzen. Rust-PASS-Zeile oder Vorbereitungscheckpoint sind keine Compiler-/Service-/ Native-/Traefik-Evidenz. Die verlangte Peergleichwertigkeit ist jetzt beobachtet; Root entfernte nur diese Fixture lokal und bewahrt die exakte historische Gitreferenz.

## Implementierungsentscheidung

### lighttpd: Parent-Testlink-Quellmetadaten, 01.01.2027

Dieses Inkrement ergänzt genau zwei Parent-Pfade in `source_policy.paths`:

- `modsecurity-connectors/lighttpd/build-support/host-test-link.rs`
- `modsecurity-connectors/lighttpd/tests/host_test_link.rs`

Parent verantwortet die opt-in Implementierung `native-rust-host-test-link` und
den dauerhaften reinen std-Cargo-Harness mit elf Fällen. Framework verantwortet
deren deklarierte Quellmitgliedschaft, die beiden Infrastruktur-Anzahlliterale
und das generierte Rust-Inventar/Verfügbarkeitsarchiv. Bestehende Zulassungsfixtures
kopieren Registrypfade und leiten Mitgliedschaftsgrößen automatisch ab; keine
neue Fixture, kein Guard, Selektor oder Fall kommt hinzu. Die Mitgliedschaft
beträgt nun 358 Parent+127 Framework=485 vollständige Referenzen über dieselben
13 Core-Aufrufe und 1 Offline-Definition. Die Defaultauswahl bleibt 70 Selektoren/
92 Fälle; `lighttpd-patched` bleibt eines von neun öffentlichen Profilen.

Die externe Parent-Quellprojektion bestand tatsächlich den normalen Lauf mit
15Librarytests:9unveränderte Ziele,4Viewmethoden und 2 Stock-/Patched-Methoden.
Begrenzter unabhängiger Readback `9158cc36` bestätigt Testnamen und echte
Linkeingaben. Getrenntes Parent-Ergebnis `1c1c09a3` hält All-Target-Clippy
`-D warnings` PASS für Library/Testlink fest; der Readback führte Clippy nicht
erneut aus. Der ursprüngliche Parent-Gesamt-FAIL durch den Zählfehler seiner
Nachverarbeitung bleibt erhalten. Dieselben elf Parserfälle bestanden zuvor
auf physischem Rust 1.100.1 und 1.90.0 (`9a73d87b`); die Ausführung des neu
integrierten automatischen Cargo-Harness ist eine getrennte Parent-Prüfung.

Das sind ausdrücklich externe Parent-Abhängigkeiten, keine native Framework-
oder Hostqualifikation. Parent meldet außerdem echtes Host-/Zwei-DSO-Linken
(`0f23fb0d`) und einen normalen nativen Rust-Modulbuild ohne Testlink-Feature
(`9fcdb7f5`); unabhängiger Review dieser Ausgaben bleibt offen und kein Host
wurde ausgeführt. Runtime/native MSRV, Rust-Host-Consumerintegration, Zulassung
eingecheckter Quellpaare und aktuelle HEAD-CI bleiben getrennt. Der kanonische
Rust-Mitgliedschaftsautor mit `--refresh-rust-membership --apply` und `--check`,
Default-Binding-`--check` sowie Archivregenerierung/`--check` endeten alle mit
Exit null. Defaultinventarbytes bleiben unverändert; das Archiv ändert nur den
Quellhash des Infrastrukturtests. Gezielte Framework-Tests und Dokutests bleiben
Root-Arbeit. Kanonische Autoren authentifizieren kein veröffentlichtes Quellpaar. Historische 356/483- und
479Input-Checkpoints behalten ihren ursprünglichen Umfang; dieses
Metadateninkrement bewirkt keine Produktpromotion. Die Gesamtmigration bleibt
`IN_PROGRESS`, 0/9. Parent-Gitlink/Pins und MRTS bleiben unverändert.

### lighttpd-Checkpoint der Parent-Owner-Quellmetadaten, 01.01.2027

Dieses Framework-Inkrement deklariert vier zusätzliche bestehende Parent-Pfade
in der Rust-Produktregistry:

- `modsecurity-connectors/lighttpd/src/native_patched/owner.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_slot.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_slot_tests.rs`
- `modsecurity-connectors/lighttpd/src/native_patched/owner_tests.rs`

Framework verantwortet diese Quellmetadaten sowie die daraus abgeleiteten
Default-/Rust-Bindungen und das Verfügbarkeitsarchiv; Parent verantwortet die
Implementierungsabhängigkeit. Die sieben Parent-Dateien wurden nach echter
SDK-/Bindgen- und All-Target-Clippy-Typprüfung integriert. Das ausdrückliche Feature `native-rust-host-abi2` wählt die modulare
Owner-Anbindung; die bestehende Route `native-patched` behält ihren bisherigen
Ablauf. Die neun Parent-Assertionmethoden sind unter Testkonfiguration
typgeprüft. Sie wurden nicht als Native9 ausgeführt; das ist weder ein nativer
Framework-Test noch ein finaler Link- oder Host-PASS.

Die deklarierte Mitgliedschaft wechselt von 352 auf 356 Parent-Pfade;
Framework-Bindungen bleiben bei 127. Die vollständige Quellunion wechselt von
479 auf 483 über dieselben 13 Core-Aufrufe und eine getrennte Offline-Definition.
Der Infrastrukturtest enthält bereits die beiden zugehörigen Anzahlliterale
356 und 483; seine Quellgleichheits- und Vollständigkeitsprüfungen bleiben.
Guards, Selektoren und Testmenge ändern sich nicht. Die Defaultauswahl bleibt
bei 70 Selektoren und 92 Fällen. Das öffentliche Profil `lighttpd-patched`
bleibt eines von neun.

Ausführung und Nachweise der bestehenden Default-/Rust-Binding-/Archivautoren,
Dokumentationsprüfungen, Quellpaarzulassung, Git-Lieferung und CI bleiben von
diesem Quellmetadaten-Checkpoint getrennt. An diesem Checkpoint ist kein aktueller PASS für die
Zulassung eines eingecheckten Quellpaars oder Hosted-CI bekannt. Frühere
veröffentlichte Quellpaar- und 479-Input-Belege behalten ihren historischen
Umfang. Dieses Metadateninkrement bewirkt keine Produktpromotion und keine
Native9-/Hostabnahme; die Gesamtmigration bleibt `IN_PROGRESS`, `0/9`.


### Öffentlicher Deklarations-Quellprojektor

Der nächste Quellschritt nimmt öffentlichen Offlineprojektor und unveränderten
Vier-Header-Deklarationspatch in die Parent-Registry auf:352Parent-Pfade plus127
Framework-Bindungen,479vollständige Indizes über dieselben13Core+1Offline-Zeilen.
Root-Workspace-Vertrag, Prüfungen und70Selektor-/92Fall-Defaults bleiben gleich.
Die isolierte CI-Produktbasis wählt über dieselben drei SHA-Literale jetzt den
veröffentlichten Parent `bf863f723340c7c13fd8c4c66d96a846596da2a1`; sie muss
beide neu registrierten Werkzeug-/Patchpfade enthalten.
Das neue11-Methoden-Modul ist ausdrücklich on-demand; sein eingefrorener Quellstand
liefert zuerst11Errors allein wegen der fehlenden API, danach11/11PASS ohne Skips.
Die normale Katalog-/Mitgliedschafts-/Projektor-/Setupprüfung besteht alle55Methoden.
Ruff besteht für beide geänderten Framework-Tests und das Parent-Werkzeug.
Die tatsächliche CLI-Projektion des offiziellen Archivs stimmt unabhängig mit
allen340konfigurierten SDK-Dateihashes überein. Eine getrennte stdlib-Messung
beobachtet217/268 ausführbare Werkzeugzeilen (80,9701%Zeilen-, keine Branchabdeckung);
ein früherer Modulgesamttrace überschritt sein Zeitbudget und belegt keinen
Prozentwert. Es wird keine Abhängigkeit installiert.

Das Verfügbarkeitsarchiv wird nach Staging des neuen Tests durch den bestehenden
Autor aktualisiert; die11Definitionen sind verfügbar und keine zusätzlichen
Defaultfälle. Der getrennte Parent-CMake-Nachweis erzeugt59tatsächliche Objekte
bei unveränderten externen Quellen/Konfiguration. Das belegt weder Rust-Rebinding
noch finalen Host-/Laufzeit-/Parent9-Abschluss; diese Gates bleiben offen.

### Veröffentlichte lighttpd-CI-Testbasis

Framework-Lauf53130842462/Job164526771565 bestand zuerst248Komponenten- und
84Wartungsmethoden; danach scheiterte der isolierte146-Test-Produktschritt mit
8Setupfehlern: Dem alten Parent1064c09d fehlt das neu registrierte host-abi/Cargo.lock.
Genau drei Workflow-/Test-SHA-Literale wählen jetzt den veröffentlichten Parent
`a061a8507aa17145334d7faf6334228bb1a59834`. Die bestehenden fünf Setuptests und
Ruff bestehen; alle anderen Workflow-/Testbytes bleiben gleich. Produktgitlink/
Pins, Checkoutidentität, Validierung und Defaulttestgates bleiben erhalten.
Neue Hosted-CI ist ein getrennter Nachweis; ältere Fehlerlogs bleiben Fehler.


### lighttpd-Host-ABI-Quellabschluss, 01.01.2027

Die bestehende Rust-Produktregistry nimmt alle29 tatsächlichen Dateien des
getrennt verantworteten Parent-Pakets `modsecurity-connectors/lighttpd/host-abi/`
auf: Cargo-erzeugter Lockstand, echter SDK-Generator,33Provider-Inventar,
EN/DE-Anleitungen und Attribution. Der Root-Workspace-Vertrag bleibt gleich;
das Paket besitzt einen eigenen Standalone-Workspace. Zulassungsschema,
Bereiche, Quellprüfungen, native Hostgates, Defaultfälle und Selektoren bleiben.

Der Quellabschluss umfasst350Parent-Pfade plus127Framework-Bindungen (477gesamt)
über die bestehenden13Core-Aufrufe und eine getrennte Offline-Definition.
Normale Inventar-/Archivautoren bestanden Apply/Check. Die bestehende
Katalogmethode scheiterte zuerst mit350!=321; nur ihre Parent-Anzahl und
vollständige Ordinalzahl sind auf350und477 angepasst. Gleichheits-/Vollständigkeits-
prüfungen und die70Selektor-/92Fall-Defaultasserts bleiben erhalten. Alle17
Katalog-/Controllertests und alle22 ausdrücklich ausgewählten Mitgliedschafts-
methoden bestehen ohne Skips; Ruff besteht. Die Zulassung des eingecheckten
Quellpaars bleibt ein getrennter Liefernachweis.

Das zentrale Verfügbarkeitsarchiv erfasst weiterhin nur Framework-Quellen.
Die36eindeutigen Unitdefinitionen des externen Parent-Pakets werden weder als
Framework-Archivdefinitionen noch als automatische Defaultausführungen gezählt.
Der echte Parent-Stablenachweis besteht33reine/36native Tests,21SDKlayouts,
33Exporte und strenges Clippy. Das belegt keinen Framework-Rust-Hostconsumer,
keine neun Parent-Ownertests, keinen finalen Host-/Modullink und keine Host-/
Profilabnahme. Gesamtmigration weiterhin IN_PROGRESS,0/9; Parent-Gitlink/Pins
und MRTS bleiben unverändert.


### Implementierung der Readonly-Quellzulassung

Ein geliehener Checkout benötigt das tatsächliche Dateisystemflag `ST_RDONLY`. Sein exakter Root erhält eine kommandolokale `safe.directory`-Option sowohl für reguläre Git-Aufrufe als auch native Tree-Authentifizierung. Same-Owner-Verhalten sowie native Objekt-/Byteidentitätsprüfungen bleiben unverändert.

Der Dateileser akzeptiert zusätzlich eine fremde UID nur dann, wenn die Datei auf einem Kernel-Readonly-Dateisystem liegt und ihre UID der des ausgewählten
Readonly-Checkout-Owners entspricht. Bestehende Root-/aktuelle-UID-Ausnahmen, Modusprüfungen und Quellsnapshots bleiben erhalten.

Die Eigentümerabfrage verwendet den bereits zugelassenen Verzeichnisdeskriptor. Git- und Quellleser validieren und öffnen ihre ausgewählten Wurzeln vor dieser
Abfrage; die Hilfsfunktion wählt oder öffnet keinen zusätzlichen Pfad.

Die Fixture folgt der bestehenden `ON_DEMAND_TESTS`/`load_tests`-Auswahlkonvention.
Explizite Ausführung erfordert Root in einem privaten Mountnamespace;
fehlende Voraussetzungen lösen `PermissionError` mit `BLOCKED` aus. Eine
nicht ausgewählte Suite oder ein blockierter Kontext ist kein Ausführungsnachweis. Der SHA-256 der aktuellen Fixture lautet
`6d886ecf5a2094f5d83c6433ade40dd580956d0810f103d5fe488a8f592baf59`.

### Leere Apache-Antwort und MTP1-Peer

Der Apache-Nativeparser bietet das Flag; Materialisierung ergänzt leere Fixture
und Regel `992006`, Ausführung einen GET. Finalisierung ordnet tatsächliche
Response-Body-Entscheidung, ausgeführte Aktion und Clienttransaktion zu. Bestehende Native-/Katalogassertionen bleiben wirksam.

MTP1 projiziert originalen Rust-Host und neuen Client in Component- und Servicemodus statt Go-Kompilierung/-Aufruf. Vorhandene MTP1/MRC1-Codecs,
geschlossene viergliedrige Parent-Rust-Projektion plus Buildsupport, Quell-/ Artefaktbindungen und Prüfungen aufgelöster Registrypakete gegen den Lock-Subset
bleiben erhalten. Die Fixture ergänzt expliziten Bin `mtp1-rust-client`;
der originale Host wird über projiziertes `src/main.rs` automatisch erkannt.
Kein Parent-Lock ändert sich. Tatsächliche Stable-/MSRV-Kompilierung und beide Component-/Service-Peermodi bestehen jetzt auf dem exakten Paar unten.

Der Client prüft in Deadline/Wait echtes nichtnull `os::monotonic_ms()` statt
einer wirkungslosen Nullprüfung auf einen Helper mit Eins-Fallback; 1s/2s- Grenzen bleiben. P4 erhält originale native Entscheidung und explizites Safe-
Outcome samt Original-Cleanupassertionen. Weder Testpeer noch Servicemodus qualifizieren echten Traefik-Host oder produktiven Go-Middleware-Ersatz.

### Rust-Quellmitgliedschaft und tote Referenz: GREEN

Der absichtlich lokale RED-Checkpoint ist `4ee1fee7`. Dieselben eingefrorenen22
Tests bestehen jetzt mit0 Failures/Errors/Skips; Testbytes bleiben05d5d0b2. Roots unabhängige begrenzte Standardbibliotheksmessung besteht22Tests und
erfasst220/235 ausführbare Autorzeilen (93,617%, Zeilen-, keine Zweigabdeckung).
Der erste Coverage-Helper führte22GREEN aus, scheiterte bei der Nennerermittlung aber an einer künstlichen None-Zeile von Python3.15; daraus folgt keine
Coveragezahl. Der korrigierte getrennte Lauf erhält seine Zähler und besteht. Keine Coverage-Abhängigkeit wurde installiert.

Neues `--refresh-rust-membership` ist auf das kanonische Rustinventar begrenzt.
Es validiert alte Struktur/Partition, verlangt die vollständige alte Quellunion in jeder Zeile, validiert die geschlossene kanonische Registry, leitet Pfade/
Indizes mechanisch ab und prüft das Ergebnis erneut. Normale/Standardpflege bleibt Digest-only; atomare Ersetzung und acht bestehende Funktions-ASTs
bleiben erhalten. Die unabhängige funktionale Prüfung von Autor4db758a0 findet keinen zusätzlichen konkreten Fehler; kein Quellzulassungs-Guard ist gelockert.

Framework entfernt ausschließlich `tests/cargo-test.rs` aus den deklarativen
Produktpfaden, abgestimmt auf die getrennt verantwortete Parent-Entfernung. Der Infrastrukturkatalog erhält Gleichheits-/Vollständigkeitsassertions und
aktualisiert nur312→311Parentpfade sowie436→435Vollzeilenindizes;124 Framework- Bindings und14Zeilen bleiben. Die gewöhnliche Digestliste der CLI behält ihre
Bedeutung; reine Mitgliedschaftsdrift wird separat als SOURCE_MEMBERSHIP_DRIFT gemeldet. Tool und Autorenablauf sind im bestehenden EN/DE-Test-Suite-Paar
dokumentiert. Offizielle Default-/Rustautoren sowie Archivautor bestehen jeweils mit
Apply/Check. Die abgeleitete Union beträgt311+124 über13Core- und1Spezialisten- zeile; Default bleibt70Selektoren/92Fälle. Das Archiv enthält9874verfügbare
Definitionen/744Quellen und87native Quellen;11neue Wartungsmethoden ergänzen Verfügbarkeit, keine automatische Ausführung. Nach tatsächlicher Entfernung
bestehen39Wartungs-/Infrastrukturtests mit0Skips; Ruff besteht für alle3 geänderten Pythondateien. Dokumentationsprüfungen und tatsächliche Zulassung
des committeten Quellpaars folgen noch; kein neuer nativer Hostnachweis wird behauptet. Die deklarative Registry behält ihre Formatierung und verliert
nur den veralteten letzten Pfad mit notwendiger Kommaanpassung.

### Leerer Root-Bereich: GREEN und unveränderte Quellguards

Auf den lokalen RED-Checkpoint bf45a07a folgt die minimale Korrektur der
festen Policy: nur Root `tests` aus PRODUCT_SCOPES und passender Registryliste
entfernen. Alle35Guardfunktions-ASTs bleiben unverändert. Verzeichnis-, Quellsuche-, authentifizierte Mitgliedschafts-, Eigentums- und Zusatzquellen-
prüfungen bleiben wirksam; neue tests/*.rs sind im physischen und committeten Baum weiterhin unregistriert. Die unabhängige funktionale Gegenprüfung findet
keinen konkreten Fehler. Dieselbe neue Snapshotregression besteht jetzt und bestätigt die Zusatzquellenablehnung.

Neue Autorenfixtures modellieren tote Produkttests unter dem erhaltenen
Bereich `modsecurity-rs/tests/`. Mitgliedschafts-/Auswahlassertions bleiben;
der Größenvektor überschreitet weiter das expandierte Budget, und der Eigentumskollisionsvektor nutzt weiter ein Framework-Binding in zulässigem
Bereich. Die dreizehn ursprünglichen Methoden/Helper bleiben AST-identisch. Autor4db758a0 ist unverändert; seine frühere220/235Zeilenmessung behält ihre
exakte frühere Testidentität. Die aktuelle gesamte Auswahl besteht47Tests mit0Errors/Failures/Skips:22Wartungs-,17Infrastruktur-,7Zulassungs- und
1kanonischer Test. Ruff besteht für alle fünf geänderten Pythondateien;
offizielle Default-/Rust- und Archivautoren bestehen mit Apply/Check. Verfügbarkeit beträgt jetzt9875Definitionen/744Quellen, nativeSources87.
Default bleibt70Selektoren/92Fälle; Rust behält13+1Zeilen mit311+124Quellen. Die tatsächliche CLI-Prüfung des neuen committeten Paars folgt nach diesem
Quellcheckpoint.

### Sonar-Konfiguration nach Root-Teststilllegung

Der tatsächliche Parent109-CI-Lauf52767016253/Job163321867376 prüfte die gebundene Quelle und scheiterte danach vor der Analyse: sonar.tests verwies
auf den entfernten Root-Testordner. Nur diese veraltete Property und die
unbenutzte Test-Inclusions-Property werden mit den passenden strikten
Workflow-Erwartungen entfernt. Dieselben drei Quellwurzeln enthalten weiterhin
alle217getrackten Rustdateien einschließlich Crate-Tests mit gleichem
**/*.rs-Einschluss. Der Inline-Verifier weist jetzt ein fehlendes konfiguriertes
Quellverzeichnis sowie einen neuen Roottest außerhalb dieser Bereiche ab.
Keine Coverage-/Quellausschlüsse oder Scanneroptionen kommen hinzu; exakter
SHA, sauberer Checkout, offizieller signierter Scanner und finales Quality Gate
bleiben erhalten.

Framework führt echtes Inline-Python mit begrenzter lesender Gitindexfixture
aus. Acht Methoden zeigen RED(5bisherigePASS/3neueAssertionsfehler/0Errors/Skips)
und danach GREEN8/0Errors/Skips; alle acht Methoden-ASTs bleiben erhalten.
Nur die exakte Property-Key-Menge im alten Helper ändert7→5. Ruff und
Diffprüfungen bestehen. Kein lokaler Scanner läuft; der gewöhnliche Workflow
des nächsten Heads bleibt der tatsächliche Analyse-/Quality-Gate-Nachweis.
Andere fehlgeschlagene aktuelle Gates werden nicht übergangen.

### Originale Interventionsvektoren und Rust-Common-Aufruf

Framework ersetzt nur den einzelnen alten Normalisierungs-C-Kompile-/Runblock
und dessen ungenutzte Binärvariable in `check-common-helpers.sh`. Beide
allgemeinen Make-Aufrufer und sämtliche übrigen Common-Prüfungen bleiben.
Inline-Python wählt ausdrückliches Parent-Manifest, `modsecurity-core`,
`--lib`, `--locked`, `--offline` und das exakte Präfix
`intervention::tests::framework_original_`. Die Liste muss vier genaue
eindeutige Namen enthalten; der Lauf verlangt vier unterschiedliche PASS-
Terminals, null fehlgeschlagene/ignorierte/gemessene Tests und Prozess-Exit0.
Leere, fehlende, zusätzliche oder doppelte Ergebnisse werden abgewiesen.
Externe Cargo-Verzeichnisse bleiben erhalten; automatische Toolchaininstallation
ist deaktiviert, jede Stufe besitzt Ausgabegrenze und Frist. Kein neuer
Helfer kommt hinzu.

## Geänderte Dateien und Tests

### Readonly-Quelldateien und Tests

Die drei obigen Framework-Quell-/Testdateien und dieses Companion-Record-Paar
bilden die funktionale Änderung. Die vier Regressionen prüfen native
Git-/Tree-Identität, Readonly-Dateibesitz und die zwei erhaltenen
Ablehnungsbedingungen. Cleanup hängt die Fixture vor dem Entfernen ihres
Temporärverzeichnisses aus.

Die offiziellen Quellbinding-Autoren aktualisieren den Legacy-Integrationsdigest,
die zwei Rust-Framework-Quelldigests und den abgeleiteten Legacy-Inventardigest.
Der Archivautor ergänzt vier Definitionen und eine Quelle:
9.842 Definitionen / 743 Quellen; alle bisherigen Einträge bleiben erhalten.
Standardfälle, Selektoren, Quellindizes und Produktquellpfade bleiben unverändert.

### Apache-/MTP1-Dateien und qualifizierte Stilllegungen

Apache erhält `connector_native_tests/apache_native.py` und
`tests/connector_adapter/test_apache_native_lane.py` einschließlich sieben
Spezialistenregressionen zu Auswahl/Materialisierung/Parser/Phase/Commit/Aktion
und Transaktions-/Client-/Access-Ablehnung. Originalkatalog unverändert.

Genau fünf MTP1-Quell-/Testdateien sind integriert; `client.rs` ist neu:

- `connector_native_tests/traefik_mtp1.py`
- `connector_native_tests/fixtures/traefik_mtp1/Cargo.toml`
- `connector_native_tests/fixtures/traefik_mtp1/host.rs`
- `connector_native_tests/fixtures/traefik_mtp1/client.rs`
- `tests/connector_adapter/test_traefik_mtp1_lane.py`

Drei neue Vorbereitungstests stoppen vor jedem externen Prozess und prüfen
Rust als ersten Aufruf, Service-Clientprojektion und Bindung/Änderungserkennung.
Ihre Bytes bleiben zwischen RED/GREEN gleich; zehn alte Testmethoden, acht
zentrale Guard-ASTs und native Regeln sind unverändert. Die vier Rust-Unitmethoden
laufen jetzt auf beiden physischen Compilern erfolgreich, zusammen mit strengem
Clippy und tatsächlicher Component-/Service-Peerqualifikation. Nach beiden
unabhängigen Reviews entfernte Root lokal
`connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`; exakte historische
Gitreferenz/Hash folgen unten. Diese Aufgabe ändert nur Records; Root/AP-Agent
besitzen Archiverkennung, offizielle Autoren und finale Zahlen.

Qualifiziertes Resource-Smoke-Retirement betrifft genau drei weitere Quelldateien:

- `connector_suite/modsecurity_connector_tests/test_resource_limits_hard_caps.c`
  entfernen; das Original bleibt in Framework `fbe3aa8f47b50ca909d87f927c51192cbd16a28b`.
- Nur seinen Eintrag aus `ci/checks/analysis/native-cfamily-recipes.py` entfernen.
- Nur die explizite Native-Unit-Zahl `84 → 83` in
  `tests/security_regression/test_native_analysis_boundaries.py` fortschreiben;
  echte Inventargleichheit und jede übrige Assertion erhalten.

### Originale Apache-P2/P4 und gemeinsame Rust-Phasenfreigabe als Abhängigkeit

Der Originalfall-Materializer ist jetzt in `apache_catalog.py` und
`catalog_cases.py` samt bestehender Suite `test_apache_catalog_lane.py`
integriert. Der unveränderte Original-P4 behält Regel `1100301`, seine Entity
mit 27 Byte und `text/plain`; `--buffered-p4` wählt diesen Pfad ausdrücklich.
P2 wurde mit 32 Tests RED/GREEN beobachtet, dieselbe finale P4-Suite mit
36 Tests RED/GREEN. Nach exakter Integration bestehen erneut alle 36 Tests
mit null Failures, Errors oder Skips sowie begrenztes Ruff und AST-Prüfungen.
Die alten 28 Methoden und vier P2-Methoden behalten ihre Bytes. Vier weitere
private CLI-/Origin-/Auditprüfungen bestanden bei der Vorbereitung. Das sind
Vorbereitungs-/Finalizerprüfungen: Es lief kein neuer Apache-Prozess oder
Original-Hostfall mit vollständigem P4-Body.

Der Caller erhält originale Regeln und Fallidentitäten. Die Finalisierung
prüft Original-Responseentscheidung, Ergebnis vor Commit, Originalbesitzer und
-transaktion, Origin, Client-/Accesszuordnung, Replay und normalen P5-Abschluss.
Die optionale Content-Type-Pflicht ist für andere Caller standardmäßig false.
Bestehende native Guards und frühere exakte Apache-Hostbelege bleiben erhalten.

Das getrennte Parent-Inkrement portiert die optionale geordnete P1/P2/P3-
Freigabe nach `modsecurity-core/src/phase_release.rs` samt `tests.rs`. Seine
drei exakten Rust-Quelldateien bestehen auf physischem Rust 1.100.1 den
vollständigen Core-All-Target-Build, alle 561 ungefilterten Librarytests
(einschließlich aller 14 neuen Phasenfreigabemethoden) und All-Target-Clippy
mit `-D warnings`. Kein Test schlug fehl, wurde ignoriert oder gefiltert.
Die getrennte unveränderte echte Phase-/Modulprüfung bestand 16 Tests auf
Rust 1.100.1 und ebenso auf 1.90.0. Ganze-Core-MSRV- und Hostabnahme dieses
Inkrements bleiben unausgeführt. Nach dem ganzen Stable-Core-Ergebnis entfernt
Parent ausschließlich die zwei ersetzten C-Phasenfreigabedateien; diese
Framework-Änderung entfernt keine Parent-Dateien und liefert keinen Hostlauf.

Die Registry deklariert jetzt genau die zwei neuen Parent-Rustpfade. Der
offizielle Autor leitet 316 Parentquellen + 124 Framework-Bindings mit allen
14 vollständigen Zeilen zu je 440 Indizes ab. Alle 25 fokussierten Quell-/
Katalogprüfungen bestehen; Standardbindungen, ausdrückliche Rustmitgliedschaft
und Archivprüfung bestehen. Standardauswahl bleibt 70 Selektoren/92 Fälle,
mit 13 Core-Ausführungen und einer getrennten Offline-Definition. Verfügbarkeit
umfasst 9886 Definitionen aus 744 Quellen, mit 87 nativen Quellen und
16 erhaltenen Funktionen; Verfügbarkeit ist keine ausgeführte Testzahl.
Aktuelle Quellzulassung des committeten Paars und Lieferung folgen Roots
getrenntem Commit-Schritt. Produktionsgitlink/Pins/MRTS bleiben unverändert;
Gesamtmigrationsabnahme bleibt IN_PROGRESS, 0/9.

Aufbewahrte Integrationsbelege relativ zum Tasklauf:

| Receipt | SHA256 |
| --- | --- |
| `apache-originals-main-integration-v1/SOURCE_READY.json` | `7bf47f8da83e53088dc42496a2a7f0ec2a6ab3d1c83096d0b131de9005c0889e` |
| `common-phase-release-cargo-v1/result.json` (externe Parent-Abhängigkeit) | `e00168763cfd5c61f52717127f8c76f8e8746acc7c11fc8e593002b52044a881` |

### Qualifizierte Stilllegung der Interventions-C-Fixture

Nach dieser Qualifikation werden die einzelne C-Fixture und genau ihr nativer
Rezepteintrag stillgelegt. Die historische Referenz bleibt bei Framework
`9819285c` erhalten. Der ausdrückliche Inventur-Sollwert wechselt von 83 auf 82;
die bestehende Gleichheitsprüfung gegen den echten Git-Index und alle übrigen
Assertions bleiben erhalten. Diese Prüfung besteht nach dem Staging der
Entfernung. Die neun neuen Caller-Testmethoden bleiben bytegleich; in ihrer
Datei ändert sich ausschließlich die getrennte Inventur-Assertion zusätzlich.
Die offiziellen Autoren behalten 316 Parent-Pfade und 124 Framework-Bindungen
mit 13 Core-Zeilen und einer Offline-Ausnahme. Das generierte Archiv enthält
9.895 verfügbare Definitionen in 744 Quellen und 86 native Quellen.
Verfügbarkeit und Quellenregistrierung belegen weder Ausführung noch eine
vollständige Profilabnahme.

## Befehle und Ergebnisse

### Readonly-Quellprüfungen

Die Evidenz gehört zur aktuellen Aufgabe
`finish-nine-profiles-20261230`.

| Befehl oder Verfahren | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Regression im privaten Kernel-Mountnamespace, RED | 1 | Zwei positive Fehler; beide Negativfälle PASS. | Root-Regressionsbeleg |
| Dieselbe Vier-Fall-Namespace-Regression, GREEN | 0 | Alle vier PASS mit tatsächlichen Readonly-Mounts. | Root-Regressionsbeleg |
| Bestehende fokussierte Unit-Auswahl | 0 | 22 vorhandene Tests PASS. | Root-Unit-Beleg |
| Vollständige Integrations-/Zulassungsmodulauswahl | 1 | 54 PASS; Test zum aufgezeichneten Paar bricht vor Ausführung wegen fehlender CONNECTOR_REVISION ab. | Aktuelle Testausgabe |
| Ruff über die drei geänderten Quell-/Testdateien | 0 | Drei Dateien PASS. | Root-Lint-Beleg |
| Finale deskriptorgebundene Mount- und Kontextguards | 0 | 20 PASS: vier Kernel-Mount-Regressionen und 16 vorhandene Guards. | Aktuelle Aufgabenausführung |
| Kanonische Rust-Binding- und Archivprüfungen | 0 | Beide stimmen mit ihren aktuellen Quelleingaben überein. | Aktuelle Autorenprüfungen |
| make check-documentation | 0 | Alle fünf Dokumentationskomponenten PASS. | Aktuelle Dokumentationsprüfung |

### Apache-/MTP1- und Resource-Smoke-Prüfungen

Aufbewahrte Beobachtungen; dieses Dokumentationsupdate wiederholt keine Tests.

| Befehl oder Prüfung | Exit-Code | Ergebnis | Evidenz |
| --- | --- | --- | --- |
| Frühere Apache-Regression gegen alten Caller | 1 | Assertion `47 != 48`; kein Setup-/Importfehler. | `finish-nine-profiles-20261230/apache-current-red.log` |
| Frühere Apache-Native-/Katalog-Units und begrenztes Ruff | 0 | 51 PASS: 23 native, 28 Katalog; Lint PASS. | Früherer Framework-Checkpoint |
| Gebundenes `apache_native --mpm prefork --empty-p4-precommit` | 0 | 48 Prüfungen, 45 originale native Transaktionen, 209 originale Events, 45 normale P5-Cleanups PASS. | v2-Ergebnis/Native-Summary unten |
| Gebundener `apache_catalog`-Originalfall `deny_response_header_marker_403.yaml` | 0 | P3 PASS; 1 Original- + 1 Readiness-Transaktion, 10 Events, 2 normale P5-Cleanups; Client-/Accessbody `239 == 239`. | v2-Ergebnis/Katalog-Summary unten |
| Gebundene Parent-Apache-Komponententests und All-Target-Clippy `-- -D warnings` | 0 | 10 Rust-Tests und Clippy PASS, dasselbe erzeugte ABI-Target. | Externe Parent-Abhängigkeitsevidenz, keine MTP1-Validierung |
| Aktuelles `python -B -P -m unittest -v tests.connector_adapter.test_traefik_mtp1_lane.RustPeerPreparation` | 1 | Echtes RED: 3 Assertionsfehler, 0 Errors gegen unverändertes altes Wiring. | `inventory/mtp1-rust-peer/main-integration/logs/RED.log` |
| Aktuell dasselbe Modul, alle Klassen | 0 | GREEN13; 0 Skips; dieselben neuen Testbytes. | `inventory/mtp1-rust-peer/main-integration/logs/GREEN-13.log` |
| Vorhandenes Ruff `0.17.4`, tatsächliches Framework-`pyproject.toml`, `--no-cache`, zwei eigene Pythondateien | 0 | PASS. | Integrationsreceipt unten |
| Framework-Python `3.15.3` AST/TOML und Erhaltungsprüfungen | 0 | PASS; alte Methoden/Guards/Regeln erhalten. | Integrationsreceipt unten |
| Physisches Rust-`1.90.0`-rustfmt, `--check --edition 2021`, Host/Client | 0 | PASS; nur Parser/Formatierung, keine Typprüfung. | Integrationsreceipt unten |
| Protokollierte Stable-/MSRV-Rustpeer-Tests und All-Target-Clippy `-- -D warnings` | Je Compiler Exit 0; je 4 Rust-Tests, 0 fehlgeschlagen/ignoriert; begrenztes Clippy PASS. | Peerquellpaar und Receipts unten. |
| Protokollierte Stable-/MSRV-Component- und Produktservice-Peerläufe | Vier Läufe PASS; zusammen 16 normale Transaktionen / 64 Originalevents / 16 normale P5. | Signalkontrollen getrennt gezählt; keine Traefik-Hostqualifikation. |
| Unabhängige Stable-/MSRV-Stored-Data-Reviews | PASS für beide aufbewahrten Ergebnissätze; keine neue Native-Ausführung. | Exakte unabhängige Reviewhashes unten. |
| Resource-Smoke-AST/begrenztes Ruff und exakte Katalogdifferenz | 0 | Beide Python-ASTs/Ruff PASS; genau 83 eindeutige verbleibende Quellen vorhanden; übrige Katalogeinträge/Assertions unverändert. | `inventory/retirement-candidates/resource-smoke/SOURCE_READY.json` |
| Root: gestagte Quellen, `NativeAnalysisBoundaryTests.test_native_inventory_matches_reviewed_recipes` | 0 | 1 PASS, 0,075 s; echte Git-Index-Gleichheit, kein Scanner/Compiler. | Root-Ausführung nach Staging der drei Quelländerungen |
| Offizielles `build-migration-map.py --check` | Abgebrochen | Historischer Gitblob fehlt; Stopp vor Prüfung des aktuellen Stands, kein PASS. | Exakte fehlende historische Quelle unten |

Dem ersten `python -m ruff` fehlte das Modul; Root benannte vorhandenes
Standalone-Ruff, ohne Installation. Ein privater Checker erwartete zwei
explizite Bins; seine Annahme wurde auf bestehende Cargo-Autodiscovery
korrigiert, ohne Produktquellen passend zu ändern.

### Rust-Quellmitgliedschaft: RED-Checkpoint

Das nächste Framework-Inkrement macht geprüfte Änderungen der Parent-Quellliste
über den vorhandenen offiziellen Autor ableitbar. Normale Pflege bleibt
Digest-only. Dieser Checkpoint ergänzt elf aussagekräftige Regressionstests;
alle elf bisherigen Tests samt Helper-ASTs bleiben erhalten. Die Bytes des
Produktionsautors bleiben
`fddea545e3ce21017557e2d9fc1099548dc1e8fae812c6351bd336e7865037a8`.

Mit explizitem `ON_DEMAND_TESTS=1` führte Framework-Python3.15.3
`python -B -P -m unittest -v modsecurity_connector_tests.test_inventory_bindings_maintenance`
aus:22 Tests,24 Assertionsfehler über Subtests,0 Errors,0 Skips,Exit1. Die
bisherigen Tests und die neue Kontrolle des gewöhnlichen Digest-only-Modus
bestehen. Eine reine Mitgliedschaftsänderung ergibt fälschlich VERIFIED und
erhält die alte Liste. Test-SHA256 ist
`05d5d0b2af2641203c9b723ecea395f6f05e0d7c7c4df38eb039bdf5cc50b3f3`;
Root beobachtete unabhängig denselben RED mit identischen Autor-/Testbytes.
Beim ersten Rootversuch fehlte die Spezialistenvariable, weshalb alle22
übersprungen wurden; er bleibt als NOT_RUN ohne Verhaltensnachweis erhalten.
Ruff und Diffprüfungen bestehen. Implementierung, GREEN, aktuelle
Quellzulassung und Lieferung dieses Features stehen an diesem absichtlich
lokalen Test-first-Checkpoint noch aus. Hier ändern sich keine generierten
Metadaten, Produktquellen, Gitlinks, Pins oder MRTS-Dateien.

### Leerer stillgelegter Root-Testbereich: RED

Die tatsächliche Quellzulassung nach Entfernung fand eine weitere
Vertragsabhängigkeit: Der fest verlangte Root-Bereich `tests/` enthielt nur
den entfernten Treiber; ein authentifiziertes Gitverzeichnis bleibt nicht.
Auf Parent7c0970a1/Frame583f5bfb liefert die echte Quellen-CLI Exit2 mit
`product scope is not an authenticated directory`. Der neue fokussierte Test
ruft die echte Snapshotfunktion auf einer vollständigen Fixture ohne Roottests
auf und reproduziert im Testkörper
`source scope requires physical nofollow directories: tests`
(1Test/1Error/0Skips). Die vorgesehene Korrektur nimmt diesen leeren
Root-Bereich aus fester Policy und Registry; Verzeichnis-, vollständige
Mitgliedschafts- und Zusatzquellenprüfungen bleiben unverändert. Derselbe Test
muss eine neue unregistrierte Rustquelle dort weiterhin ablehnen. Es wird
keine Platzhalterdatei und kein Platzhalterverzeichnis eingeführt.

Erste CLI-Versuche stoppten an fehlendem Ausgabeverzeichnis und acht bestehenden
privaten Codexplänen, die nur globale Gitregeln ignorierten. Ihre Logs bleiben
Setupfehler. Exakte lokale info/exclude-Einträge für diese acht Markdownpläne
ergeben einen sauberen kanonischen Status; keine Produktguards oder
Produktquellausschlüsse wurden geändert. Dies ist ein lokaler RED-Checkpoint;
Bereichskorrektur und nachfolgender GREEN des committeten Paars stehen aus.

### Entfernter Parent-Testordner: Sonar-Verbraucher RED

Die gelieferte Stilllegung deckte einen weiteren Parent-CI-Verbraucher auf:
Sonar-Lauf52767016253/Job163321867376 bestand den exakten Quellenverifier und
stoppte danach vor der Analyse, weil `sonar.tests=tests` den entfernten
Root-Ordner benennt. Dieses Framework-Inkrement ergänzt drei ausführbare
Workflow-Verbraucherregressionen. Mit unveränderten Parent109-Properties und
Workflow laufen acht Tests: fünf bisherige PASS, drei neue Assertionsfehler,
0Errors/0Skips. Tatsächliches eingebettetes Workflow-Python wird auf begrenzten
Dateifixtures ausgeführt; nur sein lesendes Gitindexergebnis ist projiziert.
Die zehn bisherigen Definitionen bleiben AST-identisch. Test-SHA256
`e582afd2f9dee57d5aec0adf9b0be62c158294a1d3eb288c24fad3d8860d710f`.
Kein Scanner oder nativer Job lief. Parent-Produktionsänderung und GREEN
folgen nach diesem lokalen Test-first-Checkpoint; finales Quality Gate und
alle verbliebenen Rustquellen bleiben vorgeschrieben.

### Originaler Interventionsaufruf: eingefrorenes RED/GREEN

Neun Tests führen den tatsächlichen isolierten Shellblock mit inerten CC-/
Cargo-Stubs aus. Eingefrorene Testbytes:
`7b3ac4b85e42fe57000272768f535f062bf9b94c597d137b66652ee1491adc40`.
Der alte Block erzeugt neun Tests/zehn Assertionfehler, null Errors/Skips,
während sein C-Stubpfad erfolgreich endet; das ist Verhaltens-RED, kein
Import-, Marker- oder fehlender-Input-Fehler. Danach bestehen dieselben neun
Tests mit null Failures/Errors/Skips. Shellsyntax, Inline-AST und begrenztes
Ruff bestehen. Die unabhängige funktionale Gegenprüfung
`61e0a5a4393f9c195ede762ceace59570837cea90a7f93c729e9d0e4af76b9b2`
findet keinen konkreten Blocker. Stubs sind kein neuer tatsächlicher Cargo-
Aufruf und kein bestandener gesamter alter Common-Pfad; diese bleiben hier
NOT_RUN.

## Sicherheitsauswirkung

Dies ist funktionale Kompatibilitätsarbeit für geliehene Readonly-Quellen.
Bestehende Owner-, Modus-, native Identitäts- und Snapshot-Prüfungen bleiben
wirksam. Connector-Sicherheitsbewertung oder weitergehende Remediation
werden nicht behauptet.

Funktionale Migrations-/Evidenzarbeit. Bestehende Limits, Phasen-/Aktionsprüfungen,
Isolation und Cleanup bleiben wirksam. Keine vertiefte Connectorbewertung oder
C-Befunde sind enthalten.

## Dokumentation und Runtime-Evidenz

### Echte H2-Hostqualifikation, 2026-12-31

Parentdd3f2899/Framework6a373347 besteht zwei normale H2-CLI-Läufe auf beiden Compilern:
36 HTTP,34 native Transaktionen,162 Events und34 normale P5. Echte TLS1.3/h2-Wires,
Strict-/Default-Off-RSTs, HEAD, parallele/Folgeanfragen und Originalowner bestehen.
Ergebnis03f8e073 und unabhängiger gespeicherter Reviewc95b5d01 bestehen; Kernel65534/
Reload, Modul-/SDK-Mappings und vollständiges ungezwungenes Cleanup sind geprüft.
Alle H3-Rohdaten bleiben erhalten. Kein H2-Buffered-Allow-/Vollprofilnachweis;0/9.

### Korrektur der Standalone-CI-Producerfixture, 2026-12-31

Der6a-GitHubblock mit247 Tests zeigt10 Fehler: FRAMEWORK.parent.parent umfasst
RUNNER_TEMP im eigenständigen Checkout. Nur synthetischer Caller-/Helferkontext
wird korrigiert. Die neue echte External-Guard-RED/GREEN-Regression reproduziert
dieses Layout; absichtlich breites connector=work scheitert weiterhin am echten
unveränderten Guard. Alle24 alten Methoden bleiben;25 H2-Units und248 CI-Component-
guards bestehen lokal mit vorhandenem Base-Python/begrenztem kurzem TMP; Ruff besteht.

### Expliziter qualifizierter H2-Build-Consumer, 2026-12-31

Der neue unvereinbare BuildReview-Modus teilt vollständige H1-Producer-/ABI-/
echte fresh=false-Cargo-Receipt- und SDK-Loaderprüfungen. Alter Matrixmodus und
alle18 Fälle/20 alte Methoden bleiben. Drei echte RED-Zulassungstests plus echte
077/022-Projektionsregression sind GREEN; alle105 NGINX-Lanetests und Ruff
bestehen. Der vollständige CI-Modulblock wird getrennt geprüft. Beide Projektionstests bestehen auch mit echtem
UID/GID65533. Echte H2-Runtime/Vollprofilabnahme bleiben NOT_RUN/0/9.

### Korrektur des unprivilegierten Projektionstests, 2026-12-31

GitHub common-structure auf a24fa31a zeigt zwei PermissionErrors: Der neue Quelltest
setzte chown-Rechte voraus. Ein echter65533:65533-Quelltest reproduziert dies und
besteht nach Modellierung nur von chown samt zurückgelieferten Besitzmetadaten.
Echte Dateimodus-/Byteassertionen bleiben; exakte Besitzübergabeaufrufe werden
zusätzlich geprüft. Alle alten Testklassen bleiben. Host/Preflight sind unverändert;
echter H3-Workerbesitz bleibt durch den getrennten nativen Lauf nachgewiesen.

### Echte H3-Buffered-Allow-Qualifikation, 2026-12-31

Die normale H3-CLI besteht auf physischem Rust1.100.1 und1.90.0, Parent2b82f642 /
Frameworka24fa31a:42 HTTP-Fälle,40 native Transaktionen,192 Events und40 normale P5.
Buffered-Allow liefert exakt18 Bodybytes/Digest c09c17ba mit ursprünglichem
Worker-/Transaktionsowner über Precommit-P4/EOS und P5. Ergebnis53551cd9 und
unabhängiger gespeicherter Datenreview920d67dc bestehen. Workerwechsel/Mappings
und ungezwungenes Cleanup sind geprüft; Host-PIDs/Projektionen/private TLS-Keys weg.
Alter BLOCKED77-Stand26a3602e bleibt erhalten. H2/Vollprofil bleiben offen;0/9.

### Korrektur der H3-Workerprojektion, 2026-12-31

Der erste neue H3-Buffered-Allow-Aufruf mit Parent2b82f642/Framework978a9da0
endet vor Hoststart mit BLOCKED77 bei Worker-Lese-Preflight; MSRV bleibt NOT_RUN.
Dateien haben bereits0444; mkdir0755 ergibt unter Umask0077 jedoch0700. Ein
explizites www chmod0755 korrigiert dies. Der echte Execute-bis-Preflight-Dateitest
scheitert zuerst an0700 und besteht danach0077/0022; alle101 NGINX-Lanetests und Ruff bestehen.
Private Dateien0600, State/Spool0700, Workeridentität und Preflight bleiben erhalten.
Neue H3-Hostqualifikation bleibt offen; vollständige Abnahme bleibt0/9.

### Quellcheckpoint für gepuffertes H3-Allow, 31.12.2026

Die bestehende H3-Lane ergänzt genau eine /buffered-allow-Location und einen21.Fall; alle20 bisherigen Case-Aufruf-ASTs und Streaming-/Strict-Prüfungen bleiben erhalten. Das0700-Spool gehört dem konfigurierten Worker; das Erfassungslimit ist65536. Der Validator verlangt vollständige exakte Clientbytes/Digest, denselben originalen nativen Owner, Precommit-P4/EOS/Seen-/Inspected-Bytes und genau einen späteren normalen P5.
Die gleichen vier neuen Methoden ergaben echtes RED9 Assertionfehler/0Errors, danach privates27GREEN/Ruff. Die Mainintegration besteht alle40 betroffenen Tests mit dem vorhandenen gelockten Framework-H3-Client-Python und unverändertem Ruff-Vertrag. Der erste40er-Lauf mit Basis-Python hatte8Setuperrors wegen fehlendem aioquic; dieser Fehlerbeleg bleibt erhalten, kein Paket wurde installiert. Private RED191,43s und GREEN219,63s überschreiten ihre180s-Zeitboxen und bleiben protokolliert; kein Zeitbox-PASS wird behauptet.
Das neue Testmodul bleibt bytegleich; die bestehende H3-Fixturedatei verwendet11 reine Dictionary-Zeilenverbindungen für799Zeilen bei unverändertem vollständigem AST. Kanonische Bindings/Archiv werden ohne neue Quelldateien oder Defaultselektoren aktualisiert. Der tatsächliche21-Fall-H3-/Buffered-Replay bleibt NOT_RUN bis zu separaten aktuellen Quellen-/Finanzierungs-/Root-GO-Prüfungen. Der H1-Nachweis oben behält sein Quellpaar; die Gesamtmigration bleibt IN_PROGRESS0/9.


### Originales NGINX-H1 auf Stable/MSRV, 31.12.2026

Stable-PASS für vollständiges normales FFI/36Libtests/Clippy aller Targets `-D warnings` behält Build-Parent `1064c09d` / Framework `9e7ff479`, Modul `682bcb69` und 53 unabhängige Prüfungen; keine Umbenennung zum neueren Build.
MSRV `1.90.0` vollständiges normales FFI/36ungefilterte Libtests/Clippy PASS: Ergebnis `c1f82228`, Modul `ab99bb9c`, PASS-BuildReview `16defc2c` besteht gewöhnlichen Consumer; Review `d54902f5` hat 15 unabhängige plus sieben von Root abgeschlossene Gruppen in `root-completed-qualified-review-v1.json`, ohne unabhängigen Gesamt-PASS.
Tatsächliches H1 auf Parent `e6f4249c` / Framework `95b29e19`: acht normale CLI-Läufe; je Compiler fünf unveränderte Deny-Originale, P1-Paar plus P2/P3/P4; gesamt 10TX/42Events/10normaleP5.
HTTP-Readiness0/native Readiness0, vier Origin-Requests, alle Cleanupgruppen0PIDs; keine zusätzliche Readiness-Transaktion ist enthalten.
Ergebnis `f810d043`, Stable `0382161d`, MSRV `d60d1fe9` und unabhängiger gespeicherter Hostreview `f0c430fe` PASS qualifizieren nur diesen H1-Lauf.
Alle alten Rohdaten/STOPs/58Keeper/Teilreviews bleiben erhalten; das gesicherte stillgelegte Stable-Target darf nie wieder Compilerziel sein.
Neue Buffered-Allow-/Wiedergabeprüfungen, neue H2/H3-Runtime-Evidenz und Profilreste bleiben offen; volle Abnahme `IN_PROGRESS`, `0/9`.
Quelle `321+127/full448` und Archiv `9929/746/85` bleiben unverändert.

### NGINX-Korrektur der initialen Worker, 2026-12-31

Die initiale Workerschleife wartet auf vollständig beobachtete, bekannte Root-/Nonroot-Rechteübergänge innerhalb ihrer unveränderten Acht-Sekunden- und äußeren Frist. Am Ende sind weiterhin genau zwei Worker mit allen UID-/GID-Werten65534 erforderlich. Fehlerhafte oder unbekannte Rechte, doppelte/Master-/zusätzliche Worker sowie Observer-/PGID-/Masterfehler scheitern sofort. Bei Fristablauf bleibt der letzte tatsächliche Fehlerzustand erhalten; Readiness-, Protokoll- und Cleanupbedingungen bleiben unverändert.
Die gleichen fünf neuen Regressionen ergaben RED mit acht Assertionfehlern ohne Errors, danach GREEN über55 Tests. Alle35 älteren Katalogmethoden und15 Originalphasentests bleiben bytegleich. Die integrierten55 Tests und Ruff bestehen. Offizielle Binding-/Archivprüfungen bestehen mit9929 verfügbaren Definitionen; die Mitgliedschaft bleibt321Parent+127Framework/full448, ohne neue Quelldatei, Selektoren oder Defaultfälle.
Externe Buildbelege behalten Original Parent1064c09d/Framework9e7ff479: physischer Rust1.100.1, stock NGINX1.31.11/H3, SDK3.0.19, vollständiger normaler FFI-Build, alle36 Bibliothekstests und striktes Alltarget-Clippy bestehen. Der unabhängige53-Punkte-Review und der unveränderte echte Artefaktconsumer mit26 Eingaben bestehen. Historische DRAFT, STOP und Receipt bleiben erhalten. Die spätere Framework-Aufruferidentität ist separat; MSRV, neue Hosttests und vollständige Abnahme0/9 bleiben offen.


### Materialisierung originaler NGINX-Fälle, 30.12.2026

Der Adapter erhält das originale P1-Paar und lässt ausdrücklich unveränderte
P2-, P3- und Buffered-P4-Einzelfälle zu. Er sendet den Originalrequestbody mit
einem tatsächlichen Content-Length, erfasst den Clientendpunkt und materialisiert
originale Antwortheader/Body/Typ, Regeln und Auditassertions. Quell-/Artefakt-/
Lebenszyklusprüfungen bleiben gleich. Das neue Testmodul ist ausdrücklich im
Rust-Quellvertrag gebunden; fünf separat verantwortete Parent-Rustpfade erweitern
ihn auf321+127/voll448.

Das unabhängige Review fand vorangehende phase_complete-Events in echten späteren
Phasenketten. Der korrigierte Validator verlangt deren exakten geordneten Phasen-/
Status-/Aktions-/Requestpräfix, danach Originalentscheidung/Intervention und einen
normalen P5. Fehlende/zusätzliche/umgeordnete Phasen bleiben abgewiesen; P4 prüft
Bytes/EOS/Precommitfelder an tatsächlicher Entscheidung und Hostaktion.

Dieselben15 Regressionen ergeben echtes RED7semantische Fehler/0Errors, danach GREEN15. Die kombinierten123Tests und Ruff bestehen. Frühere Wrong-Module-
Setupfehler und Monitor-lstat-Fehler im privaten TMP bleiben erhalten; der korrigierte vollständige Lauf erhält alle Assertions/Deadlines. Das sind Quell-/
Testergebnisse, keine native Hostausführung. Vollständige NGINX-FFI-/Paket-/Host- und Profilabnahme bleiben offen; Original-YAMLs, Standard70Selektoren/92Fälle,
Pins/Gitlink und MRTS sind unverändert.


### Evidenz der Readonly-Quellzulassung

Dieses englisch-deutsche Record-Paar beschreibt dieselbe Änderung und Einschränkungen. Kernel-Mount-/Datei-/Git-Beobachtungen sind Evidenz der
Quellzulassung; Connector-Host-, Native-Transaktions-, Protokoll- oder Lifecycle-Abnahme wurde nicht erfasst.

### Gebundene Apache-/MTP1- und Stilllegungsbelege

Apache-Evidenz ist an externe Parent-Implementierung
`ab813205e5a9b6d361314d9cb2c43e510dc28cd4` und Framework
`df38935ade8ef9a1d0eea22f0e26b0abbc40519c`, physisches Rust `1.100.1`,
libModSecurity `3.0.19`, Apache `2.4.72`, Profil
`apache-rust-native-prefork-h1` gebunden. Beide Läufe verwenden DSO
`a67a6964fda00f31b63b02e2cdb14b7564d90ca342ac3d90d392836c54dff140`
und ABI-Identität
`e66a15ee315b183471d477271120baf6e9f7f6241db151585207f338d1f2848d`.
Summaries binden exakte Quelldigests und erfassen Parent dirty/Framework clean; spätere Dokumentations-/MTP1-Änderungen sind keine Runtime-Läufe des neuesten HEAD.

GET/Regel `992006` erfasst gesehene/geprüfte Originalresponsebytes `0`,
`eos_seen=true`, `headers_sent=false`, `body_started=false`,
`response_committed=false` bei nativem Deny, gefolgt von HTTP 403. Das behauptet
keine leere erzeugte Ablehnungsseite. Originale P3-Client-/Accessbodylängen sind 239/239. Beide Läufe beenden Cleanup: Master-Exit 0, Prozessgruppe beendet,
Workerprojektion entfernt, Echo-Backend gestoppt. Erster aufbewahrter Supervisorversuch: Setup-STOP (`TypeError`) vor jedem Child, kein Produkt-FAIL/RED.

Private Receipts, relativ zu `finish-nine-profiles-20261230/`:

| Receipt | SHA256 |
| --- | --- |
| `apache-native-stable-prefork-v2/result.json` | `903a2d6524ccfe06d8c2415adaa1a70b03400613b1794ba295dc8a79f3bf38de` |
| `apache-native-stable-prefork-v2/output/native/apache-native-h9zt5lgf/summary.json` | `61dc97bbaffca1daac65f5c09748fe67786148911c7797680c2d346e9896c663` |
| `apache-native-stable-prefork-v2/output/catalogue/apache-native-4sag37f3/summary.json` | `17d07c1f74737b4bdd6523eb9f82b9bac4bc4306cacaed4392c1374da3a7ed25` |
| `inventory/mtp1-rust-peer/main-integration/SOURCE_READY.json` | `c9313bba7849b72893774a731648d55c5aa89cb95b699784d8f7ee1caf271c80` |

Diese früheren Apache-Läufe validieren MTP1 nicht. Seine Python-Vorbereitung bleibt eine eigene Ebene; die spätere tatsächliche Peerqualifikation folgt unten.

Der Rust-MTP1-Component-/Service-Peer ist für das getrennte protokollierte Quellpaar Parent `02034754fe3927d92836903bed8fa230c722e186` / Framework
`09af377d815a7fa4bce955a19997c822cd91ed71` mit SDK `3.0.19` qualifiziert.
Stable verwendet physisch Rust `1.100.1` / LLVM `23.1.5`, MSRV Rust `1.90.0`
/ LLVM `20.1.8`. Je Compiler bestehen die vier Rust-Tests von `mtp1-rust-client`
(0 fehlgeschlagen/ignoriert) und All-Target-Clippy für `mtp1-peer-fixture` mit
verbotenen Warnungen. Je Compiler bestehen Component- und tatsächlicher Produktservice-Peermodus: jeder Lauf mit 4 originalen nativen Transaktionen,
16 Originalevents und 4 normalen P5-Cleanups. Über diese vier Läufe: 16 normale
Transaktionen, 64 Originalevents und 16 normale P5-Cleanups.

Jeder normale Servicelauf erfasst 13 Observerframes und 2 erwartete EOF- Beobachtungen. Separate Admission-/Signal-Kontrollen sind keine normalen
Laufzahlen: je Compiler eine Signal-Kontrolltransaktion mit 4 Fehler-/ Abbruchevents und nativem P5-Cleanup. Diese zwei Kontrollen bleiben vom
16/64/16-Total getrennt. Sämtliche protokollierten eigenen Prozesse, Sockets
und Workerprojektionen sind bei Abschluss entfernt. Unabhängige Stored-Data- Reviews bestehen für beide Compilerläufe; diese Readbacks sind keine weiteren
Native-Ausführungen.

Die Summaries binden Parent-Rust-Quelldigest
`554b3b13fc0dbfb246318f93d6537f39791849a600b766425129c4fd1d5ec621`
und Framework-Quelldigest
`946a49fa07e44a7e41e1e422ede3bb251d9ccb5949f29fe64f9e89f7d2714b73`
bei Parent dirty/Framework clean. Das qualifiziert den Peervertrag dieser Quellstände, keinen Clean-/Latest-HEAD oder tatsächlichen Traefik-Hostlauf.

Nach beiden Qualifikationen und unabhängigen Reviews entfernte Root lokal nur
`connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`.
Originalbytes bleiben unter historischer Framework-Gitreferenz
`09af377d815a7fa4bce955a19997c822cd91ed71:connector_native_tests/fixtures/traefik_mtp1/rust_peer_test.go`
erhalten, SHA256
`ae31180b603b802ed4fb9bed047c91103ea6ea77d25b906dd799fe622bea4a7a`.
Damit ist der Ersatz dieses Testpeers geprüft; produktive Go-Middleware, echte Traefik-Hostabnahme und vollständige Neunprofilabnahme bleiben offen.
Aktuelle Quelllieferung oder Runtime-Ergebnisse späterer HEADs werden nicht abgeleitet.

| Peer receipt | SHA256 |
| --- | --- |
| `traefik-rust-peer-stable-v1/result.json` | `6139692ac01fa8f4558ca3945f27b412f24d86f886af87b308413364e62777a6` |
| `resources/mtp1-stable-independent-data-review.json` | `a78223aa279e95f2d09c68bbec2d3837eb5490268c11aaaf2eaa07851be69551` |
| `traefik-rust-peer-msrv-v1/result.json` | `491395b59d90bba1dfa2df300017431a0a2270965632dd2fdacc98015715b5ac` |
| `resources/mtp1-msrv-independent-data-review.json` | `4419720b958f03858fea34dc93588f9bf0cf783353ddbc7dcfbada657c57e4d8` |

### Qualifiziertes Resource-Limit-Smoke-Retirement

Der entfernte manuelle C-Smoke hatte keinen aktiven funktionalen Caller; Dateinamenprüfung erfasste auch Workflow-YAML. Seine Assertions für gültige
Defaults/fünf Cap-plus-eins-Werte und Defaultkonfiguration decken bestehende Rust-Tests ab: `resource_limits::tests::defaults_are_the_limits_ceilings`,
`resource_limits::tests::validate_requires_every_field_in_one_to_ceiling` und
`config::tests::default_is_c_init_and_defaults_fill_it`.
Vorhandene Push-CI [52730684124](https://github.com/Easton97-Jens/ModSecurity-conector/actions/runs/52730684124) auf Parent `02034754fe3927d92836903bed8fa230c722e186` protokolliert diese drei
Tests für Stable und MSRV PASS (Jobs `163199162473` / `163199163031`). Aktuelle Ersatzblobs entsprechen diesem Commit; das ist wiederverwendeter beobachteter
Beleg, kein weiterer Rust-Lauf. Die Katalogreduktion folgt dieser Ersatzprüfung. Der erhaltene echte Katalog-/Indextest bestand anschließend nach Roots Staging
des exakten Retirements. Das Quellreceipt lautet
`a1fdf48d9a2937e1812dd508ed1cac882ec37965bc4a26637dbc13faa62d8c39`.

### Authentifizierter Stilllegungscheckpoint

Die tatsächliche CLI-Quellzulassung besteht auf Parent
`7c0970a1a5ab6d5af1fa551aa693575ac6034866` und ausgewähltem Framework
`c74759603dc4d93bc947d464e2ee3a04fe8a59c5`, mit expliziter exakter
Entwicklungsrevision, `rust-product-v1` und `--check`. Sie nimmt13Corefälle und1getrennte Offline-Definition auf, wählt13Fälle/13Ausführungen;
Zulassungs-SHA256
`bf456257c98e87abd400366cb92616a6e9945d1eba1bd65f0349a92070446c5e`.
Dies prüft Quellen/Katalog, keine native Ausführung und kein Profil. Der Produktionsgitlink bleibt42f34b33 und benötigt weiterhin seinen separaten
Workflow.

Die strikte Prüfung fand zunächst24öffentliche Quelldateien im taskeigenen Parent-Checkout mit privaten Umask-Rechten. Alle311Inhalte waren blobgleich.
Root stellte nur exakte Gitmodi644/755 wieder her, mit Identitäts-/Hashprüfung pro Datei; ursprünglicher Nutzercheckout und Quellbytes bleiben erhalten.
Die Modusprüfung bleibt strikt. Alle47fokussierten Units, Ruff, kanonische Autoren/Archiv und fünf Framework-Dokumentationsprüfungen bestehen; Parent-
Bilingual- und Recordprüfungen bestanden ebenfalls. Gesamtmigration bleibt IN_PROGRESS,0/9abgenommen. Spätere Dokuheads behalten die exakte Identität
dieses Quellnachweises.

### Externe Parent-Pufferungsabhängigkeit und Vorbereitung des Quellabschlusses

Das getrennt verantwortete Parent-Inkrement integriert elf Apache-Rust-Dateien, darunter neue `modsecurity-connectors/apache/src/buffered.rs`,
`modsecurity-connectors/apache/src/buffered/tests.rs` und
`modsecurity-connectors/apache/src/ffi/buffered.rs`, sowie den gepaarten
Apache-README-Nachtrag. Der neue Responsemodus wählt Buffered ausdrücklich mit begrenztem Capture-Limit; Defaultstreaming und native Engine-Limits bleiben
erhalten. Dieses Framework-Inkrement deklariert die drei echten neuen Parent- Pfade; es liefert weder Apache-Hostcaller noch neue Laufzeitqualifikation.

Als ausdrücklich externe Abhängigkeit verwendet Parents tatsächliche isolierte v4-Qualifikation Parent `473098e2863d36e2c58f1f38990d8fc375884478` / Framework
`2a906c39591068317d5b058005f9d89caa744634` mit vollständigem Patch-SHA256
`6c498b96fa7e8062e23bc872037d3353da391227a10961b68ae86a2f05114811`.
Die elf integrierten Parent-Rust-Dateien sind bytegleich mit diesem Snapshot;
der README-Nachtrag ist Dokumentationsarbeit. Der vorherige v3-Kandidat hatte
Build und alle 30 Librarytests PASS, aber einen echten Clippy-STOP mit zwei unveränderlichen
Schleifenbedingungen. V4 ersetzt nur diese beiden Bedingungen der durch APR
veränderten Ringiteration durch frisches Lesen des Ringkopfs und ausdrückliche
Sentinel-Abbrüche, ohne Unterdrückung oder geänderte Schleifenrümpfe. Alle 30
Testdefinitionen bleiben bytegleich.

Physisches Rust/Cargo/rustdoc `1.100.1`, Apache-SDK `2.4.72` und externe
libModSecurity `3.0.19` führten diese Befehle mit Exit 0 aus:

```sh
cargo build --locked --offline -p modsecurity-connector-apache --all-targets --message-format=json-render-diagnostics
cargo test --locked --offline -p modsecurity-connector-apache --lib --message-format=json-render-diagnostics
cargo clippy --locked --offline -p modsecurity-connector-apache --all-targets --message-format=json-render-diagnostics -- -D warnings
```

Parents All-Target-Build, 30 Librarytests und All-Target-Clippy mit verbotenen
Warnungen bestehen; die Tests haben 0 Fehler, 0 ignorierte und 0 gefilterte Fälle.
Die vier konkreten Transportstatus-Regressionsmethoden sind tatsächlich enthalten:

- `buffered::transport_rejection_tests::done_routes_each_real_transport_decision_to_abort`
- `buffered::transport_rejection_tests::done_does_not_make_another_terminal_action_a_success`
- `buffered::transport_rejection_tests::other_negative_and_nonterminal_statuses_stay_errors`
- `buffered::transport_rejection_tests::http_replacements_keep_the_existing_status`

Der begrenzte Lauf dauerte `49.103774 s`; alle taskeigenen Kindprozesse endeten.
Ergebnis-SHA256: `0eea5b216d63fb3cb6e58289774564703f9851ba03067c0105aeb688ef14db6f`.
Parent-Modul-SHA256: `334bb974af50d2b085f6983bfe0664cd33f64eacf52c2caa6aa693307ffa034f`.
Parent-Test-ELF-SHA256: `8e8480a22130b056a75c3c86321ad77f3c013fe8db4699d94463ff1645a2d953`.
Das sind Parent-Build-/Unit-/Clippy-Artefakte, keine Framework-Hostbelege.

Die kanonische Parent-Mitgliedschaft wechselt 311→314. Der geplante abgeleitete
Quellabschluss umfasst 314 Parent + 124 Framework-Bindings und 14 vollständige Zeilen
mit 438 Indizes. Offizieller Inventar-/Archivrefresh und tatsächliche
Zulassung des neuen committeten Quellpaars bleiben separate offene Prüfungen;
dieser Unterabschnitt behauptet dafür kein PASS. Default 70 Selektoren/92 Fälle
und 13 core + 1 offline bleiben erhalten. Aus dieser Deklaration folgt kein
Produktionsgitlink-/Pin- oder MRTS-Update.

Kein neuer Apache-Host-/ursprünglicher vollständiger Body-P4-, Worker-/Event-,
vollständiger MSRV-, Protokoll- oder Lastnachweis der neuen Änderung wird
behauptet. Bestehende Hostbelege behalten ihr früheres exaktes Quellpaar;
das Vollprofil bleibt offen und die Migrationsabnahme bleibt IN_PROGRESS, 0/9.
Quellintegration und ein bestandener Parent-Build schließen diese Laufzeit-
oder Kombinationszulassungslücke nicht.

### Externe Parent-Qualifikation: originale Interventionsvektoren

Parent `5c513addd5d6b3616d7f2bb5c0d740fbd295fdee` ergänzt vier reine Core-
Testmethoden für alle 41 ursprünglichen Interventions-Normalisierungsvektoren.
Produktion und zehn bisherige Normalisierungstests bleiben bytegleich.
Tatsächlicher physischer Stable-All-Target-Build, alle 565 ungefilterten
Coretests und Clippy mit `-D warnings` bestehen; kein Test ist fehlgeschlagen,
ignoriert oder gefiltert. Das ursprüngliche Supervisor-Ergebnis bleibt
insgesamt STOP bei einer nachgelagerten Cargo-Depinfo-Zeitstempelprüfung. Die
unabhängige Prüfung
`b56bc70c70286408363ecd353ab02521504f427c9ea125b69039d077bcbd949a`
bestätigt Quelle, Artefakte, Stufenlogs und Cleanup; Bytes/Hash/Modus/Inode/
Linkzahl der zusätzlichen Sidecardatei sind unverändert. Das qualifiziert
Codetests, kein umgedeutetes Supervisor-Ergebnis oder Hostprofil.

Parent-Rust-CI-Lauf `52811779793` besteht mit beiden Compilern. Der tatsächliche
Rust-`1.90.0`-Job besteht alle 565 Core-Tests mit null fehlgeschlagenen,
ignorierten oder gefilterten Tests; jede der vier Originalvektormethoden kommt
einmal vor. Die CI prüft Merge `cc421f38caa0b1b27b1dcc7046aa24e4ae00982c`;
seine Intervention-Quelle ist bytegleich mit Parent `5c513add`. Das qualifiziert
die Testquelle, ohne einen Hostlauf zu behaupten.

### Begrenzte Apache-Startbeobachtung

Auf Parent `9ef44f6b` / Framework `5de8b419` bestehen der neue Rust-Modulbau, Loader und die Konfigurationsprüfungen. Der Original-P2/P4-Hostversuch stoppte vor seinen fünf Fällen: Die einmalige Beobachtung nach Readiness erfasste einen Worker vor Abschluss seiner Initialisierung. Alle vier nativen Cleanup-Beobachtungen bestehen; die ursprünglichen FAIL-/STOP-Belege bleiben unverändert.

`apache_startup.py` erhält die bestehende gemeinsame Acht-Sekunden-Frist und genau eine erfolgreiche Readiness-HTTP-Transaktion. Es wartet ausschließlich auf gültige Übergänge der Workerzahl/Kennungen; der unveränderte strenge Verifier akzeptiert die endgültigen Worker. Andere Fehler, ungültige Beobachtungen und beendete Master scheitern; ein Timeout erhält den letzten tatsächlichen Workerfehler. Alle übrigen 30 Funktions-ASTs einschließlich vorhandener Worker-/Reloadprüfungen bleiben unverändert.

Dieselben finalen 14 neuen Verhaltenstests ergeben echtes RED gegen das extrahierte alte Verhalten und danach GREEN in der Suite mit 73 Tests, ohne Fehler oder Skips; Ruff besteht. Frühere Fixturefehler und ein bestehender asynchroner P4-Originfixturefehler bleiben separat erhalten. Die finale Suite besteht auch diesen bestehenden Test. Der anschließende tatsächliche Hostlauf auf Parent9ef44f6b/Framework7b048479 besteht alle fünf Originale über drei normale CLI-Läufe in94,133s:8TX/36Events/8normaleP5/8Owner-Access-Zuordnungen einschließlich drei Readiness-Transaktionen. P2 bietet26B/EOS mit inspected0 und403; P4-Deny27B→403 und Allow24B-Exaktreplay schließen vor Commit ab. Alle drei Läufe verwenden ABIe66a15ee/Modulc3441547 und vollständigen Cleanup. Alle23 erhaltenen ausführbaren/Projektartefakte behalten Hashes/Modi. Ergebnisc2a3fb91 und unabhängiges Stored-Data-Review0bb1b25c bestehen. Das qualifiziert Prefork/H1 mit physischemRust1.100.1/Apache2.4.72/SDK3.0.19; weitere MPM-/MSRV-/Protokoll-/Last- und Vollprofile bleiben0/9. Root verantwortet kanonische Quellenaufnahme, Lieferung und den separat überwachten Hostnachlauf. Die zwei neuen Framework-Inputs erweitern den ausdrücklichen Vertrag auf 126 Framework- und 316 Parentquellen mit vollständigen 442-Input-Zeilen. Die CI führte 159 Zulassungstests aus: 158 bestanden; die alte feste 124-Input-Erwartung scheiterte. Der bestehende Test verlangt nun genau 126/442 und beide tatsächlichen Startdateihashes; sein gezielter echter Nachlauf und Ruff bestehen. Standardselektoren und Fälle bleiben unverändert.

## Nicht ausgeführte Prüfungen

### Readonly-Quellcheckpoint: nicht ausgeführte Prüfungen

Gehostete CI und Updater-Wiederholung bleiben bei diesem Snapshot `NOT_RUN`.
Der Test zum aufgezeichneten Paar hat aus dem unkonfigurierten Aufruf oben kein
Verhaltensergebnis. Connector-Hostabnahme, Coverage-Prozentsatz oder Abschluss
der Gesamtmigration werden nicht behauptet.

### Apache-/MTP1-Checkpoint: offene Prüfungen

MTP1-Vier-Unit-/Stable-/MSRV-/strenge-Clippy-/Component-/Service-Peergates
bestehen jetzt für das protokollierte Paar; sie sind nicht länger NOT_RUN.
Echte Traefik-Host-, produktive Middleware-, volle Native-UDS-/externe-API-
und vollständige Profilabnahme bleiben offen; keine gepufferte Herabstufung.
Apache Worker/Event und MSRV am Responsequellcheckpoint, weitere originale
P2/P4- und übrige Profilprüfungen bleiben NOT_RUN.

Der frühere Archiverkennungscheckpoint erfasst direkte Rust-Fixturetests ohne
automatische Auswahl: echter RED, danach dieselben acht Python-Tests GREEN;
Ruff/AST PASS. Nach Go-Entfernung bestanden die13 Peer-Python-Tests sowie fünf
eigenständige Framework-Dokumentationsprüfungen und Parent-Bilingual-/Link-/
Recordschema-Prüfungen. Beim ersten Parent-Bilinguallauf fehlte CONNECTOR_REVISION;
er stoppte vor der Prüfung, der explizite0203/09af-Aufruf bestand. Das bleiben
frühere Beobachtungen, keine Wiederholung für die Resource-Smoke-Änderung.

Für dieses Retirement ändern offizielle Legacy-Bindings nur die zwei Quell-SHA-
Slots für Rezepte/Test, abgeleitete Rust-Bindings nur den Legacy-Inventardigest.
Das aktuelle erzeugte Archiv enthält 9863 Definitionen in744 Quellen, darunter
vier MTP1-Rust-Tests, und Native-C-Zahl87 statt88. Standard70 Selektoren/92 Fälle
und Rust13 Selektoren/13 Fälle bleiben unverändert. Historische SourceMap-/
Migration-Baseline-Inputs bleiben unverändert. Abschließende aktuelle Quell-/
Archiv-/Schema-Prüfungen, Dokumentation und Lieferung/Head-CI liegen noch bei Root;
kein künftiges PASS wird behauptet.

Die offizielle Migration-Map-Prüfung stoppte vor ihrer aktuellen Zustandsprüfung,
weil der historische Gitblob
`ec18f9e92286379a2410e917f76e6a5502675804:connectors/traefik/native_middleware/strict_h1_test.go`
nicht verfügbar ist. Das ist eine offene historische Beleglücke, kein PASS oder
Urteil über aktuelle Quellen. Kein neuer Nativlauf, Coverage-, Gesamtmigrations-,
Merge- oder späterer-HEAD-Runtime-Erfolg wird daraus abgeleitet.

## Einschränkungen und Restrisiko

### Grenzen der Readonly-Quellzulassung

Der erste gehostete Lintlauf erkannte das zusätzliche Legacy-Integrationsbinding;
dessen offizieller Autor und das abgeleitete Rust-Binding wurden danach
aktualisiert. Die fokussierten Ergebnisse decken den ausgewählten Borrowed-Readonly-Pfad ab.
Eine Wiederholung des gehosteten Updaters muss die vollständige Integration
noch bestätigen. Fehlende Voraussetzungen bleiben `BLOCKED`; eine deaktivierte
Spezialistenauswahl ist kein PASS.

### Grenzen der Migrationscheckpoints

Der begrenzte Rustpeer-Ersatz ist qualifiziert, seine Go-Testfixture lokal
retiriert und ihre Originalbytes per Gitreferenz erhalten. Das ist keine echte
Traefik-Host-, produktive Middleware- oder vollständige Profilparität. Apaches
P3-/Leer-GET-Ergebnisse behalten ihr ursprüngliches Paar und schließen andere
MPM-/Compiler-/Protokoll-/Profilgates nicht. Spätere Quell-/Archiv-/Recordänderungen
benötigen eigene Liefer-/Checkpointevidenz. Der gezählte C-family-/Go-/Include-
Rest nach qualifiziertem Go-Peer-/C-Smoke-Retirement beträgt271 Pfade:
Parent123 + Framework148. Aktive produktive Go-/Lighttpd-Hostarbeit und vollständige
Abnahme0/9 bleiben offen; der historische Migration-Map-Blob fehlt weiterhin.

## Finaler Diff- und Review-Status

### Review der Readonly-Quellzulassung

Ein begrenztes statisches Review prüfte die zwei Git-Pfade, Datei-/Snapshot-Erhalt,
direkte Aufrufer und Unittest-Cleanup. Die frühere Frage zur Discovery ist durch
das aktuelle Spezialistengate adressiert. Der Quell- und generierte Feldvergleich
erhält alle bestehenden Auswahlverträge. Ein gehostetes CI- oder Merge-Ergebnis
wird hier nicht behauptet.

### Review der Entwicklungsserie

Die bestehende zweisprachige Recordidentität bleibt erhalten. Begrenzte
MTP1-Peer-Compiler-/Component-/Servicegates sind am exakten protokollierten
Quellpaar geschlossen; qualifizierte lokale Go-Fixtureentfernung ist von offener
echter Traefik-/produktiver Middleware-/Vollprofilabnahme getrennt. Apache-
Evidenz behält ihr ursprüngliches Paar und ihren Umfang. Root verantwortet
aktuelle Autoren, Dokumentation, Git/Lieferung und CI. Status IN_PROGRESS,
vollständige Abnahme 0/9.

Der isolierte CI-Testaufbau wählt jetzt den veröffentlichten Parent-Commit
`ca0066d4b82eb744bf0627804ec4c88a78876eec` mit beiden neuen Quellpfaden. Dies ändert ausschließlich
die Framework-Testbasis; Produktionsgitlink und Versionspins des Parent bleiben
unverändert.

### Rust-Hostreader und Importadapter, 2027-01-01

Das öffentliche Framework enthält jetzt einen getrennten Rust-ABI-2-Reader für
Buildbelege, seinen SHA-gebundenen JSON-Vertrag und einen begrenzten Dispatcher
in der vorhandenen Patched-Lane. Alle 47 bisherigen Reader- und elf bisherigen
Lanemethoden bleiben erhalten. Der vollständige Lauf mit69Methoden besteht
ohne Fehler oder Skips. Acht neue Readermethoden prüfen den normalen Archivlink,
genau33undefinierte Exportwurzeln, tatsächliche eindeutige Textsymbole und die
Reihenfolge relativer Objektargumente; drei neue Lanemethoden prüfen die
explizite Auswahl. Legacy-Zweig und gemeinsame Compiler-/SDK-/Preflight-/
Konfigurationsprüfungen bleiben unverändert. Gemessene Zeilenabdeckung der
Originalquellen:724/726 (99,72%) über die zwei neuen Module, keine Branch- oder
Native-Abdeckung. Ruff und Formatprüfungen bestehen.

Parent tools/build-rust-host-abi2.py importiert ausschließlich einen ausdrücklich
per Digest ausgewählten vorhandenen vollständigen Nachweis. Es verwendet den
tatsächlichen Frameworkkontext und die Quellenbindung sowie zweimal den
vollständigen Reader, erhält exakte Nachweisbytes und historische
Produzentenreferenzen und veröffentlicht atomar ohne Überschreiben. Es erzeugt
keine Stufenbelege, kompiliert und startet keinen Host. Seine23synthetischen
Tests bestehen nach echtem RED; gemessene Zeilenabdeckung146/147 (99,32%), Ruff
und Formatprüfung bestanden. Dies qualifiziert Quelle und Tests, noch keinen
tatsächlichen Import des Produktbeleggraphen.

Die Quellenmitgliedschaft enthält nun ausdrücklich den Parentadapter und alle
drei konsumierten Framework-Reader-/Vertragsdateien:359Parent+130Framework=489
Inputs in jeder bisherigen Rust-Core-/Offline-Zeile. Die13Core-Fälle, der
getrennte Offline-Fall und die Defaultauswahl70Selektoren/92Fälle bleiben
unverändert. Die offiziellen Inventar- und Archivautoren aktualisieren die
zugehörigen Metadaten. Produktionsgitlink, Abhängigkeitspins und MRTS bleiben
unverändert.

Die getrennte tatsächliche Host-ABI-Bibliothek besteht normale Offline-Läufe
auf Rust1.90.0 mit33/33reinen und36/36nativen Tests sowie All-Target-Clippy mit
-D warnings. Ergebnis4a4591df und unabhängiger Review9c020be6 binden die Tests;
Clippy-Ergebnis345440c6, Rohlog682c468f und unabhängiger Review2dcea037 binden
den erfolgreichen Nachlauf. Frühere Ressourcenabbrüche bleiben erhalten. Diese
Belege qualifizieren weder MSRV-Parent15 noch ein MSRV-Archiv/einen MSRV-Host
oder ein vollständiges Profil.

Ein neuer tatsächlicher Host-/Zwei-DSO-Link erfasst echte Arbeitsverzeichnisse
und Zeitfenster der umschließenden Controlleraufrufe: drei GNU-Link- und drei
NM-Prozesse enden mitExit0 und werden gesammelt. Ergebnisfb2ebc56 und
unabhängiger Actualreview61c7a33c bestätigen exakt56/1/1Objekte,33Rust-Exporte,
20echte C-Aliase, originalesmain und zwei DSO-Ladereinstiege. Ursprüngliche
Inputs und frühere Artefakte bleiben unverändert. Das getrennte Rust-Modul
wurde bytegleich in das gemeinsame Modulverzeichnis kopiert (Staging118fe57f);
kein Host wurde ausgeführt.

Der tatsächliche typisierte Belegimport bleibt offen. Das alte Modul619c4a1d
hat dieselben105produktiven Rust-/Buildquellen; der neue öffentliche
Integrationstest ändert jedoch die vollständige aktuelle Rustquellenmenge.
Revieweda75f53 bestätigt diese Unterscheidung: Der strikte Consumer verlangt
einen frischen normalen --lib-Produzentenbeleg, statt die alte Gesamtquellen-
kennung umzuschreiben. Eine Frisch-Target-Prognose enthält bereits238,93MiB
tatsächliche Produktionsabhängigkeiten vor zusätzlichen Compiler-Zwischendaten.
Ein unterfinanzierter Build wird nicht gestartet; Speicher- und Qualitätsprüfungen
bleiben erhalten. Unabhängige Live-No-CRS-Herkunft sowie tatsächliche Host-/
Originalfall-/Profilabnahme bleiben getrennte Voraussetzungen. Vollständige
Abnahme weiterhin0/9.

Die isolierte Framework-CI-Guard-Fixture verwendet nun den veröffentlichten Parent e6f4591c. Das ist eine Testbasis; Produktionsgitlink und Pins bleiben unverändert.
