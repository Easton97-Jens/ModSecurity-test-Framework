# Root-Rust-Workspace, native NGINX-Nachweise und aktuelles SDK

**Sprache:** [English](CR-20261222-rust-workspace-support.md) | Deutsch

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
