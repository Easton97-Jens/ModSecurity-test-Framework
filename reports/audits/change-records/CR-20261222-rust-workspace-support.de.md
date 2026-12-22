# Root-Rust-Workspace, echte Receipts und aktuelles Engine-SDK

**Sprache** | [English](CR-20261222-rust-workspace-support.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-rust-workspace-support |
| UTC-Datum | 2026-12-22 |
| Framework-Basis-Revision | `1fdfcf412bb6bbedf88e423876d75ff4a1e1e5a3` |

## Motivation und Problemstellung

Root-Rust-Workspace des Connectors unterstützen und synthetische Cargo-Testereignisse
des bisherigen Receipt-Parsers durch echte Testergebnisse ersetzen. Der Nutzer
verlangt außerdem das aktuelle offizielle GitHub-Release von libModSecurity;
Framework-Provisionierung muss dieselbe geprüfte Release-Identität wie das
Rust-SDK verwenden.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Checkout-Erkennung, Rust-Runner, reine Receipt-Auswertung und bestehende
Kindprozessüberwachung. Statische Upstream-Pins und ihre Test-Fixtures werden
gemeinsam aktualisiert. Parent-Connector-Implementierung, dessen Framework-Gitlink/
Revisionspins und MRTS sind separate Grenzen und bleiben durch dieses Framework-Paket
unverändert.

## Akzeptanzkriterien

Root-/Legacy-Layouts erkennen, ungültige Marker abweisen und exakte Git-Root-/
Revisionsprüfung erhalten. Eindeutige Testergebnisse an ein vollständiges echtes
Inventar binden, Doctests erhalten, fehlende/doppelte Ergebnisse abweisen,
ignorierte/gefilterte Fälle als blocked erfassen, Ausgabeisolation und überwachten
Timeout-Cleanup erhalten. Offiziellen SDK-Commit und rekursive Abhängigkeitstopologie
pinnen, ohne Herkunftsprüfungen abzuschwächen. Standardauswahl unverändert halten.

## Untersuchte Alternativen

Künstliche Common-Header würden das Checkout verschleiern. Cargo-JSON beschreibt
Builds, keine stabilen Testereignisse; Nightly-Flags würden den unterstützten
Toolchain-Vertrag nicht erhalten. Nextest-Kompatibilitäts-Suite-Zähler können
sich über Ausgabeabschnitte wiederholen. Separates vollständiges Testinventar
und eindeutige Testausgänge verhindern falsche Fallzahlen. Rustdoc wird zur
Identitätserhaltung pro Paket inventarisiert und ausgeführt.

## Implementierungsentscheidung

Root-Cargo-Dateien haben Vorrang; bisheriges Paar nur verwenden, wenn beide
Root-Marker fehlen. Reguläre Quellen und begrenzte TOML-Eingabe verlangen. Der
Runner pinnt cargo-nextest 0.9.154 und experimentelles Format libtest-json-plus 0.1,
ohne Wiederholungen oder Fail-fast. Jedes Doctest-Paket wird separat inventarisiert
und ausgeführt.

Receipt-Schemaversion 2 erfasst Schritte, getrennte stdout-/stderr-Logs, Revisionen,
Dirty-Worktree-Flags und Quelldigests. Quellbindungen werden vor und nach jedem
Kindprozess geprüft. Framework-Prozessgruppenüberwachung mit optional getrenntem
stderr und gemeinsamem Budget von 600 Sekunden wiederverwenden. Bestehende
Aufrufer erhalten weiter gemischte Ausgabe. Test-Payloads bleiben aus Summary-JSON.

libModSecurity v3.0.19 an offiziellen Commit
`3e7c72a5da28805b9b39b1f08da86eebe4b48aa1` pinnen. Sein libinjection-Gitlink ist
`40946c5c6a0800a6d6c77d829635e66a6353a934`; andere Root-Gitlinks bleiben unverändert.
Statische Root-/Child-Identitätsprüfungen und passende Fixtures verwenden diesen
Wert. Das Nextest-QA-Werkzeug benötigt zum Bauen mindestens Rust 1.91; das
Projekt baut und läuft weiter mit MSRV 1.90.

## Geänderte Dateien und Tests

Workspace-/Checkout-Helfer; connector_native_tests/rust_invoke.py und neues
rust_receipts.py; optionales stderr-Argument in active_test_inventory.py;
Layout-, Parser-, Runner- und echte Kindprozess-Regressionen; ci/lib/common.sh
und passende Git-Provenienz-Fixture. Zweisprachige Connector-Test-Suite und
zentrale Variablenreferenz aktualisiert. Bestehende Generatoren aktualisieren
Digest-Slots in active-cases.json und test-selection-archive.generated.json.

## Befehle und Ergebnisse

Alle Befehle verwenden RTK und isoliertes Python 3.15.2. Fokussierte Layout-/
Receipt-/Prozesstests bestanden 31 Fälle, Exit 0 (161). Echtes Framework make
rust-test bestand 585 Tests, 0 failed/ignored/filtered, und inventarisierte/
startete alle neun aktuell leeren Doctest-Pakete unter Rust 1.90 und Stable mit
SDK 3.0.19 (165/168). Früherer Stable-Lauf 159 verwendete SDK 3.0.18.

Die Herkunftsprüfungen 166/167 scheiterten jeweils an fünf Positivkontrollen,
während SDK-Topologie/Fixtures erst teilweise aktualisiert waren; diese Fehler
bleiben dokumentiert. Korrigierte positive Kontrolle bestand (171). Anschließend
bestanden alle 21 Herkunftsregressionen und Canonical-Pin-Prüfung, Exit 0 (172).

Inventarbindungen und Archiv wurden durch ihre bestehenden Generatoren
aktualisiert (174/175, Exit 0). Ein Strukturvergleich belegt unveränderte
Selektoren, Fallidentitäten, Quellmitgliedschaft und Standardauswahl mit 100
Fällen; nur drei bestehende Quelldigest-Slots änderten sich. Diese
Generatorergebnisse sind kein Test-PASS.

Die vollständige Framework-Prüfung make check-documentation bestand nach
der portablen Pfadkorrektur mit Exit 0 (183): Links, Zweisprachigkeit,
Pfadreferenzen, Change Records und Coverage-Summary-Aktualität.

## Sicherheitsauswirkung

Keine neue Kommandoausführung bei Discovery. Bestehende Checkout-/Revisions-,
Ausgabe-, Upstream-Identitäts- und Prozess-Cleanup-Grenzen bleiben aktiv. Ungültige
Root-Eingabe kann nicht still den bisherigen Workspace auswählen. Fehlende
Testergebnisse und ignorierte/gefilterte Fälle werden nicht PASS. C-Befunde
bleiben ausschließlich lokal.

## Dokumentation und Runtime-Evidenz

Test-Suite und Variablenreferenzen beschreiben in beiden Sprachen tatsächliche
Formate, Werkzeugversionen, Grenzen und Fehlerzustände. Native SDK-Tests sind
Parent-eigene Evidence; dieses Framework-Paket beansprucht weder Host-Runtime-
Nachweis noch Connector-Hochstufung.

## Nicht ausgeführte Prüfungen

Die vollständige Framework-QA ist noch nicht qualifiziert. Auf Commit
`dea620e7fa3963332a2ada62262b227f41af9a56` bestanden Push-test-common und
der five-connectors-with-crs-no-mrts-Vertrag. Push-lint erreichte nach bestandenen
Inventar-/Archivprüfungen die Dokumentationsprüfung. Diese scheiterte an lokalen
Entwicklerpfaden im geerbten Change-Record-Paar 20261203-02. Die historischen
Befehle verwenden jetzt in beiden Sprachen portable Pfadvariablen; dokumentierte
Revisionen und Ergebnisse bleiben erhalten.

Inventar-Checkmodus bestand (178). Der Archivcheck erkannte zunächst einen
veralteten Inventardigest (179); serielle Regenerierung und Prüfung bestanden
(180/181). Framework-Change-Record, zweisprachige Variablenreferenzen und Links
bestanden (182). Der frühere erste Lint-Zwischenstand scheiterte an veralteten
Inventarbindungen. Eine bestandene Vorstufe qualifiziert weder den vollständigen
Lint-Job noch einen späteren Commit. CI für den aktuellen Head bleibt eine
eigenständige Prüfung.

## Einschränkungen und Restrisiko

Libtest-JSON-Protokoll ist experimentell und gepinnt. Doctests verwenden stabile
Pretty-Harness-Ausgabe mit Inventarabgleich. SDK 3.0.19 kann Engine-Verhalten
ändern; vollständige Host-/Profilabnahme bleibt Connector-Aufgabe und offen.
Der Framework-Branch benötigt vor Integration weiter den Zielbranch-Abgleich.

## Finaler Diff- und Review-Status

Der erste Zwischenstand ist in Framework-Draft-PR #307 mit Ziel rust gesichert.
Das SDK-/Receipt-Paket ist als
`dea620e7fa3963332a2ada62262b227f41af9a56` auf demselben Task-Branch committed.
Die Dokumentationskorrektur ist ein weiterer regulärer Zwischenstand ohne
Force-Push. Parent-Draft-PR #580 bleibt getrennt; sein Framework-Gitlink ist
unverändert. Kein Merge und keine Produktionsabnahme sind autorisiert.
