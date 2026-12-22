# Rust-Workspace an der Connector-Wurzel erkennen

**Sprache** | [English](CR-20261222-rust-workspace-support.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261222-rust-workspace-support |
| UTC-Datum | 2026-12-22 |
| Framework-Basis-Revision | `1fdfcf412bb6bbedf88e423876d75ff4a1e1e5a3` |

## Motivation und Problemstellung

Der Rust-Connector-Checkout besitzt den Workspace an der Repository-Wurzel und
nicht mehr die vom Framework als Produktmarker verlangten Common-C-Header. Der
Rust-Runner setzt außerdem das bisherige Unterverzeichnis `rust/` voraus. Dieses
Zwischenpaket erkennt beide Layouts und erhält exakte Git-Root-/Revisionsprüfungen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Checkout-Erkennung, Workspace-Auswahl und Rust-Aufrufadapter.
Parent-Implementierungen, Gitlinks, Revisionspins und MRTS bleiben unverändert.
Ausgabeisolation und Kindprozessüberwachung bleiben im bestehenden Runner.

## Akzeptanzkriterien

Explizite Root-/Legacy-Layouts erkennen, fehlerhafte oder verlinkte Marker abweisen
und exakte Checkout-/Revisionsprüfung erhalten. Tatsächliche Verifikation und
offene strukturierte Receipts dokumentieren, ohne Host-Unterstützung zu behaupten.

## Untersuchte Alternativen

Künstliche Common-Header würden das Checkout-Layout verschleiern. Automatischer
Fallback von einem vorhandenen ungültigen Root-Manifest könnte einen anderen
Workspace auswählen. Der gemeinsame Discovery-Helfer definiert stattdessen
einen begrenzten Vertrag für Checkout-Erkennung und Aufruf.

## Implementierungsentscheidung

Root-Paar bevorzugen; `rust/Cargo.toml` und `rust/Cargo.lock` nur verwenden, wenn
beide Root-Marker fehlen. Physische Workspace-Verzeichnisse und reguläre Dateien
verlangen. Eine `[workspace]`-Tabelle innerhalb der Manifest-Grenze von 1 MiB
parsen. Produktmarker verlangen außerdem Core-, FFI- und Connector-Verzeichnisse.
Exakte Git-Identitätsprüfungen erhalten.

## Geänderte Dateien und Tests

`modsecurity_test_framework/rust_workspace.py`,
`modsecurity_test_framework/connector_context.py`,
`connector_native_tests/rust_invoke.py`,
`tests/connector_adapter/test_rust_workspace.py`,
`docs/connector-test-suite.md` und `docs/connector-test-suite.de.md` sowie dieses Paar.
Acht neue Fälle prüfen Layout-Priorität, fehlerhafte Eingaben, Links, Eingabegrenzen,
Produktmarker und unveränderte Git-Grenzen. Vier bestehende Adapterfälle bleiben.

## Befehle und Ergebnisse

`python -m unittest tests.connector_adapter.test_rust_workspace tests.connector_adapter.test_rust_invocation_adapter -v`
bestand 12 Tests mit Exit 0 unter isoliertem Python 3.15.2 (Lauf 145). Alle
Shell-Kommandos verwendeten RTK. Echte Cargo-Ausgabe unter Stable und Rust 1.90
enthält Build-Ereignisse, aber keine `reason=test`-Datensätze (141/142). Nextest
0.9.154 lieferte strukturierte Format-0.1-Ereignisse für einen Core-Test unter
beiden Toolchains (146/147); es ist noch nicht integriert.
Framework `make check-change-records` bestand (149). `make check-doc-links`
scheiterte am Parent-Report-Verzeichnislink (151); `make check-bilingual-docs`
scheiterte am fehlenden zentralen Variableneintrag für CONNECTOR_TEST_PROFILE
(155). Beide sind Fehler, weder ausgesetzt noch als bestanden gemeldet.
Begrenzte Diff-Prüfungen bestanden in beiden Repositories.

## Sicherheitsauswirkung

Keine neue Kommandoausführung bei Discovery. Bestehende Checkout-/Revisions- und
Ausgabegrenzen bleiben aktiv. Ungültige Root-Eingabe wählt nicht still ein
Legacy-Paar. Dies sind Framework-Prüfungen, keine Prüfung nativer Engine-Threadsicherheit.

## Dokumentation und Runtime-Evidenz

Beide Sprachdateien der connector-test-suite beschreiben aktuelles Layout und
Receipt-Grenzen. Dieses Paket erhebt oder beansprucht keine Host-Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Vollständige Framework-QA und ein bestandener echter Framework-Rust-Aufruf sind
offen. Der aktuelle Receipt-Parser erwartet synthetische Testereignisse, die echte
Cargo-Ausgabe nicht enthält. Nextest-Integration muss auch Doctests erfassen.

## Einschränkungen und Restrisiko

Layout-Unterstützung ist implementiert; vollständige Rust-Receipts sind offen.
Bestehende synthetische Parsertests belegen keine unterstützten Stable-/MSRV-
Receipts. Der Framework-Branch startet bei der vom Parent gepinnten Basis und
muss noch mit dem aktuellen Ziel `rust` abgeglichen werden. Quell-/Evidence-
Ergebnisse stufen keinen Connector hoch.

## Finaler Diff- und Review-Status

Als vom Nutzer verlangter Zwischenstand für einen Draft-PR mit Ziel `rust` im
Framework-Repository vorbereitet. Parent-Lieferung bleibt getrennt und dessen
Framework-Gitlink unverändert. Kein Merge oder Produktionsabnahme autorisiert.
Nach Sicherung dieses Stands Receipt-Adapter und notwendige QA fortsetzen.
