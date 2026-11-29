# Änderungsnachweis für Apache-First-Byte-Ausgaben

[English](20261129-02-apache-first-byte-output-root.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-02-apache-first-byte-output-root |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | 6f01f5f44b2fe999d9724dd2b307a8f068bd5e93 |

## Motivation und Problemstellung

Der vollständige Apache-Lifecycle legt die First-Byte-Runtime im laufbezogenen Hostverzeichnis ab. Der Kindharness verwendete bei der Materialisierung das getrennte Buildverzeichnis und wies die Konfigurationsausgabe ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Framework-First-Byte-Wrapper übergibt den Ausgabepfad an sein Apache-Kind. Die bestehenden Materialisierungsgrenzen gelten weiterhin.

## Akzeptanzkriterien

Materialisiere die gewählten Apache-Falldateien im zugelassenen Hostverzeichnis des jeweiligen Laufs. Erhalte die Prüfungen für Control-Root und Fallbelege.

## Untersuchte Alternativen

Ein breiter gemeinsamer Ausgabe-Root würde Pfade anderer Läufe zulassen.

## Implementierungsentscheidung

Übergib das Hostverzeichnis des Laufs ausdrücklich als Apache-Fallausgabe-Root. Es enthält First-Byte-Runtime und Logdateien.

## Geänderte Dateien und Tests

Apache-Wrapper und bestehender Shell-Environment-Test prüfen Kindumgebung und Ausgabepfad.

## Befehle und Ergebnisse

Die fokussierten Shell-Environment- und Ausgabepfadprüfungen bestanden 13 Tests. Shell-Syntax und Git-Diff-Prüfung bestanden.

## Sicherheitsauswirkung

Der Materialisierer weist Ausgaben außerhalb des übergebenen Verzeichnisses weiterhin ab. Der Root gehört zum gewählten Lauf.

## Dokumentation und Runtime-Evidenz

Der fehlerhafte native Lauf protokollierte 14 bestandene HTTP-Fälle bis zum Abbruch bei der First-Byte-Materialisierung. Der Wiederanlauf liefert eigene Evidenz.

## Nicht ausgeführte Prüfungen

Die Shell-Environment-Tests decken den Wrapper-Vertrag ab.

## Einschränkungen und Restrisiko

Der ausgewählte Lauf und seine kanonische Evidenz belegen das native Hostverhalten.

## Finaler Diff- und Review-Status

Isolierter Framework-Kandidat.
