# Den kanonischen Envoy-Test für das Ereignisverzeichnis ausführen

**Sprache** | [English](CR-20261212-envoy-event-directory.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-envoy-event-directory |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation und Problemstellung

Der ausgewählte Fall `unsafe_event_path` deklarierte bisher nur einen NGINX-Konfigurationsaufruf. Envoy ext_proc weist ein Verzeichnis als Ereignisdatei mit eigener Diagnose und eigenem Exitcode ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Lokaler Dienststart, geschlossene hostbezogene Konfigurationsverträge und separat erneut geprüfte native Konfigurationsbelege.

## Akzeptanzkriterien

Erfolgreiche Kontrolle mit derselben Konfiguration, konkrete Ereignisdatei-Diagnose und Exit 2, kein erfolgreicher Listener, unveränderte private Fixture und freier Port. Der NGINX-Vertrag verwendet weiterhin Exit 1.

## Untersuchte Alternativen

Aus Transport-Ereignissen abgeleitete Konfigurationsfehler würden das tatsächliche Prozessergebnis offenlassen.

## Implementierungsentscheidung

Der Envoy-Lifecycle-Runner führt die ausgewählte Phase-0-Prüfung aus und hält Argumente, Ausgaben, Binärdatei, Quellidentitäten und Fixture-Beobachtungen fest. Die Finalisierung öffnet die Originalbytes mit einem Envoy-spezifischen Schema und Validator erneut.

## Geänderte Dateien und Tests

Katalog, Envoy-Dispatcher und Belegmodul, Normalisierung und Wiederöffnung, Receipt-Schema und Grenztests für fehlerhafte Belege.

## Befehle und Ergebnisse

Der Katalog prüfte 169 Einträge. 52 gezielte Konfigurations-, Status- und Protokolltests bestanden. Die native Dienstprobe lieferte eine kanonische Phase-0-Zeile mit Exit 2 und wies vier veränderte Ausgaben oder Prozessbeobachtungen ab.

## Sicherheitsauswirkung

Ein allgemeiner Fehlerexit, ein Transportereignis, eine fehlende sichere Kontrolle oder ein belegter Port können den Fall nicht bestehen lassen.

## Dokumentation und Runtime-Evidenz

Der Envoy-Beleg bindet exakte Quellrevisionen und Artefaktdigests. Der Beleg beschreibt eine Konfigurationsprüfung ohne HTTP- oder Transaktionsbeobachtung.

## Nicht ausgeführte Prüfungen

Die vollständige Abnahme mit 80 Fällen am integrierten Stand bleibt eine eigene Freigabeprüfung.

## Einschränkungen und Restrisiko

Diese Änderung liefert den Pfad für einen ausgewählten Konfigurationsfall.

## Finaler Diff- und Review-Status

Die historische ID verwendet für NGINX und Envoy eigene native Verträge.
