# Änderungsnachweis: CR-20261229-lighttpd-held-host-contract

**Sprache:** [English](CR-20261229-lighttpd-held-host-contract.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261229-lighttpd-held-host-contract |
| Datum (UTC) | 2026-12-29 |
| Basis-Revision | `2c688223a4d5b39235a8c9cc4754e48b2ed29f8f` |

## Motivation und Problemstellung

Der jetzt verfügbare unprivilegierte Namespace legte veraltete Lifecycle-Annahmen offen: implizites Off statt Safe, zwingendes ausgehendes Chunking nach vollständiger Pufferung, ein Postcommit-Präfix unterhalb der Haltegrenze und Late-only-Erwartungen für vollständig gehaltene Antworten.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene lighttpd-Fixture, Descriptor-I/O, Lifecycle-Konfiguration, Event-Writer und Regressionen. Produkt-/Core-Korrektur bleibt Native-eigen. Parent-Pins und MRTS unverändert.

## Akzeptanzkriterien

Explizites Safe; exakte eindeutige Ausgangsrahmung; unabhängig belegter Chunked-Eingang und geprüfte Nutzbytes; echte Client-Präfixbestätigung im Postcommit-Strict-Fall; vollständige gehaltene Safe-Aktionen mit ungesendeten Headern/Body und exakten Zählern. Late-Prüfung separat halten.

## Untersuchte Alternativen

Keine fehlschlagenden Kontrollen entfernen, Hostereignisse erfinden oder Root-Namespace-Aufbau als unprivilegierten Host-PASS behandeln. Vollständig gehaltene und tatsächlich begonnene Antworten unterscheiden.

## Implementierungsentscheidung

Safe im vollständigen Lifecycle explizit setzen. Nur Chunked-Ausgang ohne Content-Length oder exakte feste Nutzbytelänge ohne Transfer-Encoding zulassen. Bestätigtes Postcommit-Präfix über 64 KiB vergrößern. Genau eine echte vollständige gehaltene Log-only-Aktion mit exakten Zählern verlangen; Late-Prädikat unverändert getrennt erhalten.

## Geänderte Dateien und Tests

Sechs gezielte Quell-/Testdateien sowie gepaarte Harness-Dokumentation, kanonische Digest-Begleiter und dieses Record-Paar. Neue negative Fälle lehnen späte, fehlende, doppelte, unvollständige und widersprüchliche Beobachtungen und Rahmungen ab.

## Befehle und Ergebnisse

44 gezielte Regressionen gegen den tatsächlichen privaten Native-Core-Patch bestanden. Vollständiger zugelassener H1-Lifecycle nach Fixture-Korrekturen bestanden. Separate echte P2-/H2-Zeugen ebenfalls bestanden. Kanonische Metadatengeneratoren, gepaarte Dokumentations-/Record-Prüfungen und vollständiger Delivery-Quick-Check bestehen mit unveränderten 66 Ausführungen / 100 Fällen. Die neue Core-Zustandsregression besteht auch gegen den zuvor gepinnten unveränderten Native-Parent. Die finale private Hostabnahme besteht sechs 600-Sekunden-Profile und beide Leistungsgates mit 128 Transfers; dies bleiben separat gebundene Native-Laufzeitaussagen. Begrenzte Secret-Scans und Python-Lint bestanden.

## Sicherheitsauswirkung

Zuerst vertraulich. Der Maintainer hat die exakte Framing-Alternative und zusätzliche Auswahl vollständiger gehaltener Ereignisse ausdrücklich freigegeben. Das ist keine Freigabe zur Veröffentlichung einer neuen Sicherheitskorrektur oder der Advisory.

## Dokumentation und Runtime-Evidenz

Gepaarte Harness-Dokumentation erläutert explizite Moduswahl, unabhängige Rahmungsnachweise und den Unterschied zwischen vollständig gehalten und Postcommit. Ursprüngliche Fehlversuche bleiben erhalten.

## Nicht ausgeführte Prüfungen

Öffentliche PR-CI, offizielle Parent-Pin-Übernahme und finaler Release sind nachfolgende Schritte; kein Lauf wird auf ungeprüfte Commits umetikettiert.

## Einschränkungen und Restrisiko

Dieses Framework-Ergebnis ist begrenzte H1-Evidenz. Physisches H2-Verbindungsverhalten bleibt eine getrennte Wire-Aussage; kein lighttpd-HTTP/3 oder beobachtete 10000-Parallelität behauptet.

## Finaler Diff- und Review-Status

Standardauswahl bleibt 66 Ausführungen / 100 Fälle. Spezialregressionen und Hostabnahme werden ausdrücklich gewählt. Veröffentlichung wartet auf das finale exakt geprüfte Maintainerpaket.
