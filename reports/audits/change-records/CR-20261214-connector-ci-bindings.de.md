# Change Record: CR-20261214-connector-ci-bindings

**Sprache:** [English](CR-20261214-connector-ci-bindings.md) | Deutsch

## Identität

| Field | Value |
| --- | --- |
| Change-ID | CR-20261214-connector-ci-bindings |
| UTC | 2026-12-14 |
| Framework base | `07e233d3a5ca555845e28dca8ef43596d1c8412a` |

## Motivation und Problemstellung

Drei Framework-Verträge an die geprüfte Connector-Arbeit anpassen, ohne rote Checks zu unterdrücken.

## Betroffene Komponenten und Sicherheitsgrenzen

NGINX-Quellprüfung, Traefik-Go-Test-Overlay und native lighttpd-Sonar-Quellliste. Parent, Gitlink und MRTS bleiben unverändert.

## Akzeptanzkriterien

Exakten NGINX-Tokenvergleich beibehalten, falsche Schalter verwerfen, Traefik als exakten Spezialtest erhalten und lighttpd-Quellpfade relativ bereitstellen.

## Untersuchte Alternativen

Weite Regex, reine Kompileprüfung statt Verhaltenstest und absolute Pfade im Validator wurden verworfen. Sicherheitsprüfungen bleiben bestehen.

## Implementierungsentscheidung

Eine genaue NGINX-Variante ergänzen, den Traefik-Test in das bereits gebundene Overlay übernehmen und die lighttpd-Listen beim Erzeuger normalisieren.

## Geänderte Dateien und Tests

Gezielte Tests, Erzeuger und Prüfer, Quellbindungen, regeneriertes Auswahlarchiv und dieser zweisprachige Nachweis.

## Befehle und Ergebnisse

NGINX-Tests für erlaubte und abgelehnte Varianten samt Makro-Prüfung und lighttpd-Quelllisten-Test bestanden. Der gezielte Traefik-Test bestand mit Race Detector am Kandidaten ohne Skips. Bindungen und Archiv geprüft.

## Sicherheitsauswirkung

Das Standardlimit bleibt 100. Kein CI-Gate wird abgeschaltet oder gelockert. Der bestehende Validator prüft die lighttpd-Quellgrenzen weiter.

## Dokumentation und Runtime-Evidenz

Kein kompletter Host-Lauf oder nativer Sonar-Lauf durch diesen Patch. Go-Tests belegen Komponentenverhalten, keinen Produktionshost.

## Nicht ausgeführte Prüfungen

Exakte GitHub-CI und vollständige native Sonar-Builds stehen aus.

## Einschränkungen und Restrisiko

Review und reguläre Übernahme als Parent-Pin nötig. Dann die doppelte Parent-Go-Testkopie aus #554 entfernen und den Framework-Test behalten. Getrennt vom Host-First-PR.

## Finaler Diff- und Review-Status

Entwurf zur Review. Whitespace- und gezielte Prüfungen bestanden; kein Merge oder Parent-Eingriff.
