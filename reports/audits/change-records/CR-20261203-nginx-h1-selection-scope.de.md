# Change Record

**Sprache:** [English](CR-20261203-nginx-h1-selection-scope.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-nginx-h1-selection-scope |
| UTC | 2026-12-03 |
| Framework | `1b8a0905ea503240e471d5acece7e90890d4cfdf` |

## Motivation und Problemstellung

Der Traefik-P4-Sentinel geriet in die NGINX-H1-Auswahl und brach die Planung ab, weil er keinen NGINX-Aufruf besitzt.

## Betroffene Komponenten und Sicherheitsgrenzen

Der gemeinsame No-CRS-Fallkatalog und seine geprüften Quellbindungen.

## Akzeptanzkriterien

Der Sentinel bleibt für beide Traefik-H1-Profile ausgewählt. NGINX plant ihn als nicht anwendbar und behält die übrigen H1-Fälle.

## Untersuchte Alternativen

Die vorhandene Connector-Zuordnung bildet die Zuständigkeit ab. Die Prüfung aller von NGINX ausgewählten Fälle bleibt wirksam.

## Implementierungsentscheidung

Der Sentinel erhält die Connector-Zuordnung Traefik. Die Auswahl wird für NGINX und beide Traefik-H1-Profile geprüft.

## Geänderte Dateien und Tests

`tests/cases/no-crs-baseline/catalog.json`, `tests/no_crs/test_nginx_native_selection.py`, regenerierte Inventarbindungen und Spezialarchiv.

## Befehle und Ergebnisse

13 Tests zur nativen Auswahl sowie Katalog-, Inventar- und Archivprüfungen bestanden. Das H1-Select-Kommando bestand mit den aktuellen NGINX-Capabilities und behielt 97 ausgewählte und 34 nicht ausgeführte Fälle.

## Sicherheitsauswirkung

Jeder ausgewählte NGINX-Fall benötigt weiterhin einen echten Aufruf.

## Dokumentation und Runtime-Evidenz

Die Änderung repariert die Katalogauswahl. Die Laufzeitbelege bleiben an ihre Revisionen gebunden.

## Nicht ausgeführte Prüfungen

Ein nativer Lifecycle-Lauf steht für den nächsten gepinnten Framework-Build aus.

## Einschränkungen und Restrisiko

Die Zahl ausführbarer Fälle hängt weiterhin von den Connector-Capabilities ab.

## Finaler Diff- und Review-Status

Der Regressionstest reproduzierte vor der Katalogänderung den ursprünglichen Fehler. Der finale Diff und Whitespace wurden geprüft.
