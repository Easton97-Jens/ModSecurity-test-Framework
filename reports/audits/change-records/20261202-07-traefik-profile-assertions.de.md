# Traefik-H1-Auswahlregression

**Sprache:** [English](20261202-07-traefik-profile-assertions.md) | Deutsch


## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-07-traefik-profile-assertions |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 5b83900b607452231ddf0f5ad287f51f04889d0d |
| Issue oder Pull Request | Keine; koordinierte lokale Framework-Folgeänderung |

## Motivation und Problemstellung

Die Lifecycle-Profilregression erwartete noch sechs Native- und fünf MRC1-Fälle und schloss den positiven P4-Sentinel aus, obwohl beide Selektoren diese Pflicht bereits ergänzt hatten.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Framework-Auswahlregression besitzt diese Prüfung. Parent, MRTS und Runtime-Promotion liegen außerhalb dieser Änderung.

## Akzeptanzkriterien

Exakt sieben Native- und sechs MRC1-Fall-IDs einschließlich Phase-4-Allow-Sentinelregel1100399 werden geprüft. Falsche Connector-, Stage-, Artefakt-, Downstream- und Hostkontexte sowie ein Katalog ohne Sentinel bleiben abgewiesen.

## Untersuchte Alternativen

Nur die Anzahl zu aktualisieren würde eine ersetzte Pflicht übersehen. Explizite unabhängige ID-Mengen und Sentinel-Semantik erhalten den geschlossenen Auswahlvertrag.

## Implementierungsentscheidung

Veraltete Anzahl-/Ausschlussassertions werden durch exakte Mengen und Sentinel-Phase, Allow-Ergebnis, Status und Regel ersetzt. Negative Kontext- und Fehlpflichtprüfungen werden ergänzt.

## Geänderte Dateien und Tests

connector_suite/modsecurity_connector_tests/test_full_lifecycle_profiles.py, dieses Record-Paar/Index und das generierte Spezialistenarchiv.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| rtk bypass Python unittest modsecurity_connector_tests.test_full_lifecycle_profiles | 0 | 9 fokussierte Tests PASS | profile-assertions |
| rtk bypass make check-no-crs-catalog check-framework-contract-catalog check-documentation | 0 | PASS | profile-assertions |

## Sicherheitsauswirkung

Keine Produktsicherheitsänderung. Die Regression verlangt weiterhin den exakten Adapterkontext und alle ausgewählten Pflichten.

## Dokumentation und Runtime-Evidenz

Dieses Record-Paar dokumentiert die Vertragskorrektur. Diese Änderung erhebt keine Host-Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Vollständige Hostabnahme und Hosted-CI/SonarCloud gehören zum koordinierenden Auftrag. Lokales Sonar ist durch den Nutzer ausgesetzt.

## Einschränkungen und Restrisiko

Auswahlassertions belegen nur den geschlossenen Katalogvertrag. Sie belegen keinen Hostphasen- oder Wire-PASS.

## Finaler Diff- und Review-Status

Fokussierte Tests9/9, Katalog169, öffentlicher Katalog, Dokumentation, Archiv und Whitespaceprüfung bestanden. Nur isolierter Framework-Commit; Parent-Gitlink unverändert; MRTS read-only.
