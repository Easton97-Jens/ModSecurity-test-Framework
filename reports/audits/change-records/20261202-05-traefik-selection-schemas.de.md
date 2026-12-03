# Traefik-Auswahlschemas

**Sprache:** [English](20261202-05-traefik-selection-schemas.md) | Deutsch


## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-05-traefik-selection-schemas |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue oder Pull Request | Keine; koordinierte lokale Framework-Folgeänderung |

## Motivation und Problemstellung

Benannte Traefik-H1-Auswahlen erreichten die Finalisierung, aber Resultat-, Manifest- und Inventarschema lehnten ihre selection_profile-Werte ab.

## Betroffene Komponenten und Sicherheitsgrenzen

`tests/schemas/no-crs-baseline/` besitzt die Ausgabevalidierung. Parent, MRTS, Hostentscheidungen und Runtime-Promotion werden nicht geändert.

## Akzeptanzkriterien

Beide exakt implementierten Traefik-Profilnamen validieren in allen drei Schemas; unbekannte Namen bleiben ungültig; blockierte Finalisierungsfixtures bleiben BLOCKED.

## Untersuchte Alternativen

Ein Entfernen des Enums würde unbekannte Auswahlen zulassen. Nur die implementierten Namen zu ergänzen erhält den geschlossenen Vertrag.

## Implementierungsentscheidung

Die drei bestehenden Enums erhalten traefik_native_h1_v1 und traefik_mrc1_h1_v1. Die Verträge der übrigen Felder und Runtime-Gates bleiben erhalten.

## Geänderte Dateien und Tests

Drei Ausgabeschemas und tests/no_crs/test_selected_scope_status.py. Die Tests prüfen exakte Namen, unbekannte Versionsvarianten und die vollständige blockierte Ausgabe-Finalisierung.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| rtk bypass Python unittest tests.no_crs.test_selected_scope_status | 0 | 11 fokussierte Tests PASS, einschließlich beider blockierter Finalisierungsfixtures | profile-schema |
| rtk bypass make check-no-crs-catalog check-framework-contract-catalog check-documentation | 0 | PASS | profile-schema |

## Sicherheitsauswirkung

Keine Security-Remediation. Unbekannte Auswahlen werden weiterhin abgewiesen.

## Dokumentation und Runtime-Evidenz

Dieses Record-Paar dokumentiert die Vertragskorrektur. Diese Änderung erhebt keine Host-Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

Vollständige Hostabnahme und Hosted-CI/SonarCloud gehören zum koordinierenden Auftrag. Lokales Sonar ist durch den Nutzer ausgesetzt.

## Einschränkungen und Restrisiko

Schemaannahme belegt nur die Ausgabestruktur. Sie belegt keinen PASS einer ausgewählten Anfrage oder Phase.

## Finaler Diff- und Review-Status

Fokussierte Tests11/11, Katalog169, öffentlicher Katalog, Dokumentation und Whitespaceprüfung bestanden. Nur isolierter Framework-Commit; Parent-Gitlink unverändert; MRTS read-only.
