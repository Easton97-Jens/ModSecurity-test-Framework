# Änderungsnachweis für NGINX-Configtest-Aufrufe

[English](20261129-01-nginx-configtest-invocation-receipt.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-01-nginx-configtest-invocation-receipt |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | ee3ae6ed09b164c933c5c93546b0c06954da444a |

## Motivation und Problemstellung

Der native NGINX-Configtest-Treiber erzeugt eine Aufrufaufzeichnung. Der Collector und das kanonische Receipt-Schema wiesen dieses Feld ab. Dadurch brach die Lifecycle-Evidenzsammlung ab.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Collector, geschlossenes Configtest-Receipt-Schema und kanonischer Validator des archivierten Bundles verarbeiten das Feld. Größenlimit und geschützte Artefaktzugriffe gelten weiterhin.

## Akzeptanzkriterien

Erhalte eine gültige native Aufrufaufzeichnung bis zur kanonischen Validierung. Weise widersprüchliche Aufzeichnungen ab und unterstütze ältere Receipts weiterhin.

## Untersuchte Alternativen

Beim Weglassen der Aufrufaufzeichnung gehen Beobachtungen des Treibers verloren. Beliebige Zusatzfelder würden die validierte Receipt-Struktur auflösen.

## Implementierungsentscheidung

Beschreibe das bekannte Aufrufobjekt im Schema. Binde bei einem bestandenen nativen Configtest den gemeldeten Exit und die Aufnahme-Digests an das Receipt sowie die Argumente an den ursprünglichen Bundlepfad.

## Geänderte Dateien und Tests

Die Änderung umfasst Collector, kanonische Receipt-Validierung und gezielte Configtest-Prüfungen.

## Befehle und Ergebnisse

Die fokussierte Configtest-Suite bestand 54 Tests, darunter Receipt-Normalisierung und den Weg vom Treiber zum Bundle. Die Inventarbindungs- und Archivprüfungen bestanden nach der Regeneration von zwei Quelldigests.

Die SonarCloud-Folgeänderung teilt die genaue Argument- und Arbeitsverzeichnisprüfung in einen gemeinsamen Validator aus. Alle 83 betroffenen Configtest- und Startup-Regressionen bestanden danach.

## Sicherheitsauswirkung

Das verschachtelte Objekt enthält begrenzte Aufrufmetadaten. Collector und kanonischer Validator behalten ihre Feld- und Aufnahmeprüfungen bei.

## Dokumentation und Runtime-Evidenz

Ein konsistenter Datensatz belegt den Vertrag für den gemeldeten Aufruf. PID und Arbeitsverzeichnis sind berichtete Beobachtungen. Hostverhalten erfordert Laufzeitbelege für die ausgewählten Revisionen.

## Nicht ausgeführte Prüfungen

Die Receipt-Prüfungen verwenden isolierte Fixtures.

## Einschränkungen und Restrisiko

Aufrufmetadaten im Receipt allein erlauben keine unabhängige Bestätigung des Prozesses.

## Finaler Diff- und Review-Status

Isolierter Framework-Kandidat.
