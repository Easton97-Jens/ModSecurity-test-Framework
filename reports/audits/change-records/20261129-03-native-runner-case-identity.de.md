# Änderungsnachweis für native Fallidentitäten

[English](20261129-03-native-runner-case-identity.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-03-native-runner-case-identity |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | 85f95c8b81e080a46a1b561ac248577b939ec4b2 |

## Motivation und Problemstellung

Der native NGINX-Lifecycle erreichte den Collector nach echtem HTTP-Verkehr und First Byte. Im P3-Redirect-Ergebnis stand der historische YAML-Name an der Stelle der mit dem gewählten Runnerpfad verknüpften Fall-ID. Der Apache-Runner erzeugte dieselbe Abweichung.

## Betroffene Komponenten und Sicherheitsgrenzen

Die betroffenen Framework-Runner übertragen die ausgewählte Fallidentität ins Ergebnis. Der Collector prüft weiterhin den Runnerpfad und weist widersprüchliche Identitäten ab.

## Akzeptanzkriterien

Apache und NGINX melden für dieselbe gewählte Datei die kanonische P3-Redirect-Fall-ID. Bisherige Fixture-Leser können den bestehenden YAML-Namen weiter verwenden. Ein widersprüchliches Quellresultat führt weiter zum Abbruch.

## Untersuchte Alternativen

Eine Umbenennung im YAML würde bestehende Fixture-Leser und Nutzer des öffentlichen Katalogs betreffen.

## Implementierungsentscheidung

Die Ergebnis-ID aus der Framework-Runnerauswahl ableiten. Der historische Fixture-Name bleibt im Anzeigefeld erhalten.

## Geänderte Dateien und Tests

Der reguläre Hostresultatpfad und seine Regression prüfen die kanonische Fall-ID und den historischen Namen jeweils eigenständig.

## Befehle und Ergebnisse

Der native NGINX-Lauf vor der Änderung reproduzierte die Collector-Ablehnung nach bestandenem First Byte. Die gezielte Identitäts- und Migrationssuite bestand 59 Tests. Sie prüft die Redirect-Fixture über Anfrageaufnahme, Zusammenfassung und Weitergabe der Kindresultate. Shell-Syntax, native Inventarbindung und Archivprüfung bestanden.

## Sicherheitsauswirkung

Die bestehenden Pfad- und Identitätsprüfungen des Collectors gelten weiter. Die öffentliche Fixture behält ihren bisherigen Namen.

## Dokumentation und Runtime-Evidenz

Ein kanonisches Hostresultat erfordert den vollständigen nativen Lauf über Collector und Validator.

## Nicht ausgeführte Prüfungen

Die nativen Originalläufe liefern eigene revisionsgebundene Evidenz.

## Einschränkungen und Restrisiko

Die Korrektur behebt den beobachteten Collector-Konflikt beim P3-Redirect-Fall.

## Finaler Diff- und Review-Status

Isolierter Framework-Folgecommit für PR #197.
