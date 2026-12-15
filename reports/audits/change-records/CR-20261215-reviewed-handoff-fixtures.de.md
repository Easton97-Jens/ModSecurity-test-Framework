# Change Record: CR-20261215-reviewed-handoff-fixtures

**Sprache:** [English](CR-20261215-reviewed-handoff-fixtures.md) | Deutsch

## Identität

Framework-Basis: `adafdf0c`. Lokales Datum: 2026-12-15.

## Motivation und Akzeptanz

Framework #299 änderte die geprüften Releases. Die migrierten Tests für Compiler-Anleitungen und Kandidatenprüfung erwarteten noch libModSecurity 3.0.17 und NGINX 1.31.8. Geprüft wird die zugehörige Parent-Übernahme von libModSecurity 3.0.18 und NGINX 1.31.11. Synthetische Git-Fixtures und bewusst alte Eingaben bleiben davon getrennt.

## Änderungen und Prüfungen

Zwei framework-eigene Tests aktualisiert, Quellbindungen und Testarchiv neu erzeugt. Beide Generatorprüfungen waren erfolgreich. 62 Tests bestanden gegen die lokal vorbereitete passende Parent-Übernahme. Kein echter Host, keine veröffentlichte Parent-CI und keine Änderung am geschützten Broker.

## Abhängigkeit für die Übernahme

Der Connector benötigt eine getrennt geprüfte, atomare NGINX-Übernahme mit dem gemergten Framework-Stand. Dieser PR ändert keinen Connector-Ref, keine Prüfungen, Runner-Berechtigungen, Laufzeitquellen oder Abhängigkeitsauswahl.
