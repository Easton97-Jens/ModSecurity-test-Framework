# Change Record

**Sprache:** [English](CR-20261211-nginx-native-cleanup-bridge.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-native-cleanup-bridge |
| UTC | 2026-12-11 |
| Framework-Basis | `c6f4ad2e` |

## Motivation und Problemstellung

Die kompilierte Cleanup-Fixture scheiterte am aktuellen Parent-NGINX. Ihrem Testkontext fehlten der aufbewahrte Requestzustand und der Audit-Aufruf.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind die C17-Fixture für natives NGINX-Cleanup und ihre Quellbindung.

## Akzeptanzkriterien

Die Fixture kompiliert gegen den aktuellen Cleanup-Hook und prüft native Freigabe, Cleanup-Evidenz und erhaltene Requestmetadaten. Ein vorgesehener Audit-Versuch findet genau einmal vor der Freigabe statt.

## Untersuchte Alternativen

Die separate native Logging-Suite prüft bereits das Engine-Audit. Die Cleanup-Fixture prüft die Aufrufgrenze mit einem begrenzten Test-Stub.

## Implementierungsentscheidung

Die Fixture bildet die aufbewahrten `lifetime`-Felder und den Audit-Aufruf des aktuellen Hooks ab. Bei Auswahl des früheren Quelllayouts unterstützt die Fixture weiterhin dessen Aufrufweg.

## Geänderte Dateien und Tests

`test_nginx_native_cleanup_bridge.py` und die von den Fixture-Bytes betroffene generierte Quellbindung.

## Befehle und Ergebnisse

Die nativen Cleanup- und Logging-Suites bestanden alle 24 gezielten Tests auf Parent `981db339` mit C17 und Warnungen als Fehler.

## Sicherheitsauswirkung

Die Assertions für genau einmaliges Cleanup, Eigentümerschaft der Metadaten, Redaction und erhaltene Fehlerklasse bleiben wirksam. Die Fixture-Korrektur betrifft das Framework.

## Dokumentation und Runtime-Evidenz

Dies ist eine Korrektur der Framework-Regressionsfixture. Die native H1-Transportabnahme verwendet ihre eigenen Runner und Originalbelege.

## Nicht ausgeführte Prüfungen

Der vollständige gepinnte Host-Lifecycle-Lauf bleibt eine eigene Abnahme.

## Einschränkungen und Restrisiko

Der Audit-Stub prüft die Aufrufreihenfolge. Das Logging-Verhalten hat eigene native Tests.

## Finaler Diff- und Review-Status

Der gezielte Diff und das Whitespace-Ergebnis wurden geprüft.
