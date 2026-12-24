# Change Record

**Sprache:** [English](20261224-02-native-fixture-findings.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Änderungs-ID | 20261224-02-native-fixture-findings |
| UTC-Datum | 2026-12-24 |
| Framework-Basisrevision | `03227e489b76e6ccf8f03d59720d479f5c2049e8` |
| Issue oder Pull Request | Der Pull Request, der diesen Nachweis enthält |

## Motivation und Problemstellung

Nach #316 meldete die SonarCloud-Analyse von `master` sechs Sicherheitsbefunde
in nativem Testcode, und das Quality Gate wurde rot. Die Analyse des Pull
Requests #316 war bestanden.

## Betroffene Komponenten und Sicherheitsgrenzen

Es ändern sich nur native Testprogramme und eine Preload-Testhilfe unter
`connector_suite/modsecurity_connector_tests/`. Produktcode ist nicht betroffen.

## Akzeptanzkriterien

- Die sechs Befunde treten nicht mehr auf.
- Die betroffenen Tests liefern dieselben Ergebnisse wie vorher.

## Untersuchte Alternativen

Die Befunde als Fehlalarm zu markieren, würde sie verbergen, ohne den Code zu
ändern. Ohne die Diagnoseausgabe wäre ein fehlgeschlagener Test schwerer zu
verstehen.

## Implementierungsentscheidung

- `fixtures/nginx_engine_budget_fault.c` schreibt die Nachweiszeile mit
  `write()`. Der direkte Aufruf `syscall(SYS_write, ...)` ist nicht nötig, weil
  diese Testhilfe in ihrem Test als einzige Bibliothek vorgeladen wird und
  `write()` nicht ersetzt.
- `transaction_phase_test_support.h` enthält eine neue Hilfsfunktion, die eine
  Laufzeitdiagnose ausgibt. Sie ersetzt jedes Byte außerhalb des druckbaren
  ASCII-Bereichs. Ein Pfad oder Konfigurationstext kann so keine Logzeile
  vortäuschen. Beide Testprogramme verwenden sie.

## Geänderte Dateien und Tests

- `fixtures/nginx_engine_budget_fault.c`
- `transaction_phase_test_support.h`
- `engine_response_limit_test.c`
- `runtime_parallel_transactions_probe.c`

Kein Test wurde hinzugefügt, entfernt oder abgeschwächt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Lauf-ID oder freigegebener Nachweispfad |
| --- | --- | --- | --- |
| `cc -std=c17 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -shared -fPIC` für die Testhilfe | 0 | Keine Warnung | lokal |
| `test_i12_nginx_security_boundaries` | 0 | 24 Tests bestanden | lokal |
| `test_response_companion_counters` | 0 | 3 Tests bestanden | lokal |
| `test_engine_response_limits` | 1 | 3 Fehlschläge, dieselben wie auf der Basisrevision | lokal |
| `test_runtime_parallel_transactions` | 1 | 1 Fehlschlag, derselbe wie auf der Basisrevision | lokal |
| `test_sonar_analysis_contract` | 1 | 11 fehlschlagende Einträge, dieselben wie auf der Basisrevision | lokal |

## Sicherheitsauswirkung

Das Sicherheitsverhalten des Produkts ändert sich nicht.

## Dokumentation und Runtime-Evidenz

Dieser Nachweis liegt auf Englisch und Deutsch vor. Laufzeitnachweise wurden
nicht erhoben.

## Nicht ausgeführte Prüfungen

- Die Preload-Testhilfe wurde kompiliert, ihr NGINX-Timeout-Lauf wurde aber
  nicht wiederholt.

## Einschränkungen und Restrisiko

Die Fehlschläge in den beiden Laufzeit-Testmodulen und im Sonar-Vertragstest
gibt es schon auf der Basisrevision. Sie nennen noch entfernte Produkte und
werden getrennt repariert.

## Finaler Diff- und Review-Status

Diff, Leerzeichen und vorgemerkte Dateien wurden vor dem Commit geprüft.
