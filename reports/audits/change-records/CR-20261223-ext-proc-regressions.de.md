# Regressionstests für lokale ext_proc-Fehler

**Sprache:** [English](CR-20261223-ext-proc-regressions.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261223-ext-proc-regressions |
| Datum (UTC) | 2026-12-23 |
| Basis-Revision | d290d818872f2fe6cc8050a015ee500fcc7dba42 |

## Motivation und Problemstellung

Die Connector-Änderung `CR-20261223-ext-proc-examples-and-ci` hält den Fehler einer
Envoy-`ext_proc`-Transaktion innerhalb dieser Transaktion. Das prüfte bisher kein
Framework-Test. Außerdem verlangte der archivierte Workflow-Test, dass
`test-connectors-with-crs-no-mrts.yml` nur für Pull Requests gegen `master` läuft. Der
Connector konnte seinen zweiten Integrationsbranch deshalb nicht ergänzen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Go-Tests für den Envoy-`ext_proc`-Adapter, einen archivierten
Python-Test und das generierte Testinventar. Produktcode, Berechtigungen und
Vertrauensgrenzen ändern sich nicht.

## Akzeptanzkriterien

- Die neuen Go-Tests scheitern auf der Connector-Revision `8be16b3b` und bestehen auf
  einem Connector-Stand mit der Korrektur.
- Nach jedem lokalen Fehler schließt derselbe Dienst eine gewöhnliche Transaktion ab.
- Der Workflow-Test nimmt genau die Branches `[master]` und
  `[master, ModSecurity-conectoren]` an.
- Kein Test meldet einen Fehler, den die Basisrevision nicht meldet.

## Untersuchte Alternativen

Ein Test mit simulierter Engine liefe ohne libModSecurity, würde aber die Brücke zur
Common-Runtime nicht abdecken, in der ein Teil der Korrektur liegt. Die Branch-Prüfung zu
entfernen, würde ihre Abdeckung kosten. Beides wurde verworfen.

## Implementierungsentscheidung

- `TestCommonRuntimeLifecycleFailureStaysLocal` deckt zehn unvollständige oder begrenzte
  Request-Abläufe ab, fünf je Aktion für das Request-Body-Limit.
- `TestCommonRuntimeHeaderLimitStaysLocal` deckt die Anzahl der Header, die Größe eines
  Werts und die Gesamtgröße ab, jeweils für Requests und Responses.
- Beide nutzen die echte Common-Runtime und brauchen deshalb das Build-Tag
  `libmodsecurity`.
- Der Workflow-Test vergleicht den Auslöser mit einem regulären Ausdruck für die zwei
  zulässigen Branch-Listen.

## Geänderte Dateien und Tests

- Neu: `connector_suite/adapters/envoy/ext_proc/internal/processor/local_failure_test.go`
- Geändert: `connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py`
- Generiert: `active-cases.json` mit einem neuen Digest und
  `test-selection-archive.generated.json`

## Befehle und Ergebnisse

„Korrigierter Stand“ meint den Connector-Commit `271c98d8`.

| Befehl | Exit | Ergebnis |
| --- | --- | --- |
| Neue Go-Tests mit Common-Runtime und libModSecurity 3.0.19 auf `8be16b3b` | 1 | 11 der 16 Fälle scheitern wie beabsichtigt; die übrigen fünf bestanden schon vorher |
| Alle Prozessortests (93 Funktionen, 101 Unterfälle) mit Common-Runtime auf dem korrigierten Stand | 0 | Bestehen |
| `test_ci_security_workflows` (48 Tests) auf dem korrigierten Stand | 0 | Bestehen |
| Derselbe Test mit `[master, ModSecurity-conectoren]` und mit einem anderen Branch | 0, 1 | Die zulässige Liste besteht, der andere Branch wird abgelehnt |
| Die zwei neuen Go-Tests mit Race-Detektor sowie `go vet` mit Build-Tag | 0 | Bestehen, keine Meldung |
| Prüfung des aktiven Inventars, Gruppen Envoy, Traefik und lighttpd, vier Go-Module auf dem korrigierten Stand | 0 | Bestehen |
| Suite `ci_security` (459 Tests), jeder Test einzeln, auf der Basisrevision und dieser Änderung | 0 | Besteht auf beiden |
| Suite `contract_api` (35 Tests) | 0 | Besteht |
| Digest-, Workflow- und Inventarmodule aus `security_regression` auf der Basisrevision und dieser Änderung | 1 | Dasselbe Ergebnis je Test; dieselben vier Tests scheitern auf der Basisrevision |
| Generatorprüfungen für das aktive Inventar und das Testarchiv | 0 | Aktuell |

## Sicherheitsauswirkung

Die Tests machen eine Rückkehr des korrigierten Verhaltens sichtbar. Der Workflow-Test
bleibt exakt: Jede andere Branch-Liste schlägt fehl.

## Dokumentation und Runtime-Evidenz

Die Dokumentation für Leser ändert sich nicht. Es wurde keine Host-Runtime gestartet und
keine Runtime-Evidenz beansprucht.

## Nicht ausgeführte Prüfungen

Host- und Runtime-Kampagnen liefen nicht. Der lokale Sonar-Secrets-Scan erreichte seinen
Host nicht; stattdessen hat `gitleaks` den Commit geprüft.

## Einschränkungen und Restrisiko

Die neuen Go-Tests sind archivierte Tests. Die aktive Standardauswahl führt sie nicht
aus, weil sie ohne libModSecurity baut. Sie laufen auf Abruf und im nativen
Envoy-Lebenszyklus. Auf einer Connector-Revision ohne die Korrektur schlagen sie fehl.

## Finaler Diff- und Review-Status

Der vollständige Diff wurde geprüft. Die Änderung wird als Draft-Pull-Request geliefert.
