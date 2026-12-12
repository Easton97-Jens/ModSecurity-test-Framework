# Native JSONL-Ausgabegrenze von Envoy nachweisen

**Sprache:** [English](CR-20261212-envoy-json-writer-budget.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-envoy-json-writer-budget |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `39910a65f76b23368918394e27cac6f9e79ac17c` |
| Issue oder Pull Request | [Framework-PR #275](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/275) |

## Motivation und Problemstellung

`event_metadata_truncation` verlangt eine tatsächlich verkürzte URI, das native Kürzungsflag und ModSecurity-Regel 1100402. `event_json_limit` verlangt reguläres HTTP 200 im erfolgreichen Zweig und einen Beleg an der konfigurierten Byte-Grenze des JSONL-Writers. Eine URI-Grenzprobe mit großem Ausgabepuffer erreicht diese Ausgabeschranke nicht.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die Envoy-Auditproben, die Normalisierung nativer Belege und die gezielten Regressionstests im Framework. Die Auditproben verwenden die dienstgebundene Laufkennung im Parent ext_proc. Die Normalisierung bewahrt das originale Common-Ereignis und verknüpft es mit dem getrennten Regelbeleg.

## Akzeptanzkriterien

Die beiden zulässigen Läufe müssen dieselben Bytes wie die Kontrolle liefern, ModSecurity-Regel 1100402 getrennt belegen, HTTP/1.1 mit Status 200 beenden und die Fixture-Ressourcen freigeben. Der überschreitende Lauf muss genau die vorherigen Zeilen behalten, den nativen Größenfehler im Dienstlog und den resultierenden gRPC-Fehler im Envoy-Log zeigen, HTTP 500 liefern und nach dem erwarteten Dienst-Exit alle Ressourcen freigeben. Die Request-URI bleibt unterhalb der Metadatengrenze. Das native Ereignis muss die Query-Redaktion zeigen.

Die Metadatenkürzungsprobe muss die verkürzte URI, das native Kürzungsflag und Regel 1100402 getrennt nachweisen. Belege mit dem alten 4096-Byte-Limit in jeder Wiederholung müssen bei der Validierung scheitern.

## Untersuchte Alternativen

Eine URI-Grenzprobe mit großem JSONL-Budget beansprucht die Ausgabegrenze nicht. Das Vermessen eines nativen Originalereignisses mit Wiederholungen an den benachbarten Byte-Grenzen ermöglicht die direkte Grenzprüfung.

## Implementierungsentscheidung

Vier getrennte Prüfungen starten den gepinnten Envoy und den nativen ext_proc-Dienst. Die private Fixture fixiert nur die Zeitquelle des Dienstes für deterministische native Ereignishashes. Die Kontrolle misst die längste Originalzeile einschließlich LF. Wiederholungen setzen die Konfiguration auf ein Byte darüber, exakt diesen Wert und ein Byte darunter.

## Geänderte Dateien und Tests

Die Envoy-Auditprobe, der Belegvalidator und die gezielten Python-Regressionen decken den Metadatenkürzungspfad und die tatsächliche JSONL-Ausgabegrenze ab. Die fünf gezielten Prüfungen umfassen die Ablehnung des alten, nicht beanspruchten 4096-Byte-Limits in jeder Wiederholung. Dieses EN/DE-Berichtspaar dokumentiert die Änderung und ihre Grenzen.

## Befehle und Ergebnisse

Die gezielte Python-Regression besteht fünf Prüfungen, darunter die Ablehnung von Belegen mit dem alten 4096-Byte-Limit in jeder Wiederholung. Eine native Ausführung maß ein Antwortheader-Ereignis mit 1300 Byte. Bei konfigurierten 1301 und 1300 Byte lag das vollständige Ereignis vor. Bei 1299 Byte wurde es abgewiesen. Die separate Metadatenkürzungsprobe bestand ebenfalls.

Die genauen Befehle und Laufpfade werden in der externen Evidenz des Auftrags geführt. Dieser Bericht beansprucht keine zusätzliche Ausführung.

## Sicherheitsauswirkung

Die Änderung schließt eine Lücke der Belegvalidierung. Sie verlangt unabhängige native Beobachtungen der Ausgabegrenze und der Regel, bevor der Auditfall akzeptiert wird. Eine Security-Remediation am Connector wird nicht beansprucht.

## Dokumentation und Runtime-Evidenz

Dieser deutsche Bericht und seine englische Begleitdatei dokumentieren die Auditkorrektur. Die nativen Grenzbeobachtungen und die separate Metadatenkürzungsprobe sind oben beschrieben. Sie belegen die ausgeführten Auditpfade; die vollständige kanonische Abnahme bleibt ausstehend.

## Nicht ausgeführte Prüfungen

Die endgültige kanonische Abnahme auf dem integrierten Stand und die zugehörigen Integrationsprüfungen stehen aus. Sie benötigen die freigegebenen Parent- und Framework-Revisionen sowie alle ursprünglichen 80 IDs.

## Einschränkungen und Restrisiko

Die Audit-Proben setzen die dienstgebundene Laufkennung im Parent ext_proc voraus. Zur endgültigen Abnahme gehören die freigegebenen Revisionen, die kanonischen 80 IDs und die Integrationsprüfungen. Gezielte Regressions- und Auditresultate schließen diese Abnahme nicht ab.

## Finaler Diff- und Review-Status

Die Dokumentationskorrektur richtet dieses Berichtspaar an den eingecheckten Framework-Templates aus. Diff-, Whitespace- und Secrets-Prüfung durch den Hauptagenten, Commit, CI und Pull-Request-Review gehören weiterhin zur Auslieferung.
