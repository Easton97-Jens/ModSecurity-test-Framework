# Native JSONL-Ausgabegrenze von Envoy nachweisen

**Sprache** | [English](CR-20261212-envoy-json-writer-budget.md)

## Identität

| Feld | Wert |
| --- | --- |
| Änderungs-ID | CR-20261212-envoy-json-writer-budget |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `39910a65f76b23368918394e27cac6f9e79ac17c` |

## Problem und Abnahmekriterien

`event_metadata_truncation` verlangt eine tatsächlich verkürzte URI, das native Kürzungsflag und ModSecurity-Regel 1100402. `event_json_limit` verlangt reguläres HTTP 200 im erfolgreichen Zweig und einen Beleg an der konfigurierten Byte-Grenze des JSONL-Writers. Eine URI-Grenzprobe mit großem Ausgabepuffer erreicht diese Ausgabeschranke nicht.

## Umsetzung und Belege

Vier getrennte Prüfungen starten den gepinnten Envoy und den nativen ext_proc-Dienst. Die private Fixture fixiert nur die Zeitquelle des Dienstes für deterministische native Ereignishashes. Die Kontrolle misst die längste Originalzeile einschließlich LF. Wiederholungen setzen die Konfiguration auf ein Byte darüber, exakt diesen Wert und ein Byte darunter.

Die beiden zulässigen Läufe müssen dieselben Bytes wie die Kontrolle liefern, ModSecurity-Regel 1100402 getrennt belegen, HTTP/1.1 mit Status 200 beenden und die Fixture-Ressourcen freigeben. Der überschreitende Lauf muss genau die vorherigen Zeilen behalten, den nativen Größenfehler im Dienstlog und den resultierenden gRPC-Fehler im Envoy-Log zeigen, HTTP 500 liefern und nach dem erwarteten Dienst-Exit alle Ressourcen freigeben. Die Request-URI bleibt unterhalb der Metadatengrenze. Das native Ereignis muss die Query-Redaktion zeigen.

## Befehle und Ergebnisse

Die gezielte Python-Regression besteht fünf Prüfungen, darunter die Ablehnung von Belegen mit dem alten 4096-Byte-Limit in jeder Wiederholung. Eine native Ausführung maß ein Antwortheader-Ereignis mit 1300 Byte. Bei konfigurierten 1301 und 1300 Byte lag das vollständige Ereignis vor. Bei 1299 Byte wurde es abgewiesen. Die separate Metadatenkürzungsprobe bestand ebenfalls.

## Integration und verbleibende Prüfungen

Die Audit-Proben setzen die dienstgebundene Laufkennung im Parent ext_proc voraus. Die Normalisierung bewahrt das originale Common-Ereignis und verknüpft es mit dem getrennten Regelbeleg. Zur endgültigen Abnahme gehören die freigegebenen Revisionen, die kanonischen 80 IDs und die Integrationsprüfungen.
