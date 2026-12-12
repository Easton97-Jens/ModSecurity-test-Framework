# NGINX-Verbindungsnummern aus der QUIC-Projektion heraushalten

**Sprache:** [English](CR-20261212-nginx-quic-evidence-identity.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-nginx-quic-evidence-identity |
| Datum (UTC) | 2026-12-12 |
| Basis-Revision | `6a0e4037c009ad9970676a0c2d4eec7809eb2a7e` |

## Motivation und Problemstellung

Auf integriertem Parent `dae4edfa` und Framework-Pin `b24dbe79` erzeugte der native Runner acht erfolgreiche H3-Ausführungen. Der kanonische Leser verwarf ihre Fallzeilen. Die Projektion übernahm die prozesslokale NGINX-Nummer `nginx-<number>` aus dem nativen Ereignis in das Feld für die QUIC-Verbindungskennung.

## Implementierungsentscheidung und Begründung

Bei verifizierter NGINX-QUIC-Evidenz bleibt das optionale kanonische Feld leer, wenn sein Ursprung die NGINX-Hostnummer ist. Die behaltenen nativen Ereignisse enthalten die ursprüngliche Nummer. Das validierte Paketbündel liefert gehashte QUIC-Metadaten. Die unabhängigen Kennungsprüfungen verwerfen weiterhin rohe QUIC-Kennungen.

## Akzeptanzkriterien

- Jedes H3-Original erneut öffnen und die kanonische Projektion ohne Hostnummer bestätigen.
- Native Originalereignisse und gehashte Paketbelege erhalten.
- Negativkontrollen zu Fallback, Auswahl und Belegänderungen erhalten.

## Geänderte Dateien

Kanonischer No-CRS-Leser, NGINX-Protokoll-Fixtures, Inventarbindungen und generiertes Spezialtestarchiv.

## Ausgeführte Befehle

Alle acht H3-Originale wurden mit dem Entwicklungsleser erneut geprüft. Die fokussierte Suite führte 51 Tests aus. Eine Make-Fixture erreichte dabei das bestehende Limit von 30 Sekunden und bestand bei der gezielten Wiederholung innerhalb desselben Limits. Inventar- und Archivgeneratoren sowie ihre `--check`-Aufrufe bestanden.

## Security-Auswirkung

Das kanonische Feld verwendet das bestehende Format für QUIC-Kennungen. Die Projektion behandelt die prozesslokale NGINX-Nummer als Hostmetadatum.

## Runtime-Evidence

Client-, Host- und Paketoriginale stammen vom exakten veröffentlichten Parent mit gepinntem Framework. Der Entwicklungsleser bestätigt acht projizierte Fallzeilen. Das ursprüngliche Paket und sein Abnahmestatus bleiben erhalten.

## Bekannte Einschränkungen

Der aktuelle kanonische Runner deckt acht der 17 H3-spezifischen Katalogfälle ab. Die Prüfungen der erweiterten Vorbereitungsbelege folgen ihrem eigenen Vertrag.

## Verbleibende Risiken

Für das offizielle Ergebnis stehen exakte CI, Framework-Integration, der separate Parent-Pin und ein frischer kanonischer H3-Lauf aus.

## Nicht ausgeführte Prüfungen mit Begründung

Ein H3-Vollauf auf dem final integrierten Paar benötigt den offiziellen Pin. Der vorgeschlagene Leser wurde anhand der vorhandenen quellgebundenen Originale geprüft.

## Finaler Diff- und Review-Status

Die Änderung ist auf das begrenzte NGINX-Hostnummerformat und die zugehörigen Regressionen zugeschnitten. Die übrigen Fixtures verwenden aktuelle Auswahlzahlen und eine explizite Connector-Identität.
