# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-transport-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-transport-evidence |
| UTC | 2026-12-11 |
| Framework-Basis | `8ecfbf2a` |

## Änderung

Fünfzehn NGINX-H1-Transportfälle haben jeweils einen eigenen Aufruf in der nativen Registry. Jeder Aufruf versiegelt Originalrequest, Originalantwort, Upstream-Beobachtungen, Ereignisstrom, Hostzugriffslog sowie Worker- und Cleanup-Belege. Der Leser bindet Ziel- und erfolgreiche Kontrollanfrage an denselben Lauf und prüft je Anfrage genau eine native Freigabe.

Der Beleg erfasst Hoststatus, den gegebenenfalls beim Client empfangenen HTTP-Status, die Vollständigkeit der Antwort und die unterbrochene Phase. Eine vollständige Fehlerantwort kann normales Cleanup haben. Eine HTTP-200-Antwort mit unvollständigem Framing bleibt als Unterbrechung erkennbar. Für Teil-Requestbodys sind ein tatsächlicher ModSecurity-Append und eine phasengenaue Cancellation vor dem Cleanup erforderlich.

## Prüfung

Die ursprünglichen Hostläufe führten alle 15 Fälle aus. Zwölf erfüllten die Prüfung im nativen Evidenzleser. Bei den drei Body-Abbrüchen fehlte ein Append vor der Cancellation. Der Parent-Entwicklungsbuild mit libModSecurity 3.0.17 lieferte den Body-Beleg und zeigte intern 400/408 bei leerem HTTP-Datenstrom zum Client.

No-CRS-Katalog, nativer Leser und generiertes Inventar werden separat geprüft. Der Parent-Gitlink und die offizielle Full-Lifecycle-Abnahme haben eigene Prüfungen.
