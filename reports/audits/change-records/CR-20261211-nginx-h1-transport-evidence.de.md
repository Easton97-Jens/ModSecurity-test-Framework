# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-transport-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-transport-evidence |
| UTC | 2026-12-11 |
| Framework-Basis | `8ecfbf2a` |


## Motivation und Problemstellung

Für fünfzehn NGINX-H1-Transportfälle waren reproduzierbare native Aufrufe und Belege für Transportursache, betroffene Phase, Clientantwort und Transaktionsabschluss erforderlich.

## Betroffene Komponenten und Sicherheitsgrenzen

No-CRS-Katalog, Register nativer Aufrufe, Transporttreiber, Evidenzleser, Schemas und generiertes Inventar binden lokale Hostbelege an die ausgewählten Quellrevisionen.

## Akzeptanzkriterien

Jeder Aufruf erhält Originalrequest und Originalantwort, Upstream-Beobachtungen, native Ereignisse, Zugriffslog, Workerrollen und Cleanup. Der Leser korreliert Ziel- und erfolgreiche Kontrollanfrage und prüft je Anfrage genau eine native Freigabe.

## Untersuchte Alternativen

Der HTTP-Status allein belegt weder Antwortvollständigkeit noch Phasenabschluss oder Ressourcenfreigabe. Der Leser verwendet deshalb Clientmessungen zusammen mit nativen und Hostbelegen.

## Implementierungsentscheidung

Fünfzehn NGINX-H1-Transportfälle haben jeweils einen eigenen Aufruf in der nativen Registry. Der geteilte Requestbody-Marker und drei lokale begrenzte P4-Deny-Fälle ergänzen vier weitere Aufrufe. Jeder Aufruf versiegelt Originalrequest, Originalantwort, Upstream-Beobachtungen, Ereignisstrom, Hostzugriffslog sowie Worker- und Cleanup-Belege. Der Leser bindet Ziel- und erfolgreiche Kontrollanfrage an denselben Lauf und prüft je Anfrage genau eine native Freigabe.

Der Beleg erfasst Hoststatus, den gegebenenfalls beim Client empfangenen HTTP-Status, die Vollständigkeit der Antwort und die unterbrochene Phase. Eine vollständige Fehlerantwort kann normales Cleanup haben. Eine HTTP-200-Antwort mit unvollständigem Framing bleibt als Unterbrechung erkennbar. Für Teil-Requestbodys sind ein tatsächlicher ModSecurity-Append und eine phasengenaue Cancellation vor dem Cleanup erforderlich.

## Geänderte Dateien und Tests

Transporttreiber und Leser erweitern Dispatch, Katalog und Schemas auf 70 geschlossene Aufrufe. Gezielte Tests prüfen Belegbindung, Eingangsbarrieren, Originalereignis-Zuordnung und ungültige Evidenz.

## Befehle und Ergebnisse

Die ursprünglichen Hostläufe führten alle 15 Fälle aus. Zwölf erfüllten die Prüfung im nativen Evidenzleser. Bei den drei Body-Abbrüchen fehlte ein Append vor der Cancellation. Der Parent-Entwicklungsbuild mit libModSecurity 3.0.17 lieferte den Body-Beleg und zeigte intern 400/408 bei leerem HTTP-Datenstrom zum Client.

No-CRS-Katalog, nativer Leser und generiertes Inventar werden separat geprüft. Der Parent-Gitlink und die offizielle Full-Lifecycle-Abnahme haben eigene Prüfungen.

## Sicherheitsauswirkung

Die Belegprüfung erhält Fall- und Revisionsbindung, Digests der Originalartefakte, begrenzte Erfassung und native Workerprüfungen. Ein Teil-Requestbody-Abbruch erfordert tatsächlichen Engine-Eingang vor der Clientaktion.

## Dokumentation und Runtime-Evidenz

Der zweisprachige Change Record beschreibt die Entwicklungsevidenz. Originalbelege bleiben ihren Fall-IDs und gemessenen Buildrevisionen zugeordnet.

## Nicht ausgeführte Prüfungen

Die vollständige gepinnte H1/H2-Lifecycle-Abnahme und der Transport-Hardening-Bericht stehen aus.

## Einschränkungen und Restrisiko

Parent-Produktänderungen, Framework-Gitlink und offizielle Full-Lifecycle-Abnahme brauchen ihre eigene Integration und Prüfung. Die Entwicklungsbelege ersetzen das gepinnte Endergebnis nicht.

## Finaler Diff- und Review-Status

Framework-PR #250 ist für CI am aktuellen Head und Review geöffnet. Der zweisprachige Bericht folgt dem Überschriftenvertrag des Repositorys.
