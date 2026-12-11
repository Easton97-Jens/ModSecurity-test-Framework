# Envoy-P2-Split prüfen

**Sprache** | [English](CR-20261211-envoy-p2-split-receipt.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-envoy-p2-split-receipt |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |

## Motivation und Problemstellung

Die ausgewählte P2-Fixture braucht einen Beleg, dass der vollständige Marker mehrere nichtleere native Body-Callbacks durchlaufen hat.

## Betroffene Komponenten und Sicherheitsgrenzen

Privates Envoy-Loopback-TLS, originale Host-Abschlussbelege und Common-Ereignisse, versiegelte Quellen und kanonische Normalisierung.

## Akzeptanzkriterien

Die exakte Fixture in zwei Schreibvorgängen senden. Nichtleere native Callbacks, Regel 1100101, HTTP 403 und Cleanup verlangen. Aufbewahrte Belege vor der Annahme der Fallzeile erneut öffnen.

## Untersuchte Alternativen

Zeitlich getrennte Client-Schreibvorgänge belegen die native Callback-Grenze nicht.

## Implementierungsentscheidung

Den nativen Callback-Zähler und den vollständigen Fixture-Digest an den originalen Regeltreffer binden. Abgeleitete Prüfbytes separat ausweisen. Fehlt der native Zähler, schlägt der ausgewählte Fall nach Erhebung der verfügbaren Fixture- und Cleanup-Belege fehl.

## Geänderte Dateien und Tests

P2-Runner, Protokoll-Dispatcher, Evidenzvertrag, Fallnormalisierung und Schema sowie Regressionstests für die Wiederöffnung.

## Befehle und Ergebnisse

Die fokussierten Reader-, Katalog- und Inventarprüfungen sowie die native Fixture mit Envoy 1.40.2 wurden ausgeführt. Der Kandidat protokollierte die 26 Byte in zwei nichtleeren Callbacks. Der Client erhielt HTTP 403.

## Sicherheitsauswirkung

Begrenzte Zähler, Digests und das unveränderte Originalereignis aufbewahren. Die Fallzeile bleibt bei fehlendem Zähler ausgewählt.

## Dokumentation und Runtime-Evidenz

Der native Hostbeleg ist an die exakten Parent- und Framework-Quellen sowie den P2-Abschlussbeleg gebunden.

## Nicht ausgeführte Prüfungen

Die Vollabnahme des Connectors und die Auslieferung erhalten eigene Nachweise.

## Einschränkungen und Restrisiko

Die P2-Split-Aussage braucht einen Producer mit dem Zähler nichtleerer Callbacks.

## Finaler Diff- und Review-Status

Die Änderung akzeptiert eine nachgewiesene Ausführung der bestehenden P2-Fixture. Die SonarCloud-Nachbesserung trennt P2-Bundle-Zulassung und kanonische Projektion in eigene Funktionen und benennt den Fixture-Content-Type einmal. Die Prüfungen und Evidenzfelder gelten weiter.
