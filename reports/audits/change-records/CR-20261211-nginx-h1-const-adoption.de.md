# Change Record

**Sprache:** [English](CR-20261211-nginx-h1-const-adoption.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261211-nginx-h1-const-adoption |
| UTC | 2026-12-11 |
| Framework-Basis | `c8730aaf` |

## Motivation und Problemstellung

Die NGINX-Strukturprüfung für den begrenzten Pfad vor dem Header-Commit prüft den begutachteten Funktionskörper und seine Deklaration. Der Parent behebt Sonar-Regel C:S995 mit einem schreibgeschützten Request-Zeiger.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die NGINX-Common-Strukturprüfung und ihren Regressionstest.

## Akzeptanzkriterien

Beide geprüften Deklarationen verlangen denselben begrenzten First-Chain-Code und liefern identische Prüfergebnisse.

## Untersuchte Alternativen

Eine breite Mustersuche würde den Schutz für die Längenberechnung und die Behandlung des tatsächlichen Endes schwächen. Die Implementierung verwendet eine genaue Ersetzung der Deklaration.

## Implementierungsentscheidung

Leite die schreibgeschützte Deklaration aus dem geprüften Funktionsmuster ab. Prüfe den vorhandenen Funktionskörper nach Erkennung einer der beiden genauen Signaturen.

## Geänderte Dateien und Tests

Die Prüfung akzeptiert am Request-Argument zusätzlich `const`. Der Regressionstest führt beide Formen aus und vergleicht ihre Ergebnisse.

## Befehle und Ergebnisse

Der gezielte Python-Test auf dem exakten Parent-Kandidaten für #520 bestand. Die Live-Strukturprüfung akzeptierte die Parent-Folgeänderung mit schreibgeschütztem Parameter.

## Sicherheitsauswirkung

Für beide Signaturen gelten dieselben Bedingungen für Länge, Abschluss und Streaming.

## Dokumentation und Runtime-Evidenz

Die Änderung betrifft die NGINX-Quellprüfung. Die Parent-Änderung hat eigene Build- und Laufzeitprüfungen.

## Nicht ausgeführte Prüfungen

Der offizielle Parent-Folgestand wird nach Integration des zugehörigen Framework-Gitlinks separat geprüft.

## Einschränkungen und Restrisiko

Die Strukturprüfung bindet die begutachtete begrenzte P4-Implementierung.

## Finaler Diff- und Review-Status

Der zweisprachige Change Record begleitet den Framework-PR.
