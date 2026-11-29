# Änderungsnachweis für den privaten NGINX-Ergebnisstream

[English](20261129-04-nginx-private-result-stream.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-04-nginx-private-result-stream |
| UTC-Datum | 2026-11-29 |
| Framework-Basis | 75f6cad7a326d0f44825589056bc7d040fcf4bae |

## Motivation und Problemstellung

Im nativen Lifecycle legte der reguläre NGINX-Harness den Ergebnisstream mit Modus `0644` an. Zehn Configtest-Resultate erreichten diesen Stream. Die Auswahl nativer Operationen brach danach ab, weil die vorhandene Dateiprüfung den Zugriff auf den Eigentümer beschränkt.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Framework-NGINX-Harness initialisiert den Ergebnisstream für die nativen Operationen. Der Dispatcher prüft die Datei vor dem Anhängen weiterer Ergebnisse.

## Akzeptanzkriterien

Lege den regulären Ergebnisstream auch bei der üblichen Shell-Umask mit Modus `0600` an. Erhalte die Rechte der Workerprojektion und die Dateiprüfungen des nativen Dispatchers.

## Untersuchte Alternativen

Eine restriktive Umask für den vollständigen Lifecycle würde die Rechte der Worker-Verzeichnisse ändern.

## Implementierungsentscheidung

Beschränke die Zugriffsrechte, wenn der Harness den gemeinsamen Ergebnisstream initialisiert. Die Beschränkung gilt für diese Datei.

## Geänderte Dateien und Tests

Der reguläre NGINX-Harness und der Vertragstest des nativen Dispatchers decken Initialisierung und Anhängen ab.

## Befehle und Ergebnisse

Das Stage-Stderr des Original-Lifecycles belegte die Ablehnung durch die vorhandene Dateiprüfung. Dreizehn Dispatchertests bestanden. Die Regression prüft Erzeugung, Ersatz einer allgemein lesbaren Datei oder eines Alias, Prozess-Umask und natives Anhängen. Shell-Syntax und Diff-Prüfung bestanden.

## Sicherheitsauswirkung

Nur der Eigentümer kann den Stream ab seiner Erzeugung lesen und schreiben. Der Dispatcher weist unsichere Eingabedateien weiter ab.

## Dokumentation und Runtime-Evidenz

Der native Lifecycle meldet die erreichte Stufe und das revisionsgebundene Ergebnis des jeweiligen Laufs.

## Nicht ausgeführte Prüfungen

Der fokussierte Test untersucht die Dateiverarbeitung von Runner und Dispatcher.

## Einschränkungen und Restrisiko

Die Ergebnisse nativer Operationen erfordern einen vollständigen Hostlauf und kanonische Validierung.

## Finaler Diff- und Review-Status

Isolierter Framework-Folgecommit für PR #197.
