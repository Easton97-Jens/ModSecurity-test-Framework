# Native NGINX-Protokolltransaktionen an ihre Fall-ID binden

**Sprache:** Deutsch | [English](CR-20261212-nginx-protocol-transaction-identity.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-nginx-protocol-transaction-identity |
| Datum (UTC) | 2026-12-12 |
| Basisrevision | `791b980f3a8c2296565fdfc0c78d8da141be493a` |

## Motivation und Problemstellung

Jeder ausgewählte native Protokollfall startet einen eigenen NGINX-Prozess. Die Verbindungs- und Anfragezähler beginnen in jedem Prozess erneut. Der beobachtete TLS-H2-Lauf enthielt vierzehn Falltransaktionen mit nur zwei unterschiedlichen Transaktions-IDs.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind der native NGINX-Treiber für H2 und H3, die Korrelation von Access- und ModSecurity-Ereignissen sowie der Leser der aufbewahrten Protokollpakete.

## Akzeptanzkriterien

- Access- und ModSecurity-Ereignisse verwenden dieselbe Transaktions-ID mit Lauf- und Fallkennung.
- Der Leser weist IDs aus einem anderen Fall und IDs ohne Fallkennung zurück.
- Die bestehenden Protokoll-, Cleanup-, Provenienz- und Integritätsprüfungen gelten weiterhin.

## Untersuchte Alternativen

Ein laufweiter Zähler würde die Koordination der getrennten NGINX-Prozesse und eine zusätzliche Zuordnung zum ursprünglichen Fallinventar erfordern.

## Implementierungsentscheidung

Die Fall-ID aus dem Katalog geht in die konfigurierte Transaktions-ID ein. Die Access-Beobachtung wird an genau diesen Lauf, Fall, Verbindungszähler und Anfragezähler gebunden.

## Geänderte Dateien und Tests

Der Treiber erzeugt die fallbezogene ID. Der Protokollleser prüft die vollständige ID. Der Runner-Test versieht geänderte Fixtures mit neuen Prüfsummen und prüft die Ablehnung fremder und fehlender Fallkennungen.

Die Integrationsaktualisierung übernimmt Framework-Master `a6528e5adf0edba2809fba91601a121ff59c96d7` und erzeugt das konfliktbehaftete Spezialarchiv aus den zusammengeführten Quellen neu. Der Transportprüfer trennt Transaktionszuordnung, terminales Cleanup, kanonischen Ereignisabgleich, Sequenzmessungen sowie H2-Lebenszyklus- und Zählerprüfung in gezielte Hilfsfunktionen. Bedingungen, Fehlermeldungen, Reihenfolge und Abbruchverhalten bleiben erhalten. Die zwei redundanten `ContractError`-Einträge entfallen, weil `ValueError` diese Unterklasse bereits abfängt. Der Protokollleser verwendet eine gemeinsame Konstante für den bestehenden Allow-Anfragepfad.

## Befehle und Ergebnisse

Die fokussierten Suiten bestanden 63 Tests. Der H2-Allow-Nachweis prüft für jede Anfrage den originalen P4-Abschluss und genau ein terminales reguläres Cleanup. Der Transportprüfer bindet dieselben Transaktionen an kanonische Lebenszyklusereignisse und das Zählerinventar. Der Vorbereitungsrunner übernimmt die Fall-ID in die Konfiguration.

Für die Integrationsaktualisierung bestehen die erweiterten Runner- und Transportprüfer-Suiten 64 Tests sowohl mit dem ursprünglichen als auch mit dem umstrukturierten Prüfer. Die neue Regression prüft, dass ein fehlendes Zählerinventar bereits gemeldete Aktions- und Cleanup-Fehler in ihrer ursprünglichen Reihenfolge erhält. Die Herkunftsfehler-Regressionen prüfen sowohl `ValueError` als auch dessen Unterklasse `ContractError`. Diese Prüfungen nutzen die Framework-eigene Python-3.12.16-Umgebung mit expliziter Quellenbindung an den unveränderten Parent `2f74f9b1294aeb66b375c9b68b4b041a8ded4704`; sie sind Offline-Fixture-Prüfungen und keine nativen Hostbelege.

## Sicherheitsauswirkung

Die Fallkennung verhindert die fallübergreifende Wiederverwendung einer Transaktion als Beleg bei identischen Verbindungs- und Anfragezählern der Testprozesse.

## Dokumentation und Runtime-Evidenz

Die ursprünglichen nativen Pakete behalten ihre Revisionsbindung. Neu ausgeführte Profile erzeugen Transaktions-IDs mit Fallkennung.

## Nicht ausgeführte Prüfungen

Die abschließenden kanonischen H2-/H3-Profile benötigen die integrierte Framework-Revision mit ihrem offiziellen Parent-Pin.

Die Integrationsaktualisierung führt keine nativen Hosts erneut aus. Die gepinnten Python-3.15.1-CI-Prüfungen und die SonarQube-Cloud-Analyse des aktuellen Heads bleiben Auslieferungsschranken; die lokale Umstrukturierung behauptet nicht, dass gehostete Befunde bereits geschlossen sind.

## Einschränkungen und Restrisiko

Der eigenständige Hardening-Vertrag verlangt für jedes kanonische Transportergebnis weiterhin die wirksame Aktion und belegte Lebenszykluszähler.

## Finaler Diff- und Review-Status

Der Diff umfasst die Erzeugung und Prüfung der ID sowie gezielte Regressionstests.
