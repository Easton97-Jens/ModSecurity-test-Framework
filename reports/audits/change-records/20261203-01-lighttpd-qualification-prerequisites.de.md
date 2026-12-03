# Change Record

**Sprache:** [English](20261203-01-lighttpd-qualification-prerequisites.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-01-lighttpd-qualification-prerequisites |
| Datum (UTC) | 2026-12-03 |
| Framework-Basisrevision | 1b8a0905ea503240e471d5acece7e90890d4cfdf |

## Motivation und Problemstellung

Der Stock-Lighttpd-Runner verlangt eine unabhängig ausgestellte Betreiber-Attestierung mit 15 Feldern; die genaue Artefaktzusammenstellung für deren Prüfung erfolgte bisher manuell. Für den gepatchten H1-Host fehlen weiterhin eine geschützte Übergabe ausführbarer Build-/SDK-Artefakte und unabhängige Live-Provenienz der No-CRS-Regeln. Keine dieser Lücken erlaubt eine kanonische Abnahmebehauptung.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt die zwei Vorbereitungshilfen, fokussierte Tests und gepaarte Build-Dokumentation. Stock-Prüfmaterial bleibt von der Betreiber-Attestierung getrennt. Die gepatchte Übergabe ist ein Diagnose-Snapshot desselben Benutzers und erteilt keine Runtime-Zulassung. Parent-Produktcode, geschützter Supervisor, CI-Zulassung und MRTS bleiben unverändert.

## Akzeptanzkriterien

Der Stock-Export muss ein sauberes exaktes Parent-/Framework-/Gitlink-Paar an native Host-/Produkt-/Testmanifeste, Quell-/SDK-/Artefakt-Digests und Stock-Linkage binden, unsichere Pfade und unvollständige Ausgabe verwerfen und niemals eine Attestierung ausstellen. Die gepatchte Diagnose muss falsche Repositorywurzeln/Revisionen, Manifeste, Pfade und Digests verwerfen und alle Host-, Seal-, Live-Provenienz-, Runtime- und Abnahmeflags auf false setzen. Negativtests und EN/DE-Dokumentation müssen beide Fälle abdecken.

## Untersuchte Alternativen

Ein automatisches Ausstellen der Betreiber-Attestierung oder die Behandlung des gepatchten Diagnose-Snapshots als geschützter Runtime-Beleg würde die unabhängige Prüfgrenze überschreiten. Der reine Fixture-CI-Job hätte für einen Hostlauf keine Provenienz ausführbarer Build-/SDK-Artefakte. Diese Alternativen wurden verworfen.

## Implementierungsentscheidung

Der Stock-Exporter schreibt ein begrenztes Prüfpaket aus review.json, checksums.json, README.md und dem abschließenden Marker complete.json; sein Verifier verwirft fehlende oder veränderte Dokumente. Der Aufrufer wählt ein privates Elternverzeichnis; der Exporter besitzt den festen Kindnamen `stock-review`. Die Ausgabeerstellung nutzt Verzeichnisdeskriptoren ohne Symlink-Verfolgung, einen Identitätsvergleich des geöffneten Elternverzeichnisses und feste exklusive Dokumentnamen. Der gepatchte Helfer validiert native Core-, Host-, Modul-, Proxy- und ausgewählte SDK-Eingaben und schreibt ein ausdrücklich nur diagnostisches JSON-Dokument an einen neuen privaten Ort. Er prüft jeden geöffneten Vorfahrendeskriptor und die Identität des Ausgabe-Elternverzeichnisses vor der exklusiven Erstellung. Keiner der Helfer startet einen Host oder ruft den geschützten Supervisor auf.

## Geänderte Dateien und Tests

Die zwei Helfer und ihre fokussierten Tests liegen unter connector_suite; das gepaarte Lighttpd-Build-README beschreibt Aufruf und Grenzen. Das generierte Spezialtestarchiv wurde über seinen geprüften Generator für die neuen On-Demand-Definitionen aktualisiert. Im integrierten Framework-Worktree bestanden nach den Pfadhärtungen 23 Stock- und 18 gepatchte Handoff-Tests getrennt. Der gepatchte Helfer validierte außerdem einen bestehenden nativen Build auf dem älteren exakten Parent-/Framework-Paar 7c498c19/3d7ac066; sämtliche Runtime- und Abnahmeflags blieben false. Diese historische Diagnose begründet keinen aktuellen Hostnachweis.

## Befehle und Ergebnisse

Im integrierten Framework-Worktree liefen das Stock-Review-Unittest-Modul (23 Tests, PASS) und das gepatchte Handoff-Unittest-Modul (18 Tests, PASS). Der geprüfte Testarchiv-Generator aktualisierte nach dem CI-Befund die erhaltene On-Demand-Definitionsliste. Vollständiger Framework-Lint und Dokumentationsprüfungen bestanden auf dem vorigen PR-Head. Ein früherer exakter nativer Build wurde nur für den gepatchten Diagnose-Snapshot akzeptiert; kein Host wurde gestartet.

### Nacharbeit zur Master-Integration

Der PR enthält jetzt Framework-Master
`41550612021f2141d1c7b7a400299dd12a5a9e23`. Der einzige Mergekonflikt lag im
generierten Spezialtestarchiv, das mit dem kanonischen Generator neu erzeugt
wurde. Das aktive Inventar ist mit dieser Master-Revision identisch; an beiden
Lighttpd-Hilfsprogrammen war keine Quellkorrektur nötig. Alle 41 gezielten Tests
bestanden erneut unter Python 3.15.2, ebenso die Inventar-/Archiv- und
Framework-Vertragskatalogprüfungen. Das vorhandene Sonar-Ergebnis war null;
für diesen integrierten Head bleibt eine neue Cloud-Analyse erforderlich.
Der Nutzer hat lokales RTK und lokalen Sonar für die Nacharbeit ausgenommen.

## Sicherheitsauswirkung

Die Exporte verwerfen Symlinks, Hardlinks, unsicher beschreibbare Vorfahren, falsche Quellidentität und manipulierte Artefakte. Die gepatchte Root-Prüfung verlangt ausdrücklich, dass beide übergebenen Verzeichnisse Git-Repositorywurzeln sind. Dadurch sinkt das Risiko einer falschen Zuordnung von Prüfeingaben; die Prüfungen machen Dateien desselben Benutzers nicht unveränderlich und ersetzen keine unabhängige Betreiberprüfung.

## Dokumentation und Runtime-Evidenz

Keiner der Helfer startet einen Host. Stock braucht weiter eine unabhängige Betreiber-Attestierung und Belege des offiziellen Runners. Gepatchtes H1 braucht eine geschützte Übergabe ausführbarer Build-/SDK-Artefakte, einen unveränderlichen Seal, einen zulässigen privaten Namespace, unabhängige Live-Regelprovenienz und einen geschützten P1–P4-Beleg. Die bestehende ausfallsichere Provenienz-Sperre des Supervisors bleibt wirksam.

## Nicht ausgeführte Prüfungen

Ein positiver Stock-Export auf dem neuen committeten Parent-/Framework-Paar, gehostete CI und SonarCloud auf dem endgültigen PR-Head sind noch durch die koordinierende Aufgabe zu prüfen. Die wiederhergestellte Sonar-SSH-Bridge wurde für gebündelte Secrets-Scans genutzt; eine vollständige lokale Codequalitätsanalyse wird nicht behauptet. Die Grenze gegen Artefaktaustausch durch denselben Benutzer bleibt ausdrücklich bestehen.

## Einschränkungen und Restrisiko

Die unabhängig ausgestellte Stock-Attestierung und der geschützte gepatchte P1–P4-Runtime-Beleg fehlen weiterhin. Artefakte desselben Benutzers können nach dem Diagnose-Snapshot ausgetauscht werden; der Helfer versiegelt ausführbare Eingaben nicht.

## Finaler Diff- und Review-Status

Die fokussierte Quell- und Sicherheitsgrenzenprüfung fand eine Lücke bei verschachtelten Repositorywurzeln im gepatchten Helfer; sie wurde korrigiert, und der Negativtest bestand. Die erste PR-Analyse zeigte ein veraltetes generiertes Archiv sowie Wartbarkeits-/Pfad-Sink-Befunde. Die zweite PR-Analyse ließ fünf neue Issues offen: zwei Stock-Pfadtraversierungs-Signale, zwei Warnungen zu temporären Vorfahren und eine doppelte Bezeichnung. Die letzten drei führten zu einer exakten Komponentenprüfung für Sticky-Vorfahren und einer gemeinsamen Bezeichnung samt zwei neuen Negativtests. Eine unabhängige Quellprüfung fand keine erreichbare CLI-Traversierung durch die Stock-Senken. Um dem Aufrufer die Kontrolle über den letzten Schreibpfadteil zu entziehen, verlangt der Exporter nun das feste Kind `stock-review` und prüft einen falschen Namen negativ; frei wählbare private Elternverzeichnisse bleiben möglich. Keine private Pfadprüfung wurde gelockert. Den finalen gepaarten Diff, Dokumentationsprüfungen und Lieferstatus hält die koordinierende Aufgabe fest. Eine kanonische Lighttpd-Abnahme oder Master-Integration wird hier nicht behauptet.
