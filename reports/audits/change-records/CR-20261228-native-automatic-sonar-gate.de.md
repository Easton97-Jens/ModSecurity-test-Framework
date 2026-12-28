# Change Record: Vertrag für natives Automatic-Analysis-Gate

**Sprache:** [English](CR-20261228-native-automatic-sonar-gate.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261228-native-automatic-sonar-gate |
| Datum (UTC) | 2026-12-28 |
| Basisrevision | `7014c18a4180ed95f6451ce1f0856a998fc0d589` |

## Motivation und Problemstellung

Der manuelle Scanner des nativen Projekts kollidiert mit dessen aktivierter Automatic Analysis. Der Maintainer wählt ausdrücklich deren Erhalt mit Gate-Prüfung für genau den ausgewählten Commit. Der geschlossene native Workflow-Vertrag des Frameworks verwirft die Änderung korrekt, bis ein getrennt geprüfter Vertrag vorliegt.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene Workflow-Validierung, eine geprüfte YAML-Fixture und gezielte Spezialregressionen. Parent-Produktcode, Parent-Pins und MRTS liegen außerhalb dieses Diffs. Der Parent-Workflow bleibt eine getrennte Lieferabhängigkeit.

## Akzeptanzkriterien

Unveränderten geprüften Scanner und exakt geprüften Automatic-Gate-Workflow akzeptieren. Änderungen an Quellenbindung, master-Dispatch, Berechtigungen, Endpunkt, Zeitlimit, Revisionsabgleich und Analyse-ID-Bindung verwerfen. Erfolgs- und Fehlerpfade mit isolierten synthetischen API-Antworten prüfen. Exakte Projekteigenschaften und Standardinventar erhalten.

## Untersuchte Alternativen

Abschalten von Automatic Analysis würde den gewählten Servicemodus ändern. Ignorieren des Strukturhashes oder Akzeptieren beliebiger API-Skripte würde den geschlossenen Vertrag öffnen. Beides wird verworfen. Eine zweite geschlossene Workflow-Identität erhält den bisherigen Scanner-Vertrag.

## Implementierungsentscheidung

Strukturhash des Automatic-Gates samt einzelner Checkout-Action ergänzen. Alle übrigen Workflow-Bytes bleiben nach der vorhandenen Normalisierung kanonischer Action-Wartung gebunden. Die geprüfte Fixture enthält die Helfer vollständig im YAML. Öffentliche reine Leseanfragen verlangen eine Analyse mit genau der Revision und ein OK-Gate mit vorhandenen OK-Bedingungen.

## Geänderte Dateien und Tests

test_ci_security_workflows.py ändern; geprüfte native_automatic_sonar_gate.yml-Fixture und test_native_automatic_sonar_gate.py ergänzen. Dazu das Profil-Dokupaar und dieses Record-Paar aktualisieren. Die beiden bestehenden Inventar-/Archivmetadaten werden mit ihren offiziellen Werkzeugen abgeleitet. Spezialprüfungen decken 17 API-Szenarien, zwölf geschlossene Mutationen und vier bisherige Scanner-Vertragsmethoden ab. Die Standardauswahl bleibt bei 50 Ausführungen / 60 Fällen; drei neue Spezialistendefinitionen bleiben archiviert und benötigen explizite Auswahl.

## Befehle und Ergebnisse

Mit explizitem nativen Kandidatenkontext und ON_DEMAND_TESTS=1 meldet python -B -m unittest modsecurity_connector_tests.test_native_automatic_sonar_gate -v zunächst genau einen erwarteten Fehler des geschlossenen Vertrags; die API-Szenarien bestehen bereits. Die finale kombinierte Auswahl dieses Moduls und modsecurity_connector_tests.test_ci_security_workflows.NativeCppSonarContractTests besteht mit sieben Methoden, Exit 0. Ein früherer singulärer Legacy-Klassenname bleibt als Auswahlfehler erhalten. update-inventory-bindings.py --apply ändert genau einen vorhandenen Quellhash; update-test-archive.py leitet das zugehörige Archiv und drei Spezialistendefinitionen ab. Beide --check-Modi bestehen. Ein unabhängiger Vergleich belegt identische Standardselektoren und übrige Inventardaten. Beide Record-Prüfer bestehen; Framework-Links und 96 Sprachpaare bestehen. Der vollständige native Kandidatenbefehl make --no-print-directory quick-check mit explizitem PYTHON, PYTHON_BASE und FRAMEWORK_ROOT endet mit Exit 0. Optionale NGINX-/HAProxy-C17-Hostkompilierung bleibt in diesem Lint-Kontext BLOCKED. Frühere verworfene Source-/Metadaten- und Windows-Archiv-Dateimodus-Aufbauten bleiben dokumentiert; ausschließlich aufgabeneigene Dateimodi wurden auf 0644 zurückgeführt.

## Sicherheitsauswirkung

Keine Gate-Schwellen, Befunde, Serviceeinstellungen oder Runtime-Schutzmaßnahmen ändern sich. Der neue Pfad liest feste öffentliche HTTPS-API-Endpunkte ohne Token, verwirft Redirects, bindet die Analyse-ID an die ausgewählte Revision und scheitert bei fehlenden, abgelehnten oder abgelaufenen Ergebnissen. Der bisherige authentifizierte Scanner bleibt ausschließlich unter seinem vorhandenen geschlossenen Vertrag zulässig.

## Dokumentation und Runtime-Evidenz

Dies ist Framework-Validierungsnachweis. Keine Connector-Runtime-, Last-, Stabilitäts- oder Produktionsabnahme wird beansprucht. Parent-Dokumentation und Workflow werden getrennt geliefert. Keine privaten Rohlogs oder Schlüsselwerte werden aufgenommen.

## Nicht ausgeführte Prüfungen

Gehostete aktuelle Head-CI und der tatsächliche Parent-Master-Dispatch stehen aus. Letzterer benötigt getrennte Framework-Vertragsübernahme, offiziellen Parent-Pin-Handoff und Parent-Workflow. Für eine Validierungsvertragsänderung wurde keine zusätzliche Host-Runtime-Kampagne ausgeführt.

## Einschränkungen und Restrisiko

Die öffentliche Projekt-API ist ausdrückliche Voraussetzung. Geänderte Sichtbarkeit, fehlende Analyse oder nicht verfügbare API lassen die Prüfung scheitern. Öffentlicher aktueller Master und Abhängigkeitspins ändern sich durch diesen Framework-Patch nicht. Framework-Integration und offizieller Parent-Pin-Handoff bleiben getrennte freizugebende Aktionen.

## Finaler Diff- und Review-Status

Neun beabsichtigte Dateien: Validator, Fixture, Spezialtest, zwei abgeleitete Metadatendateien, Profil-Dokupaar und dieses Record-Paar. Quelländerungen und exakter Umfang generierter Metadaten sind geprüft; Whitespace-Prüfungen bestehen. Lokale Validierung besteht im oben benannten Umfang. Finale Staging-Pfadprüfungen erfolgen vor Veröffentlichung; gehostete aktuelle Head-CI bleibt Voraussetzung für verifizierte Lieferung. Keine Produkt-Pins oder MRTS-Änderungen.
