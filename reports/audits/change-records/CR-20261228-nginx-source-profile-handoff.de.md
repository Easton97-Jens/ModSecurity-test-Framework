# Change Record: Quellprofil- und Publisher-Übergaben der nativen CI

**Sprache:** [English](CR-20261228-nginx-source-profile-handoff.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261228-nginx-source-profile-handoff |
| Datum (UTC) | 2026-12-28 |
| Basis-Revision | `fbc096df8a2ff9b78371b8d189579d3400f1bd1d` |

## Motivation und Problemstellung

Der offizielle native Update-PR baut NGINX, verliert aber CONNECTOR_TEST_SOURCE_PROFILE an der späteren env-i-Grenze. Dadurch werden Legacy-Quellen gewählt und das Inventar vor dem Start der Hostfälle verworfen. Eine getrennt geprüfte native Publisher-Korrektur benötigt außerdem genaue Quellprofilzulassung, während der offizielle Pin-Handoff noch den alten Master verwendet.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigenes Exact-Head-Composite, bestehende Vertragstests, zwei explizite Spezialisten, offiziell abgeleitete Metadaten und gepaarte Dokumentation. Native Publisher-Implementierung und Pins werden getrennt geliefert. MRTS bleibt schreibgeschützt im organisatorischen Sinn. Umgebungsisolation, Quellenzulassung, genaue Revision, Worker-Identität, private Wurzel, Zwei-Fall-Auswahl und bestehende PR-Identitätskontrollen bleiben durchgesetzt.

## Akzeptanzkriterien

native-cpp, default und ungesetzten Aufrufer durch den tatsächlichen bereinigten Shellblock und genau eine CLI-Option erhalten. Kanonische Auswahl aus 50 Ausführungen/60 Fällen und exakte Quellenmengengleichheit bewahren. In native-cpp ausschließlich den bestehenden nativen Publisher und seine Korrektur aus vier Dateivariablenverwendungen zulassen; im Default-Profil nur den ursprünglichen Parent-Publisher-Digest erhalten. Teilumbenennung, andere Ausgabewurzel, entfernte Identitätswiederholung und Zugangsdatenpersistenz verwerfen.

## Untersuchte Alternativen

Profilableitung aus fehlenden Dateien würde dem ausdrücklichen Vertrag widersprechen. Vollständige Umgebungsvererbung oder entfernte Quellprüfungen würden Isolation beziehungsweise Zulassung ändern. Die gewählte Korrektur übergibt das bestehende Profil ausdrücklich über die vorhandene Grenze.

## Implementierungsentscheidung

Bestehendes Profil zu env -i und explizite Option --source-profile ergänzen. Einen veralteten strikten Test mit dem unveränderten kanonischen Abschluss aus sechzehn NGINX-Quellen abgleichen. Bisherigen Parent-Publisher-Digest erhalten und zwei getrennt gepinnte native Digests nur für native-cpp ergänzen; sonstige Normalisierung und Vertragsprüfungen bleiben unverändert. Zwei neue On-Demand-Spezialisten führen die versionierte Shell über synthetische Beobachtungsendpunkte aus, einschließlich zwölf Publisher-Verhaltenserwartungen. Diese Regressionen ändern keine echten PRs und starten keinen WAF-Host.

Der erste gehostete Linter verwirft das geänderte Composite gegenüber seiner unveränderlichen Migrationsquelle. Die Korrektur wird über den vorhandenen Mechanismus REVIEWED_CURRENT_SOURCE_AMENDMENTS registriert: Basis 2fbf70e6497ca8d7b11ff322b8ccc8a17216db95b3d085d1b254e53c2a9dc0d5 erhalten und ausschließlich aktuellen Stand c13703fa02ee4f00d9f86df2d959a8c633e2f98240123cd386aefa18dc33111e zulassen. Ein Bytevergleich belegt, dass das Entfernen der zwei ergänzten Profilzeilen exakt die Basis wiederherstellt. Die bestehende geschlossene Änderungstabellen-Regression wird erweitert; ihre Falschbasis-Prüfung deckt auch diesen Eintrag ab. Kein Registerpfad, unveränderlicher Lock oder Authentifizierungsvertrag wird ausgenommen.

## Geänderte Dateien und Tests

Dreizehn Framework-Pfade: Composite-Action; exakte aktuelle Quelländerungszulassung mit bestehender Migrationsanker-Regression; vorhandene NGINX- und CI-Security-Vertragstests; zwei neue Spezialistenmodule; zwei offiziell generierte Metadatendateien; gepaarte Anleitung zum nativen Profil; dieses Change-Record-Paar. Standard-Fallselektoren und Inventarstruktur bleiben unverändert. Generatoren aktualisieren ausschließlich zwei bestehende geänderte Testquellbindungen und archivieren drei neue explizite Spezialistenmethoden.

Das Archiv aktualisiert zusätzlich den bestehenden Framework-Quellhash des Migrationsankertests; seine Definitionen, Selektoren und sämtliche Standardfälle bleiben unverändert.

## Befehle und Ergebnisse

Mit explizitem nativem a54bd69- und Framework-fbc096d-Entwicklungskontext samt geprüften Änderungen besteht die kanonische Validierung v5 alle 36 explizit ausgewählten Methoden (drei NGINX-Module, Publisher-Dateispezialist und vorhandenes Local-Git-/Identitätsmodul). Enthalten sind drei NGINX-Aufrufer, zwölf Publisher-Verhaltenserwartungen und vier abgewiesene Publisher-Mutationen. Beide offiziellen Metadaten-Check-Modi bestehen. Der vollständige native Kandidatenbefehl make quick-check endet mit Exit 0. Ein unabhängiger Vergleich kanonischer Staging-Bytes belegt genau zwei bestehende Quellhashänderungen, unveränderte Inventarstruktur/Selektoren und 50 Ausführungen/60 Fälle sowie drei neue archivierte On-Demand-Methoden. Ein getrenntes verschachteltes fbc096d-Worktree stellt ausschließlich relative Dokumentationsziele bereit; der aufgezeichnete native Gitlink bleibt unverändert. Frühere fehlgeschlagene Einrichtungs- und Testmutationsversuche bleiben privat erhalten, einschließlich fehlender verschachtelter Dokumentationsziele und Windows-/Git-Zeilenenddrift. Finale gepaarte Dokumentation, begrenzter Secrets-Scan und Staging-Pfadkontrolle werden vor Veröffentlichung wiederholt.

Gehosteter Linter 52295128414 scheitert nach erfolgreichen Inventar-/Archivprüfungen am eingefrorenen NGINX-Quellhash. Die getrennte Prüfung kanonischer Common-Pins und der vollständige eigenständige ci/tools/safe-make.sh-lint enden beide mit Exit 0. Letzterer umfasst bestehende exakte Änderungs-/Falschbasis-Regressionen, Komponentenherkunft, API-/Workflow-Verträge, 96 Dokumentationspaare und Aktualität der Coverage-Zusammenfassung. Finale Metadaten-, Sprachpaar-, Staging-Umfangs- und begrenzte Secrets-Prüfungen werden für die Korrektur wiederholt.

Nach der Ankertabellenerweiterung aktualisiert der offizielle Archivgenerator genau einen zusätzlichen bestehenden Framework-Testquellhash. Der unabhängige Staging-Vergleich prüft auch dieses exakte Staging-Blob; keine weiteren Archivstruktur-, Methodenzahl- oder Auswahländerungen werden zugelassen.

Der gehostete Python-Qualitätslauf 52301106910 verlangt den deterministischen Umbruch des langen Änderungstabellenschlüssels. Gepinnter Ruff-Check und format --check bestehen nach dieser einen Formatkorrektur. Ein unabhängiger Vergleich belegt den identischen AST des gesamten Testmoduls gegenüber seiner veröffentlichten Fassung vor dem Umbruch. Der offizielle Generator aktualisiert denselben bestehenden Archiv-Quellhashslot; Definitionen und Auswahl bleiben unverändert.

## Sicherheitsauswirkung

Der Maintainer hat die Veröffentlichung der geprüften nativen Publisher-Korrektur ausdrücklich freigegeben; deren Advisory bleibt privat. Das Framework lässt nur exakte profilspezifische Publisher-Bytes zu und erhält Token-, Rechte-, Identitäts-, Draft-, Marker-, Revisions- und Gate-Prüfungen. Die NGINX-Regression belegt das Fehlen einer fremden geerbten Variablen. Keine Zugangsdaten, privaten Logs oder Advisory-Details sind enthalten.

## Dokumentation und Runtime-Evidenz

Die gepaarte Quellprofilanleitung beschreibt explizite Umgebungsübergabe und begrenzte Publisher-Zulassung. Regressionen belegen Shell-/Umgebungsverhalten, Identitätsablehnung und geschlossene Strukturzulassung. Sie belegen keine echte GitHub-Veröffentlichung, gehosteten NGINX-Lauf, C/C++-Runtime, Lastmessung oder Produktionsabnahme.

## Nicht ausgeführte Prüfungen

Gehostete aktuelle Head-CI und echter nativer Exact-Head-Wiederholungslauf benötigen Veröffentlichung, getrennt autorisierte Framework-Integration und offizielle Parent-Pin-Übernahme. Native-master verwendet bis zur getrennten Integration seines geprüften PRs den bisherigen Publisher. Diese lokalen Steuerungsprüfungen qualifizieren keine Connector-Runtime oder Produktionsabnahme.

## Einschränkungen und Restrisiko

Eine echte offizielle Aktualisierung eines vorhandenen PRs und die Connector-Abnahme bleiben getrennte Aufgaben am endgültigen exakten Tupel. Der ursprüngliche Default-Publisher wird nicht stillschweigend durch die native Variante ersetzt. Diese Änderung qualifiziert die sechs blockierten lighttpd-Stabilitätsprofile nicht.

## Finaler Diff- und Review-Status

Der beabsichtigte reine Framework-Umfang umfasst dreizehn Pfade. Kanonische Quellbindungen und Archiv sind unabhängig geprüft; Standardauswahl bleibt 50/60. Migrationssnapshot, Action-Autorität und Quellenregister bleiben unveränderlich; eine exakte geprüfte Zulassung aktueller Quelländerungen erlaubt die zweizeilige NGINX-Korrektur. Vollständiger nativer Kandidaten-Quick-Check v5 und 36 fokussierte Methoden bestehen. Der vollständige eigenständige Framework-Linter besteht. Finale Metadaten-, Sprachpaar-, begrenzte Secrets- und Staging-Prüfungen begleiten die Korrektur; gehostete aktuelle Head-Prüfungen bleiben getrennt.
