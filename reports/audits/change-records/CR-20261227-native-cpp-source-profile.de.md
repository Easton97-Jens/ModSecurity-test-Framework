# Change Record: geschlossenes natives C/C++-Quellprofil

**Sprache:** [English](CR-20261227-native-cpp-source-profile.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261227-native-cpp-source-profile |
| UTC-Datum | 2026-12-27 |
| Framework-Basisrevision | 8b72efec544bbef788b11a3077645596af59466a |

Die lokal validierte native Produktbasis war
`361d99ae92ff0447a30449c60d6dc0e390128bcf`. Framework-Veröffentlichung,
Produkt-Pin-Handoff und gehosteter CI-Erfolg werden hier nicht behauptet.

## Motivation und Problemstellung

Das native Produkt entfernte drei veraltete Parent-Dateien, während das
Framework-Inventar im Schema 5 ihre Snapshots weiterhin vor Testbeginn verlangte.
Dies war ein Fehler der Inventarzulassung und kein beobachteter
Connector-Laufzeitfehler. Neuer Sonar-Workflow und Projekt-Properties waren
bereits gebundene Eingaben.

Ein expliziter Quellvertrag erhält vollständigen Katalog und ursprünglichen
Parent-Default, ohne eine allgemeine Ausnahme für fehlende Quellen einzuführen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Fassade wählt ein geschlossenes Quellprofil im validierten Checkout-Kontext.
Die Inventar-Engine leitet eine exakte private externe Projektion ab, lässt
sie zu und prüft kanonische Basis sowie Quellidentitäten erneut.
Der Sonar-Kernselektor verwendet bei diesem Profil einen ebenso geschlossenen
nativen Workflow-/Property-Vertrag; der Legacy-Vertrag bleibt unverändert.

Das unabhängige statische Review umfasste fünf geänderte Python-Dateien und
fand keine konkrete eingeführte Vertrags-/Sicherheitslücke.
Inventardeltas prüfte der Maintainer getrennt.

## Akzeptanzkriterien

- `default` erhält das bestehende kanonische Parent-Verhalten.
- `native-cpp` entfernt nur drei registrierte eingestellte Produktpfade und
  ihre Referenzen; beide Indexarrays bleiben korrekt.
- Alle 60 aktuellen Kernfälle, alle On-Demand-Selektoren/-Fälle/-Gruppen und
  die Grenze von 100 Fällen bleiben erhalten.
- Andere fehlende, verlinkte oder veränderte Quellen werden weiter abgewiesen.
- SHA-, Eigentümer-, Revisions-, Source-Map-, No-Follow- und exakte
  Projektionsnachweise bleiben bindend.
- Natives Sonar erhält exaktes Projekt, Authentifizierung, Master-Beschränkung,
  Quellumfang und wartendes Quality Gate.
- Fokussierte Validierung, breitere Kompatibilität, gehostete CI und
  Laufzeitergebnisse bleiben getrennt.

## Untersuchte Alternativen

- Alle fehlenden Produktquellen ignorieren: abgelehnt, weil unabhängige
  fehlende Eingaben unsichtbar würden.
- Fälle oder Selektoren aus dem kanonischen Katalog entfernen: abgelehnt,
  weil Kompatibilität die Auswahl nicht verkleinern darf.
- Beliebige alternative Inventare ausführen: abgelehnt, weil native Ausführung
  exakte kanonische Ableitung benötigt.

## Implementierungsentscheidung

Die sieben zugelassenen Quell-/Generatorpfade erhalten explizite LF-Checkout-Attribute.
Damit bleiben Inventarhashes unter Windows und POSIX mit den Git-Blobs identisch.
Der erste veröffentlichte Kandidat `5a4dd5a5778c30dbe72ca41511c97b9616de91b2`
enthielt CRLF-Worktree-Hashes und scheiterte am zusätzlichen Commit-Blob-Abgleich.
Dieser fehlgeschlagene Versuch bleibt dokumentiert. Der Folgepatch erzeugt die
Bindungen aus LF-Eingaben neu und verlangt den Commit-Blob-Abgleich vor Auslieferung.

Die explizite Projektion `native-cpp` entfernt ausschließlich:

~~~text
.github/workflows/sonar-native-security.yml
.go-version
scripts/update-go-version.py
~~~

Schema 5 setzt feste Bindungen und Produktpfade zusammen. Die Implementierung
erhält feste SHA-Einträge, indiziert verbleibende Referenzen beider Arrays neu
und kopiert Auswahlfelder außerhalb der Quellen vollständig.
Eine Kernabhängigkeit von einer eingestellten Eingabe wird abgewiesen.

Nach normaler Zulassung schreibt sie private JSON unter eine vorhandene externe
Autorität. Wiederverwendung über `--inventory` benötigt exakte Gleichheit zur
aktuellen kanonischen Projektion. Spätere Ausführung prüft kanonischen Digest,
Projektion, Source-Map-/Checkout-Identität und Quellhashes erneut.
Kinder erben zugelassenes Profil und geprüften Projektionspfad.

Die native Sonar-Variante schließt Workflow-Inhalte außer exakter kanonischer
Action-Wartung und prüft exakte Projekt-Properties getrennt.
Unabhängige Sicherheitsgates und Default-Parent-Vertrag bleiben bestehen.

## Geänderte Dateien und Tests

Implementierungs- und Regressionspfade:

~~~text
modsecurity_test_framework/connector.py
connector_suite/modsecurity_connector_ci/lib/active_test_inventory.py
connector_suite/modsecurity_connector_tests/test_active_test_inventory.py
connector_suite/modsecurity_connector_tests/test_inventory_source_domains.py
connector_suite/modsecurity_connector_tests/test_ci_security_workflows.py
connector_suite/config/testing/active-cases.json
~~~

Dokumentationspfade:

~~~text
docs/testing/native-cpp-source-profile.md
docs/testing/native-cpp-source-profile.de.md
docs/README.md
docs/README.de.md
docs/reference/variables.md
docs/reference/variables.de.md
reports/audits/change-records/README.md
reports/audits/change-records/README.de.md
reports/audits/change-records/CR-20261227-native-cpp-source-profile.md
reports/audits/change-records/CR-20261227-native-cpp-source-profile.de.md
~~~

Der Inventar-Strukturvergleich des Maintainers fand genau fünf Änderungen
vorhandener `source_bindings/*/sha256`-Felder und keine weiteren Struktur-,
Fall- oder Selektoränderungen. Neue negative Regressionen decken neue Indizes,
Katalogerhalt, Fälschung, fehlende/verlinkte Quellen, geänderte kanonische
Eingabe, Kindprofilauswahl und native Sonar-Grenzen ab.

## Befehle und Ergebnisse

Dies sind vom Maintainer gemeldete lokale Ergebnisse; Kontextpfade sind ausgelassen.
Der genaue breitere Vier-Modul-Befehl war im früheren Record nicht erhalten.
Sein Fehlschlag bleibt ohne Rekonstruktion des Aufrufs aufgezeichnet.

| Prüfung | Ergebnis | Umfang |
| --- | --- | --- |
| Fokussierter Drei-Klassen-Aufruf unten | PASS, 18/18 Tests | Negative Regressionen für Projektion/Zulassung und natives Sonar |
| Connector-Fassade mit `--source-profile native-cpp --check` | PASS | Vollständige Zulassung gegen obige Produktbasis; keine Fallausführung |
| Inventar-Strukturvergleich | Verifiziert | Genau fünf vorhandene SHA-Feldänderungen |
| Unabhängiges statisches Review | Keine konkrete eingeführte Lücke gefunden | Nur fünf Python-Dateien |
| Breiterer On-Demand-Lauf mit vier Modulen | FAIL: 155 Tests, 8 Failures, 15 Errors, 2 Skips | Kein vollständiger nativer Kompatibilitäts-PASS |

Fokussierter Aufruf im bereits gebundenen Linux-Kontext:

~~~sh
ON_DEMAND_TESTS=1 python3 -P -m unittest \
  modsecurity_connector_tests.test_active_test_inventory.NativeSourceProjectionTests \
  modsecurity_connector_tests.test_inventory_source_domains.NativeSourceProfileAdmissionTests \
  modsecurity_connector_tests.test_ci_security_workflows.NativeCppSonarContractTests
~~~

Der Autor dieser Schemareparatur führte in diesem Schritt keine Git-, Sonar-
oder Testbefehle aus.

## Sicherheitsauswirkung

Dies ist Kompatibilitätsarbeit und keine behauptete Sicherheitsbehebung.
Das explizite Profil ergänzt weder allgemeinen Missing-Source-Fallback noch
Fallüberspringen oder Ersatz-PASS. Externe Projektionszulassung erlaubt keine
beliebige Inventarausführung. Exakte Quell- und Privilegprüfungen bleiben
unabhängige Voraussetzungen.

## Dokumentation und Runtime-Evidenz

[Profilguide](../../../docs/testing/native-cpp-source-profile.de.md), englisches
Gegenstück, Indizes und Variablenreferenzen beschreiben die Schnittstelle.
Dieses Paar folgt dem eigenen Framework-Change-Record-Checker und nicht dem
abweichenden Überschriftenschema des nativen Produkts.

Fokussierte Tests und Zulassung sind ausschließlich lokale Prüfungen.
Sie belegen weder einen neuen C/C++-, Host-/Protokoll-/CRS-, Sonar- oder
Last-PASS für den nativen GitHub-Quellstand `40db68ea` noch veröffentlichte
Produkt-Pin-Integration.

## Nicht ausgeführte Prüfungen

- Das umgeschriebene Record-Paar wurde noch nicht erneut gescannt oder mit
  Framework-Schema-/Bilingual-/Linkvalidatoren geprüft; der Hauptagent prüft
  nach dem erforderlichen Scan.
- Für diese Dokumentationsreparatur wurde keine neue native Host-, Protokoll-,
  CRS- oder Lastkampagne ausgeführt.
- Dieser Autor führte weder gehostete CI noch Produktionsqualifikation aus.

Der breitere Lauf mit 155 Tests wurde ausgeführt und scheiterte; er gilt nicht
als unausgeführt.

## Einschränkungen und Restrisiko

Der breitere Lauf bleibt FAIL mit 8 Failures, 15 Errors und 2 Skips.
Er enthält alte Go-/Envoy-/Workflow-Erwartungen sowie einen nicht passenden
ausgewählten Framework-Checkout. Fokussierter Erfolg hebt diese Fehler nicht auf.

Die native Sonar-YAML verwendet `contents: read` auf Workflow-Ebene; der alte
Parent-Vertrag erwartet `permissions: {}` plus Leserecht auf Job-Ebene.
Effektive Nur-Lese-Rechte machen diese Quellverträge nicht identisch.
Diese Policy-/Vertragsentscheidung bleibt getrennt; kein Test wird entfernt
oder abgeschwächt.

Legacy-Spezialisten bleiben auswählbar und können an fehlenden
Produktvoraussetzungen scheitern. Zusätzliche Workflows werden nicht
automatisch in den expliziten Quellsnapshot aufgenommen.
Änderungen am Retirement-Set brauchen Review. Veröffentlichte Pin-Integration,
gehostete CI und vollständige Laufzeitabnahme bleiben offen.

## Finaler Diff- und Review-Status

Das Paar verwendet jetzt alle 13 exakten Framework-Überschriften und gleiche
Identitätswerte. Bestehende Ergebnisse, Umfang der Inventardeltas und der
fehlgeschlagene breitere Lauf bleiben erhalten.
Vor weiterer Nutzung muss der Hauptagent die vier schemareparierten Records
scannen und prüfen. Dieser Schritt behauptet weder neue Veröffentlichung
noch Merge oder gesamten CI-PASS.
