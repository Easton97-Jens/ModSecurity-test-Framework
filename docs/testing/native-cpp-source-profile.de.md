# Geschlossenes natives C/C++-Quellprofil

**Sprache:** [English](native-cpp-source-profile.md) | Deutsch

Das explizite Quellprofil `native-cpp` lässt den bestehenden Connector-Testkatalog
gegen das native C/C++-Produkt ohne drei eingestellte Parent-Eingaben zu.
Fälle und Selektoren bleiben erhalten; normale Quell-, Hash-, Revisions-,
Eigentümer- und Symlink-Prüfungen gelten weiterhin.

Dies ist eine Framework-Kompatibilitätsschnittstelle. Lokale Validierung belegt
weder die Nutzung durch einen veröffentlichten Produkt-Pin noch erfolgreiche
gehostete CI oder eine abgeschlossene Laufzeit-/Produktionsabnahme eines Connectors.

## Vertrag ausdrücklich auswählen

| Auswahl | Quellvertrag |
| --- | --- |
| Nicht gesetzt oder `--source-profile default` | Bestehendes kanonisches Parent-Inventar mit ursprünglichen Quellanforderungen |
| `--source-profile native-cpp` | Exakte, extern materialisierte Projektion dieses kanonischen Inventars |

`CONNECTOR_TEST_SOURCE_PROFILE` akzeptiert dieselben beiden Werte. Ein expliziter
CLI-Wert hat Vorrang vor der Umgebung. Unbekannte Werte werden abgewiesen.
Das Profil wird weder aus fehlenden Dateien noch Repository-Namen oder einem
erfolgreichen Build abgeleitet.

`--source-profile` ist von `--profile`/`CONNECTOR_TEST_PROFILE` getrennt;
Letzteres bezeichnet den logischen Connector-Testkontext.
Das Quellprofil wählt weder Host noch Phase-4-Modus, Protokoll oder CRS-Policy
aus und aktiviert keine On-Demand-Ausführung.

Das Exact-Head-NGINX-Composite übernimmt das ausgewählte Quellprofil in seine
bereinigte Laufzeitumgebung und übergibt es ausdrücklich an die Inventar-CLI.
Ein nicht gesetzter Wert behält `default`. Der Selektor `nginx-hosted` lässt
weiterhin dieselben zwei Phase-4-Callback-Fälle zu; diese Übergabe ändert das
Inventar nicht.

Seine Inventarausgabe nutzt das vorhandene private Native-Fixture-Verzeichnis
des Runners. Der Deskriptorleser benötigt Leserechte an jedem Vorfahren;
der root-eigene `0711`-Provisionierungsvorfahre lässt sich vom Runner absichtlich
nicht auflisten. Temporäre Provisionierungsdateien und Host-Evidenz behalten
ihre getrennten geschützten Wurzeln. Verzeichnisrechte und Inventarzulassung
bleiben unverändert.

## Genau drei eingestellte Produkteingaben

Die Projektion entfernt ausschließlich diese registrierten Produktquellpfade:

~~~text
.github/workflows/sonar-native-security.yml
.go-version
scripts/update-go-version.py
~~~

Alle drei müssen zur geprüften Produktliste des kanonischen Inventars gehören.
Hängt eine Kernausführung davon ab, weist die Projektion das Inventar ab,
anstatt den Quellabschluss des Kerns abzuschwächen.
Keine andere fehlende Quelle wird optional.

Das Defaultprofil ist unverändert. Es erhält die ursprünglichen Anforderungen
und verzichtet nicht stillschweigend auf einen fehlenden Pfad.
Bestehende On-Demand-Selektoren und -Fälle bleiben auch in der nativen Projektion.
Ein ausgewählter unpassender Legacy-Spezialist kann am nativen Produkt weiterhin
scheitern; das Profil überspringt ihn nicht automatisch und meldet keinen
synthetischen PASS.

## Indizierte Quellen und erhaltene Auswahl

Schema 5 verwendet eine gemeinsame nullbasierte Quellfolge:

1. Die geordneten festen `source_bindings`-Einträge.
2. Die geordneten `connector_source_paths`-Einträge.

Das ganzzahlige `sources`-Array einer Ausführung indiziert diese zusammengesetzte
Folge. Das Entfernen eines Produkteintrags verlangt deshalb neue spätere Indizes.
Die Projektion prüft den ursprünglichen Graphen, entfernt die drei eingestellten
Einträge samt Referenzen und indiziert sowohl `executions` als auch
`offline_unit_exceptions` anhand der logischen Pfade neu.

Jede verbleibende Quelle, jeder feste SHA-Eintrag, jede Ausführungsidentität
sowie Selektoren, Fälle, Gruppen, Profile und Subtestfelder bleiben erhalten.
Die Kerngrenze von 100 Fällen und die getrennte On-Demand-Zählung sind unverändert.
Leerer oder ungültiger Quellabschluss, doppelte/ungültige Indizes, fehlerhafte
Selektoren oder veränderte Auswahl bleiben Fehler.

Das kanonische Inventar wird nicht umgeschrieben. Bestehende Framework-Quell-
SHA-Felder werden über den normalen geprüften Inventar-Wartungsmechanismus
aktualisiert. Das Profil selbst ist kein Digest-Updater.

## Private Projektion und Zulassung

Die Projektion wird erst geschrieben, nachdem die normale Zulassung die
verbleibenden Quellen und Testdefinitionen geprüft hat.
Sie verwendet ein frisches privates Verzeichnis und eine JSON-Datei mit Modus
`0600` unter einer vorhandenen vertrauenswürdigen externen Ausgabeautorität.
Produkt- und Framework-Checkouts bleiben als Ausgabeorte ausgeschlossen.

Die Autorität über den validierten Kontext der Connector-Fassade oder
`RUNNER_TEMP`, `TMP_ROOT` bzw. `CONNECTOR_TEST_OUTPUT_ROOT` deklarieren.
Beim direkten Engine-Aufruf erteilt `--output-root` allein keine Autorität,
ein beliebiges alternatives Inventar zu lesen.
Bestehende Prüfungen von Vorfahren, Eigentümern, begrenzten Dateien und
No-Follow-Zugriff gelten weiterhin.

Der bestehende Eingang `--inventory` kann eine externe native Projektion nur
wiederverwenden, wenn ihr vollständiger dekodierter Inhalt exakt zur aktuellen
kanonischen Projektion passt. Beliebige Änderungen an Fällen, Selektoren,
Quellen oder SHA-Werten werden abgewiesen.
Alternative Default-Inventare bleiben reine Zulassungs-Fixtures.

Native Zusammenfassungen nennen `source_profile` und `canonical_inventory_sha256`
zusätzlich zum projizierten `inventory_sha256`.
Vor und nach der Ausführung prüft die Engine erneut den kanonischen Digest,
die Projektion, ausgewählte Checkout-/Source-Map-Identitäten und gebundene Quellhashes.
Eine veränderte Produktdatei wird nicht durch die Drei-Pfad-Regel gerettet.

Die Engine reicht zugelassenes Profil und Projektionspfad an Kinder weiter.
`CONNECTOR_TEST_SOURCE_INVENTORY` ist der interne Wiederverwendungspfad;
normale Aufrufer lassen ihn ungesetzt. Auch eine geerbte Datei benötigt
denselben exakten kanonischen Nachweis.

## Aufruf

Den geprüften Framework-Checkout und seinen kompatiblen gepinnten Python verwenden.
Zuerst den authentifizierten Quellcheckout-Kontext vorbereiten:

| Bestehende Eingabe | Erforderliche Bedeutung |
| --- | --- |
| `CONNECTOR_ROOT` / `CONNECTOR_REVISION` | Expliziter Produktcheckout und seine exakt ausgewählte Git-Revision |
| `TEST_ROOT` | Ausgewählter Framework-Checkout, passend zum ausgeführten Paket |
| `CONNECTOR_TEST_PROFILE` | Bestehender logischer Testkontext |
| `CONNECTOR_TEST_OUTPUT_ROOT` | Vorhandenes aufrufereigenes Ausgabeverzeichnis außerhalb beider Checkouts |
| `PYTHONPATH` | Nur diese Framework-Root und ihr Verzeichnis `connector_suite/` |

In diesem Kontext erfolgt die Zulassung ohne Testausführung so:

~~~sh
python3 -P -m modsecurity_test_framework.connector \
  --connector-root "$CONNECTOR_ROOT" \
  --connector-revision "$CONNECTOR_REVISION" \
  --test-root "$TEST_ROOT" \
  --profile "$CONNECTOR_TEST_PROFILE" \
  --output-root "$CONNECTOR_TEST_OUTPUT_ROOT" \
  --source-profile native-cpp --check
~~~

Ist derselbe Kontext bereits exportiert, lautet die Umgebungsform:

~~~sh
CONNECTOR_TEST_SOURCE_PROFILE=native-cpp \
  python3 -P -m modsecurity_test_framework.connector --check
~~~

`--check` lässt den gesamten Katalog zu, startet aber keinen ausgewählten Test.
Ausführung verwendet dasselbe validierte Profil mit normalen Gruppen-/Fall-/
Ausführungsselektoren und deren bestehenden Opt-in-Regeln.
Die Beispiele beschreiben die Framework-Schnittstelle und behaupten nicht,
dass der aktuelle veröffentlichte Produkt-Pin sie bereits integriert hat.

## Nativer Sonar-Vertrag und Workflow-Umfang

Der bestehende Sonar-Kernfall behält seine Identität. Mit diesem Profil prüft
er zwei geschlossene native Produktworkflows mit manuellem master-Dispatch:
den bisherigen CI-Scanner oder die reine Leseprüfung der Automatic Analysis
des öffentlichen Projekts. Exakter Checkout, saubere Quellen, Projektbindung
und Berechtigungen bleiben erhalten. Für den Scanner gelten weiterhin seine
Authentifizierungs- und Argumentvorgaben. Der Automatic-Gate-Pfad liest feste
öffentliche HTTPS-API-Endpunkte ohne Token, verlangt eine Analyse genau der
ausgewählten Revision und prüft deren Quality Gate anhand der Analyse-ID.
Fehlende Analyse, leere oder fehlgeschlagene Gate-Bedingungen, API-Fehler und
Zeitlimits lassen die Prüfung scheitern. Die vollständige geprüfte
Workflow-Struktur bleibt hashgebunden; beliebige API-Skripte sind unzulässig.

`.github/workflows/sonarqube.yml` und `sonar-project.properties` bleiben
gebundene Produktquellen. Die Properties müssen das exakte native Projekt,
Quell-/Testumfang und wartendes Quality Gate samt geprüftem Timeout erhalten.
Der Legacy-Parent-Sonarvertrag bleibt im Defaultprofil unverändert.

Inventar-Snapshots decken ausdrücklich registrierte Dateien ab. Unbekannte
zusätzliche Workflows gelangen nicht automatisch in den Quell-/Hash-Abschluss.
Workflow-Lint entdeckt seine eigene Eingabemenge; daraus folgt nicht, dass
jede entdeckte YAML-Datei durch dieses Profil inventarisiert wird.


Der native CI-Publisher-Vertrag lässt ausschließlich den bestehenden nativen
Body und seine geprüfte Dateivariablenkorrektur zu. So kann der offizielle
Pin-Handoff vor der abhängigen Workflow-Änderung erfolgen. Das Default-Profil
behält seinen ursprünglichen Parent-Publisher-Vertrag. Diese begrenzte
Zulassung autorisiert keinen der beiden Merges.

## Lokale Validierung und verbleibende Arbeit

Der [Change Record](../../reports/audits/change-records/CR-20261227-native-cpp-source-profile.de.md)
hält 18 bestandene fokussierte Regressionen und erfolgreiche vollständige
Native-Profil-Zulassung gegen die benannte veröffentlichte Produktbasis fest.
Der Inventarvergleich des Maintainers fand genau fünf Änderungen vorhandener
SHA-Felder und keine Struktur-, Fall- oder Selektoränderung.

Veröffentlichte Pin-Integration, gehostete CI-Ergebnisse und Connector-
Laufzeitqualifikation bleiben getrennte Arbeit. Siehe
[Variablenreferenz](../reference/variables.de.md),
[Connector-Integration](../connector-integration.de.md) und
[Lifecycle-Matrix](lifecycle-matrix.de.md).
