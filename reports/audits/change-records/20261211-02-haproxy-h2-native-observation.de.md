# Änderungsnachweis

**Sprache:** [English](20261211-02-haproxy-h2-native-observation.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-02-haproxy-h2-native-observation |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `6ba50a73bd4e828218d2e0a8518e44db62972e6a` |
| Issue oder Pull Request | H2-Folgekandidat; PR-Auslieferung offen. |

## Motivation und Problemstellung

Die HAProxy-H2-Validatoren müssen fehlende oder widersprüchliche native
P4-Beobachtungen abweisen. Eine Regelentscheidung oder eine Ergebnisangabe
allein belegt weder Matchvollständigkeit noch tatsächliche Hostaktion oder
Isolation eines anderen Streams. Der native P2-Nachweis benötigt außerdem
einen legitimen POST-Kontrollfall mit unabhängig beobachteter
Upstream-Bodyidentität.

Eine begrenzte Untersuchung von drei historischen HAProxy-Fixtures mit
erwartetem 403 und beobachtetem 200 fand Abweichungen zwischen Regel und
Fixture: Die ursprünglichen Headernamen verwenden Großbuchstaben, während
die Operatoren nach Kleinbuchstaben suchen. Der fehlerhafte XML-Fall prüft
ein unqualifiziertes XML-Ziel statt des Parserfehler-Flags. Der Diagnoseversuch
verglich native ModSecurity-API, atomares Binding und HTX-Streaming-Binding
mit identischen Eingaben.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft die getrennten HTX- und SPOP/HTX-H2-Adapter, ihren
wiederverwendbaren Bundle-Validator, den SPOP-Beobachterbuilder und gezielte
Regressionstests. Sie verbindet originale Common-/native Einträge,
Owner-/Handle-/Lease-Identitäten, Client-Wirebeobachtungen und Upstream-Fakten.
Der Parent besitzt nativen P4-Produzenten und Laufzeitverhalten; diese
Framework-Änderung prüft deren Belege.

## Akzeptanzkriterien

Gesunde P4-Owner-Snapshots verlangen die erwarteten nativen Matches und eine
vollständige Beobachtung, einschließlich vollständiger MIME-Kontrolle ohne
Match. Unvollständige, fremde, doppelte, phasenfremde oder widersprüchliche
Einträge lassen die Zulassung scheitern. Ein späteres Host-Outcome muss
Owner-Identität und Reihenfolge erhalten. Der legitime POST verlangt natives
EOS/Zähler und unabhängige Upstream-Bodyidentität. Eine vollständige
H2-Profilabnahme verlangt alle zwölf ausgewählten Fälle. Eine Teilmenge
bleibt Teilnachweis des Profils und begründet keine Vollständigkeit.

## Untersuchte Alternativen

Ein gesundes Allow-Ergebnis ohne vollständige native Beobachtung würde einen
fehlenden Produzentenpfad zulassen. Gesunde EOS-/Zählerfelder für den
bestehenden abgelehnten SPOP-P2-Eintrag zu verlangen, würde dort nicht
verfügbare Belege erfinden. Der gewählte Vertrag prüft dessen echte Ablehnung
und exakte Clientbytes und verlangt vollständiges gesundes EOS/Zähler
weiterhin für den legitimen POST.

## Implementierungsentscheidung

Beide expliziten H2-Spezialkampagnen ohne `--case` wählen alle zwölf Fälle,
einschließlich Off, Reject, hoher Prüfgrenze und MIME-Kontrolle. Die
Bundle-Prüfung akzeptiert explizite `required_cases`; ihre CLI bietet
`--require-complete-profile`. Ausgewählte Originale können einzeln bestehen;
`complete_profile` bleibt jedoch false, bis der gesamte Fallsatz vorliegt.
Die Standardauswahl des aktiven Inventars ist davon unberührt.

Native P4-`rule_match`-Zeilen müssen vor genau einem `phase_complete` mit dem
Grund `native_phase4_matches_complete` stehen. Die protokollierte legitime
Regel ist `1100302`; die MIME-Kontrolle erwartet keinen Match.
`observation_incomplete`, falsche Bodyzähler und unerwartete Phasen lassen die
Prüfung scheitern. Ein späteres `host_outcome` muss nach dem Snapshot stehen
und zu Owner, Hostaktion, Transport und sichtbarem Status passen. Ohne
OUTCOME bleibt die Hostwirkung unbeobachtet.

SPOP schließt die nativen Handoff-/Claim-Mengen und ordnet eindeutige
Handle-/Lease-Identitäten dem Owner-EOS und der HTX-Transaktion zu.
Companion-Reject verwendet tatsächliche v3-Owner-EOS- und typisierte native
Abbruchbelege zusammen mit originalen Wirebeobachtungen. Ein erfundener
Common-BODY_LIMIT-Eintrag wird abgewiesen. Der SPOP-Beobachterbuilder fügt
Logging direkt nach dem nativen EOS-Aufruf ein und erhält nachfolgende
Produktionsanweisungen. Fehlende, geänderte und doppelte Anker lassen seine
Regressionstests scheitern.

Die beiden betroffenen `REQUEST_HEADERS_NAMES`-Fixtures wenden jetzt
`t:lowercase` auf Headernamen an. Das fehlerhafte XML-Fixture prüft
`REQBODY_ERROR @eq 1` in Phase 2 entsprechend seiner Parserfehler-Absicht.
Die bestehenden Regel-IDs, der erwartete Status 403 und die ursprünglichen
Request-Bytes bleiben erhalten. Die Änderungen betreffen
Framework-Testdefinitionen, nicht das Parent-Laufzeitverhalten.

## Geänderte Dateien und Tests

Die Änderung umfasst `haproxy_h2_acceptance.py`,
`haproxy_spop_h2_acceptance.py`, `haproxy_h2_bundle.py`,
`prepare-haproxy-spop-h2-test-build.py`, vier H2-Testmodule,
`tests/runners/native_h2_probe.py` und die zusammengehörigen
HAProxy-Harness-READMEs. Der Probe bindet den tatsächlich gesendeten
Requestbody per SHA256. SPOP lässt einen generischen Teardown-Fehler nur für
die ausgewählte Zielanfrage zusammen mit unabhängigen Client-RST- oder
Upstream-Abbruchbelegen zu. Negativtests verändern Vollständigkeit, Phase,
Owner-Claims, Zählerwerte, Upstream-Bodyidentität, OUTCOME-Reihenfolge und
Widersprüche, Teardown-Ursachen, Pflichtfallauswahl und Builder-Anker.

Derselbe Framework-Branch ändert zudem drei HAProxy-YAML-Fälle:
`duplicate_header_case_normalization_gap.yaml`,
`v3_request_headers_names_lowercase_runtime_difference.yaml` und
`xml_request_body_malformed_connector_gap.yaml`. Das generierte
Testauswahlarchiv wurde mit dem eingecheckten Generator erneut erzeugt und geprüft; die drei YAML-Änderungen änderten seine Ausgabe nicht.

## Befehle und Ergebnisse

Die implementierenden Unteragenten führten die gezielten Module mit Python
3.15.2, expliziten Parent-/Framework-Wurzeln und Revisionen sowie externem
Task-Speicher aus. Der Hauptagent führte Secrets-Scans vor geschützten
Quell- und Loglesungen durch.

| Prüfung | Exitcode | Ergebnis | Portable Task-Referenz |
| --- | --- | --- | --- |
| HTX- und P4-Modus-Unittest-Module | 0 | 31/31 Tests PASS bei der früheren Komponentenprüfung. | `chat05-continuation-20261211/h2-htx-validator/test05.stderr.log` |
| SPOP- und Bundle-Unittest-Module | 0 | 30/30 Tests PASS bei der früheren Komponentenprüfung. | `chat05-continuation-20261211/spop-bundle-h2-validator-04.stderr.log` |

Die früheren Prüfstände liegen vor nachfolgenden Sicherheitskorrekturen.
Die gemeinsame Validatorprüfung beim früheren Prüfstand (`fix6`) bestand
39/39 Tests, Exit 0, mit folgender reproduzierbarer
Modulauswahl in der expliziten Parent-/Framework-Umgebung:

```sh
python -m unittest \
  connector_suite.modsecurity_connector_tests.test_haproxy_h2_acceptance \
  connector_suite.modsecurity_connector_tests.test_haproxy_spop_h2_acceptance
```

Die ergänzten Negativmutationen decken aufbewahrte disruptive P4-Outcomes,
zusätzliche Abort- oder technische Fehlerzeilen, Precommit-Ablehnungen,
unterbrochene Zielanfragen und doppelte/fremde Common-Einträge ab. Das
aufbewahrte stderr meldet eine nicht fatale ResourceWarning für ein
Preflight-Loghandle; das Unittest-Ergebnis lautet `OK`. Dieses
Komponentenergebnis liefert keinen nativen Host- oder H2-Streamnachweis.

Die frühere Viermodulregression bestand nach der SPOP-Normalisierungskorrektur
für den echten Host 65/65 Tests, Exit 0. Das portable Task-Log lautet
`chat05-continuation-20261211/h2-framework-fourmodules-realhostfix.stderr.log`.
Eine unabhängige Wiederprüfung der vier zuvor fehlgeschlagenen echten Fälle
und ihrer Negativkontrollen bestand 87/87 Assertions. Sie umfasst P3, Safe,
Clientabbruch und Upstream-Reset und ist von den nachfolgenden vollständigen
nativen Profilläufen getrennt.

Eine begrenzte externe native Gegenprobe bei Parent `00ce6e8e` und
Framework-Kontext `b24dbe79` übersetzte und prüfte 17 Eingaben auf drei
API-Pfaden: 51 Ausführungen ohne Abweichung zwischen nativer API und Binding.
Die ursprünglichen Header mit Großbuchstaben ergaben 200; `t:lowercase`
erreichte 403/P1. Der ursprüngliche fehlerhafte XML-Body ergab mit bloßem
`XML` und `XML:/*` 200; `REQBODY_ERROR @eq 1` erreichte 403/P2. Vier
legitime Kontrollen ergaben 200. Die taskgebundene Diagnose liegt unter
`chat05-continuation-20261211/historical12-native-probe/summary.json` und
ersetzt keinen kanonischen HAProxy-Hostlauf. Die
[ModSecurity-Variablenreferenz](https://modsecurity.org/docs/3-reference-manual/3-3-variables/#reqbody_error)
beschreibt das Parserfehler-Flag.

Nach Integration des Framework-Masters `791b980f` bestanden neun gezielte
HAProxy-H1/H2/Checker-Module 153/153 Tests mit Python 3.15.2 und einem kurzen
externen Laufzeitpfad. Archiv- und Inventargenerator-Prüfungen, staged Diff
und `make check-documentation` bestanden. Zwei frühere Gesamttestaufrufe
brachen wegen unvollständiger externer Laufzeitpfad-/Profileingaben ab und
sind kein PASS-Nachweis.

## Sicherheitsauswirkung

Die Zulassung scheitert, wenn ein gesunder Snapshot, eine Quellidentität oder
eine native/Host-/Client-Zuordnung fehlt oder widersprüchlich ist. Der begrenzte
Beobachtungsvertrag erhält den Unterschied zwischen Engineentscheidung und
physischer Host- sowie Clientwirkung. Diese Fixture-Tests belegen keine
Sicherheitsbehebung am Connector und keine Produktionsreife.

## Dokumentation und Runtime-Evidenz

Die EN/DE-Ergänzungen der Harness-READMEs beschreiben die Spezialauswahl von
zwölf Fällen, Teilprofilsemantik, P2-Produzentengrenze, native
P4-Vollständigkeit und getrennte Host-Outcomes. Erneutes Öffnen des Bundles
und Quell-/Laufbindung bleiben erforderlich. `catalog_promotion` bleibt
`not_performed`.

Die vorbereiteten HTX-/SPOP-Builds bestanden bei Parent
`d8b629e135d8090ce4130b61bbf05a7a8f6e3162` und Framework
`15dfb99ed7bb8294e4bf2872b7e7da8b288de61a`. `h2-htx-dec12-06` und
`h2-spop-dec11-04` bestanden jeweils zwölf native Profilfälle und die separate
erneute Bundle-Prüfung mit `complete_profile=true`, `evaluated=12` und ohne
fallbezogenes `NOT_EXECUTED`. Portable Task-Referenzen sind
`chat05-continuation-20261211/h2-htx-runtime-06/report.json`,
`chat05-continuation-20261211/h2-spop-runtime-04/report.json` sowie die zugehörigen
`h2-htx-runtime-06.bundle-validate.stdout.log` und
`h2-spop-runtime-04.bundle-validate.stdout.log` unter derselben Task-Wurzel.

- HTX-Receipt: `02f62d7984cc63735648ea976a31860e550cc8489a8e93c967700c5ae88feb52`
- SPOP-Receipt: `86a45865ce5c96e7a682d3cdbb15712c5c6486ec8c80ed18dd6bb63b2af65ef4`

Ein späterer integrierter Kandidat mit Parent
`f4650ba75be1a10ebed1a7555665fd0656e115a5` und Framework
`6477b167c6316f8d42b0a90b9cecb20454f163a9` erhielt frische,
quellgebundene, ausschließlich für Tests bestimmte SPOA- und
HTX-Beobachter-Builds. Die nativen Läufe
`h2-htx-dec12-integrated-02` und `h2-spop-dec12-integrated-01` bestanden
jeweils alle zwölf ausgewählten Profilfälle ohne fallbezogenes
`NOT_EXECUTED`. Das unabhängige erneute Öffnen der Bundles mit
`--require-complete-profile` bestand für beide mit `evaluated=12`.
Das HTX-Receipt lautet
`ef5951f51483f9c7644d84fc7627529eefc87663f5a7bcd5308e5235d25835ae`,
das SPOP-Receipt
`b70fa0cd0ac35a466f36336b38d6a7cdcd7175a17a1990aea8b698d426f66c08`.
Die portablen Task-Wurzeln sind
`chat05-continuation-20261211/h2-integrated-htx-run-02` und
`chat05-continuation-20261211/h2-integrated-spop-run-01`.
Der erste HTX-Versuch in der Standardsandbox stoppte in der Host-Vorprüfung
vor jeder Fallausführung; der autorisierte Lauf mit Hostrechten lieferte den
oben genannten PASS. Diese Receipts qualifizieren nur ihr exaktes Quellpaar. Nach der
Framework-Master-Integration und den drei Fixture-Regelkorrekturen wurde
der Kandidat `6ba4e2c12d2a7b63ef6063686ecc2dd9c2c423fb` mit Parent
`f4650ba75be1a10ebed1a7555665fd0656e115a5` neu gebaut. Der native
HTX-Lauf `h2-fw6ba-htx-native-02` und der SPOP+HTX-Lauf
`h2-fw6ba-spop-native-02` bestanden jeweils zwölf Profilfälle ohne
fallbezogenes `NOT_EXECUTED`. Das unabhängige erneute Öffnen mit
`--require-complete-profile` bestand für beide mit `evaluated=12` und
`complete_profile=true`. Das HTX-Receipt lautet
`feb48e1f616b7ae21d9e48b8bfa1123b7832c38705552df8b2aa844898835a29`,
das SPOP-Receipt
`ffdbe8f670e9ff7c66e2e4cfae7e1e93c7b7a45674faf48bc4bf694c87cf7189`.
Beide Task-Wurzeln liegen unter `chat05-continuation-20261211/`. Der erste
HTX-Versuch in der Standardsandbox stoppte in der Host-Vorprüfung; der
Lauf mit Hostrechten lieferte das aufgezeichnete Ergebnis. Der erste
SPOP-Aufruf stoppte vor den Fällen wegen einer zu engen externen
Storage-Wurzel; der korrigierte Aufruf lieferte das Ergebnis. Ein späterer
Quellstand benötigt einen eigenen Nachweis.

Für alle drei aufgezeichneten Quellpaare bleibt `catalog_promotion`
`not_performed`; der SPOP-Bericht enthält
`full_acceptance_campaign=NOT_RUN`. Die historischen 51 Fälle und die
vollständige aktive Matrix bleiben offen.

Nach der Integration des Framework-Masters bestanden 71/71 H1-Tests und
65/65 H2-Tests mit Exit 0. Die H1-P3-Fixture ergänzt fünf native
Precommit-Ablehnungsfelder aus einem echten Hosteintrag; zehn Mutationen
prüfen fehlende oder widersprüchliche Werte. Die portablen Task-Logs sind
`chat05-continuation-20261211/h2-merge-h1-fourmodules-v2.stderr.log` und
`chat05-continuation-20261211/h2-merge-h2-fourmodules-v2.stderr.log`.
Inventar-/Archivgeneratoren sowie Dokumentations-, Link-, Sprachparitäts-,
Pfadreferenz- und Change-Record-Prüfungen bestanden mit einem vollständig
bestückten Parent-Checkout.

## Nicht ausgeführte Prüfungen

Native HAProxy-Hostläufe für die drei korrigierten YAMLs, CI für die
endgültige Revision, SonarQubeCloud Quality Gate mit null neuen
Issues, Parent-Gitlink-/Pin-Integration und PR-Auslieferung bleiben offen.
Jedes aufgezeichnete native Profil-Receipt qualifiziert nur sein jeweils
genanntes exaktes Parent-/Framework-Quellpaar. Jeder spätere PR-Stand benötigt
eine frische Hostqualifikation und die jeweils geltenden Gates.

## Einschränkungen und Restrisiko

Die Komponententests belegen Validatorverhalten an ihren Fixtures. Die
aufgezeichneten nativen Profilläufe qualifizieren H2-Resetreichweite,
Weiterbetrieb von Nachbar-/Folgestream, Cleanup und native Produzentenausgabe
getrennt für ihre ausgewählten Profile und ihr Quellpaar. Ein Einzelfall-PASS
bleibt Teilnachweis des Profils. Die kanonische Katalogübernahme und die
vollständige aktive Kampagne verlangen eigene Ausführungs- und Zulassungspfade.

## Finaler Diff- und Review-Status

Dieser Nachweis betrifft den H2-Kandidaten und drei HAProxy-Fixture-Korrekturen. Hauptagentenreview,
Prüfungen der aktuellen Revision und Auslieferung bleiben offen. Logs,
Anfrage-/Antwortnutzlasten und Secrets verbleiben außerhalb dieses Nachweises.
