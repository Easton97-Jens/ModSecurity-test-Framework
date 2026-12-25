# Testing und Evidence

**Sprache:** [English](testing-and-evidence.md) | Deutsch

Diese Anleitung definiert den Framework-Testworkflow und die Grenze zwischen
einem Testergebnis, einem generierten Bericht und hochstufbarer
Connector-Evidence. Sie behauptet keine Connector-Unterstützung, die nicht
über den einschlägigen Host-Pfad beobachtet wurde.

## Testebenen

| Ebene | Zweck | Evidence-Grenze |
|---|---|---|
| Statische Checks | Syntax, Schemata, Links, Variablen und lokale Verträge | Kein Runtime-Unterstützungsanspruch |
| Katalogchecks | Fallauswahl und No-CRS-Schemavalidierung | Kein Host-Ausführungsanspruch |
| Starter-Checks | Build- oder Self-Test-Voraussetzungen | Niemals Connector-Runtime-PASS |
| Runtime-Smoke | Echter Host-Request durch den Connector | Nur beobachtete Host-Evidence |
| Generierte Berichte | Reproduzierbare Darstellung aktueller Eingaben | Reporting, keine Promotion |

`PASS` und `FAIL` beschreiben beobachtete Ergebnisse. `BLOCKED` beschreibt
eine fehlende Umgebung, Abhängigkeit, Harness oder Runtime-Voraussetzung.
`NOT_EXECUTABLE` bedeutet, dass ein Fall strukturell nicht auf diesen Connector
oder Run-Modus anwendbar ist. Keiner dieser Zustände ist ein PASS.

## Evidenzgrenze für CI-Security

Das [CI-Security-Tooling](security/ci-security-tooling.de.md) validiert
Workflow-Provenienz, Berechtigungen, statische Quellqualität,
Abhängigkeitsmetadaten und Grenzen der Scanner-Ausgabe. Ein lokaler PASS oder
ein GitHub-Actions-Ergebnis ist nur statische CI-Evidenz: Es belegt weder
Connector-Runtime-Verhalten noch Protocol-Handling, Lifecycle-Promotion oder
einen Host-Smoke. Das SonarQube-Cloud-Quality-Gate bleibt separat beobachtete
externe Evidenz für den exakten Pull-Request-Head.

## Common-Structure-CI-Vertrag

Der Workflow `test-common` entdeckt den gemeinsamen YAML-Bestand dynamisch. Er
verlangt einen nichtleeren Bestand `tests/cases/**/*.yaml` und eine nichtleere
Apache-Auswahl mit Scope `common` aus `case_cli.py list-cases`, bevor er jeden
ausgewählten Fall materialisiert und prüft. Er behandelt bewusst keine feste
Gesamtzahl von YAML-Dateien als Vertrag: Fall-YAML und Runner-Discovery bleiben
bei der Weiterentwicklung des Katalogs die Quellen der Wahrheit.

Nur-Katalog-Fälle, deren Metadaten sie vom Standard-Runtime-Pfad ausschließen,
werden vor der Runtime-spezifischen Schemavalidierung gefiltert. Ihre eigenen
Katalog- oder statischen Checks bleiben für ihre Verträge zuständig.

`make test-workflow-contract` ist der fokussierte lokale Regressionstest für
diesen Workflow-Vertrag. Der Workflow selbst bleibt die Ende-zu-Ende-Kontrolle,
weil er Discovery, Materialisierung, Fixture-Erzeugung und Status-Assertions
mit dem aktuellen Katalog ausführt.

## Empfohlener Workflow

Führe Checks aus dem Framework-Checkout oder über das Connector-Repository mit
expliziten Integrationspfaden aus:

```sh
make setup-dev
make lint
make check-no-crs-catalog
make check-documentation
make quick-check
make check-test-matrix
```

Verwende einen beschreibbaren Build- und temporären Ort außerhalb von Git. Die
zentrale [Variablen- und Platzhalterreferenz](reference/variables.de.md)
definiert `FRAMEWORK_ROOT`, `CONNECTOR_ROOT`, `BUILD_ROOT`, `SOURCE_ROOT`,
`TMP_ROOT`, `LOG_ROOT` und `EVIDENCE_ROOT` einschließlich Ownership- und
Sicherheitsregeln.

Vollständige Connector-Validierung ist explizit:

```sh
make smoke-all
make runtime-matrix
make runtime-matrix-all
make test-no-crs
make test-with-crs
```

Schnelle Checks sind nützliches Feedback, ersetzen aber keinen echten
Connector-Smoke. Ein erfolgreicher Source-Build allein ist kein Lifecycle-,
Response-Body- oder Produktionsreife-Claim.

## Vertrag der Protokoll-Targets

Die öffentlichen Targets `make protocol-client`,
`make check-protocol-evidence` und
`make check-transport-hardening-evidence` behalten ihre kompatiblen Namen mit
Bindestrichen. Ihre Standard-Tools sind jeweils
`ci/checks/protocol/protocol_client.py`,
`ci/checks/protocol/check_protocol_evidence.py` und
`ci/checks/evidence/check_transport_hardening_evidence.py`.

`protocol-client` beendet sich mit `2`, wenn `PROTOCOL_URL` fehlt (und strikte
Evidence benötigt zusätzlich `PROTOCOL_FOLLOWUP_URL`).
`check-protocol-evidence` beendet sich mit `2`, wenn `PROTOCOL_ARTIFACT_DIR`
kein Verzeichnis ist, und `check-transport-hardening-evidence` beendet sich
mit `2`, wenn `CONNECTOR` fehlt. Nach diesen Guards meldet der vorhandene
Runner oder Checker sein eigenes Evidence-Ergebnis.
`make test-makefile-contract`, das auch von `make lint` ausgeführt wird,
verlangt statisch, dass jedes vom Makefile referenzierte lokale Python- oder
Shell-Skript existiert.

Dieser Vertrag beweist nur die Auflösung von Target zu Tool. H1-, H2- und
H3-Ergebnisse benötigen weiterhin die jeweiligen Client-, Host- und
Artefaktvoraussetzungen und werden getrennt als Runtime-Evidence berichtet.

Protokollartefakte benötigen ganzzahliges `schema_version: 1`. Ein normaler
Client-`PASS` benötigt außerdem einen beobachteten HTTP-Status und ein zum
verwalteten Produzenten passendes Curl-Abschlussergebnis: Exit `0` /
`transport_error: none` oder Exit `22` / `transport_error: http_response_error`
mit einem HTTP-Fehlerstatus. Sichtbare WAF-Ablehnungen bleiben damit zulässig,
abgeschnittene oder fehlgeschlagene Transfers werden jedoch nicht als `PASS`
akzeptiert. Ein `PASS`-Follow-up benötigt Exit `0` / `none`; strikte Evidence
verlangt zusätzlich das bestehende gesunde, unabhängig korrelierte Follow-up.
Die strikte Primärbeobachtung benötigt zusätzlich zur bereits committeten,
partiellen Antwort mit beobachtetem Reset einen fehlgeschlagenen ganzzahligen
Curl-Abschluss außer `0`/`22` mit passender Produzenten-Fehlerkategorie. Bekannte
Exit-Codes müssen zu ihrer festen Kategorie passen; unbekannte Prozessausgänge
behalten das begrenzte Fehlervokabular des Produzenten. Für gewöhnlichen Erfolg ist
`response_complete: true` nicht zwingend: Curl-Write-out kann die Inhaltslänge
auslassen, auch im unterstützten älteren Feldformat. Diese Eingangsprüfungen
authentifizieren keine extern gelieferten Beobachtungen und beweisen allein
keine Connector-Runtime-Unterstützung.

## Connector-Vergleich

`make check-connector-parity` vergleicht einen laufenden Host mit dem gemeinsamen
Verhalten aller Connectoren. Der Vertrag steht in
`ci/checks/protocol/connector-parity-contract.json`. Er umfasst die vier Phasen, das
Zurückhalten von Antworten bis 64 KiB, späte Abbrüche, `HEAD`, Request-Größe,
Header und 120 parallele Anfragen.

1. Den Host mit `tests/rules/no-crs-baseline.conf`, dem zu prüfenden Modus und
   einem freien Loopback-Port als Upstream konfigurieren. Dort keine Anwendung starten: Das
   Werkzeug betreibt auf diesem Port eine eigene.
2. Den Host auf einer Loopback-Adresse starten.
3. Die Prüfung ausführen:

```sh
make check-connector-parity PARITY_PROFILE=nginx PARITY_MODE=strict \
  PARITY_URL=http://127.0.0.1:8080 PARITY_BACKEND_PORT=8081
```

`PARITY_EVENT_LOG` auf das Ereignislog (JSON-Zeilen) setzen, das der Connector
schreibt. Die Prüfung verlangt dann für jeden Treffer in Phase 4 auch einen Eintrag mit
der Regel-ID.

`PARITY_PROTOCOL` wählt `h1`, `h2`, `h2-cleartext` oder `h3`. Das Werkzeug nutzt
das erste `curl` im `PATH`; es muss das gewählte Protokoll unterstützen. `PASS` heißt, dass der Fall den Vertrag erfüllt, `FAIL`, dass
er abweicht, und `LIMITED`, dass der Vertrag das Profil ausnimmt und nichts
ausgeführt wurde. Der Befehl endet mit `0` ohne Abweichung, mit `1` bei einer
Abweichung, mit `2` bei falschen Argumenten und mit `77`, wenn die Prüfung nicht
laufen konnte.

Das Ergebnis beschreibt einen lokalen Lauf. Es ist kein kanonischer Nachweis und
stuft keine Capability hoch. `make test-protocol-client` testet das Werkzeug gegen
einen Modell-Host.

## CRS-Quellherkunftsvertrag

`make test-crs-provenance-contract`, das ebenfalls Bestandteil von `make lint`
ist, führt die echte CRS-Provisionierungsgrenze mit einem temporären
Fake-Git-Programm aus und prüft die Update-Entscheidung mit einem Fake-GitHub-
Release-Client. Es verifiziert, dass mutable Tags, Branches, Ref-Namespaces,
kurze Hashes und ein nicht zugehöriger vollständiger Hash vor einer Git-Nutzung
abgelehnt werden; dass der geprüfte vollständige Commit nur einen frischen
Checkout bereitstellt und ein bereits vorhandener Source-Pfad vor der Git-
Nutzung abgelehnt wird; dass der exakte geprüfte Release-Tag geladen wird und
zum selben Commit aufgelöst werden muss; und dass ein fehlender, verschobener,
gefetchter, aufgelöster oder finaler `HEAD`-Mismatch vor der Submodul-
Verarbeitung stoppt. Ein neueres Upstream-Tag wird als `unknown` ohne
automatische Änderung gemeldet: Die Änderung von Release-Tag und
unveränderlichem Commit bleibt eine geprüfte Provenance-Änderung. Der Test
benötigt weder Netzwerk noch Connector-Runtime und beweist nur die
Provisionierungs-Identitätskontrolle, keinen CRS-Runtime-Support-Claim. Die
legitime Kontrolle akzeptiert ein fehlendes Manifest und die exakte Root-
Empty-Blob `.gitmodules` `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` nur nach
Tree-, Index-, Worktree-, Gitlink-, lokaler Konfigurations- und Registry-
Prüfung. Sie weist nichtleere, falsche Mode-, verlinkte, spezielle,
abweichende, verschachtelte oder Gitlink-haltige Zustände ohne Aufruf von
`git submodule` ab.
Der gleiche Verifier läuft in `prepare-crs.sh` unmittelbar bevor es Source-
Templates, Rules oder Plugins liest oder Runtime-Dateien schreibt. Daher wird
eine Ersetzung nach erfolgreichem Fetch vor dem Source-Verbrauch abgewiesen;
dies bleibt ein Ergebnis der Provisionierungsgrenze und keine Connector-
Runtime-Evidenz.

## ModSecurity-v3-Quellherkunftsvertrag

`make test-modsecurity-v3-provenance-contract`, ebenfalls von `make lint`
ausgeführt, führt die V3-Fetch- und Direct-Build-Grenze dort mit einem
temporären Fake-Git-Programm aus, wo die Topologieentscheidung kontrollierten
Input benötigt, und ergänzt das um Real-Git-Fixtures für frische Roots. Der
Test verifiziert, dass mutable Refs und abweichende nichtleere Legacy-Aliase
abgewiesen werden, während leere Aliase zu geprüften Metadaten normalisieren;
außerdem weist er einen fremden Origin, abweichende
gefetchte/aufgelöste/ausgecheckte Commits und vorhandene Fetch-Pfade sowie
jedes fehlende, zusätzliche, Origin- oder Commit-abweichende, verlinkte,
ausbrechende, schmutzige oder nicht normale Index-Mitglied der freigegebenen
rekursiven Topologie ab. Er beweist, dass Apache, NGINX und der eigenständige
V3-Builder einen vorhandenen nicht freigegebenen Checkout vor Copy- oder
Build-Kommandos stoppen und dass der eigenständige Build-Pfad den vollständigen
Guard vor dem Source-Copy erreicht. Die legitime Fake-Kontrolle verwendet den
exakten freigegebenen Root und Graphen mit acht Kindern. Real-Git-Kontrollen
beweisen, dass ein früheres Fake-Git aus `PATH` ignoriert wird, ein verlinkter
Fresh-Root-Parent vor Git abgewiesen wird, `core.worktree` Checkout-Schreibungen
nicht umleiten kann, ein externer Attributes-/Smudge-Filter nicht läuft und
eine lokale benutzerdefinierte `submodule.*.update`-Einstellung vor der
Rekursion entfernt wird. Der Vertrag hat keinen Netzwerkzugriff, akzeptiert
keine generischen Submodule und behauptet keinen Connector-Runtime-Support.

## No-CRS- und Full-Lifecycle-Evidence

Die kanonische No-CRS-Implementierung ist
`ci/checks/catalog/no_crs_baseline.py`. Ihre Operationen `select`, `init`,
`finalize`, `validate` und `summarize` halten Auswahl, kanonische Artefakte
und Validierung getrennt.

Das native Ziel `full-lifecycle-apache` wählt das versionierte Profil
`apache_h1_v1` mit explizitem Downstream `http1`. Seine 21 Pflichten umfassen die
bestehenden H1-Hostfälle, P1–P4-Kernaliase, Off-/Safe-/Strict-Entscheidungen und die
synchronisierten First-Byte-/No-Full-Buffering-Belege. Das Profil wird in Plan,
Manifest, Inventar und Ergebnis gespeichert. `select` und `init` akzeptieren
`--selection-profile apache_h1_v1` nur für Apache `full_lifecycle` über HTTP/1;
Initialisierung und Abschlussprüfung berechnen die feste Auswahl neu und weisen
fehlende Pflichten oder eine geänderte Identität zurück. Ein ausgewählter Fall
ohne gültigen Laufzeitbeleg bleibt `NOT_EXECUTED`; die Auswahl vergibt keine
Fähigkeiten oder Protokollabdeckung. Generische Auswahl behält `full_catalog`,
einschließlich Katalogfällen, die der gewählte Hosteinstieg möglicherweise nicht
ausführt. Die H2-Abnahme verwendet ihr eigenes Register.

Apache deklariert vollständige Antwortpufferung als nicht implementiert. Das Profil
verwendet daher die progressiven Safe-/Strict-Aliase und schließt die drei alten
gepufferten P4-Behauptungen aus. Die bestehenden rohen Spätfall-Fixtures laufen
weiter; ihre Quellartefakte bleiben erhalten. Nach der üblichen Validierung und
Aliasableitung werden nur ihre erfolgreichen gepufferten Diagnosen von der
kanonischen Promotion ausgenommen; Fehler und blockierte Ergebnisse verhindern
weiterhin einen Pass. Das benannte Kerngate ersetzt den gepufferten
Regelbeobachtungsfall durch einen nativen Strict-Abbruch bei EOS und behält Safe-,
First-Byte- und Lifecycle-Prüfungen. Generische Katalogvoraussetzungen und Promotion
bleiben erhalten.

Die optionalen Traefik-H1-Auswahlen sind `traefik_native_h1_v1` für das
Hostprofil `native-middleware` und `traefik_mrc1_h1_v1` für
`classic-mrc1-response-observer`. Beide verlangen Traefik `full_lifecycle`,
`no_crs_baseline` und Downstream `http1`. Sie wählen Allow, P1-Header-Deny,
P2-Body-Deny, P3-Response-Header-Deny, spätes P4-Log-only in Safe und den positiven
P4-Body-Sentinel; Native wählt zusätzlich den alternativen HTTP-Statusfall,
also sieben bzw. sechs Pflichten.
`ON_DEMAND_TESTS=1 NO_CRS_SELECTION_PROFILE=traefik_native_h1_v1` zusammen mit
`full-lifecycle-traefik-native` verwenden; `full-lifecycle-traefik-mrc1` wählt
sein eigenes Profil und Safe. Diese Befehle bleiben Spezialistenläufe außerhalb
der zugelassenen Standardauswahl.

Die ausgewählten Runner speichern nach jeder verifizierten Antwort eine
`traefik_http_client_probe`-JSONL-Zeile mit Bindung an Lauf, Parent-Quellrevision,
Fall, Request und Transaktion. Der Stager verlagert die festen Beobachtungs-/
Eventreferenzen; der Collector verlangt passende Identitäten und strukturierte
Regel-/Phasenevents für eventgestützte Aussagen. Teiltraffic bleibt nach einem
späteren Fehler sichtbar. Summaryfelder allein promovieren keine Fähigkeiten.
Native übergibt die ausgewählte Lauf-ID über die operatorseitige Engineoption
`--run-id`. Dies verlangt die passende Parent-Implementierung dieser Option;
ältere Parents werden abgewiesen. Für den positiven P4-Sentinel müssen feste
Audit-/Basisregel-/Overlay-Snapshots mit Hashes genau einen Audittreffer an native
P4-Vervollständigung und normales Cleanup desselben Laufs und derselben Transaktion
binden. Hinzu kommen vollständige echte Cliententity und Keepalive-Folgerequest.
Die ergänzende Projektion `native_audit_rule_match` kennzeichnet ihren Auditursprung
und bewahrt die nativen Events. Klassisches MRC1 verwendet für denselben Lifecycle-Join
seine private MTP1-Provenienzreservierung mit Observerbestätigung; die vollständige
Cliententity muss zusätzlich dem Digest des kontrollierten Upstreams entsprechen.
Ein profilgebundener Kern-PASS belegt weder den vollständigen Traefik-Katalog noch
H2-Abnahme oder
ein P4-Body-Deny vor Commit mit nicht leerem Body. Der aktuelle progressive
Native-Pfad committet vor P4 bei EOS; diese Precommit-Fähigkeit bleibt unqualifiziert.

Für NGINX `full_lifecycle` benötigen `select` und das dazugehörige `init`
ein explizites Downstream-Protokoll (`http1`, `h2`, `h2c` oder `h3`). Ein Fall,
der ein anderes Protokoll verlangt, ist für diesen Lauf `NOT_APPLICABLE`;
ein fähiger Build oder ein HTTP/1-Request ist keine H2/H3-Ausführungsevidenz.
Der Gesamtstatus verwendet die `SELECTED`-Fälle des Plans für die Prüfung
fehlender Evidenz, während das Resultat wahrheitsgetreue Zähler für alle
Katalogeinträge behält. Ein ausgewählter, nicht ausgeführter Fall verhindert
weiterhin PASS; FAIL und BLOCKED haben Vorrang. Ein nicht ausgewählter
`NOT_EXECUTED`-Eintrag allein verhindert keinen profilgebundenen PASS.
Beide Befehle verwenden `--downstream-protocol`; dieses vom Orchestrator
deklarierte Laufprofil muss zum tatsächlich ausgeführten Host-/Client-Protokoll
passen und beweist allein keine Aushandlung. Explizite
`request.reuses`-Zuordnungen im Katalog dürfen engere Records nur aus
validierter, an den aktuellen Lauf gebundener echter Basisevidenz und, falls
erforderlich, einem eindeutig passenden kanonischen Event ableiten; sie
erzeugen weder einen weiteren Request noch ein synthetisches Runtime-Event.
Event-gestützte Case-Claims verlangen außerdem, dass die Event-Phase zur
Katalog-Phase und jede explizite Event-Run-ID zum kanonischen Lauf passt.
Diese Prüfungen gelten bei Normalisierung, Manifest-Bindung und
Vollständigkeitsvalidierung. Native Events ohne ihre optionale Run-ID behalten
den bestehenden Vertrag für runlokale Quelldatei- und Transaktionsprovenienz.

### Konfigurationsoperationen sind keine HTTP-Requests

Die Phase-0-Katalogeinträge `invalid_boolean` und `invalid_size` deklarieren
geschlossene NGINX-Konfigurationsrealisierungen. `invalid_boolean` nutzt eine konkrete
NGINX-`configtest`-Realisierung: Das aufbewahrte NGINX-Binary mit `-t` und der
geschlossenen Konfiguration mit `modsecurity maybe;` ausführen. Die erwartete
Ablehnung verlangt Exit `1`, Fehlerklasse `invalid_boolean` und beide exakten
Diagnosefragmente `"modsecurity" directive` und `invalid boolean value`. Ein
fehlendes Modul, eine andere Directive/Fehlerklasse, Exit `0` oder ein anderer
Exit erfüllt sie nicht. Negative Subprocess-Ergebnisse wie `-1`
(Ausführungsfehler) und `-9` (Terminierung) können als Fehlerreceipts aufbewahrt
werden; sie ergeben niemals PASS für die erwartete Ablehnung.
Die stabile Required-ID `invalid_size` prüft jetzt ausdrücklich die Ablehnung
der entfernten API mit ihrem früher gültigen Input `modsecurity_phase4_body_limit 1048576;`.
Sie verlangt Exit `1`, Fehlerklasse `removed_directive` und das exakte Diagnosefragment
`unknown directive "modsecurity_phase4_body_limit"`. Die alte Größenparser-Ablehnung,
ein unabhängiger Fehler oder eine andere unbekannte Directive erfüllen sie nicht.
Die vier Engine-Response-Limit-Cases und ihre Required-Verträge bleiben unverändert.
Diese unterschiedlichen
Verträge erfüllen einander nicht und erlauben kein beliebiges Phase-0-PASS
allein anhand eines Receipts.

Kanonische Erfüllung verlangt das begrenzte `configtest_receipt` sowie sein
autorisiertes aufbewahrtes Bundle: `nginx-binary`, `nginx-module.so`,
`nginx.conf`, `stdout.log` und `stderr.log`. Die Finalisierung gewinnt die
Source-Authority aus dem Parent-Verzeichnis der expliziten Quelldatei, weist
fehlende, fremde oder verlinkte Artefakte ab und bewahrt die fünf Dateien sicher
unter `inventory/configtests/invalid_boolean` oder
`inventory/configtests/invalid_size` getrennt pro registriertem Case auf.
Die Validierung hasht sie
erneut, prüft das geschlossene nichtgeheime Konfigurationstemplate und die
Parserdiagnose und bindet das Receipt an Case, Directive/Wert, Run,
Connector/Integration-Mode, Source-Revisionen sowie Binary-/Modulidentitäten.
Receipt-Behauptungen oder Unit-Fixtures allein sind kein kanonischer
Runtime-Nachweis.

Dieser reine Konfigurationstest benötigt weder HTTP noch ein erfundenes
natives Event, Rule-Match oder eine Transaction-ID. Er beweist keinen
Daemonstart, offenen Listener, Root/nobody-Worker, Reload oder Request; diese
Fakten bleiben ohne eigene Beobachtung falsch. Request-Cases behalten ihre
bisherigen HTTP-/Event-Anforderungen; die globale Full-Lifecycle-PASS-Prüfung
bleibt unverändert.

Die connectorgebundene öffentliche API-Erwartung des Typs `configuration`
prüft nur eine vollständige begrenzte Operationsbeobachtung gegen die
deklarierte NGINX-Operation. Sie beweist nicht deren tatsächliche Ausführung.
Beobachtungen anderer Connectoren erfüllen diese konkrete Erwartung nicht;
portable Kataloganwendbarkeit und Auswahl bleiben unverändert. Die weiteren
acht konfigurationsbezogenen Pflichtrecords haben in diesem Teil keine
implementierte Konfigurationsrealisierung und werden weder zu PASS umgewandelt
noch aus der Required-Coverage ausgeschlossen.

Historische Retained-Build-Diagnosen für `invalid_boolean` und `invalid_size`
stehen im [Konfigurations-Evidence-Change-Record](../reports/audits/change-records/20261001-02-nginx-configtest-evidence.de.md)
und im [Size-Vertrag-Change-Record](../reports/audits/change-records/20261003-01-nginx-size-configtest.de.md).
Ihre einzelnen Case-Ergebnisse behalten den aufgezeichneten Diagnoseumfang und
die fehlgeschlagenen Aggregate.

Der Evidence-Pfad zeichnet nur geprüfte, normalisierte Metadaten auf. Er lehnt
unbegrenzte Request- oder Response-Payload-Felder ab und leitet keinen PASS aus
einem Exit-Code ab. Capability-Deklarationen und generierte Berichte ersetzen
kein beobachtetes Ergebnis. P1–P4, Phase-4-Safe-Behandlung, First-Byte-Timing
und No-Full-Response-Buffering-Assertions unterliegen ihren expliziten
Validator-Eingaben und der Promotion-Policy.

`RESPONSE_BODY` ist absichtlich nicht verifiziert und nicht hochgestuft, bis
die erforderliche stabile Connector-Evidence vorliegt. Eine Pass-Through-Response,
ein Late-Intervention-Log, eine leere Antwort oder ein quellabgeleiteter
Upstream-Test ist für sich kein Response-Body-Blocking-Beweis.

## Fünf-Connector-With-CRS-/No-MRTS-Evidenzvertrag

`ci/checks/catalog/five_connectors_with_crs_no_mrts.py` definiert das separate,
fail-closed Profil `five-connectors-with-crs-no-mrts`. Seine geschlossene
Inventarliste besteht exakt und in dieser Reihenfolge aus Apache, HAProxy,
Envoy, Traefik und lighttpd. NGINX ist nur von diesem Profil ausgeschlossen;
es bleibt Teil der allgemeinen Sechs-Connector-Grenze und ihrer übrigen
Bewertungspflichten.

Die kanonische Fixture ist
`tests/cases/security/crs/crs_sqli_anomaly_block.yaml`. Sie bindet die
Allow-Kontrolle (`200`) und die SQL-Injection-Blockierung (`403`, Intervention
`deny`) an die kanonische OWASP-CRS-Regel `942270`, mit dem Tupel aus
`CRS_GIT_REF` und `CRS_APPROVED_COMMIT` in `ci/lib/common.sh` und dem
gepinnten Digest von `rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`. Die
Fixture definiert keine lokale Ersatzregel. Ihre frische Source muss den
kanonischen Tag-Ref enthalten und dieser Tag muss zu `CRS_APPROVED_COMMIT`
aufgelöst werden.

| Connector | Geschlossene Adapteridentität | Vertragsmodus | Akzeptierte Raw-Evidenz |
| --- | --- | --- | --- |
| Apache | `apache-native-httpd-module` | `native-httpd-module` | Audit |
| HAProxy | `haproxy-spoe-spop-agent` | `spoe-spop-agent` | Event |
| Envoy | `envoy-ext-proc-service` | `ext_proc` | Event |
| Traefik | `traefik-native-middleware` | `native-traefik-middleware` | Event |
| lighttpd | `lighttpd-patched-native-module` | `patched-native-lighttpd` | Audit oder Event |

Dies sind geschlossene Evidenzidentitäten. Die aufgeführten Framework-Smoke-
Entrypoints sind als `compatibility-only` markiert und gehören zum Parent-
Hostvertrag; sie dürfen daher nicht als native Hostausführung umbenannt oder
zur Promotion dieses Profils verwendet werden.

Für HAProxy ruft der ausgewählte Framework-Entrypoint
`ci/runtime/run-haproxy-smoke.sh` den connector-eigenen SPOE/SPOP-Smoke-
Harness auf. Daher akzeptiert dieses Profil nur
`haproxy-spoe-spop-agent` mit `spoe-spop-agent`. Die echte separate
Full-Lifecycle-Identität `haproxy-native-htx-filter` mit
`native-htx-filter` bleibt unverändert für ihren nativen HTX-Pfad erhalten,
hat jedoch keinen Framework-Smoke-Entrypoint und wird nicht als Evidenz für
dieses Profil akzeptiert. Ein altes Fünf-Connector-Event mit dem HTX-Tupel
muss aus dem tatsächlich ausgeführten SPOE/SPOP-Pfad neu erzeugt werden; der
native HTX-Identifier wird weder umbenannt noch hochgestuft. Das Profil-
Payload zeichnet dies als explizite Identitätsmigration
`reject-and-regenerate`, nicht als Compatibility-Alias auf.

Das Catalog-Tool hat vier getrennte Operationen:

```sh
python ci/checks/catalog/five_connectors_with_crs_no_mrts.py profile
python ci/checks/catalog/five_connectors_with_crs_no_mrts.py verify-fixture --source-root <fresh-source-root>
python ci/checks/catalog/five_connectors_with_crs_no_mrts.py validate --evidence-root <private-root> --source-root <fresh-source-root> --connector <fixed-connector> --run-id <id>
python ci/checks/catalog/five_connectors_with_crs_no_mrts.py aggregate --evidence-root <private-root> --source-root <fresh-source-root> --run-id <id>
```

`validate` akzeptiert nur ein Mitglied der geschlossenen Liste sowie
hash-adressierte, vom Host bereitgestellte Raw-Evidenz und nicht mutierend
normalisierte Evidenz. Es verlangt beide Korrelationsidentitäten, die gepinnte
CRS-Identität, eine Allow-Kontrolle, das beobachtete `942270`-`deny`-Ergebnis,
die geschlossenen No-MRTS-Felder und abgeschlossenen Cleanup. `aggregate`
akzeptiert exakt ein validiertes Same-Run-Bundle für jeden der fünf Connectors
und weist ein partielles, doppeltes oder NGINX enthaltendes Inventar zurück.
Die Evidenzwurzel muss privat und außerhalb des Checkouts liegen; Ergebniswege
werden nie überschrieben.

Die vier Raw-Eingaben haben feste, Run-gebundene Orte für Hostkonfiguration,
Allow-Request, Block-Audit und Cleanup. Sie werden als strenge Key/Value-
Records geparst und per Hash an das normalisierte Event gebunden. `validate`
und `aggregate` leiten die Framework-Revision aus einem sauberen
Verifier-Checkout ab, statt ein vom Aufrufer geliefertes Commit-Argument
anzunehmen. Ihre erfolgreichen Ausgaben sind `CONTRACT_VALIDATED` mit
`host_runtime_status: UNATTESTED`, niemals ein Connector-Host-`PASS`.

Die fokussierte lokale Regressionprüfung prüft Fixtures, Schemas,
Closed-Set-Zurückweisung, Provenance-Bindung, Receipt-Validierung und negative
Fälle. Weder diese Prüfung noch ein Catalog-Befehl startet einen Connector-Host,
beweist einen Runtime-Erfolg von fünf Hosts, Produktionsreife oder einen realen
MRTS-Prozesszustand. Ein späterer Connector-eigener Lauf muss eigene Host- und
Lifecycle-Evidenz liefern, bevor eine Runtime-Aussage möglich ist.

## Fallvarianten und Imports

Der No-CRS-Runner `empty_header_value` verlangt einen vorhandenen Header
`X-No-Crs-Empty` mit leerem Wert. Regel `1100503` prüft zuerst, dass genau ein
solcher Header vorhanden ist, und verkettet danach den Leerwerttreffer. HTTP
`200` allein oder ein fehlender Header erfüllen die Regel-/Event-Erwartung
nicht. Die Auswahl-Capabilities bleiben `request_headers` und `phase1`; kein
Pflichtfall wird zur Coverage-Reduktion ausgeschlossen. Der unveränderte
Normalizer verlangt zusätzlich das echte native Phase-1-Event dieser Regel.
Curl-basierte Host-Treiber müssen die ausdrückliche Leerheader-Notation des
Clients statt seiner Unterdrückungsnotation verwenden. Host-Verhalten und
vollständige Exact-Head-Promotion bleiben Parent-eigen.
Siehe den [Leerheader-Runner-Change-Record](../reports/audits/change-records/20261001-01-empty-header-runner.de.md).

Die Variante `no-crs` materialisiert nur lokale Regeln. Die Variante `with-crs`
lädt die konfigurierte Core Rule Set vor lokalen Fallregeln. Optionale
MRTS-Eingaben verwenden `MODSECURITY_MRTS_VARIANT` und hängen generierte
Fallwurzeln nur für den gewählten MRTS-Run an. Feature-Demo-Material bleibt
explizites Opt-in und stuft ein Ergebnis nicht hoch, nur weil es in einem
Bericht vorkommt.

[Katalog und Fälle](catalog-and-cases.de.md) beschreibt Schema, Provenienz,
Status- und Capability-Regeln.

## Generierte Berichte

Der Report-Generator besitzt die generierten Ausgaben unter
`testing/generated/` sowie die Framework-Root-Coverage-Zusammenfassung. Ändere
keine generierte Datei manuell. Aktualisieren über:

```sh
make refresh-framework-reports
make check-test-matrix
```

Der aktuelle Einstiegsbericht ist die
[Testabdeckungsübersicht](testing/test-coverage-overview.de.md). Die
detaillierte [Fallmatrix](testing/generated/coverage/case-matrix.generated.de.md)
und [Runtime-Matrix](testing/generated/runtime/runtime-matrix.generated.de.md)
bewahren die reproduzierbaren Details, die ältere manuelle Matrizen duplizierten.

### Connector-Checkouts mit archivierten Berichten

Ein Connector-Checkout kann seine Berichtshistorie in Git aufbewahren und
die gepaarten Indizes `reports/testing/ARCHIVE.md` und
`reports/testing/ARCHIVE.de.md` verwenden. Sind beide Indizes reguläre
Dateien und fehlt `reports/testing/generated/`, laufen die Quell- und
Pfadprüfungen. Die Checks der archivierten Ausgaben und des
Capability-Katalogs werden übersprungen. Ein vorhandener Generated-Pfad
aktiviert die normalen Prüfungen, auch bei einem leeren Ordner oder
einem Symlink mit fehlendem Ziel.

`make verified-report-evidence-gate` benötigt die Ausgaben und Receipts des
ausgewählten Laufs. Explizite Berichts- und Matrix-Freshness-Befehle
arbeiten mit neu erzeugten Ausgaben.

Die Connector-Quick-Check-Action führt Matrixerzeugung und Freshness-Prüfung
in einem temporären lokalen Klon des exakten Connector-Commits aus und nutzt
dabei den bereits geprüften Framework-Checkout. Sie vergleicht die erzeugten
Dateien zwischen den Läufen, einschließlich unversionierter Dateien in einem
archivierten Checkout, und entfernt anschließend den temporären Klon. Fehler
bei der Erzeugung oder Freshness-Prüfung lassen den Job weiterhin fehlschlagen.
Die nachfolgenden Quick-Checks laufen im ursprünglichen Checkout. Temporäre
Matrixausgaben ändern dadurch dessen Archivstatus nicht.

## Privacy und Sicherheit

Tests, Normalizer und Report-Schreiber müssen Request- und Response-Payloads
aus kanonischen Event- und Decision-Metadaten heraushalten. Logs dürfen
geprüfte Hashes, Größen, Trunkierungsinformationen, Identifikatoren, Phase,
Status und Host-Version-Metadaten tragen, soweit das Schema es zulässt.
Redaktion und Control-Character-Sicherheit sind erforderlich, bevor Evidence
hochgestuft wird.

Hash-Chain-Daten sind nur für Smoke-Tamper-Detection nützlich. Dauerhafter
Manipulationsschutz erfordert Connector-eigene Schlüsselbehandlung,
Signaturen oder HMACs sowie geeignete Storage-Kontrollen.

## Historischer Kontext

Frühere Testanleitungen, Import-Maps, Response-Body-Untersuchungen und
PR-bezogene Pläne wurden hier zusammengeführt. Git bewahrt ihre detaillierten
historischen Beobachtungen; aktuelle Claims stammen aus dem ausführbaren
Katalog und aktueller generierter Evidence.
