# Change Record

**Sprache:** [English](20261212-01-nginx-upstream-profile.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261212-01-nginx-upstream-profile |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | 07e233d3a5ca555845e28dca8ef43596d1c8412a |
| Issue oder Pull Request | [PR #281](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/281) |
| Veröffentlichter Implementierungs-Head | c3c533d14e2e4931a6148b5f47cb28ef1389d454 |

## Motivation und Problemstellung

Der Nutzer verlangt eine Framework-Integration, die aus dem eigenständigen
Upstream-Repository ModSecurity-nginx aufgerufen werden kann. Der bisherige
Connector-Einstieg setzt eine andere Produktstruktur und ein anderes aktives
Inventar voraus. Sein Profilfeld wählt keinen anderen Adapter aus. Zudem baut
die Upstream-CI den Connector in NGINX ein, während der bisherige
Smoke-Harness ein dynamisches Modul verlangt.

## Betroffene Komponenten und Sicherheitsgrenzen

Der neue Quellcheckout-Einstieg, die Inventarklassifikation, der lokale
NGINX-Adapter, fokussierte Tests, Composite-Action und Dokumentation gehören
dem Framework. Das Upstream-Repository ist ein externer Consumer und wird in
dieser Änderung nicht bearbeitet. Der bisherige Parent-Kontext und sein
Inventar behalten ihre Validierung. Parent-Gitlink-Disposition: unchanged.
MRTS-Auswirkung: default_read_only.

## Akzeptanzkriterien

- Jede kanonische Katalogidentität und YAML-Quelle erfassen, ohne einen
  Inventareintrag als ausgeführt auszugeben.
- Einen eigenständigen Upstream-Checkout mit exakt ausgewählter Revision
  akzeptieren.
- Den NGINX-Build des Aufrufers mit ausdrücklichem Modus für eingebautes oder
  dynamisches Modul verwenden.
- Fehler, fehlende Voraussetzungen, nicht verfügbare Ausführung und
  Nichtanwendbarkeit unterscheiden. Ein unvollständiger Pflichtumfang kann
  nicht bestehen.
- Native Upstream-Prüfungen getrennt erhalten und zusammen mit der
  Framework-Action verwendbar machen.
- Englische/deutsche Integrationsanleitung und ein Beispiel mit gepinntem
  Checkout bereitstellen.

## Untersuchte Alternativen

Nur den bisherigen Profilnamen zu ändern würde die unpassende Produktstruktur
beibehalten. Eine Erweiterung der Parent-Kontext- und Inventarregeln würde
bisherige Consumer verändern. Ein eigener Einstieg und Adapter verwenden
gemeinsamen Fall- und Assertion-Code bei unveränderten bisherigen Verträgen.
Das Kopieren von Fällen ins Upstream-Repository würde eine zweite
Wahrheitsquelle erzeugen.

## Implementierungsentscheidung

Das Profil `nginx-upstream` verwendet ausdrücklich ausgewählte Quellen und
den Build des Aufrufers. Das Inventar enthält auch Einträge außerhalb des
ausführbaren HTTP-Umfangs mit Begründung. Die Standardauswahl `all` verlangt
anwendbare Pflichtabdeckung; `http` und eine ausdrückliche Fallauswahl bleiben
sichtbar begrenzte Läufe. Jeder Lauf schreibt seine Berichte und Fallartefakte
unter einen privaten externen Ausgabe-Parent.

HTTP-Ausführung benötigt die vorhandene geprüfte PyYAML-Abhängigkeit. Der
minimale Parser aus der Standardbibliothek erhält die für die Auswahl
verwendeten Inventarmetadaten, verändert jedoch abschließende Zeilenumbrüche
in drei zugelassenen Body-Fixtures. Diese Fixtures dürfen deshalb nicht über
diesen Fallback ausgeführt werden. Fehlendes PyYAML erzeugt einen
ausdrücklichen Blocker; Berichte erfassen seine beobachtete Version. Der
bestehende Lock wählt am Implementierungsausgangspunkt PyYAML 6.0.3; die
Funktion ergänzt weder eine ungepinnte Installation noch eine zweite
Abhängigkeitsautorität.

Die Provenienz erfasst, ob der Framework-Worktree sauber ist. Binary- und
Modulhashes werden vor und nach dem Lauf geprüft; eine Änderung macht den
Lauf ungültig. Das Makefile ergänzt `test-upstream-nginx` in der
Framework-`lint`-Abfolge.

Das unabhängige Review fand einen Fehler in der Ergebnisbewertung nach einer
abgeschlossenen Antwort. Eine passende HTTP-Assertion darf weder einen
NGINX-Prozessexit ungleich null noch ein nur durch erzwungenes Beenden
abschließbares Herunterfahren verdecken. Die gezielte Korrektur erhält diese
Ergebnisse als fehlgeschlagenen Fall. Eigene harmlose Prozess-Mock-Regressionen
für beide Pfade bestanden in der abschließenden Verifikation.

Die Composite-Action enthält keine Checkout-, Build- oder
Abhängigkeitsinstallation. Sie übergibt Eingaben über Umgebungswerte und ein
Shell-Argumentarray an das feste Python-Modul. Der dokumentierte Consumer
prüft einen vollständigen Framework-Commit vor der Ausführung seiner Quellen,
erhält native Testergebnisse und bewahrt Berichte auch bei Fehlern auf.

## Geänderte Dateien und Tests

- `modsecurity_test_framework/upstream_nginx.py`,
  `modsecurity_test_framework/upstream_nginx_inventory.py` und
  `modsecurity_test_framework/upstream_nginx_runtime.py`.
- Fokussierte Upstream-Profiltests unter `tests/upstream_nginx/`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`:
  Aktualisierung durch den kanonischen Generator für die drei neuen Testquelldateien.
- `Makefile`: eigenes Upstream-Profil-Testtarget und zusätzliches Lint-Gate.
- `.github/actions/nginx-upstream/action.yml`.
- `docs/nginx-upstream.md`, die deutsche Fassung und beide
  Dokumentationsverzeichnisse.
- Die gepaarte zentrale Variablenreferenz für die beiden im Consumer-Beispiel
  verwendeten Umgebungswerte.
- Dieser gepaarte Framework-Change-Record.

## Befehle und Ergebnisse

Soweit nicht ausdrücklich als gehostet oder ergänzend gekennzeichnet, verwendeten die
folgenden Prüfungen die isolierte Framework-Umgebung mit Python 3.12.16.
Der abschließende fokussierte Testlauf des Koordinators bestand 60 von 60
harmlosen oder simulierten Tests: 19 CLI-, 17 Inventar- und 24
Laufzeitadaptertests. Diese Selbsttests und Dokumentationschecks behaupten
weder einen Lauf der gepflegten Python-3.15.2-CI-Matrix noch eine Ausführung
des tatsächlichen NGINX-/ModSecurity-Fallkorpus.

| Befehl oder Prüfung | Exit-Code | Ergebnis |
| --- | --- | --- |
| `make test-upstream-nginx` in der isolierten Framework-Umgebung | 0 | Abschließendes Koordinatorergebnis nach der Prozessexit-Korrektur: 60/60 Tests in 0,508 Sekunden bestanden; 19 CLI-, 17 Inventar- und 24 Laufzeitadaptertests. Ausschließlich harmlose Fixtures und simuliertes Hostverhalten. |
| Fokussierte Upstream-Profilsuite in der Primary-Laufzeit | 0 | Abschließendes ergänzendes Koordinatorergebnis: Dieselben 60/60 synthetischen/gemockten Tests bestanden in 1,067 Sekunden mit Python 3.12.16 und PyYAML 6.0.3. |
| Inventar-Quellbindungsprüfung mit `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; bestehende Bindungen bleiben gültig. |
| Gehosteter Lint-[Lauf 49021513526](https://github.com/Easton97-Jens/ModSecurity-test-Framework/actions/runs/49021513526) am veröffentlichten Implementierungs-Head | Fehlgeschlagen | Die Inventarbindungen bestanden. Der Schritt `Verify Connector inventory bindings and archive` stoppte vor dem eigentlichen Lint, weil das Spezialistenarchiv von seinen Inventar-/Quellgenerator-Eingaben abwich. |
| `connector_suite/modsecurity_connector_ci/tools/update-test-archive.py`, anschließend `--check` | 0, 0 | Der kanonische Generator aktualisierte das Spezialistenarchiv. Die Prüfung bestätigte die Übereinstimmung mit dem aktuellen Inventar und den beibehaltenen Quelldefinitionen. Die Regeneration führte keine Host- oder Korpustests aus. |
| `make test-makefile-contract` | 0 | 3/3 Makefile-Vertragstests bestanden. |
| `ci/tools/generate-framework-contract-catalog.py --check` | Blockiert, dann 0 | In der isolierten Umgebung fehlte PyYAML; der Aufruf stoppte vor der Prüfung. Die ergänzende Prüfung in der Primary-Laufzeit mit Python 3.12.16 und PyYAML 6.0.3 bestand. |
| `ci/checks/documentation/check-doc-links.py` | 0 | Dokumentationslinks gültig, einschließlich des neuen eingecheckten Anleitungspaars. |
| `ci/checks/documentation/check-variable-documentation.py` | 0 | Zentrale Variablenreferenzen und zweisprachige Dokumente nach Ergänzung der beiden erforderlichen Einträge gültig. |
| `ci/checks/documentation/check-change-records.py` | 0 | Struktur des gepaarten Change Records gültig. |
| `ci/checks/documentation/check-repository-path-references.py` | 0 | Keine veralteten oder verbotenen Repository-Pfade. |
| `bash -n` für das Ausführungsskript der Composite-Action | 0 | Bash-Syntax gültig. |
| Composite-Action mit hermetischem aufzeichnendem Interpreter | 0 | Argumentvektoren für eingebautes und dynamisches Modul erhalten Pfade mit Leerzeichen; Kind-Exit-Codes 3 und 0 werden weitergegeben. Kein NGINX-Prozess wird gestartet. |
| `git diff --cached --check` | 0 | Die gestagten Dokumentations-/Action-Änderungen haben keine Whitespace-Fehler. |
| `ci/checks/security/check-github-actions-workflows.py --check all` mit ausdrücklichem Quellimportpfad | 1, dann 0 | Zunächst in der isolierten Umgebung ohne PyYAML blockiert. Eine ergänzende Prüfung mit Python 3.12.16 und PyYAML 6.0.3 der Primary-Laufzeit bestand für alle 24 Workflow-Dateien. Keine Umgebung wurde geändert. |
| Prüfung von YAML-Metadaten und Standardwerten der Composite-Action | 0 | Ergänzender Parsercheck in der Primary-Laufzeit; die neue Action hat die vorgesehenen Eingaben und die Standardwerte `all`/`builtin`. |

Das Inventar erfasst 356 kanonische Identitäten und sämtliche 202 YAML-Quellen.
Es ordnet 148 Einträge als bereit ein: 140 HTTP-Fälle und acht
Konfigurationsprüfungen. Zusätzlich gibt es 167 Pflichteinträge ohne
ausführbare Upstream-Implementierung. Dies sind Auswahlzahlen und keine
Zahlen ausgeführter oder bestandener Laufzeitfälle. Ein ungefilterter
`all`-Lauf bleibt deshalb unvollständig.

Die Archivkorrektur ergänzt `tests/upstream_nginx/test_cli.py` (19 Definitionen),
`tests/upstream_nginx/test_inventory.py` (17) und
`tests/upstream_nginx/test_runtime.py` (24). Die Quellenzahl steigt von 737 auf
740 und `on_demand_definition_count` von 9662 auf 9722. Dies sind katalogisierte
Definitionen; den Ausführungsnachweis liefern die getrennt ausgewiesenen
fokussierten Testergebnisse oben. Die Korrektur verändert weder
Testerwartungen noch Gates.

## Sicherheitsauswirkung

Dies ist eine Testintegrationsfunktion und keine Behebung einer
Sicherheitslücke. Quellrevision, Umfang und Ausgabeprüfungen bleiben
ausdrücklich. Der neue Pfad lockert die bisherigen Checkout- oder
Inventarzulassungsregeln des Parents nicht. Produktiver Connector-Code,
entfernte Testziele und MRTS-Quellen werden nicht verändert.

## Dokumentation und Runtime-Evidenz

Die gepaarte Integrationsanleitung beschreibt Eingaben, Modulmodi,
Quellcheckout-Anforderungen, begrenzten Erfolg, unvollständige Ausführung
und die nachgelagerten CI-Schritte. Die 60 fokussierten Tests validieren die
Implementierung mit harmlosen Fixtures und simuliertem Hostverhalten. Es
wurden keine tatsächlichen NGINX-Laufzeit- oder Lifecycle-Nachweise gesammelt.
Statische Prüfungen und Selbsttests können diese Nachweise nicht liefern.

## Nicht ausgeführte Prüfungen

Die vollständige gehostete Validierung der Archivkorrektur steht nach dem
dokumentierten Fehler vor dem Lint noch aus. Tatsächliche NGINX/libModSecurity-
Ausführung und die nachgelagerte Integration ins Upstream-Repository wurden
an diesem Stand nicht ausgeführt. Der nachgelagerte Workflow ist ein
Consumer-Beispiel; diese Framework-eigene Änderung installiert ihn nicht im
Upstream-Repository.

Der repositoryweite Workflow-Check bestand als ergänzende Werkzeugprüfung in
der verfügbaren Primary-Laufzeit. Die gepflegte Python-3.15.2-Umgebung mit ihrem
vollständigen kanonischen CI-Abhängigkeitsvertrag stand für diese
Dokumentations-/Action-Prüfungen nicht zur Verfügung.

## Einschränkungen und Restrisiko

Der vollständige Katalog enthält Tests anderer Connectoren, Funktionen eines
Forks und native Instrumentierung. Das Profil berichtet deren Anwendbarkeit
oder fehlende Ausführung ausdrücklich. Ein erfolgreicher begrenzter HTTP-Lauf
qualifiziert weder den vollständigen Katalog noch HTTP/2, HTTP/3, nativen
Lifecycle oder Produktionsreife. Der Aufrufer bleibt dafür verantwortlich,
das übergebene Binary aus der ausgewählten Connector-Revision zu bauen und
einen ausgelieferten Framework-Commit zu wählen.

## Finaler Diff- und Review-Status

Die Framework-eigene Implementierung wurde in PR #281 aus
`codex/nginx-upstream-profile` mit dem oben erfassten Head veröffentlicht.
Action-/Dokumentationsdiff und Whitespace wurden geprüft; die 60 fokussierten
Implementierungstests bestanden. Der erste gehostete Lint-Lauf fand das
veraltete generierte Spezialistenarchiv vor Beginn des eigentlichen Lints.
Die kanonische Archivaktualisierung und dieser gepaarte Record sind als
nachfolgende Korrektur vorbereitet. Die vollständige gehostete Validierung
dieser Korrektur und die tatsächliche NGINX-Validierung stehen aus. Merge,
Parent-Gitlink-Update und MRTS-Eingriff werden nicht behauptet.
