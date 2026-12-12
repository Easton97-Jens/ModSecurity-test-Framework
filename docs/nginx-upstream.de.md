# Integration in Upstream-NGINX

**Sprache:** [English](nginx-upstream.md) | Deutsch

Das Profil `nginx-upstream` verbindet das Framework mit dem eigenständigen
Repository
[`owasp-modsecurity/ModSecurity-nginx`](https://github.com/owasp-modsecurity/ModSecurity-nginx).
Es verwendet den vom Aufrufer bereitgestellten NGINX-Build. Der bisherige
Connector-Kontext, die Parent-Quellstruktur und das aktive Parent-Testinventar
behalten ihre bisherigen Verträge.

## Umfang und Vollständigkeit

Das Profil erfasst den vollständigen kanonischen Framework-Katalog und seine
YAML-Quellen. Jeder Katalogeintrag erhält eine Einordnung mit Begründung.
Inventarabdeckung und ausgeführte Laufzeitabdeckung sind getrennte Größen.

| Auswahl | Bedeutung |
| --- | --- |
| `--suite all` | Standard. Führt ausführbare anwendbare Fälle aus und verlangt für jeden anwendbaren Pflichteintrag einen ausführbaren Test mit erfolgreichem Ergebnis. Pflichteinträge ohne Executor bleiben unvollständig. |
| `--suite http` | Beschränkt die Ausführung ausdrücklich auf den portablen HTTP-Umfang. Ein erfolgreicher Lauf gilt nur für diesen Umfang. Der Bericht zeigt weiterhin das restliche Inventar. |
| `--case` | Ausdrückliche Auswahl einer kanonischen Fall-ID, mehrfach verwendbar. Das ist ein Lauf ausgewählter Fälle und kein Nachweis für den gesamten Korpus. |

Fälle für andere Connectoren sind nicht anwendbar. Fälle mit einer nur im Fork
vorhandenen Direktive, nativer Instrumentierung oder hostspezifischen
Beobachtung behalten diese Begründung. Ein Inventareintrag ohne ausführbares
Material ist kein erfolgreicher Laufzeittest. CRS-abhängige Fälle benötigen
die entsprechende zusätzliche Integration; das No-CRS-Profil zählt sie nicht
stillschweigend als bestanden.

Framework-Selbsttests prüfen die Testinfrastruktur. Sie sind von diesem
NGINX-Laufzeitbefehl und den bereits im Upstream-Connector gepflegten nativen
Tests getrennt. Das Profil führt nicht jeden Python-, C-, Go-, anderen Host-
oder MRTS-Test des Frameworks gegen NGINX aus.

**Aktuelle Einschränkung:** Der vollständige Katalog enthält anwendbare native
Einträge und reine Vertragseinträge, für die dieser Upstream-Adapter keinen
Executor besitzt. Mit dem aktuellen Korpus bleibt ein ungefilterter
`all`-Lauf unvollständig und kann nicht grün werden. Der portable HTTP-Adapter
ist ein ausführbarer Integrationsumfang; er belegt keine vollständige
Korpusparität.

## Eingaben und Voraussetzungen

Ein gepinnter Framework-**Quellcheckout** ist erforderlich. Das kleine Wheel
der öffentlichen Contract-API enthält diesen Host-Runner, seinen YAML-Korpus
und seine Quellcheckout-Hilfsmodule nicht.

Der Aufrufer stellt Python ab Version 3.11, die geprüfte PyYAML-Abhängigkeit
in diesem Interpreter und ein bereits gebautes NGINX mit libModSecurity und
dem ausgewählten Connector bereit. Die bestehende Version und den
Artefakthash in [`requirements-ci.lock`](../requirements-ci.lock) sowie das
[geprüfte Verfahren zur Abhängigkeitsinstallation](security/ci-security-tooling.de.md)
verwenden. Die Action installiert keine Abhängigkeiten und löst keine neuere
Parser-Version auf.

HTTP-Ausführung benötigt PyYAML, weil abschließende Zeilenumbrüche von
YAML-Blockskalaren Teil der Request- und Response-Fixtures sind. Der minimale
Reader aus der Standardbibliothek genügt für Inventarmetadaten, verändert
aber bei einigen Body-Fällen die Fixture-Bytes. Ohne PyYAML erscheinen
HTTP-Fälle als `blocked` mit `pyyaml_required_for_http_execution`; das Inventar
bleibt auch ohne PyYAML verfügbar.

Der gepflegte CI-Interpreter steht in [`.python-version`](../.python-version).
Sein kanonischer Installer für Quellabhängigkeiten besitzt einen eigenen
engeren Interpretervertrag. Die Python-Mindestversion des Einstiegs
qualifiziert eine andere Interpreter-/Abhängigkeitskombination nicht als
vollständige Framework-CI-Umgebung. Eine geprüfte Umgebung bereitstellen und
keine ungepinnte Installation verwenden. Für diese Integration mit einem
Linux-Build beginnen.

| Argument | Erforderlicher Wert |
| --- | --- |
| `--connector-root` | Absoluter Pfad zum eigenständigen Connector-Git-Checkout. |
| `--connector-revision` | Exakter ausgecheckter Connector-Commit. Den tatsächlichen Checkout-HEAD verwenden, auch wenn die CI einen Merge-Commit auscheckt. |
| `--nginx-binary` | Absoluter Pfad zum NGINX-Binary, das mit diesem Checkout gebaut wurde. |
| `--module-mode builtin` | Mit `--add-module` in NGINX eingebauter Connector. Die Konfiguration erhält keine `load_module`-Direktive. |
| `--module-mode dynamic --module-path` | Zusammengehöriges dynamisches Connector-Modul und NGINX-Binary; das Modul wird ausdrücklich geladen. |
| `--output-root` | Bereits vorhandener privater beschreibbarer Parent außerhalb beider Quellcheckouts. Jeder Lauf erzeugt ein privates Unterverzeichnis. |
| `--timeout` | Optionales Zeitlimit pro Operation in Sekunden, größer als null und höchstens 60; Standard 10. |

Der Aufrufer ist für die Verbindung zwischen Binary und ausgewähltem
Quellbuild verantwortlich. Die erfasste Checkout-Revision und Binary-Identität
beweisen allein nicht, wie ein beliebig übergebenes Binary kompiliert wurde.
Native Tests und Framework-Tests sollten dasselbe Build-Artefakt und dieselben
Bibliotheken erhalten.
Der Bericht erfasst `framework_worktree_clean` und `yaml_parser_version`
zusammen mit Quell- und Build-Identitäten. Binary- und Modulhashes werden vor
und nach der Ausführung verglichen; geänderte Build-Artefakte machen den Lauf
ungültig.

## Lokale Verwendung

Im Framework-Checkout zunächst die Auswahl prüfen:

```sh
framework_root="$(pwd -P)"
PYTHONPATH="$framework_root" python3 -P -m modsecurity_test_framework.upstream_nginx inventory
```

Die folgenden Pfade zeigen zwei getrennte Checkouts und externe Ergebnisse.
Die Beispielpfade durch den tatsächlichen lokalen Build und die Checkouts
ersetzen:

```sh
connector_root="/work/ModSecurity-nginx"
nginx_binary="/work/nginx/objs/nginx"
output_root="/work/test-results/nginx-framework"
mkdir -p -m 700 "$output_root"
connector_revision="$(git -C "$connector_root" rev-parse HEAD)"
PYTHONPATH="$framework_root" python3 -P -m modsecurity_test_framework.upstream_nginx run \
  --connector-root "$connector_root" \
  --connector-revision "$connector_revision" \
  --nginx-binary "$nginx_binary" \
  --module-mode builtin \
  --output-root "$output_root" \
  --suite all
```

`--suite http` nur verwenden, wenn dieser kleinere Umfang bewusst ausgewählt
wird. Ein zugelassener Lauf schreibt `inventory.json`, `summary.json`,
`summary.md` und Artefakte pro Fall. Sein abschließendes JSON auf der
Standardausgabe enthält in `report_directory` den absoluten Pfad zum frischen
Laufverzeichnis. Auch die Berichte erfolgloser Läufe aufbewahren. Aufruf- oder
Zulassungsfehler können auftreten, bevor Zusammenfassungsdateien existieren;
sie werden auf der Standardfehlerausgabe mit Exit-Code `2` gemeldet.

| Exit-Code | Bedeutung |
| --- | --- |
| `0` | Inventarisierung abgeschlossen oder ausdrücklich ausgewählter Laufzeitumfang erfolgreich. |
| `1` | Ein ausgeführter Test ist fehlgeschlagen. |
| `2` | Aufruf-, Checkout- oder Inventarvalidierung ist fehlgeschlagen. |
| `3` | Erforderliche Ausführung ist blockiert, nicht ausführbar oder unvollständig. |

## Ergänzung der bestehenden Upstream-CI

Die bisherigen Python-, Perl- und HTTP-Prüfungen beibehalten. Das Framework
als eigenen Schritt nach demselben NGINX-Build ergänzen. Die
[Composite-Action](../.github/actions/nginx-upstream/action.yml) ruft nur das
Profil auf; Checkout, Python-Einrichtung, Build und Artefakt-Upload gehören
dem Aufrufer. Die Action benötigt weder das andere Connector-Repository noch
dessen Submodulstruktur.

Im Consumer-Job vor diesen Schritten Python ab Version 3.11 mit der geprüften
PyYAML-Abhängigkeit auswählen. Das Beispiel setzt voraus, dass `python3`
diesen vorbereiteten Interpreter aufruft. Verwendet der Job eine ausdrücklich
bereitgestellte Umgebung, die Action-Eingabe `python` auf deren
Interpreterpfad setzen. Standardinterpreter und Pakete eines Runner-Images
garantieren keine Kompatibilität.

Das Beispiel setzt `id: nginx_build` am vorhandenen NGINX-Buildschritt voraus,
den Connector-Checkout unter `ModSecurity-nginx` und das Binary unter
`nginx/objs/nginx`. Die Repository-Variable
`MODSECURITY_TEST_FRAMEWORK_SHA` mit dem geprüften vollständigen
40-stelligen Framework-Commit belegen, der diese Integration enthält. Die
Variable ist eine erforderliche Integrationseingabe und darf keinen beweglichen
Branch oder Tag enthalten.

Diese Schritte in einen Linux-Job einfügen. Die ausdrücklichen Bedingungen
ermöglichen Ergebnisse beider Testsammlungen, wenn ein vorheriger nativer Test
nach erfolgreichem Build fehlschlägt:

```yaml
- name: Validate Framework pin
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' }}
  id: framework_pin
  shell: bash
  env:
    FRAMEWORK_REVISION: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
  run: |
    set -euo pipefail
    [[ "$FRAMEWORK_REVISION" =~ ^[0-9a-f]{40}$ ]]

- name: Get pinned ModSecurity test framework
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_pin.outcome == 'success' }}
  id: framework_checkout
  uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    repository: Easton97-Jens/ModSecurity-test-Framework
    ref: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
    path: modsecurity-test-framework
    persist-credentials: false
    fetch-depth: 1

- name: Prepare Framework invocation
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_checkout.outcome == 'success' }}
  id: framework_input
  shell: bash
  env:
    FRAMEWORK_REVISION: ${{ vars.MODSECURITY_TEST_FRAMEWORK_SHA }}
  run: |
    set -euo pipefail
    [[ "$(git -C modsecurity-test-framework rev-parse HEAD)" == "$FRAMEWORK_REVISION" ]]
    umask 077
    mkdir -p "$RUNNER_TEMP/nginx-framework-results"
    connector_revision="$(git -C ModSecurity-nginx rev-parse HEAD)"
    printf 'connector-revision=%s\n' "$connector_revision" >> "$GITHUB_OUTPUT"

- name: Run Framework upstream profile
  if: ${{ !cancelled() && steps.nginx_build.outcome == 'success' && steps.framework_input.outcome == 'success' }}
  uses: ./modsecurity-test-framework/.github/actions/nginx-upstream
  with:
    connector-root: ${{ github.workspace }}/ModSecurity-nginx
    connector-revision: ${{ steps.framework_input.outputs.connector-revision }}
    nginx-binary: ${{ github.workspace }}/nginx/objs/nginx
    module-mode: builtin
    output-root: ${{ runner.temp }}/nginx-framework-results
    suite: all

- name: Preserve Framework results
  if: ${{ !cancelled() }}
  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
  with:
    name: nginx-framework-${{ strategy.job-index }}
    path: ${{ runner.temp }}/nginx-framework-results/**
    if-no-files-found: warn
```

Ein unvollständiger `all`-Lauf ist absichtlich ein fehlgeschlagener Check.
Die Auswahl `http` ist eine ausdrückliche Umfangsentscheidung und keine
Behauptung, dass der Rest bestanden hätte. Den gewählten Umfang in den Namen
verpflichtender Checks und in aufbewahrten Berichten sichtbar halten.

## Pflege und Validierung

Die fokussierten Tests des Upstream-Profils und die bestehenden Tests der
öffentlichen Contract-API vor einer Aktualisierung der gepinnten
Framework-Revision in der konfigurierten Framework-Python-Umgebung ausführen:

```sh
make test-upstream-nginx
make test-contract-api
```

Das Framework-Target `lint` ruft ebenfalls `test-upstream-nginx` auf. Dies sind
Framework-Selbsttests; sie starten keinen übergebenen produktiven NGINX-Build.
Nach Falländerungen das Inventar prüfen: Unbekannte oder fehlende
Quellzuordnungen müssen geprüft werden und dürfen den ausgewählten Korpus
nicht stillschweigend verkleinern. Native Connector-Tests behalten eigene
CI-Ergebnisse.

Profiltests, Inventar und Dokumentationschecks belegen den Integrationsvertrag.
Ein tatsächliches NGINX-Laufzeitergebnis verlangt einen ausgeführten Lauf gegen
den ausgewählten Build. Aussagen über Protokolle, Lifecycle und
Connector-Fähigkeiten bleiben auf die tatsächlich erfassten Beobachtungen
begrenzt.
