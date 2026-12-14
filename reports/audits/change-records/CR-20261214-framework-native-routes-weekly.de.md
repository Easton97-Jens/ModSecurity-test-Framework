# Change Record: CR-20261214-framework-native-routes-weekly

**Sprache:** [English](CR-20261214-framework-native-routes-weekly.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-framework-native-routes-weekly |
| Datum (UTC) | 2026-12-14 |
| Basis-Revision | `d50668cca0658e918b824623d0bdb484bb1f639f` |
| Branch | `claude/fw-native-routes-weekly-20261214` |
| Umfang | Nur Framework; keine Parent-Änderungen, keine MRTS-Änderungen |

## Motivation und Problemstellung

Nutzerentscheidung vom 2026-12-14: Der wöchentliche No-CRS-Fünf-Connector-Lauf muss je
Connector die **selektierte Integration** testen (Parent-Readiness-Bericht, Spalte
„Selected integration") statt der Kompatibilitätsroute, die die eingecheckten
Capability-Manifeste standardmäßig beschreiben. Apache und NGINX liefen bereits nativ;
die HAProxy-, Envoy-, Traefik- und lighttpd-Lane liefen weiterhin über den
SPOE/SPOP-Agent, den ext_authz-Dienst, den forwardAuth-Dienst bzw. den Stock-Host im
Header-Modus.

## Betroffene Komponenten und Sicherheitsgrenzen

- `five-connector-no-crs-profile.py` — geschlossene Profilzeilen und Routenverifikation.
- `run-no-crs-baseline.sh` — lauflokales effektives Capability-Overlay für die vier
  Connector, deren selektierte Route von der Standard-Manifest-Identität abweicht.
- `run-connector-stage.sh` — Closed-Profile-Dispatch der selektierten nativen Routen.
- `ci/checks/catalog/no_crs_baseline.py` — Evidence-Validierung bindet an den
  tatsächlich verwendeten Capability-Vertrag, wenn er vom Standard-Manifest abweicht.
- Grenzen unverändert: Der gemeinsame generische Master-Runner behält die
  Kompatibilitätsrouten, solange kein geschlossenes Profil gesetzt ist; die
  eingecheckten Parent-Manifeste werden nie verändert; das Overlay hebt keine
  Capability an; die Specialist-Native-Lifecycle-Ziele bleiben für alle anderen
  Aufrufer gating-geschützt.

## Akzeptanzkriterien

1. Jede Profilzeile nennt die selektierte Integration: `native-httpd-module`,
   `native-nginx-http-module`, `native-htx-filter`, `ext_proc`,
   `native-traefik-middleware`, `patched-native-lighttpd`.
2. Die Routenverifikation ist am Parent-Manifest verankert: Apache/NGINX verifizieren
   über die Manifest-Identität; die vier anderen Connector verifizieren, dass das
   Manifest seine Kompatibilitätsidentität behält und das selektierte
   Transaktionsvertragsprofil deklariert (`haproxy-htx`, `envoy-ext-proc`,
   `traefik-native-uds`, `lighttpd-patched`).
3. Die Closed-Profile-Wochenlanen dispatchen die selektierten nativen Laufzeitziele.
4. Die kanonische Fallauswahl ist unverändert: exakt die zwei inventarisierten Fälle
   (`allow_without_marker`, `deny_header_marker_403`) je Connector; die
   Plan-vs-Inventar-Bindungsprüfung läuft in der Woche weiter.
5. Keine Prüfung, kein Test und keine Berechtigung wird abgeschwächt; hier wird nichts
   committet.

## Untersuchte Alternativen

- Wochenlauf über das `full_lifecycle`-Artefaktprofil: verworfen — der kanonische Runner
  lehnt `full_lifecycle` unter dem geschlossenen Fünf-Connector-Profil explizit ab, und
  Full-Lifecycle-Evidence erfordert zusätzliche Artefakte.
- Kompatibilitätsidentität in den Zeilen belassen und die Route nur über `host_profile`
  ausdrücken: verworfen — die Nutzerentscheidung verlangt, dass die Zeilen die
  selektierten nativen Routen nennen, und das Aggregate bindet die kanonische
  Ergebnisidentität an die Zeilen.
- Parent-Capability-Manifeste auf die nativen Identitäten umstellen: außerhalb des
  Umfangs (keine Parent-Änderungen; die Manifeste behalten den dokumentierten
  Kompatibilitätsstandard und deklarieren beide Vertragsprofile).

## Implementierungsentscheidung und Begründung

- Zeilen auf die selektierten nativen Modi umgestellt mit `phase4_mode: not_applicable`,
  `connector_profile: full-lifecycle-native` und Evidence-Scope
  `no-native-body-host-path` für die vier Connector (Apache/NGINX unverändert).
- Routenbewusste Verifikation (`SELECTED_ROUTES`) bindet jede Zeile an die
  Kompatibilitätsmanifest-Identität plus deklariertes Transaktionsvertragsprofil; die
  bestehenden Capability-Gates (HTTP/1-Content-Length-Verfügbarkeit,
  Phase-4-Zustandsklassen) bleiben unverändert.
- Für die vier Overlay-Connector selektiert, initialisiert und finalisiert der
  kanonische Lauf gegen das lauflokale effektive Manifest aus
  `resolve-full-lifecycle-profile.py` — exakt der Mechanismus, den die
  Full-Lifecycle-Ziele bereits nutzen — sodass Manifest, Ergebnis, Beleg und Aggregate
  alle die selektierte Identität führen.
- Die Evidence-Validierung (`validation_capabilities_path`) fällt auf die
  Inventar-Kopie des Laufs zurück, wenn deren Integrationsmodus vom Standard-Manifest
  abweicht — entsprechend der dokumentierten Full-Lifecycle-Overlay-Semantik;
  explizite `--capabilities`-Aufrufe und Provenanzprüfungen bleiben unverändert.
- Closed-Profile-Minimal-Runtime-Dispatch: HAProxy läuft den nativen HTX-Filter über
  den bestehenden Helper, Envoy `runtime-smoke-envoy-ext-proc`, Traefik
  `runtime-smoke-traefik-native` (native Middleware mit persistentem
  UDS-Engine-Dienst), lighttpd `runtime-smoke-lighttpd-patched`. Jeder Dispatch-Pfad
  exec'd, sodass Kompatibilitäts-Evidence aus einer Closed-Profile-Lane nicht
  erreichbar ist.
- Die Specialist-Autorisierung ist explizit und schmal: die beiden Dispatch-Helper
  setzen `ON_DEMAND_TESTS=1` nur für das jeweilige native Kind-Ziel — analog zur
  Autorisierung derselben Ziele durch die Full-Lifecycle-Ziele und den
  On-Demand-Slice-Workflow. Die Plan-vs-Inventar-Bindungsprüfung des kanonischen
  Runners läuft weiter, da ihr eigener Prozess diese Variable nicht sieht.

### Routenabbildung je Connector (wöchentliche No-CRS-Lane)

| Connector | Alte Route | Neue Route |
| --- | --- | --- |
| Apache | `native-httpd-module` | unverändert (bereits nativ) |
| NGINX | `native-nginx-http-module` | unverändert (bereits nativ) |
| HAProxy | `spoe-spop-agent` Kompatibilitäts-Smoke | `native-htx-filter` via `runtime-smoke-haproxy-htx` |
| Envoy | `http-ext-authz-service` Kompatibilitäts-Smoke | `ext_proc` via `runtime-smoke-envoy-ext-proc` |
| Traefik | `http-forwardauth-service` Kompatibilitäts-Smoke | `native-traefik-middleware` via `runtime-smoke-traefik-native` |
| lighttpd | `native-lighttpd-plugin` Stock-Headermodus-Smoke | `patched-native-lighttpd` via `runtime-smoke-lighttpd-patched` |

### Per-PR-CRS-Einzelfall

Envoy, Traefik und lighttpd dispatchen dort bereits ihre nativen Routen
(`run-with-crs-no-mrts.sh`). Der HAProxy-Einzelfall bleibt auf der SPOE/SPOP-Route:
Diese Route lebt nicht in den Composite-Actions, und der eigene geschlossene Vertrag
des Frameworks (`five_connectors_with_crs_no_mrts.py`) erzwingt die SPOE/SPOP-Auswahl
mit einem Identitäts-Migrationsrecord, der die native-HTX-Identität als Legacy mit
Reject-and-Regenerate-Einstufung führt. Die HTX-Runtime hat keinen CRS-Fallpfad (nur
kanonische No-CRS-Regeln); eine Umstellung würde neue CRS-Unterstützung in dieser
Runtime erfordern — ein neuer Verhaltenspfad, der hier nicht erzwungen wird.

### CI-Kosten-Delta

Die Wochenlanen behalten das 120-Minuten-Limit. Zusätzlicher Aufwand je Lane: HAProxy
baut die HTX-Overlay-Binärdatei (der Binding-Build passiert in der Lane bereits);
lighttpd kompiliert den gepatchten Host-Kern statt nur des Stock-Sidecar-Plugins;
Envoy und Traefik bauen zusätzlich zu den gepinnten Host-Binärdateien ihre Go-nativen
Dienste (die Go-Toolchain ist in diesen Lanen bereits eingerichtet). Alle vier Builds
laufen heute in den Native-Security-Jobs auf demselben Runner-Image.

### Machbarkeitsnachweis je Route

- Builds: Die Native-Jobs in `sonar-native-security.yml` (Parent) bauen `haproxy-htx`,
  `envoy-ext-proc`, `traefik-engine-service` und `lighttpd-patched-module` bei jedem
  Push/PR.
- Laufzeitausführung: Die `full-lifecycle-*`-Ziele dispatchen dieselben nativen Ziele
  durch denselben Stage-Runner; der Per-PR-with-CRS-Runner dispatcht die nativen Ziele
  für Envoy, Traefik und lighttpd bereits.
- Aufnahme: Der kanonische Collector mappt die Zusammenfassungen der selektiven
  nativen Host-Runner bereits auf die kanonischen Fälle, und die HTX-Runtime erzeugt
  Belege, die an `allow_without_marker` und `deny_header_marker_403` gebunden sind.
- Auswahl: Ein Probelauf der kanonischen Auswahl gegen die vier materialisierten
  Overlay-Manifeste wählte exakt die zwei inventarisierten Fälle je Connector.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-no-crs-baseline.sh`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-connector-stage.sh`
- `ci/checks/catalog/no_crs_baseline.py`
- `connector_suite/modsecurity_connector_tests/test_all_connectors_no_crs_workflow_contract.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`
- `connector_suite/config/testing/active-cases.json` (Quell-Digest-Refresh
  ausschließlich über das kanonische Wartungswerkzeug; Fallauswahl unverändert)
- `connector_suite/reports/testing/test-selection-archive.generated.json` (kanonischer
  Schreibmodus)
- Dieses Change-Record-Paar.

Keine Workflow- oder Composite-Action-Datei wurde geändert; die reviewten
Action-Pins bleiben unverändert.

## Ausgeführte Befehle und Ergebnisse

Alle Befehle liefen mit `TEST_ROOT`/`PYTHONPATH` auf diesem Worktree, der gepinnten
Framework-Virtual-Env als `PYTHON` und dem gepinnten ruff auf `PATH`.

- `update-inventory-bindings.py --apply` danach `--check`:
  `INVENTORY_BINDINGS_UPDATED`, danach `INVENTORY_BINDINGS_VERIFIED` (vier geänderte
  Quellen neu verdaut).
- `update-test-archive.py` Schreibmodus, danach `--check`: Archiv regeneriert;
  „Specialist archive matches current inventory and retained source definitions".
- `check-unused-imports.py`: ok (0 erfasst, keine neuen).
- `ruff check` über die vier geänderten Python-Dateien: alle Prüfungen bestanden.
- `unittest`: `test_five_connector_no_crs_profile` 10/10 OK;
  `test_all_connectors_no_crs_workflow_contract` 7/9 (zwei Fehler bestanden bereits auf
  der Basis, siehe unten); `test_active_test_inventory` 75 OK (2 übersprungen);
  `test_no_crs_baseline_shell_environment`, `test_no_crs_outcome_projection` OK;
  `tests/no_crs/test_no_crs_baseline` OK;
  `tests.ci_security.test_connector_action_pins` 12 OK;
  `tests.ci_security.test_five_connector_with_crs_no_mrts_contract` 29 OK.
- `run-active-tests.py --check`: Exit 0 (erweiterte Inventar-Konsistenz).
- `sync-canonical-workflow-pins.py --check`: PASS. `check-ci-security-contract.py`: ok.
- `lint_workflows.py` (actionlint samt shellcheck über die registrierten Workflows):
  Exit 0.
- `shellcheck` und `sh -n` über die zwei geänderten Shell-Skripte: sauber.
- Profil-Probelayout: `--emit-github-matrix` rendert die sechs nativen Zeilen;
  `--verify-connector` besteht für alle sechs Connector gegen die echten
  Parent-Manifeste.
- Auswahl-Probelauf: `no_crs_baseline.py select` gegen die vier materialisierten
  Overlay-Manifeste wählte exakt `allow_without_marker` und `deny_header_marker_403`.
- `check-repository-path-references.py`: ok, keine lokalen absoluten Pfadbezüge.
- `check-bilingual-docs.py` über dieses Record-Paar: Das Paar erzeugt keine Befunde
  (der worktree-weite Lauf meldet ausschließlich vorhandene Befunde des
  Parent-orientierten Prüfers, durch diese Änderung unverändert).

Vorhandene Fehler, verifiziert identisch auf einem sauberen Worktree der Basisrevision,
daher nicht durch diese Änderung verursacht: die zwei
`test_all_connectors_no_crs_workflow_contract`-Fehler (Makefile-apr-util-Projektion und
das Resolver-unittest-Fragment — beides Parent/Framework-Master-Schiefstände des
lokalen Spiegels), der NGINX-Closed-Profile-Teiltest und der
Kompatibilitäts-/Native-Ziel-Abgrenzungstest in `test_no_crs_selected_runner_wiring`
(letzterer benötigt den Parent-Submodule-Inhalt, den der lokale Spiegel nicht
auscheckt), drei Native-Authority-Reservierungsfehler, sechs
`test_collect_no_crs_source_helpers`-Attributfehler sowie acht
`test_hostruntime_workflow_evidence_contract`/`test_collect_no_crs_source`-Fehler.

## Security-Auswirkung (Sicherheitsauswirkung)

Keine Berechtigungsänderung und keine abgeschwächte Prüfung. Das
Specialist-Native-Lifecycle-Gate bleibt für jeden Aufrufer außer den beiden schmalen
Dispatch-Handlern bestehen, die die explizite Autorisierung des geschlossenen Profils
kodieren; die kanonische Plan-vs-Inventar-Bindung, die Provenanzbindung, die
Capability-Gates, die Belegbindung und die Aggregate-Identitätsprüfungen laufen weiter.
Das lauflokale Overlay hebt keine Capability an und verändert nie ein eingechecktes
Manifest.

## Runtime-Evidence und Dokumentation

Diese Änderung belegt Verdrahtung, Vertragsidentität und Auswahlverhalten — nicht
mehr. Sie erhebt keinen Host-Ergebnisanspruch: Keine native Wochenlane ist hier
ausgeführt worden. Host-Evidenz entsteht mit dem ersten grünen geplanten Wochenlauf,
dessen Belege, kanonische Ergebnisse und Aggregate die selektierten Identitäten
tragen. Die Dokumentation der selektierten Routen liegt im Parent-Readiness-Bericht;
das Zeileninventar des Profilmoduls bleibt die einzige eingecheckte Profilgrenze.

## Bekannte Einschränkungen

- Das kanonische `host_profile`-Feld dieser Generic-Profil-Lanen bleibt `default`; die
  selektierte Route wird über die effektive Manifest-Identität, den Beleg und das
  Aggregate erfasst. Ein Nachfolgeschritt könnte den Routennamen zusätzlich in
  `host_profile` binden.
- Der Per-PR-CRS-Einzelfall für HAProxy bleibt auf der SPOE/SPOP-Route (siehe oben).

## Verbleibende Risiken

- Die nativen Harnesses haben zuvor noch nicht unter dem generischen Artefaktprofil
  finalisiert; falls eine Lane nicht finalisieren kann, scheitert sie zu (kanonisches
  FAIL/BLOCKED) und weicht nie stillschweigend auf Kompatibilitäts-Evidence aus. Das
  Restrisiko ist daher eine rote Wochenlane, kein stiller Evidence-Drift.

## Nicht ausgeführte Prüfungen mit Begründung

- build-migration-map.py: umgebungsweit blockiert (Baseline-Blob nicht erreichbar);
  kein Test wurde umbenannt, die Migrationskarte bleibt also gültig.
- Host-Laufzeitausführung der vier nativen Wochenlanen (erfordert die gepinnten
  Hosts).
- Das übrige `make quick-check`/`smoke`-Portfolio über die oben gelisteten Prüfungen
  hinaus.
- `run-active-tests.py --group inventory` wurde äquivalent durch die direkten
  Inventar- und Vertragstestläufe abgedeckt statt über den Gruppenrunner.

## Finaler Diff- und Review-Status

Arbeitsbaumdiff über acht Dateien (vier Quellen, zwei Vertragstests, zwei kanonische
generierte Artefakte) plus dieses Record-Paar; uncommitted, review-bereit und für die
Draft-PR-Erstellung vorgesehen. Ehrlichkeitsumfang: Die Änderung beansprucht nur
Verdrahtung und Identität, keine Host-Ergebnisse.
