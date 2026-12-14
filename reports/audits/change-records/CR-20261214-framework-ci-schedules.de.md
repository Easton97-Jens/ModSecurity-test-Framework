# Change Record

**Sprache:** [English](CR-20261214-framework-ci-schedules.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-framework-ci-schedules |
| UTC-Datum | 2026-12-14 |
| Framework-Basisrevision | `148f300c359b4de2200983257bbd879a965b1703` |
| Issue oder Pull Request | Framework-Pull-Request für den Branch `claude/fw-ci-schedules-20261214` (noch nicht erstellt; Worktree `/var/tmp/codex/worktrees/claude-fw-cisched-20261214-a1`, kein Commit durch diesen Lauf) |
| Run-ID | `claude-fw-cisched-20261214-a1` |

## Motivation und Problemstellung

Zwei Lücken in der geplanten CI-Oberfläche:

1. Jede Ausführung in `offline_unit_exceptions` des kanonischen Inventars
   (1.154 Ausführungen an dieser Basis) läuft nur auf Anforderung, außerhalb
   der zugelassenen 100-Fall-Defaultsuite. Der nächtliche
   `on-demand-triage.yml` führt jedes *Modul* einmal aus und sortiert
   Ergebnisse, führt aber nicht die zugelassenen Einzelausführungen gegen
   Framework- und Connector-Master in begrenzten, rotierenden Gruppen aus.
   Ein partitionierter nächtlicher Lauf schließt diese Lücke ohne einen
   überdimensionierten Job.
2. Die wöchentliche Parent-Baseline `all-connectors-no-crs.yml` deckt fünf
   Connector ab; NGINX ist der einzige fehlende Connector in dieser
   Runtime-Matrix, obwohl `connector_suite/connector.mk` die NGINX-No-CRS-
   Ziele bereits mitliefert (`NO_CRS_CONNECTORS` enthält `nginx`) und das
   Parent-Manifest `connectors/nginx/capabilities.json` bereits
   `integration_mode: native-nginx-http-module` deklariert.

## Betroffene Komponenten und Sicherheitsgrenzen

- `.github/workflows/on-demand-execution-slices.yml` (neu, nächtlich,
  `schedule` + `workflow_dispatch`, `permissions: contents: read`,
  Commit-Pins, `persist-credentials: false`, `submodules: false`)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
  (Profilgrenze um die NGINX-Zeile erweitert)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/aggregate-five-connector-no-crs.py`
  (nur Fehlerformulierung; die Zeilenmenge bleibt resolver-getrieben)
- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
  (NGINX-Zweige; Digest-Amendment aktualisiert)
- `.github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml`
  (erwartete Artifact-Anzahl aus der emittierten Connector-Liste; neues
  Digest-Amendment)
- `ci/checks/security/connector_action_pins.py` und
  `tests/ci_security/test_connector_action_pins.py` (reviewte
  Digest-Anker)
- `ci/lib/common.sh` und `ci/tooling/security-tools.lock.yml` (neue
  kanonische Gruppe `CI_ACTION_SETUP_GO_*`, übernommen aus dem
  Lock-Datensatz des Parent)
- `ci/tools/check-common-versions.py` (der neue Workflow zieht in
  `GENERATED_CANONICAL_VIEW_PATHS` ein)
- Vertragstests: `test_all_connectors_no_crs_workflow_contract.py`,
  `test_five_connector_no_crs_profile.py`,
  `test_collect_no_crs_source_helpers.py`

Parent-Gitlink, Parent-Workflowtexte und das with-CRS-Profil bleiben
unberührt. Alle neuen und geänderten Jobs bleiben unprivilegiert
(`contents: read`), jede neue `uses:`-Referenz ist ein Full-Commit-Hash-Pin.

## Akzeptanzkriterien

- Der nächtliche Workflow löst genau ein Slice pro Lauf auf: die Slices 0-5
  tragen die Python-Selektoren aus `offline_unit_exceptions`, gebündelt über
  `sha256(execution_id) % 6`; Slice 6 trägt die 7 Go- und 1 nativen
  Spezialistenselektoren. Slice-Auswahl ist `Tag-des-Jahres % 7` oder ein
  expliziter `slice`-Input gegen `[0-6]`. Bezeichnerform, doppelte IDs, ein
  leeres Slice und ein außerhalb liegender Input schlagen den Lauf
  fail-closed fehl.
- Der Workflow führt die zugelassenen Selektoren über den bestehenden
  Dispatcher aus (`modsecurity_test_framework.connector` →
  `modsecurity_connector_ci.lib.active_test_inventory --on-demand
  --keep-going --execution …`, `ON_DEMAND_TESTS=1`) und veröffentlicht eine
  begrenzte Zusammenfassung plus Artefakte; fehlende Zusammenfassung oder
  nicht bestandene Ausführung schlagen sichtbar fehl.
- Das geschlossene No-CRS-Profil lässt genau sechs Zeilen zu, NGINX als
  `native-nginx-http-module` / `http1` / `not_applicable` /
  `header-compatibility` / `no-native-body-host-path`; jeder Nichtmember,
  einschließlich `unknown-host`, wird weiter abgelehnt.
- Der Parent-seitige No-CRS-Reusable-Workflowtext enthält weiter keine
  NGINX-Behandlung (Isolationsgrenze unverändert); nur die
  resolver-getriebene Matrix trägt die NGINX-Zeile in die wöchentliche
  Baseline.
- Die reviewte Integrationsquellen-Registry (beide geänderten Actions)
  validiert gegen die unveränderliche Migrationssnapshot mit den
  eingetragenen Amendments.

## Untersuchte Alternativen

- Umbenennen von `five-connector*` in `six-connector*` wurde abgelehnt: die
  historischen Dateipfade sind von Parent-Workflows und der
  Framework-Source-Map fest verdrahtet
  (`ci/runtime/lifecycle/…` → `connector_suite/modsecurity_connector_ci/…`);
  das Profilmodul dokumentiert selbst, dass die Zeileninventar-, nicht der
  Name, die Profilgrenze ist.
- NGINX ins with-CRS-Fünf-Connector-Profil wurde abgelehnt: außerhalb des
  Umfangs, und der `exact_five`-Vertrag dieses Profils ist eine eigene
  geschlossene Spur.
- Wechsel der wöchentlichen No-CRS-Routen auf native Runtimes
  (HTX/ext_proc/UDS/lighttpd) wurde abgelehnt: ausdrücklich außerhalb des
  Umfangs.
- `actions/setup-go` außerhalb der kanonischen Pin-Menge zu lassen wurde
  abgelehnt: der kanonische Sync erkennt kanonische Gruppen aus
  `ci/lib/common.sh`, und jede Workflow-level-Action muss ein kanonischer
  Full-Commit-Pin sein; daher wurde die `SETUP_GO`-Gruppe aus dem
  bestehenden Parent-Lock-Datensatz ergänzt.
- Ein eigener nächtlicher Workflow pro Connector wurde abgelehnt: ein
  begrenzter, rotierender Slice-Job hält Kosten und Fehlerfläche
  vorhersagbar.

## Implementierungsentscheidung

1. Neuer Workflow `on-demand-execution-slices.yml` (nächtlich 23:17 UTC,
   manueller Dispatch mit optionalem Slice-Input). Er klont den
   Parent-Master flach, mountet diesen Checkout als Framework am
   Submodule-Pfad des Connectors, löst das Slice in einem Heredoc auf, der
   nur das kanonische Inventar liest, führt die ausgewählten
   `--execution`-Selektoren mit `ON_DEMAND_TESTS=1` aus und veröffentlicht
   eine Job-Zusammenfassung plus begrenzte Artefakte. Go-Setup läuft nur im
   Go/Native-Slice.
2. NGINX tritt dem No-CRS-Profil wie oben bei; die No-CRS-Composite-Action
   führt NGINX über die bestehenden Ziele `build-nginx`,
   `runtime-smoke-nginx`, `evidence-check-nginx`; der Aggregationsschritt
   leitet die erwartete Artifact-Anzahl aus `--emit-connectors` ab.
3. Der `assertNotIn("nginx", …)`-Vertrag über den *expandierten* Reusable-
   Workflow wurde auf den nicht expandierten Parent-Caller-Text verengt: die
   Isolationsgrenze ist, was das Parent-Repository selbst enthält; die
   expandierte Sicht darf Framework-eigene Composite-Zweige inlining, deren
   Zeilen Framework-seitig reviewt sind.

### Partitionierungsplan und Kostenschätzung

| Slice | Art | Ausführungen (an dieser Basis gemessen) |
| --- | --- | --- |
| 0 | python | 221 |
| 1 | python | 195 |
| 2 | python | 165 |
| 3 | python | 176 |
| 4 | python | 188 |
| 5 | python | 201 |
| 6 | go/native | 8 |

Pro Nacht läuft ein Slice (`Tag-des-Jahres % 7`); der volle
1.154-Ausführungen-Sweep ist wöchentlich komplett, das durchschnittliche
nächtliche Slice umfasst ≈165 Ausführungen. Jede Ausführung ist ein
Offline-Unit-Fall (kein Host-Build, kein Runtime-Traffic); der Job ist ein
Linux-Runner pro Nacht mit 180-Minuten-Grenze, also grob ein zusätzlicher
Runner-Job pro Nacht (≈7 pro Woche, vergleichbar zum bestehenden nächtlichen
`on-demand-triage.yml`). Der Parent-Master-Klon pro Nacht ist flach
(`--depth=1 --no-tags`). Keine Matrix-Erweiterung, kein Job pro Ausführung.

Parent-seitige Verdrahtung (Konsum der Composite-Actions) ist ein separates
Parent-PR; diese Änderung ist Framework-first und benötigt keine
Parent-Dateiänderung.

## Geänderte Dateien und Tests

- `.github/workflows/on-demand-execution-slices.yml` (neu)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/aggregate-five-connector-no-crs.py`
- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `.github/actions/connector-ci/reusable-five-connectors-profile/aggregate/action.yml`
- `ci/checks/security/connector_action_pins.py`
- `tests/ci_security/test_connector_action_pins.py`
- `ci/lib/common.sh`
- `ci/tooling/security-tools.lock.yml`
- `ci/tools/check-common-versions.py`
- `connector_suite/modsecurity_connector_tests/test_all_connectors_no_crs_workflow_contract.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`
- `connector_suite/modsecurity_connector_tests/test_collect_no_crs_source_helpers.py`

Tests: die drei Vertragstestmodule oben sowie
`tests/ci_security/test_connector_action_pins.py`,
`tests/ci_security/test_framework_ci_security_contract.py` und
`modsecurity_connector_tests.test_python_version_contract.WorkflowActionPinsTest`.

## Befehle und Ergebnisse

Rohprotokolle unter
`/var/tmp/codex/ModSecurity-conector/runs/claude-fw-cisched-20261214-a1/`.
Python: `/var/tmp/codex/ModSecurity-conector/venvs/framework/bin/python -P`;
`TEST_ROOT` = Worktree, `CONNECTOR_ROOT` = Parent-Checkout
`/root/git/ModSecurity-conector` (master `04527454`, Gitlink `148f300c`).

- `unittest … test_all_connectors_no_crs_workflow_contract
  test_five_connector_no_crs_profile test_collect_no_crs_source_helpers
  test_lint_workflows` — 56 Tests, 2 Fehler. Beide Fehler
  (`test_makefile_keeps_absent_apr_util_variables_absent`,
  `test_matrix_is_resolver_backed_and_every_row_is_revalidated`) wurden
  identisch auf einem sauberen Basis-Worktree `148f300c` gegen denselben
  Parent-Checkout reproduziert, sind also vorbestehende
  Parent/Framework-Drift und nicht hierdurch eingeführt.
- `unittest tests.ci_security.test_connector_action_pins
  tests.ci_security.test_framework_ci_security_contract` — 26 Tests, OK.
- `unittest modsecurity_connector_tests.test_python_version_contract.WorkflowActionPinsTest` — OK.
- `connector_suite/modsecurity_connector_ci/tools/lint_workflows.py` — bestanden.
- `ci/tools/sync-canonical-workflow-pins.py --check` — PASS.
- `ci/checks/security/check-github-actions-workflows.py --check all` — ok
  für jeden Workflow einschließlich des neuen.
- Reviewtes `actionlint` auf dem neuen Workflow — ok; `zizmor --offline` auf
  dem neuen Workflow — keine Funde (1 unterdrückt).
- Ruff über alle geänderten Python-Dateien — 13 Funde, byteidentische Menge
  an der sauberen Basis (vorbestehende, baselined unbenutzte Imports).
- Slice-Auflösungs-Heredoc für die Slices 0-6 und für die Rotation
  ausgeführt — Zählungen wie in der Tabelle, keine Bezeichner-/Duplikat-/
  Leer-Slice-Fehler.
- End-to-End-Einzel-Ausführungsrauchtest
  (`… --on-demand --keep-going --execution offline.apache-ledger.…`) —
  fail-closed `ACTIVE_INVENTORY_REJECTED: reviewed source digest mismatch:
  ci/runtime/lifecycle/five-connector-no-crs-profile.py`; die Digest-Sperre
  verweigert die Ausführung korrekt, bis die Inventar-Binding-Auffrischung
  unten angewendet ist.

## Sicherheitsauswirkung

- Neuer Workflow: nur `permissions: contents: read`, keine Secrets, keine
  persistenten Checkout-Credentials, Commit-Pins, `cancel-in-progress`,
  `submodules: false`; der Parent-Master-Klon ist ein read-only
  Public-URL-Klon (`credential.helper=` geleert), und das getestete
  Framework ist ein detached Worktree des auditierten Checkouts —
  ausgeführter Code ist damit genau die pins unter Test.
- Die NGINX-Isolationsgrenze bleibt erhalten: der Parent-Workflowtext bleibt
  NGINX-frei; der Vertragstest pinnt diese Grenze jetzt auf den
  unexpandierten Parent-Text, während die expandierte Sicht die
  Framework-reviewten Composite-Zweige inlinen darf.
- Beide geänderten Composite-Actions sind in der reviewten Registry
  digest-amended; `validate_source` besteht für alle 24 gesperrten Quellen.
- Der neue Workflow ist als generierte kanonische Sicht registriert, damit
  der kanonische Consumer-Scan seine Pin-Literale weiter als generierten
  Inhalt und nicht als abgedriftete Consumer einordnet.

## Dokumentation und Runtime-Evidenz

- Es wird keine Runtime-Evidenz beansprucht: die nächtlichen Slices sind
  Drift-Detektion, keine kanonischen Runtime-Ergebnisse; die Job-Zusammenfassung
  sagt das ausdrücklich.
- Partitionierungsplan und Kostenschätzung sind in diesem Record
  dokumentiert; der Kopf-Kommentar des Workflows nennt denselben Umfang.
- Die generierten Wartungssichten, die die geänderten Quellen einbetten,
  weichen jetzt ab und müssen vor dem Commit aufgefrischt werden (siehe
  unten).

## Nicht ausgeführte Prüfungen

- `update-inventory-bindings.py --apply`, `update-test-archive.py`
  (Schreibmodus) und `build-migration-map.py` (Schreibmodus) wurden durch
  die lokale Auto-Mode-Berechtigungsprüfung **blockiert**
  (überschreibender Zugriff auf getrackte Quellen ohne explizite
  Benutzerangabe des Ziels). Bis dahin meldet
  `update-inventory-bindings.py --check` `SOURCE_DIGEST_DRIFT`
  (`ci/runtime/lifecycle/five-connector-no-crs-profile.py`) und
  `update-test-archive.py --check` Archive-Drift; der Drift stammt aus
  dieser Änderung (die saubere Basis verifiziert sauber).
- Die vollständigen Target-Läufe `check-ci-security-contract` und
  `check-common-versions` (aufwendig, inklusive Tool-Fetches) wurden nicht
  ausgeführt; die pin-relevanten Teilmengen oben schon.
- Kein nächtlicher Workflow wurde auf GitHub Actions ausgeführt; die
  Slice-Auflösungslogik wurde lokal gegen das reale Inventar ausgeführt.

## Einschränkungen und Restrisiko

- Die beiden vorbestehenden Vertragstestfehler oben schlagen in dieser
  Umgebung weiter fehl und müssen separat geklärt werden (Parent-seitige
  Workflow-/Makefile-Drift gegenüber Framework-Erwartungen).
- Slice-Laufzeiten sind auf einem echten Runner ungemessen; ein langsames
  Slice kann sich der 180-Minuten-Jobgrenze nähern und sichtbar statt
  still fehlschlagen.
- Das Go/Native-Slice benötigt die gepinnte Go-Toolchain auf dem Hosted
  Runner via `actions/setup-go` mit `go-version-file: .go-version`
  (Parent-Pin 1.27.4); driftet der Runner oder Pin, schlägt Slice 6 sichtbar
  fehl.
- Bis die drei Wartungsschreibvorgänge laufen, schlägt jede On-Demand-
  Ausführung (und jeder Default-Lauf mit betroffenem Quellen-Digest) by
  design fail-closed fehl.

## Finaler Diff- und Review-Status

- Diff Hunk für Hunk gegen den freigegebenen Umfang geprüft (nächtliche
  partitionierte ON_DEMAND-Läufe; NGINX in die wöchentliche No-CRS-Matrix;
  Routen unverändert).
- Die hinterlassene uncommittete Arbeit des Vorgänger-Agenten wurde
  vervollständigt und korrigiert: der Collector-Grenzentest, die
  Integrationsquellen-Digest-Amendments, die NGINX-Ausnahme in der
  expandierten Sicht und die kanonische `SETUP_GO`-Pin-Gruppe fehlten und
  sind jetzt Teil dieser Änderung.
- Es wurde kein Commit ausgeführt; der Branch trägt nur den uncommitteten
  Arbeitsbaum.
