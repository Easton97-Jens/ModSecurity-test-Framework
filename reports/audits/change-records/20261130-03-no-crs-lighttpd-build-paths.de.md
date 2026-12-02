# Change Record

**Sprache:** [English](20261130-03-no-crs-lighttpd-build-paths.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261130-03-no-crs-lighttpd-build-paths |
| UTC-Datum | 2026-11-30 |
| Framework-Basisrevision | `9f55598e5c8fcf22cf7c1d7f290a380d89bfc00d`, zusammengeführt mit `master` `8d5e702` |
| Issue oder Pull Request | Framework-Pull-Request für den Branch `claude/no-crs-lighttpd-build-paths-20261130` |

## Motivation und Problemstellung

Der wöchentliche Parent-Workflow `all-connectors-no-crs.yml` schlägt seit
2026-10-28 jede Woche fehl. Im lighttpd-Job gab es zwei aufeinanderfolgende
Framework-Ursachen:

1. Der Schritt `Resolve` / `verify_connector` lehnte die lighttpd-Zeile ab,
   nachdem das Parent-Manifest `capabilities.phase4.state` auf
   `implemented_not_asserted` gesetzt hatte (Parent #472). Die geschlossene
   No-CRS-Zeile behält `phase4_mode: not_applicable`, und die Prüfung akzeptierte
   nur `not_implemented` und `unsupported_by_host_model`. Parent-Lauf
   `46435674675` auf master `48407429` brach mit
   `FAIL: not_applicable row requires an unavailable Phase-4 manifest state` ab.
2. Hinter dieser Prüfung rief der Action-Schritt `Build connector`
   `make build-lighttpd` ohne die lighttpd-Quell- und Build-Pfade auf, die
   `prepare-lighttpd-runtime-build` bereitgestellt hatte. Der Parent-Build
   brach mit `lighttpd_connector_build: BLOCKED: LIGHTTPD_SOURCE_DIR is required`
   ab (Parent-Lauf `45621270900`).

Der HAProxy-Job derselben Baseline hat eine eigene Ursache und wird hier nicht
geändert.

## Betroffene Komponenten und Sicherheitsgrenzen

- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `ci/checks/security/connector_action_pins.py` (geprüftes Digest-Amendment)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/config/testing/active-cases.json` (ein Quell-Digest-Slot)

Die Action behält Rechte, Runner-Labels, Action-Pins und Bedingungen; nur der
Shell-Teil eines Schritts ändert sich. Der Digest-Anker der geprüften Quelle
bleibt `8e3b30d2…`; nur das aktuelle Digest des Amendments wird ersetzt.
Parent-Gitlink unverändert; MRTS nur lesend.

## Akzeptanzkriterien

- Eine not_applicable-Zeile akzeptiert `implemented_not_asserted` nur, wenn ihr
  `evidence_scope` den Response-Body-Pfad des Hosts ausschließt
  (`no-native-body-host-path`, `no-response-body-host-path`,
  `no-response-host-path`). Jeder andere vorhandene Zustand, ein fehlender
  Zustand und ein Scope, der den Body erreicht, schlagen weiterhin mit der
  bestehenden Meldung fehl.
- Für lighttpd exportiert der Build-Schritt genau die Pfade von
  `lighttpd_build_paths` aus `ci/lib/common.sh`; die anderen vier Connectoren
  führen weiterhin `make build-<connector>` ohne lighttpd-Variablen aus.
- Alle fünf Zeilen bestehen die Prüfung gegen die aktuellen Parent-Manifeste.

## Untersuchte Alternativen

- Die lighttpd-Zeile auf `phase4_mode: safe` zu ändern, wurde verworfen: Die
  No-CRS-Lane nutzt den Stock-Host lighttpd 1.4.85, während jede
  Phase-4-Fähigkeit im Manifest den gepatchten Identity-Entity-Callback nennt.
  Der Beleg würde einen Phase-4-Modus behaupten, den die Lane nicht ausführt.
- Jeden implementierten Zustand für not_applicable-Zeilen zuzulassen, wurde
  verworfen: Ein bestätigter oder ausgeführter Phase-4-Zustand muss weiterhin
  eine Neuqualifizierung der Zeile erzwingen.
- Die Pfade im Parent-lighttpd-Makefile zu exportieren, wurde verworfen: Der
  Pfadvertrag liegt im Framework-`ci/lib/common.sh`, den der With-CRS-Laufzeitpfad
  bereits über `run-remaining-connector-target.sh` nutzt.

## Implementierungsentscheidung

`verify_connector` trennt jetzt nicht verfügbare Zustände vom unbestätigten
Zustand und lässt letzteren nur für die drei Scopes zu, die den
Response-Body-Pfad ausschließen. Der Build-Schritt lädt `ci/lib/common.sh` in
einer Kind-Shell, ruft `lighttpd_build_paths` auf und führt `make build-lighttpd`
mit den exportierten Variablen aus, wie es der Laufzeitpfad tut. Das
Digest-Amendment der Action hält die neuen Bytes mit einer zusammengefassten
Begründung fest.

## Geänderte Dateien und Tests

- `.github/actions/connector-ci/reusable-five-connectors-profile/no-crs/action.yml`
- `ci/checks/security/connector_action_pins.py`
- `connector_suite/config/testing/active-cases.json`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/five-connector-no-crs-profile.py`
- `connector_suite/modsecurity_connector_tests/test_five_connector_no_crs_profile.py`:
  neuer Test `test_not_applicable_row_admits_only_unasserted_phase4_outside_body_scope`
  (drei akzeptierte Zustände, drei abgelehnte Zustände, abgelehnter Scope mit
  Body-Pfad).
- `tests/ci_security/test_connector_action_pins.py`: aktualisierter
  Amendment-Anker; neue Tests `test_no_crs_build_step_exports_staged_lighttpd_paths`
  und `test_no_crs_build_step_keeps_other_connectors_unchanged`, die den geprüften
  Schritt mit einem aufzeichnenden `make`-Ersatz ausführen.
- `reports/audits/change-records/20261130-03-no-crs-lighttpd-build-paths.md` und `.de.md`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| `python -m unittest tests.ci_security.test_connector_action_pins -v` | 0 | 12 Tests OK | `no-crs-lighttpd-20261130` |
| Derselbe lighttpd-Build-Test gegen die Basis-Action | 1 | `KeyError: 'LIGHTTPD_SOURCE_DIR'` (Regression erkannt) | `no-crs-lighttpd-20261130` |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_five_connector_no_crs_profile -v` | 0 | 9 Tests OK | `no-crs-lighttpd-20261130` |
| `five-connector-no-crs-profile.py --profile no-crs --verify-connector --connector <c>` für alle fünf gegen die Manifeste von Parent `0c8252d1` | 0 | alle fünf bestanden; Basisskript: lighttpd Exit 2 mit der CI-Meldung | `no-crs-lighttpd-20261130` |
| `update-inventory-bindings.py --apply`, danach `--check` | 0 | ein Slot aktualisiert, `INVENTORY_BINDINGS_VERIFIED` | `no-crs-lighttpd-20261130` |
| Framework-Repository-Prüfungen | siehe letzter Abschnitt | siehe letzter Abschnitt | `no-crs-lighttpd-20261130` |

## Sicherheitsauswirkung

Keine Security-Behebung. Die Änderung am Build-Schritt fügt keine Zugangsdaten,
Rechte, Netzwerk- oder Pfadeingaben über die bestehende Job-Umgebung hinaus
hinzu. Die Profiländerung erweitert eine Regel für Evidenz-Labels eng;
bestätigte Phase-4-Zustände schlagen weiterhin fehl.

## Dokumentation und Runtime-Evidenz

Keine Änderung an Dokumentation für Leser. Lokal wurde keine Host-Runtime-Evidenz
erhoben; die Laufzeitprüfung ist der Parent-No-CRS-Workflow auf einem
Parent-Branch, der diesen Framework-Commit pinnt.

## Nicht ausgeführte Prüfungen

- Die vollständige Parent-No-CRS-Lane lief nicht lokal (sie stellt alle
  Host-Komponenten bereit und baut sie).
- Der HAProxy-No-CRS-Fehler liegt außerhalb dieser Änderung.

## Einschränkungen und Restrisiko

Die not_applicable-Regel stützt sich jetzt auf den eingecheckten
`evidence_scope` der Zeile. Eine künftige Zeile, die den Response-Body erreicht,
muss einen anderen Scope oder `phase4_mode: safe` verwenden.

## Finaler Diff- und Review-Status

Gestagter Diff und Whitespace vor dem Commit geprüft; der Commit enthält nur
Framework-Dateien. Parent-Gitlink-Disposition: `update_required` nach dem Merge.
