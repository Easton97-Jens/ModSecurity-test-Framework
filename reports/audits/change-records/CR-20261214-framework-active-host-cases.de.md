# Change Record: CR-20261214-framework-active-host-cases

**Sprache:** [English](CR-20261214-framework-active-host-cases.md) | Deutsch

## Identität

| Field | Value |
| --- | --- |
| Change-ID | CR-20261214-framework-active-host-cases |
| UTC | 2026-12-14 |
| Framework-Basis | `148f300c359b4de2200983257bbd879a965b1703` |
| Branch | `claude/fw-active-host-cases-20261214` (Task-Worktree auf dieser Basis) |

## Motivation und Problemstellung

Die Standardauswahl war mit 100 Fällen am Limit, während ein geprüfter Real-Host-Selektor ungenutzt im On-Demand-Pool lag: Die Traefik-native-Informations-Host-Lane (`SEC-TRAEFIK-NATIVE-001`, vier echte Traefik-/libmodsecurity-Requestfälle) war vom Validator zugelassen, aber nie Teil der automatischen Standardauswahl; ihre Host-Evidenz lief nur bei ausdrücklicher Spezialistenausführung. Gleichzeitig trug die Standardsuite synthetische, hostfreie Strukturzeilen, deren Abdeckung durch die eigenen Module und Geschwister-Host-Lanes bereits erfolgt.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur die Framework-Testauswahl: `connector_suite/config/testing/active-cases.json`, das regenerierte Auswahlarchiv und zwei Absätze des Spezialistendokuments. Selektoren, Quellbindungen, Fall-Identitäten, Validatoren, CI-Gates und Sicherheitsprüfungen bleiben unverändert. Parent-Quelle, Gitlink, MRTS, `.github` und `pyproject.toml` bleiben unberührt.

## Akzeptanzkriterien

Die Standardauswahl bleibt bei genau 100 expandierten Fällen (hartes Limit 100). Die beförderte Zeile ist die Real-Host-Ausführung `specialist.sec-traefik-native-001.host` mit ihren vier geprüften Fällen; jede zurückgestufte Zeile bleibt per explizitem Selektor on-demand ausführbar. Das Auswahlarchiv bleibt byteidentisch zu seiner kanonischen Ableitung, und alle fokussierten Inventar-Vertragstests bestehen.

## Untersuchte Alternativen

Neue NGINX- oder lighttpd-Host-Lanen hätten neue native Skripte plus neue `NATIVE_ARGUMENTS`-Zulassung in der Closed-List-Validator-Logik erfordert — eine Framework-Codänderung mit neuer Zulassungsfläche, die diese inventarbezogene Änderung bewusst vermeidet. Die Wiederverwendung config-only `run-connector-stage.sh`-Smokes wurde verworfen: sie erzeugen keinen Request-Traffic, und die Host-First-Präzedenz (#282) hat config-only-Zeilen aus dem Standardziel entfernt. Strukturzeilen behalten und das Limit überschreiten ist unmöglich: das Limit wird vor jedem Kindprozess erzwungen.

## Implementierungsentscheidung

Beförderung von `specialist.sec-traefik-native-001.host` (natives Skript `connectors/traefik/scripts/runtime-native-informational.sh`, Gruppen `security-regression`/`traefik-native-informational`, vier Fälle: 103-deny, control-deny, 103-allow, legitimate-followup) aus `offline_unit_exceptions` in `executions`. Rückstufung von drei minderwertigen hostfreien Strukturzeilen in den On-Demand-Pool mit Gruppen `["offline-unit"]` und explizitem `expected_subtests` gemäß der #282-Präzedenz: `offline.nginx-publish-allowlist` (2 Launcher-Publish-Allowlist-Fälle), `offline.nginx-retained-descriptors` (1 Launcher-Deskriptorfall) und `offline.envoy-complete-predicate` (1 synthetischer ext_proc-Paketfall). Quellbindungen, Selektoren und Fall-Identitäten unverändert; beide zurückgestuften Null-Subtest-Zeilen wurden auf fehlende SubTests geprüft.

## Geänderte Dateien und Tests

`connector_suite/config/testing/active-cases.json` (Tausch), `connector_suite/reports/testing/test-selection-archive.generated.json` (kanonische Regenerierung), `docs/testing/traefik-native-informational.md` und `.de.md` (der `host`-Spezialist gehört nun zur Standardsuite; die übrigen Spezialisten bleiben on-demand) und dieser zweisprachige Nachweis.

## Befehle und Ergebnisse

| Prüfung | Ergebnis |
| --- | --- |
| `ci/tools/sync-maintenance-test-views.py --check` (Bindungen + Archiv kanonische Ableitung) | `MAINTENANCE_TEST_VIEWS_VERIFIED`, Exit 0 |
| `load_inventory` am echten Checkout mit `CONNECTOR_ROOT`/`CONNECTOR_REVISION` | zugelassen; Summary: `active_case_count` 100, `hard_limit` 100, `core_case_count` 100 |
| `unittest connector_suite.modsecurity_connector_tests.test_active_test_inventory` | 75 Tests OK (2 Umgebungs-Skips) |
| `unittest` Inventar-Suiten: `test_active_inventory_updates`, `test_inventory_source_domains`, `test_inventory_bindings_maintenance`, `test_inventory_shared_source_copy`, `test_nginx_exact_head_gate_contract`, `test_nginx_exact_head_root_launcher` | 99 Tests, 97 bestanden; 2 umgebungsgesteuerte Punkte ohne Bezug zu dieser Änderung (u.) |
| Zurückgestufte Zeilen on-demand: `test_complete_control`, `test_publish_evidence_contains_only_root_derived_allowlist`, `test_wait_mode_uses_nested_retained_fd_paths` | 3 Tests OK |
| Engine-Zulassungsprüfung `--on-demand --execution specialist.sec-traefik-native-001.host --check` | zugelassen; alle vier Hostfälle in der Auswahl |
| `make check-no-crs-catalog` | `no-crs-catalog: PASS (170 cases)` |
| `make check-framework-contract-catalog` | Exit 0 |
| `git diff --check` | sauber |

## Sicherheitsauswirkung

Keine Sicherheitsbereinigung und keine Abschwächung. Die Standardsuite gewinnt eine echte, Request-tragende Traefik-Host-Regressionslane und verliert nur synthetische Strukturzeilen, die on-demand ausführbar bleiben. Quelldigests, Identitäts-/Isolationsvoraussetzungen und die 100-Fall-Zulassung bleiben unverändert.

## Dokumentation und Runtime-Evidenz

Beide Sprachversionen des Traefik-Spezialistendokuments stellen nun klar, dass die `host`-Ausführung zur Standardsuite gehört, während die übrigen Spezialisten on-demand bleiben. Kein Host-Lauf in dieser Sitzung: die beförderte Ausführung verlangt die gepinnten Traefik-/Plugin-/libmodsecurity-Laufzeitvoraussetzungen und muss ihren ersten Standardsuite-Beleg in CI erzeugen.

## Nicht ausgeführte Prüfungen

Keine echte Traefik-Host-Ausführung, kein voller Standardsuite-Lauf, keine Sechs-Host-Kampagne, keine SonarCloud-Analyse und kein frameworkweiter Lint auf dem geschützten Runner. Der Parent muss einen geprüften Framework-Pin übernehmen, bevor sich sein Standard ändert.

## Einschränkungen und Restrisiko

Der Digest der `test-selection-archive.generated.json` kann sich erneut verschieben, sobald der pending ruff-hygiene-PR gemergt wird; das Archiv vor dem Merge auf diesem Zweig regenerieren, damit Inventar und Archiv in einer konsistenten Revision landen. Der `I12_TEST_ROOT`-Shared-Source-Copy-Test und der bereits an der Basis `148f300c` bestehende Fehler `test_launcher_does_not_catch_process_control_exceptions_broadly` (Launcher-Quelle enthält die Zeichenfolge `BaseException`, am sauberen Checkout reproduziert) sind umgebungs- bzw. bestandsbedingte Punkte außerhalb dieser Änderung. Die Host-Lane-Belastung der Standardsuite wächst um eine native Ausführung.

## Finaler Diff- und Review-Status

Entwurf zur Review; nichts committet. Die Arbeitskopie enthält die beiden JSON-Dateien, die zwei Dokumentabsätze und diesen zweisprachigen Nachweis. Die fokussierten Prüfungen bestanden wie oben gelistet.
