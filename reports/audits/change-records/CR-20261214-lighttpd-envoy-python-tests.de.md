# Change Record: CR-20261214-lighttpd-envoy-python-tests

**Language:** Deutsch | [English](CR-20261214-lighttpd-envoy-python-tests.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-lighttpd-envoy-python-tests |
| UTC | 2026-12-14 |
| Framework-Basis | `148f300c` (Branch `claude/fw-lighttpd-envoy-tests-20261214`) |

## Motivation und Problemstellung

Eine Auswertung der Testabdeckung zeigte, dass die Python-Tests des Frameworks auf NGINX, Apache, HAProxy und Traefik konzentriert sind, während lighttpd etwa 2,4 Prozent und Envoy etwa 1,8 Prozent der Python-Testzeilen trägt. Innerhalb des Framework-eigenen Adaptercodes hatten die Envoy-H1-Event-Boundary- und H1-Sequence-Lifecycle-Validatoren sowie die Lighttpd-Laufzeitausgabegrenze keinerlei direkte Python-Tests, obwohl jeder Lighttpd-Harness-Produzent von dieser Grenze abhängt.

## Betroffene Komponenten und Sicherheitsgrenzen

Ausschließlich Framework-eigener Python-Harness-Code: `connector_suite/adapters/envoy/harness/envoy_h1_event_boundary.py`, `connector_suite/adapters/envoy/harness/envoy_h1_sequence_lifecycle.py` und `connector_suite/adapters/lighttpd/harness/safe_runtime_output.py`. Parent-Konnektoren, MRTS, `active-cases.json`, Workflows und bestehende Testassertionen bleiben unverändert.

## Akzeptanzkriterien

Neue offline lauffähige Unittest-Module sichern (a) Request- und Event-Framing samt Redaktionsverhalten, (b) Fail-closed-Ablehnungspfade und (c) Konfigurations- und Provenanzprüfungen der drei Module. Jedes neue Modul läuft mit dem gepinnten Framework-Interpreter, ruff meldet für die neuen Dateien null Befunde, und keine bestehende Test-, Inventar- oder Workflow-Datei wird geändert.

## Untersuchte Alternativen

Die Aufnahme der neuen Module in `config/testing/active-cases.json` wurde zurückgestellt: Die aktuelle Aufgabe verbietet Inventaränderungen, daher folgen die Module der etablierten On-Demand-Discovery-Konvention. Unittests für `adapters/lighttpd/build/build_runtime_begin_smoke.py` wurden verworfen, weil dieses Modul bereits beim Import einen explizit gepinnten Parent-Connector-Checkout (`CONNECTOR_ROOT` mit exakter Revision) verlangt und ein offline Unit-Test dadurch umgebungabhängig würde. Host-Runtime-Läufe wurden als separate Evidenz abgelehnt.

## Implementierungsentscheidung

Drei fokussierte Unittest-Module nach den bestehenden Suite-Konventionen: Die Envoy-Validatoren werden mit synthetischen versiegelten Bundles und Zeilenfixtures in `modsecurity_connector_tests` geprüft, die Lighttpd-Grenze gegen echte private Verzeichnisse und Deskriptoren unter dem laufbezogenen Artefaktbaum, ohne rekursive Aufräumhelfer.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_tests/test_envoy_h1_event_boundary_validation.py` (22 Tests)
- `connector_suite/modsecurity_connector_tests/test_envoy_h1_sequence_lifecycle_validation.py` (26 Tests)
- `connector_suite/adapters/lighttpd/tests/test_safe_runtime_output_contract.py` (24 Tests)
- dieses zweisprachige Change-Record-Paar

## Befehle und Ergebnisse

- `python -m ruff check` (ruff 0.17.7 als Modul aus einer isolierten Tools-Installation neben dem gepinnten Framework-Venv) über die drei neuen Dateien: 0 Befunde.
- `python -m unittest connector_suite.adapters.lighttpd.tests.test_safe_runtime_output_contract connector_suite.modsecurity_connector_tests.test_envoy_h1_event_boundary_validation connector_suite.modsecurity_connector_tests.test_envoy_h1_sequence_lifecycle_validation` mit `TEST_ROOT` auf dem Aufgaben-Worktree und deaktiviertem Bytecode-Schreiben: 72 Tests, 0 Fehler, 0 Exceptions (24 + 22 + 26). Das Lighttpd-Modul läuft gemäß seines Discovery-Hooks mit `ON_DEMAND_TESTS=1`; die beiden Envoy-Module laufen ohne, entsprechend ihrer Nachbar-Konvention.
- Nach den SonarCloud-S5778-Befunden wurden die markierten Ausnahmetests überarbeitet: der Lighttpd-Identitätstoken-Test wurde in fokussierte Tests aufgeteilt und die bewachte Argumentkonstruktion wurde aus den assertRaises-Kontexten gehoben, sodass jeder Ausnahmetest genau eine potenziell auslösende Invokation behält, ohne eine Assertion abzuschwächen oder zu entfernen.
- Laufartefakte (synthetische Bundles, private Laufzeitverzeichnisse) liegen in einem laufbezogenen Verzeichnis außerhalb des Checkouts.
- Nachdem das CI-Gerüst-Lint die neuen Testquellen bemängelte, erzeugte `update-test-archive.py` das `connector_suite/reports/testing/test-selection-archive.generated.json` neu; `--check` meldet „Specialist archive matches current inventory and retained source definitions“.

## Sicherheitsauswirkung

Die Tests verstärken die von ihnen abgedeckten Fail-closed-Semantiken: Symlink-Roots, Blätter und Eltern bleiben abgelehnt, private Modi (0700/0600), Identitätstoken, begrenzte Lesevorgänge und einmalige Bereinigung bleiben erzwungen, und redigierte Event-Evidenz bleibt Pflicht. Keine Prüfung wird abgeschwächt und keine Sicherheitskontrolle entfernt.

## Dokumentation und Runtime-Evidenz

Nur Unit- und Verhaltensevidenz. Es wurde kein live Envoy-, lighttpd- oder ModSecurity-Hostlauf durch diesen Patch ausgeführt; daraus wird kein Konnektor-Fähigkeits- oder Promotion-Anspruch abgeleitet.

## Nicht ausgeführte Prüfungen

Die SonarCloud-Analyse der neuen Dateien, die vollständige Framework-Testmatrix, Host-Runtime-Smokes und der On-Demand-Triage-Durchlauf wurden nicht ausgeführt. Die Inventarregistrierungsentscheidung für die drei neuen Module bleibt dem Review vorbehalten.

## Einschränkungen und Restrisiko

Die neuen Module werden von `active-cases.json` noch nicht zugelassen, sodass die Standard-Inventar-Suite sie erst nach einer geprüften Erweiterung ausführt. `build_runtime_begin_smoke.py` bleibt ohne direkte Tests wegen seiner Parent-Checkout-Import-Abhängigkeit. Die Abdeckung weiterer dünner Module (beispielsweise Envoy-Smoke-Helper-Randpfade) bleibt Teilabdeckung.

## Finaler Diff- und Review-Status

Entwurf nur für das Review. Die drei Testmodule und dieser Record sind uncommittete Arbeitskopien-Ergänzungen; keine bestehende Datei wurde geändert, und kein Merge-, Push- oder Parent-Eingriff erfolgte.
