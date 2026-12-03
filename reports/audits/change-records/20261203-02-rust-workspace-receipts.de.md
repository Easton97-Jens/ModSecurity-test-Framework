# Änderungsrecord

**Sprache:** [English](20261203-02-rust-workspace-receipts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-02-rust-workspace-receipts |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `6cdc21b25e06a3850e65b970afb3a2330d952e59` |
| Issue oder Pull Request | Für diese Arbeit existiert keiner |

## Motivation und Problemstellung

Das Rust-Testziel des Frameworks rief Cargo zuvor direkt und ohne strukturierten Ergebnisvertrag auf. Rust benötigt einen separaten, revisionsgebundenen Testlauf, der Cargo-Ergebnisse meldet, ohne das bestehende Standardinventar mit 100 Fällen zu erweitern oder abzuschwächen.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den Rust-Aufrufadapter, sein Make-Ziel, Adaptertests, den Migrationsmap-Generator und die englische/deutsche Test-Suite-Dokumentation. Der Runner verlangt eine exakte Connector-Checkoutrevision sowie externe Ausgabe- und Build-Wurzeln. Authentifizierungs- oder Autorisierungsverhalten ändern sich nicht; eine Security-Remediation wird nicht beansprucht.

## Akzeptanzkriterien

- Cargo-JSON-Ereignisse werden validiert; gestartete Tests werden von terminalen Ergebnissen getrennt, und unvollständige oder fehlerhafte Ergebnisse schlagen ausdrücklich fehl.
- Der Beleg bindet exakte Connector- und Framework-Revisionen, Manifest-/Lock-Prüfsummen, den Dirty-Status, den Ausgabeort und beobachtete Testergebnisse.
- Cargo-Builddateien bleiben außerhalb des Framework-Checkouts; Rust bleibt ein eigener Lauf außerhalb des Standardinventars.
- Die fokussierten Adapter- und Ausführungsbelegtests bestehen.

## Untersuchte Alternativen

Rust in den Standardkatalog aufzunehmen wurde verworfen, weil es sich um einen eigenen Workspace-Aufruf handelt und der bestehende Katalog bereits die etablierte Grenze von 100 Fällen erreicht. Der rohe Cargo-Aufruf wurde verworfen, weil er keinen strukturierten, revisionsgebundenen Beleg erzeugt.

## Implementierungsentscheidung

Der Adapter verarbeitet Cargo-JSON-Ausgaben, validiert Test-Lifecycle-Ereignisse und schreibt `summary.json` sowie `cargo.log` in ein eindeutiges externes Ausgabeverzeichnis. Das Make-Ziel legt Cargo-Ausgaben unter der externen `BUILD_ROOT` ab. Der Migrationsmap-Generator registriert den Rust-Adapter und dokumentiert verifizierte Framework-eigene Provenienz für Quellpfade, die nach den unveränderlichen Parent-Baselines eingeführt wurden. Generierte Map-Artefakte konnten nicht aktualisiert werden, weil das aktuelle Master-Inventar von seiner bewahrten Migrationsbaseline abweicht; diese Schutzprüfung bleibt unverändert.

## Geänderte Dateien und Tests

- `connector_native_tests/rust_invoke.py`: strukturierte Cargo-Ergebnisvalidierung und Belegmetadaten.
- `tests/connector_adapter/test_rust_invocation_adapter.py`: vier fokussierte Adaptertests.
- `Makefile`: externe Cargo-Zielwurzel für `rust-test`.
- `connector_suite/modsecurity_connector_ci/tools/build-migration-map.py`: Rust-Adapterregistrierung und verifizierte Provenienz nach der Migration.
- `docs/connector-test-suite.md` und `.de.md`: Vertrag für den separaten Rust-Testlauf.
- `reports/audits/change-records/README.md` und `.de.md`: Einträge in den gepaarten Indizes.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| `rtk bypass /usr/local/bin/sonar-with-env analyze secrets .` | 0 | Erforderlicher Framework-Secrets-Scan bestanden; rohe Scanner-Ausgabe wurde unterdrückt. | Framework-Worktree |
| `PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P -m unittest discover -s tests/connector_adapter -p test_rust_invocation_adapter.py` | 0 | Vier Rust-Adaptertests bestanden. | Framework-Worktree |
| `PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P -m unittest discover -s tests/connector_adapter -p test_active_execution_results.py` | 0 | Sechs bestehende Ausführungsbelegtests bestanden. | Framework-Worktree |
| `/root/.local/bin/rtk make -f Makefile BUILD_ROOT=/var/tmp/codex/ModSecurity-test-Framework/build PYTHON=/var/tmp/codex/ModSecurity-test-Framework/venv/bin/python test-change-record-contract` | 0 | Vier Change-Record-Vertragstests bestanden. | Framework-Worktree |
| `/root/.local/bin/rtk git diff --check` | 0 | Keine Whitespace-Fehler. | Framework-Worktree |
| `CARGO_TARGET_DIR=/var/tmp/codex/ModSecurity-test-Framework/build/rust /root/.local/bin/rtk cargo test -p msconnector-core --locked --manifest-path rust/Cargo.toml` | 0 | Elf `msconnector-core`-Tests bestanden. | Parent-Revision `7e4907cb87bcdc9103bbc28b0005f7a3689f7c48` |
| `TEST_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory CONNECTOR_ROOT=/var/tmp/codex/git/ModSecurity-conector CONNECTOR_REVISION=7e4907cb87bcdc9103bbc28b0005f7a3689f7c48 FRAMEWORK_REVISION=6cdc21b25e06a3850e65b970afb3a2330d952e59 CONNECTOR_TEST_PROFILE=rust-workspace CONNECTOR_TEST_OUTPUT_ROOT=/var/tmp/codex/ModSecurity-test-Framework/rust-evidence make -f Makefile BUILD_ROOT=/var/tmp/codex/ModSecurity-test-Framework/build FRAMEWORK_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory PYTHON=/var/tmp/codex/ModSecurity-test-Framework/venv/bin/python rust-test` | 2 (`cargo` 101) | Cargo stoppte vor den Tests, weil `/usr/lib/libmodsecurity.so` fehlt; der Beleg meldete `setup_failed`, kein Workspace-Test bestand. | `.../rust-evidence/rust-test-dy6aotpt/summary.json` |
| `TEST_ROOT=/var/tmp/codex/git/ModSecurity-test-Framework-rust-inventory CONNECTOR_ROOT=/var/tmp/codex/git/ModSecurity-conector CONNECTOR_REVISION=7e4907cb87bcdc9103bbc28b0005f7a3689f7c48 FRAMEWORK_REVISION=6cdc21b25e06a3850e65b970afb3a2330d952e59 PYTHONPATH=.:connector_suite /var/tmp/codex/ModSecurity-test-Framework/venv/bin/python -P connector_suite/modsecurity_connector_ci/tools/build-migration-map.py` | 1 | Generator verweigerte die aktuelle Master-Inventaränderung: `offline.inventory.offline-exception-counts-are-reported-separately.case` steht in der bewahrten Baseline auf `standard`, auf aktuellem Master aber unter `offline_unit_exceptions`. Es wurden keine generierten Map-Artefakte geschrieben. | Framework-Worktree |

## Sicherheitsauswirkung

Es wurde keine Security-Remediation durchgeführt. Der erforderliche Secrets-Scan bestand. Eingabevalidierung, exakte Revisionsbindung und Prüfungen externer Ausgabe-Wurzeln bleiben bestehen; keine Kontrolle wurde abgeschwächt.

## Dokumentation und Runtime-Evidenz

Der Vertrag für den Rust-Testlauf ist auf Englisch und Deutsch dokumentiert. Es wurde keine Host-Runtime- oder Lifecycle-Evidenz erfasst. Der vollständige Cargo-Workspace-Lauf erreichte keine Testausführung; nur die isolierte `msconnector-core`-Unit-Suite bestand.

## Nicht ausgeführte Prüfungen

- Erfolgreicher vollständiger `make rust-test`-Lauf: durch die fehlende ModSecurity-Shared-Library blockiert.
- Vollständige Framework-Suite, Dokumentations-/Linkprüfungen und Zweisprachigkeitsvalidierung: nicht ausgeführt.
- Erfolgreiche Migrationsmap-Generierung: durch die oben beschriebene Auswahlabweichung zur bewahrten Baseline blockiert.

## Einschränkungen und Restrisiko

Der Parent-Worktree war bei der getesteten Revision verändert; der Beleg hält dies fest. Das Ergebnis des vollständigen Workspaces ist kein Erfolg und beweist weder Integration noch Runtime-Verhalten. Die generierten Migrationsmap-Dateien bleiben unverändert, bis die Inventar-/Baseline-Abweichung auf aktuellem Master behoben ist, ohne den Preservation-Vertrag abzuschwächen.

## Finaler Diff- und Review-Status

Implementierungscommit: `9191dd61017e973e9b822dfbb7a9fc0700601d9f` auf `easton97-jens-framework-rust-inventory`. Vier Rust-Adaptertests, sechs Ausführungsbelegtests, elf isolierte Core-Tests und vier Change-Record-Vertragstests bestanden. Der vollständige Cargo-Lauf und der Map-Generator wurden wie dokumentiert blockiert; `git diff --check` und der erforderliche Secrets-Scan bestanden nach dem Hinzufügen der Records. Es gibt keinen PR.
