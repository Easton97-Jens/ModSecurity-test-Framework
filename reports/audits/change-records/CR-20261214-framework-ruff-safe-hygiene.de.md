# Change Record: CR-20261214-framework-ruff-safe-hygiene

**Sprache:** [English](CR-20261214-framework-ruff-safe-hygiene.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-framework-ruff-safe-hygiene |
| UTC | 2026-12-14 |
| Framework-Basis | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation und Problemstellung

Eine Repository-Auswertung zählte 3.027 ruff-Befunde im Framework-Python, darunter 1.581 ungenutzte Importe und hunderte Mehrfachanweisungen, aber keinen undefinierten Namen. Diese Änderung entfernt jeden Befund, den ruff als sicheren Fix einstuft, ohne Verhaltensänderung.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Python unter `connector_suite/`, `tests/` und `ci/`. Checks, Validierer, CI-Gates und die `pyproject.toml`-Lint-Konfiguration bleiben unverändert; keine Regel deaktiviert, kein `# noqa` ergänzt. MRTS, Parent, Gitlink und generierte Berichte werden nicht berührt.

## Akzeptanzkriterien

`ruff check --fix` (nur sichere Fixes) angewendet; jede geänderte Datei kompiliert; die fokussierte Python-UnitTest-Teilmenge besteht; über das Entfernen ungenutzter Importe, eine-Import-pro-Zeile und eines Platzhalter-f-Strings hinaus gibt es keine semantischen Edits.

## Untersuchte Alternativen

`--unsafe-fixes`, das manuelle Aufsplitten aller E701/E702-Mehrfachanweisungen und das Abwählen einzelner Regeln wurden für diesen Durchgang verworfen. Die 1.423 verbleibenden Befunde (701 E702, 593 E701, 105 E402, 15 E731, 5 F841, 2 F402, 1 F811, 1 F823) bleiben einem separaten, geprüften Follow-up vorbehalten, weil jeder eine handgeprüfte Änderung erfordert.

## Implementierungsentscheidung

`ruff check --fix` mit der Repository-Konfiguration (`select = ["E4","E7","E9","F"]`) ohne Unsafe-Fixes. Ergebnis: 1.587 behobene Befunde in 625 Dateien (532 Einfügungen, 1.007 Löschungen): 1.581 F401 ungenutzter Import, 4 E401, 1 F541, 15 von 16 F811, zudem 105 E402 als Nebeneffekt.

## Geänderte Dateien und Tests

625 Python-Dateien (connector_suite 612, tests 9, ci 4). `modsecurity_test_framework/` und `src/` hatten keine safe-fixable Befunde. Kein `__init__.py` wurde geändert, es gibt also keine Re-Export-Fläche. Die einzige entfernte `# noqa`-Zeile (`ci/reporting/write-case-matrix.py`) unterdrückte nur E402; der Import war tatsächlich ungenutzt, das Zielmodul hat keine Importnebeneffekte. Der verbleibende F811 ist nicht safe-fixable.

## Befehle und Ergebnisse

- `ruff check --statistics` vorher: 3.027 Befunde (1.587 safe-fixable); nachher: 1.423.
- `python -m compileall -q ci connector_suite tests` (geänderte Verzeichnisse): Exit 0.
- Fokussierte Unittest-Module: `tests.security_regression.test_normalizer_payload_safety`, `test_security_data_flow_case_schema`, `test_mrts_common_posix_reliability`, `tests.no_crs.test_nginx_migration_receipts`, `test_nginx_native_canonical_binding`, `tests.protocol_client.test_check_protocol_evidence`, `tests.makefile_contract.test_makefile_local_scripts` — alle OK.
- Diff auf verbotene Pfade geprüft (pyproject.toml, reports/, tools/MRTS, TEST-COVERAGE-SUMMARY*, active-cases.json): frei.

## Sicherheitsauswirkung

Kein Check, Validierer, keine Authentifizierung oder CI-Anforderung wird geschwächt. Der Sweep löscht nur nachweislich ungenutzte Importe; eine gezielte Prüfung der am häufigsten betroffenen lokalen Module fand keine Importnebeneffekte (`connector_context.py`, `prepare_native.py` enthalten nur Definitionen).

## Dokumentation und Runtime-Evidenz

Diese Änderung erhebt keinen Runtime- oder Host-Claim; sie ist ein mechanischer Hygiene-Durchgang. Kein generierter Bericht wurde handeditiert.

## Nicht ausgeführte Prüfungen

Das vollständige `make test` / die Connector-Smoke-Matrizen liefen nicht (sie benötigen Host-Runtimes/Builds). Zwei bestehende Fehlschläge in `tests.runners.test_nginx_phase4_contracts` (1) und `test_nginx_phase4_operations` (3) wurden identisch auf der sauberen Basis `148f300c` reproduziert und sind damit nicht durch diese Änderung verursacht; sie werden separat zur Triage gemeldet.

## Einschränkungen und Restrisiko

1.423 Befunde bleiben bewusst für einen Follow-up. ruffs „safe"-Klassifikation wurde durch Stichproben verifiziert (nur stdlib oder geprüft nebenwirkungsfrei), was das theoretische Risiko eines Importes mit Importnebeneffekt verringert, aber nicht ausschließt.

## Finaler Diff- und Review-Status

Entwurf zur Review. Whitespace-Check und die obigen fokussierten Prüfungen bestanden; kein Commit auf `master`, kein Merge, keine Parent- oder Gitlink-Änderung.
