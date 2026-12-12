# On-Demand-Tests: veraltete Quellpfade zwischen Parent und Framework

**Sprache:** [English](20261211-02-stale-on-demand-source-paths.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261211-02-stale-on-demand-source-paths |
| UTC-Datum | 2026-12-11 |
| Framework-Basisrevision | `c6f4ad2eca003a369eba798b6d0f293dae9592e7` |
| Issue oder Pull Request | Framework-Draft-Pull-Request; F1-Folgearbeit zu Framework #239 |
| Lieferstatus | Draft-Pull-Request; der aktuelle PR-, CI- und SonarQube-Cloud-Status steht in GitHub |

## Motivation und Problemstellung

Die nächtliche On-Demand-Auswertung nach #239 meldete 126 fehlgeschlagene
Module. Die größte einzelne Ursache waren 45 `FileNotFoundError`. Dort setzen
Tests und einige Werkzeuge Pfade selbst zusammen, etwa
`connector_root() / "ci/runtime/…"`, `Path(__file__).with_name(…)` oder
`source_path(verzeichnis) / kind`. Seit der Migration (#142) liegen diese
Quellen teils im Parent und teils im Framework. Nur
`source_path("<vollständiger logischer Pfad>")` löst sie über
`connector_suite/source-map.json` auf.

Dieser Record behandelt die 13 Module mit dieser Ursache. Lokal schlugen vor
der Änderung alle 13 fehl.

Die Reparatur deckte außerdem vier Defekte außerhalb der Tests auf:

1. `adapters/envoy/harness/run_envoy_smoke.sh` lud `path-bootstrap.sh`, bevor
   es `SCRIPT_DIR` setzte. Es brach deshalb immer mit Exit-Code 2 ab.
2. Der NGINX-Evidence-Publisher (`runtime/lifecycle/i12/nginx/report.py`)
   akzeptierte sein versioniertes Maschinenartefakt nur am alten Parent-Ort.
   Die Datei liegt jetzt im Framework.
3. Der Traefik-Auth-Preparer las die physischen Datei-Fixtures und ihr
   Manifest über alte Parent-Pfade. Die Bindung der Datei-Supplements
   scheiterte daher in jedem echten Lauf.
4. Eine Traefik-Companion-Probe band ihren Test-Header über das alte Präfix
   `tests/` ein.

## Betroffene Komponenten und Sicherheitsgrenzen

- Produkt und Harness:
  - `adapters/envoy/harness/run_envoy_smoke.sh`
  - `modsecurity_connector_ci/runtime/lifecycle/i12/nginx/report.py`
  - `adapters/traefik/harness/i12_auth/acceptance_prepare.py`
- Tests:
  - die unten genannten 13 Module
  - `traefik_i12_companion_metadata_probe.c`
- Inventar:
  - `config/testing/active-cases.json`
  - das generierte Archiv
  - die Baseline der ungenutzten Imports

Die Publikationsgrenze des NGINX-Publishers bleibt grundsätzlich gleich. Er
schreibt nur an genau ein versioniertes Ziel. Dieses Ziel ist jetzt der
Eigentümer, den die Quellkarte nennt. Der Test weist zusätzlich den veralteten
Parent-Ort zurück.

Der Traefik-Preparer nutzt `source_path(…, root=repository)`. Eine explizite
Unit-Fixture-Wurzel bleibt dadurch wie bisher isoliert.

Kein Digest-Pin, kein Secret, keine Berechtigung und keine Pfadprüfung wurde
gelockert.

## Akzeptanzkriterien

1. Keines der 13 Module scheitert mehr an einer verschobenen Quelle.
2. Jeder verbleibende Fehler hat eine dokumentierte Ursache außerhalb dieses
   Records:
   - inhaltliche Abweichung (F7)
   - fehlende Operator-Runtime-Wurzel (`CODEX_TEMP_ROOT`-Familie)
   - geprüfter Digest-Pin
   - veralteter Parent-Audit-Helper
3. Jeder geänderte Test behält seine Negativkontrollen. Der Traefik-Digest-Test
   hat vor seinen Mutationen eine Positivkontrolle.
4. Inventarbindungen und generiertes Archiv sind aktuell.
5. Ruff F821/F823 und die Prüfung auf ungenutzte Imports bestehen.

## Untersuchte Alternativen

| Alternative | Entscheidung |
| --- | --- |
| Alte Parent-Pfade über Symlinks oder Kopien wiederherstellen | Abgelehnt: Eine Quelle hätte wieder zwei Eigentümer. |
| Die betroffenen On-Demand-Tests entfernen | Abgelehnt: Sie schützen echte Grenzen und fanden vier echte Defekte. |
| Den geprüften nativen Traefik-Helper (`acceptance_prepare.py`) in diesem Record neu pinnen | Zurückgestellt: Ein Digest-Pin ist eine Sicherheitskontrolle und braucht eine eigene Review-Entscheidung (siehe Einschränkungen). |

## Implementierungsentscheidung

Tests und Werkzeuge setzen Pfade nicht mehr selbst zusammen, sondern lösen den
vollständigen logischen Pfad über `source_path` auf. Fixtures, die eine
Komponente im Framework-Baum ersetzen, nutzen jetzt `TEST_ROOT`, weil der
Runner die Komponente dort auswählt:

- der NGINX-Stage-Test mit seinem kontrollierten Wrapper;
- der Traefik-Plan-Test.

Der Traefik-Plan-Test kopiert nur die veränderbaren Fixtures. Die geprüften
Vertragsquellen verlinkt er unverändert, weil `load_source` sie nur aus dem
echten Checkout lädt.

Der HAProxy-SPOP-Host importiert sein Cases-Modul über den Paketnamen. Der Test
patcht deshalb diese Bindung und keine separat geladene Kopie.

## Geänderte Dateien und Tests

| Modul | Vorher | Nachher |
| --- | --- | --- |
| `adapters/haproxy/htx-overlay/test_response_handle_contract.py` | 18 Fehler | 16/18; 2 Fehlschläge mit geändertem Quelltext (F7) |
| `adapters/lighttpd/tests/test_response_splice_hook.py` | Importfehler | 1/1 |
| `test_apache_i12_boundaries.py` | 4 Fehler | 5/8; 3 brauchen `CODEX_TEMP_ROOT` |
| `test_apache_i12_final_root_review.py` | Importfehler | Unverändert: veralteter Parent-Audit-Helper |
| `test_envoy_legacy_smoke_evidence.py` | 26 Fehler | 5/5 |
| `test_haproxy_i12_spop_wire.py` | 5 Fehler | 37/37 |
| `test_i12_nginx_security_boundaries.py` | 1 Fehler | 24/24 |
| `test_nginx_selected_native_wiring.py` | 2 Fehlschläge | 6/6 |
| `test_phase4_envoy_budget.py` | 1 Fehler | 2/2 |
| `test_runtime_path_security.py` | 1 Fehler | 21/21 |
| `test_traefik_i12_auth_acceptance.py` | 1 Fehlschlag, 40 Fehler | 71/75; 1 Digest-Pin, 3 Runtime-Wurzeln |
| `test_traefik_i12_companion_metadata.py` | Setup-Fehler, 0 gelaufen | 9/11; 2 inhaltliche Abweichungen |
| `test_traefik_i12_native_selection.py` | 2 Fehler | 11/11 |

Weitere Dateien:

- die drei oben genannten Produkt- und Harness-Dateien;
- `traefik_i12_companion_metadata_probe.c`;
- `active-cases.json` und das generierte Archiv (neu gebunden und neu erzeugt);
- `ci/checks/analysis/unused-imports.baseline.json` (1.592 → 1.591);
- dieser Record und sein englisches Gegenstück.

## Befehle und Ergebnisse

Alle Läufe nutzten private `TMPDIR`, `RUNNER_TEMP` und `TEST_STORAGE_ROOT` in
der Laufwurzel `fw-f1-stale-paths-20261211` außerhalb des Repositorys. Parent
war `master` `981db339` mit diesem Framework als verschachteltem Checkout.

| Befehl | Exit-Code | Kurzergebnis | Evidenz |
| --- | --- | --- | --- |
| Die 13 Module einzeln mit `python -P -m unittest`, vor der Änderung | je 1 | Alle 13 fehlgeschlagen | `logs/base/` |
| Dasselbe nach der Änderung, Traefik-Digest-Pin unverändert | 0 bei 8, 1 bei 5 | 8 Module bestehen; der Rest wie in der Tabelle | `logs/after/`, `logs/after-pin-reverted/` |
| `update-inventory-bindings.py --apply`, dann `--check`; `update-test-archive.py`, dann `--check` | 0 | `INVENTORY_BINDINGS_VERIFIED`; Archiv aktuell | Laufprotokoll |
| Gepinntes Ruff 0.17.4 `check --select F821,F823 .` | 0 | Kein Befund | Laufprotokoll |
| `check-unused-imports.py --update`, dann die Prüfung | 0 | 1.591 erfasst, keiner neu | Laufprotokoll |
| `make check-documentation` | 0 | Bestanden | Laufprotokoll |
| Die 13 Module erneut nach dem Merge von Framework-`master` `cdb7c6bf`, mit Parent-`master` `57f5d626` | 0 bei 8, 1 bei 5 | Gleiches Ergebnis wie vor dem Merge | `logs/after-merge/` |
| Die 13 Module erneut nach dem Merge von Framework-`master` `74c6c3f4` (#241, HAProxy-SPOP-Module) | 0 bei 8, 1 bei 5 | Gleiches Ergebnis wie zuvor | `logs/after-merge2/` |
| `tests.security_regression.test_ci_root_bootstrap_hardening` (liest den Envoy-Launcher), auf dieser Änderung und auf Basis `c6f4ad2e` | 1 | 24 Tests; auf beiden Seiten dieselben 3 Fehlschläge | Laufprotokoll |
| `test_traefik_i12_native_acceptance`, auf dieser Änderung und auf Basis `c6f4ad2e` | 1 | 62 Tests; auf beiden Seiten derselbe 1 Fehlschlag und dieselben 6 Fehler (etwa `AF_UNIX path too long`). Ein erster Lauf auf frischer Speicherwurzel hatte einen Fehler mehr: Der Test legt `go-cache` ohne sein Elternverzeichnis an. | Laufprotokoll |
| Sonar `analyze secrets` auf dem Diff | 0 | Kein Secret | Laufprotokoll |

## Sicherheitsauswirkung

Keine Kontrolle wird geschwächt.

- **Envoy-Launcher:** Er setzt `SCRIPT_DIR` jetzt vor dem Bootstrap, wie alle
  anderen CI-Einstiegspunkte. Die Bootstrap-Prüfungen sind unverändert.
- **NGINX-Publisher:** Er schreibt weiter nur an sein eines versioniertes Ziel
  und weist `..`, andere Dateien und den veralteten Parent-Ort zurück.
- **Traefik-Preparer:** Er behält seine exakten Manifest-, Fixture- und
  Digest-Prüfungen. Nur der Leseort ändert sich.

## Dokumentation und Runtime-Evidenz

Keine Änderung an der Nutzerdokumentation. Es entsteht keine Runtime-Evidenz.

## Nicht ausgeführte Prüfungen

- **GitHub-CI und SonarQube Cloud:** Sie laufen nur auf GitHub.
- **Die vollständige nächtliche Auswertung:** Sie kombiniert Parent-`master`
  mit Framework-`master`. Der nächste nächtliche Lauf nach dem Merge zeigt die
  Wirkung.

## Einschränkungen und Restrisiko

- **Pin des Traefik-Helpers.** `acceptance_prepare.py` (auth) pinnt den nativen
  Helper `i12/native/acceptance_prepare.py` auf `cdb09aa6…`. Seit #142 hat die
  Datei den Digest `b788eb12…`. Der Diff zur gepinnten Parent-Fassung (vor
  `a6001a09`) ersetzt nur das Laden des Nachbarmoduls `prepare.py` per
  `importlib` durch `load_source`. Der Pin bleibt hier unverändert, sodass
  `native_hooks` weiter ablehnt. Ein neuer Pin braucht eine eigene geprüfte
  Entscheidung.
- **Runtime-Wurzeln.** Drei Apache- und drei Traefik-Tests brauchen die
  Operator-Wurzel `CODEX_TEMP_ROOT` oder eine verwandte Runtime-Wurzel. Das ist
  eine eigene F2-Folgearbeit mit 81 Verwendungen, auch im Produktcode.
- **Inhaltliche Abweichung (F7).** Zwei HTX-Quelltextprüfungen und zwei
  Traefik-Companion-Prüfungen schlagen fehl:
  - Strict wird für `traefik-forwardauth` inzwischen akzeptiert;
  - die Late-Annotation-Mutation reproduziert den Defekt nicht mehr.
- **Veralteter Parent-Audit-Helper.** `test_apache_i12_final_root_review.py`
  lädt den Parent-Audit-Helper
  `reports/audits/apache-i12-20261020/final_review.py`. Er erwartet
  `ci/runtime/lifecycle` noch im Parent. Er braucht eine Parent-Änderung.

## Finaler Diff- und Review-Status

Siebzehn geänderte Dateien plus dieses Record-Paar. Lokales Review:

- **Secrets:** Sonar `analyze secrets` auf dem Diff fand keins (Exit-Code 0).
- **Temporäre Dateien:** Neue Dateioperationen bleiben in temporären
  Verzeichnissen, die `addCleanup` entfernt.
- **Symlink:** Das Aufräumen entfernt nur den Link, nicht sein Ziel. Eine
  lokale Prüfung hat das bestätigt.
