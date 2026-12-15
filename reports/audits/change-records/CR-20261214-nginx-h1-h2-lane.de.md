# Change Record: CR-20261214-nginx-h1-h2-lane

**Sprache:** [English](CR-20261214-nginx-h1-h2-lane.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-nginx-h1-h2-lane |
| UTC | 2026-12-14 |
| Framework-Basis | `5cb133c` (master nach #297) |

## Motivation und Problemstellung

Das NGINX-TODO und die frühere Auswertung hielten fest, dass der kanonische NGINX-Host kein `--with-http_v2_module` besaß, sodass keine HTTP/2-Lane als Anwendbarkeit aufgezeichnet war. Das Provisioning unterstützt das `h1-h2`-Protokollprofil bereits, und ein lokaler `h1-h2`-Build validierte die Flags (`--with-http_ssl_module --with-http_v2_module`, gepinnte libModSecurity 3.0.17); die CI-Lane baute weiterhin `h1`.

## Betroffene Komponenten und Sicherheitsgrenzen

`ci/tools/sync-runtime-components.py` (neuer Lock-Deskriptor), `ci/provisioning/runtime-component-lock.json` (regenerierter Profileintrag, gleiche SHA-256), `.github/actions/connector-ci/test-nginx/nginx-structure/action.yml` (Preflight-Profil), `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-no-crs-case.sh` (NGINX-Default-Profil). Sicherheitsgrenze: ausschließlich Build-Flag- und Anwendbarkeits-Evidenz; kein Laufzeitverhalten und kein Check wird abgeschwächt.

## Akzeptanzkriterien

Der geprüfte Lock erhält das Profil `nginx-h1-h2` (dieselbe gepinnte 1.31.8-Quelle), der NGINX-Preflight-Evidence-Collector wählt es, und der kanonische NGINX-No-CRS-Fall baut den Host mit `NGINX_PROTOCOL_PROFILE=h1-h2`, sofern ein Aufrufer nicht überschreibt. Die Harness verifiziert die geforderten Build-Flags und zeichnet die HTTP/2-Anwendbarkeit aus `nginx -V` auf. Der Laufzeittransport und die Fallauswahl bleiben in dieser Änderung unverändert; HTTP/2-Transport-Runtime-Evidenz bleibt separate Folgearbeit.


Dieselbe Änderung erneuert jeden drifted Host-Pin gemäß dem Versions-Audit vom 14.12.2026, weil die h1-h2-Lane gegen die geprüften Pins bauen muss: NGINX `release-1.31.8` -> `release-1.31.11` (Vulnerability-Fixes, SHA-256 `70a9423c...`), libModSecurity `v3.0.17` -> `v3.0.18` (Security-Fix-Release, Approved-Commit `98f35453fc7e555bf7e2a1ed663e4b908bbada55`; das Release hebt seinen libinjection-Gitlink auf `40946c5c6a0800a6d6c77d829635e66a6353a934`, deshalb wurde das geprüfte Submodule-Literal mit erneuert), generisches HAProxy `3.2.26` -> `3.2.28`; das HTX-Tupel bleibt `3.2.26`, weil der Parent-Overlay-Versionsvertrag seinen Makefile-Patch an diese Quelle bindet, Traefik `3.7.17` -> `3.7.22`, httpd `2.4.71` -> `2.4.72`, Python `3.15.2` -> `3.15.3`, Go `1.27.4` -> `1.27.5`. Envoy und lighttpd sind aktuell und bleiben unverändert. Das kanonische Sync-Werkzeug hat die NGINX-Handoff-Konsumenten propagiert (Exact-Head-Action, Provisioning, Broker-Skripte, Evidence-Writer) und Lock und Manifest regeneriert; die unveränderliche Integrations-Authority wurde für beide geänderten Action-Quellen erneuert.
## Untersuchte Alternativen

Den Laufzeittransport im selben Zug auf HTTP/2 umzustellen wurde abgelehnt: Die H2-Transport-Fälle brauchen ihren eigenen validierten Lauf, und die Build-Flag-Lane ist die Voraussetzung, nach der die Auswertung fragte.

## Implementierungsentscheidung

Env-Default an der einzigen No-CRS-Eintrittsstelle für NGINX plus ein explizites Lock-Profil, damit die gepinnte Provenienz der h1-h2-Lane reviewbar bleibt und die Flag-Verifikation der Harness bei einem falschen Build fail-closed scheitert.

## Geänderte Dateien und Tests

- `ci/lib/common.sh`, `.go-version`, `.python-version`, `tests/ci_security/test_component_sbom.py` (Pin-Werte und die neunte Lock-Zeile)
- `ci/tooling/connector-actions.lock.json` und `ci/checks/security/connector_action_pins.py`: Die geprüfte Integrations-Authority ist für die geänderte NGINX-Action-Quelle erneuert (Digest + Sources-Abschnitt-Digest), nach der Präzedenz der CR-20261103-Vertragserneuerung.
- `ci/tools/sync-runtime-components.py`
- `ci/provisioning/runtime-component-lock.json`
- `.github/actions/connector-ci/test-nginx/nginx-structure/action.yml`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-no-crs-case.sh`
- `connector_suite/config/testing/active-cases.json` (Digest-Refresh)
- dieses EN/DE-Change-Record-Paar

## Befehle und Ergebnisse

- `sync-runtime-components.py --check`: PASS gegen den regenerierten Lock (nach `--write`-Propagierung der NGINX-Handoff-Konsumenten).
- Lokaler `h1-h2`-Build gegen die neuen Pins (nginx-1.31.11-Quellen, libModSecurity-v3.0.18-Security-Fix-Commit): Ergebnis wird vor dem Merge festgehalten.
- `check-common-versions.py --validate-canonical`: PASS nach der Authority-Erneuerung; `sync-canonical-workflow-pins.py --check`: PASS; `tests.ci_security.test_sync_canonical_workflow_pins`: OK, 14 Tests.
- `test_runtime_component_lock`: OK, 13 Tests.
- `update-inventory-bindings.py --apply`: verifiziert.
- Lokaler `h1-h2`-NGINX-Build (Parent-Master-Quellen, gepinnte libModSecurity aus dem Codex-Cache): PASS; `nginx -V` zeigt `--with-http_ssl_module --with-http_v2_module`.
- `test_collect_hostruntime_preflight_evidence`: OK, 6 Tests.
- `test_hostruntime_workflow_evidence_contract`: 8 vorbestehende Fehler, unverändert gegen pristine Parent-Master reproduziert (der Test erwartet den Collector-Aufruf im Parent-Workflow-Text, während die Workflows ihn inzwischen über die Composite-Actions routen) — nicht durch diese Änderung verursacht.
- Change-Record-Contract: PASS.

## Sicherheitsauswirkung

Kein Check wird abgeschwächt: Die Harness scheitert fail-closed, wenn das gebaute Binary die geforderten Profil-Flags fehlen, und der Lock hält für beide NGINX-Profile exakt dieselbe gepinnte Quell-Tupel-Prüfung.

## Dokumentation und Runtime-Evidenz

Der lokale `h1-h2`-Build ist Komponenten-Evidenz, kein Host-Runtime-Nachweis. HTTP/2-Transport-Laufzeitfälle bleiben offenes TODO-Evidenzthema; diese Änderung macht die Lane verfügbar und aufgezeichnet.

## Nicht ausgeführte Prüfungen

Kein lokaler Smoke-Host-Lauf in dieser Änderung und keine Framework-Matrix; die NGINX-CI-Lane validiert Preflight und Build nach der Pin-Kette.

## Einschränkungen und Restrisiko

Der Laufzeittransport bleibt in den kanonischen Fällen HTTP/1.1; der Anwendbarkeits-Record zeigt jetzt die HTTP/2-Lane. Der vorbestehende `test_hostruntime_workflow_evidence_contract`-Mismatch braucht einen eigenen Framework-Follow-up zur Angleichung an das Composite-Action-Routing.

## Finaler Diff- und Review-Status

Entwurf zur Review. Nur Framework.
