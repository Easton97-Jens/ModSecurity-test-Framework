# Change Record: CR-20261214-envoy-ext-proc-buffered-runtime

**Sprache:** [English](CR-20261214-envoy-ext-proc-buffered-runtime.md) | Deutsch

## Identität


| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-envoy-ext-proc-buffered-runtime |
| UTC | 2026-12-14 |
| Framework base | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation und Problemstellung


Die beschlossene Request-Body-Hold-Policy verlangt, dass Blocking-Profile Request-Body-Bytes bis zum Phase-2-Urteil vom Upstream fernhalten. Die Envoy-ext_proc-Runtime-Harness erwartet hart `request_body_mode: STREAMED` in der gerenderten Envoy-Konfiguration und `request_body_mode=streaming` in der Common-Runtime-Konfiguration; ein gepufferter Host-Lauf ist daher weder erzeugbar noch belegbar.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen sind die Envoy-ext_proc-Runtime-Harness und ihr Upstream-Helper. Sicherheitsgrenze: die Phase-2-Hold-Garantie für gepufferte Läufe; STREAMED-Läufe und ihre Checks bleiben unverändert.

## Akzeptanzkriterien


Die Harness akzeptiert einen expliziten Request-Body-Modus (`ENVOY_EXT_PROC_REQUEST_BODY_MODE=STREAMED|BUFFERED`, Default STREAMED, bestehende Läufe unverändert), rendert den gewählten Modus, prüft die passenden Envoy- und Common-Runtime-Einstellungen und führt im BUFFERED-Modus eine Phase-2-Deny-Receipt-Probe aus, deren Upstream-Receipt-Marker abwesend bleiben muss. Der Standardlauf und seine Summary-Felder bleiben für STREAMED identisch.

## Untersuchte Alternativen

Die Harness komplett auf BUFFERED umzustellen wurde abgelehnt: der etablierte Streamed-Lauf, seine CRS-Nutzung und seine Summary-Verbraucher bleiben gültig; der Modus ist daher ein expliziter Laufparameter mit STREAMED als Default.

## Implementierungsentscheidung


Modus-abhängige Assertions plus ein eigener Receipt-Pfad (`/vector/p2-receipt`) im Upstream-Helper: der Helper schreibt den Marker vor dem Lesen des Bodys, sodass Markerpresenz belegt, dass der Upstream den Request überhaupt erhalten hat, und Markerabwesenheit den Hold belegt. Die Receipt-Probe läuft nur im BUFFERED-Modus, weil der Streamed-Modus frühere Chunks by design weiterleiten darf. Die Parent-Render- und Runtime-Config-Skripte verstehen die Envoy-Body-Mode-Umgebung bereits; das Common-Runtime-Config-Skript honoriert den Modus erst nach der passenden Parent-Änderung, und ein BUFFERED-Lauf gegen den aktuellen Parent-Pin scheitert laut an seiner Assertion, statt still `streaming` zu behalten.

## Geänderte Dateien und Tests


- `connector_suite/adapters/envoy/harness/run_envoy_ext_proc_runtime.sh`
- `connector_suite/adapters/envoy/harness/envoy_smoke_helper.py`
- `connector_suite/config/testing/active-cases.json` (Review-Source-Digest-Refresh via `update-inventory-bindings.py --apply`)
- `connector_suite/modsecurity_connector_tests/test_logical_connector_all_examples.py`: Die Envoy-ext_proc-`all`-Erwartung verzichtet auf die harte `STREAMED`/`streaming`-Anforderung zugunsten eines eigenen Konsistenztests, der während des Übergangs beide Modi akzeptiert, verlangt, dass Envoy-Template und Common-Runtime-Config denselben Modus angeben, den HAProxy-gepufferten Modus an `option http-buffer-request` koppelt und ein absolutes Traefik-Hold-Verzeichnis fordert. Die Framework-CI bleibt gegen den ungeflippten Parent grün; ein Folgender pinnt den Hold, sobald der Parent gelandet ist.
- `connector_suite/modsecurity_connector_ci/checks/documentation/check-logical-connector-example-matrix.py`: Die Envoy-ext_proc-Anforderung je Variante pinnt `request_body_mode=streaming` nicht mehr; ein eigener Konsistenzcheck verlangt, dass gerenderte Vorlage und Common-Runtime-Config je Variante genau einen konsistenten Modus (streaming oder buffered) angeben. Gegen den ungeflippten und den geflippten Parent verifiziert.
- dieses EN/DE-Change-Record-Paar

## Befehle und Ergebnisse


- `bash -n run_envoy_ext_proc_runtime.sh`: sauber.
- `python3 -m py_compile envoy_smoke_helper.py`: sauber.
- `update-inventory-bindings.py --check` vorher: zwei `SOURCE_DIGEST_DRIFT`-Zeilen; `--apply`: `INVENTORY_BINDINGS_UPDATED`.
- `test_envoy_transport_hardening_contract` (unittest, ON_DEMAND_TESTS=1): OK (Probe-Status 403/200/302/200).
- `test_result_migration_regressions`: OK (20 Tests).
- `test_with_crs_no_mrts_runtime`: OK (85 Tests).
- `test_logical_connector_all_examples`: 1 vorbestehender Offline-Fehler (Phrase `never introduces an unsupported \`all\` phase` fehlt in Parent-`examples/README.md`); unverändert reproduziert gegen pristine Parent-Master `04527454` mit unverändertem Pin, also nicht durch diese Änderung verursacht.

## Sicherheitsauswirkung


Die Receipt-Probe erzwingt das Schutzziel der Hold-Policy in Host-Evidenz: ein Phase-2-Deny im BUFFERED-Modus muss das Backend mit null Body-Bytes lassen. STREAMED-Verhalten, Defaults und alle bestehenden Checks bleiben unverändert.

## Dokumentation und Runtime-Evidenz


Keine für BUFFERED: die gepufferte Variante braucht die Parent-Runtime-Config-Änderung und einen echten Host-Lauf, die im Parent-Pull-Request folgen. Die ausgeführten Tests sind Source-/Inhaltsverträge plus lokale Helper-Server-Probes, kein Envoy-Hostverkehr.

## Nicht ausgeführte Prüfungen


Zu dieser Framework-only-Änderung gehört kein echter Envoy-Host-Lauf; der gepufferte Host-Lauf setzt die Parent-Änderung und die gepinnte Envoy-Binärdatei voraus und wird nach der Pin-Kette von der CI ausgeführt.

## Einschränkungen und Restrisiko


## Finaler Diff- und Review-Status


Entwurf zur Review. Nur Framework; keine Parent-Source, keine generierten Berichte, keine Workflow-Änderung.
