# Change Record: CR-20261214-envoy-crs-buffered-cell

**Sprache:** [English](CR-20261214-envoy-crs-buffered-cell.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-envoy-crs-buffered-cell |
| UTC | 2026-12-14 |
| Framework-Basis | `d50668c` (master nach #294) |

## Motivation und Problemstellung

Die with-CRS/no-MRTS-Envoy-Zelle läuft die ext_proc-Route als Blocking-Profil, übte aber weiterhin das gestreamte Request-Body-Forwarding; die Receipt-Probe der Request-Body-Hold-Policy wurde dadurch vom wiederkehrenden CI-Pfad nie ausgeübt.

## Betroffene Komponenten und Sicherheitsgrenzen

Betroffen ist der with-CRS/no-MRTS-Envoy-Laufzeitpfad im Lifecycle-Runner. Sicherheitsgrenze: die von der wiederkehrenden CRS-Zelle ausgeübte Phase-2-Hold-Garantie; das STREAMED-Verhalten bleibt über den expliziten Override erreichbar.

## Akzeptanzkriterien

Die with-CRS/no-MRTS-Envoy-Runtime defaultet auf `ENVOY_EXT_PROC_REQUEST_BODY_MODE=BUFFERED`, sofern ein Aufrufer sie nicht explizit setzt; die Zelle rendert damit Envoys gepufferten Request-Body-Modus, teilt der Common-Runtime `request_body_mode=buffered` mit und führt die Phase-2-Deny-Receipt-Probe aus, deren Upstream-Marker abwesend bleiben muss. Traefik und lighttpd bleiben unverändert.

## Untersuchte Alternativen

Die Traefik-CRS-Zelle im selben Zug auf den Hold umzustellen wurde abgelehnt: das native Staging braucht zuerst einen eigenen `requestHoldDirectory`-Bereitstellungs-Knopf in der Harness; das folgt als eigene Änderung. Die NGINX-CI-Lane auf das vorhandene `h1-h2`-Profil umzustellen wurde ebenfalls abgelehnt, weil der Profilwechsel die Fallauswahl ändert und zuerst einen echten lokalen Lauf zur Validierung braucht.

## Implementierungsentscheidung

Ein bedingter Export in `run-with-crs-no-mrts.sh` an der einzigen Stelle, die jeder Envoy-with-CRS/no-MRTS-Lauf passiert; Harness und Runtime-Config-Skript verstehen den Modus bereits (Framework #289/#295, Parent #559).

## Befehle und Ergebnisse

- `bash -n connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-with-crs-no-mrts.sh`: sauber.
- `update-inventory-bindings.py --apply`: `INVENTORY_BINDINGS_UPDATED`.
- Change-Record-Contract: PASS nach Vorlagenangleichung.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-with-crs-no-mrts.sh`
- `connector_suite/config/testing/active-cases.json` (Digest-Refresh)
- dieses EN/DE-Change-Record-Paar

Checks: `bash -n` sauber; `update-inventory-bindings.py --apply` verifiziert. Der echte gepufferte CRS-Zellenlauf erfolgt in der CI nach dem Merge.

## Sicherheitsauswirkung

Der wiederkehrende CRS-Pfad belegt jetzt, dass ein CRS-Phase-2-Deny das Backend mit null Request-Body-Bytes lässt. Das STREAMED-Verhalten bleibt über den expliziten Env-Override erreichbar.

## Dokumentation und Runtime-Evidence

Zu diesem Framework-only-Change gehört kein Host-Lauf; der gepufferte CRS-Zellenlauf wird nach der Pin-Kette von der CI ausgeübt. Keine Parent-Quellcode-Änderung in diesem Record.

## Nicht ausgeführte Prüfungen

Kein lokaler Envoy-Host-Lauf und keine Framework-Matrix; die Parent-CI-CRS-Zelle validiert die Änderung nach dem Pin-Vorrücken.

## Einschränkungen und Restrisiko

Ein übermäßig großer CRS-Body könnte an Envoys Puffergrenzen stoßen; der CRS-Smoke-Body ist klein, und der Lauf belegt in beiden Fällen das Fail-closed-Verhalten. Der Streamed-Diagnosepfad bleibt über den expliziten Env-Override verfügbar.

## Finaler Diff- und Review-Status

Entwurf zur Review. Nur Framework.
