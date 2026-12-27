# Change Record: CR-20261214-traefik-crs-hold

**Sprache:** [English](CR-20261214-traefik-crs-hold.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-traefik-crs-hold |
| UTC | 2026-12-14 |
| Framework-Basis | `5cb133c` (master nach #297) |

## Motivation und Problemstellung

Die with-CRS/no-MRTS-Traefik-Zelle läuft die native Middleware-Route als Blocking-Profil, hat aber kein `requestHoldDirectory` gestaged; die Zelle übte daher weiterhin das gestreamte Request-Body-Forwarding und nie den Hold-Pfad der Request-Body-Hold-Policy.

## Betroffene Komponenten und Sicherheitsgrenzen

`modsecurity_test_framework/traefik_native_config_snapshot.py` (optionales `requestHoldDirectory` in der gerenderten dynamischen Konfiguration und im Context-Contract) und `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py` (nur-CRS-Bereitstellung des Hold-Verzeichnisses). Sicherheitsgrenze: der von der wiederkehrenden CRS-Zelle ausgeübte Phase-2-Hold; No-CRS-Diagnoseläufe bleiben unverändert, und die Middleware scheitert bei Hold-Kapazitäts- oder Spool-Fehlern weiterhin fail-closed.

## Akzeptanzkriterien

Bei `MSCONNECTOR_CRS_RUNTIME=1` stellt die native Runtime-Harness ein privates `request-hold`-Verzeichnis (0700) unter dem laufscoped Runtime-Root bereit, rendert `requestHoldDirectory` in die erzeugte dynamische Konfiguration, und der Native-Config-Snapshot validiert und zeichnet es auf. Ohne CRS-Flag ändert sich nichts: kein Hold-Verzeichnis, keine gerenderte Option.

## Untersuchte Alternativen

Das bedingungslose Rendern des Holds wurde abgelehnt: Die No-CRS-Diagnoseläufe müssen weiterhin den Streaming-Pfad ausüben können, und der Hold verlangt die operator-sichtbare private Verzeichnisbereitstellung, die nur die CRS-Zelle vornimmt.

## Implementierungsentscheidung

Nur-CRS-Bereitstellung in der Harness plus optionales Snapshot-Feld mit strenger Validierung (absoluter Pfad, fester Blattname `request-hold`), sodass der Snapshot-Contract weiterhin die erzeugte Konfiguration Byte für Byte belegt.

## Geänderte Dateien und Tests

- `modsecurity_test_framework/traefik_native_config_snapshot.py`
- `connector_suite/adapters/traefik/scripts/runtime_native_smoke.py`
- `connector_suite/config/testing/active-cases.json` (Digest-Refresh)
- dieses EN/DE-Change-Record-Paar

## Befehle und Ergebnisse

- `python3 -m py_compile` über beide geänderten Quellen: sauber.
- `test_stage_traefik_runtime_artifacts` (unittest, ON_DEMAND_TESTS=1): OK, 19 Tests.
- `test_logical_connector_all_examples`: 12 von 13 bestanden; der Einzel fehler ist der vorbestehende Offline-Fehler der Parent-README-Phrase, unverändert reproduziert gegen pristine Parent-Master.
- `update-inventory-bindings.py --apply`: `INVENTORY_BINDINGS_UPDATED`.
- Change-Record-Contract: PASS.

## Sicherheitsauswirkung

Der wiederkehrende CRS-Pfad übt jetzt den Hold aus: Ein CRS-Phase-2-Deny schließt die Inspektion ab, bevor die Middleware den Anwendungshandler aufruft, sodass keine Request-Body-Bytes den Upstream erreichen. Hold-Kapazitäts- und Spool-Fehler bleiben fail-closed statt eines Streaming-Fallbacks.

## Dokumentation und Runtime-Evidenz

Der echte gepufferte Traefik-CRS-Zellenlauf erfolgt in der CI nach dem Merge und dem Parent-Pin-Vorrücken. Keine Parent-Quellcode-Änderung gehört zu diesem Record; ein Host-Lauf wurde lokal nicht ausgeführt (dafür ist die gepinnte Traefik-Binärdatei nötig).

## Nicht ausgeführte Prüfungen

Kein lokaler Traefik-Host-Lauf und keine Framework-Matrix; die Parent-CI-CRS-Zelle validiert die Änderung nach der Pin-Kette.

## Einschränkungen und Restrisiko

Das Hold-Verzeichnis wird ohne Speicherquote unter dem laufscoped Root angelegt; die CRS-Smoke-Bodies sind klein. Die Middleware lehnt Protokoll-Upgrades und CONNECT im Hold-Modus ab, was die CRS-Fälle nicht nutzen. Eine eigene Upstream-Receipt-Assertion für die Traefik-CRS-Zelle (wie die Envoy-Receipt-Probe) bleibt Folgearbeit.

## Finaler Diff- und Review-Status

Entwurf zur Review. Nur Framework.
