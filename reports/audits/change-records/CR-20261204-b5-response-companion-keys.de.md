# Runtime-Schlüssel des Response-Companion dokumentieren

**Sprache** | [English](CR-20261204-b5-response-companion-keys.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261204-b5-response-companion-keys |
| UTC-Datum | 2026-12-04 |
| Framework-Basisrevision | `6cdc21b25e06a3850e65b970afb3a2330d952e59` |

## Motivation und Problemstellung

Review-Punkt B5 macht die Response-Companion-Registry des Parent konfigurierbar. Drei neue Schlüssel in der `key=value`-Datei der Common Runtime wählen die Limits und die TTL: `response_companion_pending_limit`, `response_companion_total_limit` und `response_companion_ttl`. Die Dienste Envoy ext_authz und Traefik ForwardAuth lesen sie.

`connector_config_reference.py` leitet die dokumentierten Common-Runtime-Schlüssel aus den `strcmp(key, ...)`-Zweigen des Parsers ab. Die Prüfung schlägt fehl, wenn der Parser einen Schlüssel hat, der in `COMMON_DETAILS` fehlt, und umgekehrt. Ohne diese Änderung kann der Parent-Pull-Request `check-connector-config-reference` nicht bestehen. Nur die Schlüssel zu ergänzen, ließe dagegen den aktuellen Parent-`master` scheitern, der sie noch nicht parst.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft nur den Dokumentations-Renderer und sein On-Demand-Testmodul. Produktcode, Harnesses, Workflows und Runtime-Evidenz bleiben unverändert.

## Akzeptanzkriterien

- Mit einem Parent, der die drei Schlüssel parst, dokumentiert die Referenz alle drei auf Englisch und Deutsch mit den Standardwerten 64, 128 und 30000. Jeder Standardwert und jede Grenze wird gegen die Header-Konstante geprüft.
- Mit einem Parent ohne die Schlüssel, etwa dem aktuellen `master`, besteht die Prüfung unverändert.
- Ein Parser mit nur einem Teil der drei Schlüssel scheitert als Parser/Schema-Drift.
- Drift im Header bei einem Standardwert, dem Maximum oder einer TTL-Grenze lässt die Prüfung scheitern.
- Die lighttpd-Referenz führt die Schlüssel nicht auf; lighttpd hat keinen Response-Companion.

## Untersuchte Alternativen

Kommandozeilenoptionen der beiden Dienste kämen ohne Common-Schlüssel aus. Beide Dienste beziehen ihre gesamte Konfiguration aber über `--config` aus der Common-Runtime-Datei. Eine einfache Menge optionaler Schlüssel würde einen Schlüssel ohne die anderen zulassen; die Gruppenregel weist das ab.

## Implementierungsentscheidung

- `COMMON_DETAILS`, `COMMON_OPTION_OVERRIDES` und `GERMAN_TEXT` erhalten die drei Schlüssel. Ihre Standardwerte verweisen auf `common/runtime/msconnector_runtime.h`.
- `COMMON_KEY_GROUPS_INTRODUCED_TOGETHER` enthält Schlüssel, die ein Parent-Parser gemeinsam einführt. Eine Gruppe darf ganz fehlen; eine Teilgruppe ist Drift.
- `assert_response_companion_constants` prüft die Header-Konstanten, sobald der Parser die Schlüssel akzeptiert. `_assert_documented_defaults` prüft die drei Standardwerte, wenn sie vorhanden sind.
- `connector_runtime_keys("lighttpd")` lässt die Response-Companion-Schlüssel aus.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_tests/test_connector_config_reference.py`: drei neue Fälle (Gruppenregel, Zeilen und deutsche Darstellung, Header-Drift); wie das übrige Modul on demand.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_connector_config_reference` gegen den B5-Parent-Branch | 0 | 10 Tests OK | `b5cfg` |
| Dasselbe gegen einen Parent auf `master` `017ba7ff` ohne die Schlüssel | 0 | 10 Tests OK | `b5cfg` |
| Parent `generate-connector-config-reference.py`, danach `make check-connector-config-reference` auf dem B5-Parent-Branch | 0 | PASS, `common=24` | `b5cfg` |
| `check-connector-config-reference.py` gegen den Parent ohne die Schlüssel | 0 | PASS, `common=21` | `b5cfg` |
| `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED` | n/a |
| `update-test-archive.py --check` nach der Neuerzeugung | 0 | Archiv stimmt überein | n/a |
| Sonar-Nachbesserung (nach dem Merge von #236): dieselben Unit-Tests gegen beide Parents, beide Referenzprüfungen, `update-inventory-bindings.py --check`, `update-test-archive.py --check` | 0 | je 10 Tests OK; PASS mit `common=24` und `common=21`; Archiv stimmt überein | `b5sonar` |

SonarQube Cloud meldete nach dem Merge von #236 zwei Funde: python:S1192 für das
Literal `positive decimal count` (jetzt `VALUE_TYPE_POSITIVE_DECIMAL_COUNT`) und
python:S5906 für ein `assertTrue(a <= b)` im neuen Test (jetzt
`assertLessEqual`). Der Folge-Pull-Request ändert keinen gerenderten Text.

## Sicherheitsauswirkung

Zur Laufzeit keine. Die Prüfung sichert zusätzlich die Grenzen, die der Parent für die neuen Schlüssel dokumentiert: Eine geänderte Obergrenze, ein geänderter Standardwert oder eine geänderte TTL-Grenze lässt sie scheitern.

## Dokumentation und Runtime-Evidenz

Der Parent-Pull-Request erzeugt `examples/common/common-connector-configuration(.de).md` und `reports/connector-configuration-inventory.json` mit diesem Renderer neu. Runtime-Evidenz für die Registry ist der Parent-Unit-Test `common/tests/runtime_companion_capacity_test.c`.

## Nicht ausgeführte Prüfungen

Host-Runtime-Läufe: Der Renderer liest nur Quelltext.

## Einschränkungen und Restrisiko

Die Gruppenregel ist eine Übergangsregel. Sobald der Parent-Pin die Schlüssel parst, kann eine spätere Änderung die Gruppe entfernen, damit ein fehlender Schlüssel wieder scheitert.

## Finaler Diff- und Review-Status

Renderer, die drei neuen Testfälle und den Archiv-Digest gemeinsam prüfen.
