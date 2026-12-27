# Die SPOP-Runtime als einzeln kompilierte Module lesen

**Sprache** | [English](CR-20261205-b9-spop-runtime-modules.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261205-b9-spop-runtime-modules |
| UTC-Datum | 2026-12-05 |
| Framework-Basisrevision | `cdb7c6bfc321d4f7cd2ae2cb350c696f10e2e6d2` |

## Motivation und Problemstellung

Review-Punkt B9: Die HAProxy-SPOP-Runtime des Parent (`haproxy_spop_diagnostic_runtime.c`) ist auf 13 private Teile (`haproxy_spop_runtime_<bereich>.h`) verteilt, wird aber weiter als eine Übersetzungseinheit kompiliert. Die Parent-Änderung macht aus den Teilen einzeln kompilierte Module (`haproxy_spop_runtime_<bereich>.c`) mit einem gemeinsamen privaten Header (`haproxy_spop_runtime_internal.h`). Funktionen, die mehrere Module nutzen, verlieren `static`. Das Connector-Makefile nennt die Build-Reihenfolge in einer Zeile, `SPOP_RUNTIME_SOURCES`.

Quellverträge, Harnesses und Rezepte des Frameworks lesen oder inkludieren nur die Hauptdatei oder suchen Definitionen als `static <typ> <name>(`. Gegen das Modullayout sähen sie eine unvollständige Runtime, träfen Prototypen im privaten Header oder fänden gemeinsam genutzte Funktionen nicht. Deshalb muss das Framework das Modullayout lernen, bevor sich der Parent ändert.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den Leser der SPOP-Runtime, die SPOP-Quellverträge und -Harnesses, den nativen Selbsttest-Läufer, das Parser-Fuzz-Rezept, die native Erfassung für SonarQube Cloud und deren Build-Ziel, die i12-Capture-Portierung, die HAProxy-Common-Adoptionsprüfung und die Konfigurationsreferenz. Produktcode, Workflows und Runtime-Evidenz bleiben unverändert. Die Verträge prüfen weiter dieselben SPOP-Grenzen: Frame- und Payload-Parsing, Peer-Isolation, Ressourcenlimits, das Entscheidungslog und die Konfigurationssicherheit.

## Akzeptanzkriterien

- `haproxy_spop_runtime_source.py` liest beide Layouts:
  - Im Teile-Layout ändert sich nichts.
  - Im Modullayout muss die Makefile-Liste zuerst die Hauptdatei und dann genau die Module auf der Platte nennen, jedes einmal. Jede andere Abweichung scheitert geschlossen.
  - Der expandierte Text setzt die Module an die Stelle der Teile, sodass beide Layouts dieselbe Textreihenfolge ergeben. Jeder private Header zählt einmal. Der Text ist eine gültige Übersetzungseinheit.
- Definitionssuchen treffen mit oder ohne `static` und überspringen Prototypen (`definition_index`, `definition_span`, `runtime_file_defining`).
- Harnesses, die private Funktionen brauchen, inkludieren einen erzeugten Unity-Header (`haproxy_spop_runtime_unity.h`) mit Hauptdatei und allen Modulen.
- Gegen Parent-`master` (Teile-Layout) und gegen den Parent mit Modulen liefert jeder SPOP-Test dasselbe Ergebnis.

## Untersuchte Alternativen

- Die Runtime im Parent weiter als eine Übersetzungseinheit kompilieren: Das löst B9 nicht.
- Eine feste Modulliste im Framework: Das bindet das Framework an die Dateinamen des Parent. Die Makefile-Liste ist die einzige Quelle der Build-Reihenfolge, und das Framework prüft sie gegen das Verzeichnis.
- Die gemeinsam genutzten Funktionen über einen Unity-Build im Parent wieder `static` machen: Das verbirgt die Modulschnittstelle vor dem Compiler und vor SonarQube Cloud.

## Implementierungsentscheidung

- `connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py`:
  - `runtime_module_paths`, `runtime_translation_units`, `runtime_unity_includes`, `runtime_unity_header`, `write_runtime_unity_header`;
  - `definition_index`, `definition_span`, `runtime_file_defining`;
  - als Skript aufgerufen, nimmt es keine Pfade: Es liest die Runtime unter `CONNECTOR_ROOT` und gibt den Unity-Header aus. Das Shell-Rezept schreibt die Datei, damit kein Kommandozeilenargument einen Lese- oder Schreibzugriff erreicht (SonarQube Cloud `pythonsecurity:S8707`).
- `connector_native_tests/run.py`: Das Ziel `haproxy-spop-runtime` inkludiert die Module nach der Hauptdatei und bindet sie als Eingaben.
- `check-connector-parser-fuzz.sh` und `prepare-sonar-cfamily.py`: Der SPOP-Fuzzer inkludiert den erzeugten Unity-Header. Die Projektion für SonarQube Cloud schreibt ihn neben `PRODUCT_RUNTIME`. Die Fuzzer-Defines stehen nicht mehr in `compile_unit`, sondern in `parser_fuzz_defines` (`python:S3776`).
- `sonar-native-security/build-target.py`: Die HAProxy-Quellliste folgt `SPOP_RUNTIME_SOURCES`, wenn das Makefile sie deklariert. `spop_runtime_sources` liest diese Liste und lehnt auch eine leere ab; `haproxy_sources` behält seine Komplexität (`python:S3776`).
- `check-haproxy-common-adoption.py` und `connector_config_reference.py`: Definitionssuche mit oder ohne `static`.
- `i12_current_capture.py` und `prepare-haproxy-spop-h2-test-build.py`: Formulierungen für das Modullayout. Der H2-Bundle-Test nennt jetzt die Runtime-Datei, die den Beobachter-Anker enthält. Vorher nannte er die Hauptdatei und scheiterte an Parent-`master`.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`, `ci/checks/analysis/prepare-sonar-cfamily.py`, `ci/provisioning/prepare-haproxy-spop-h2-test-build.py`
- `connector_native_tests/run.py`
- `connector_suite/adapters/haproxy/harness/i12_current_capture.py`
- `connector_suite/fuzz/haproxy_spop_payload_fuzz.c` (nur Kommentar)
- `connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/build-target.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`
- `connector_suite/modsecurity_connector_ci/checks/connectors/haproxy/check-haproxy-common-adoption.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py`
- `connector_suite/modsecurity_connector_tests/`:
  - `haproxy_spop_request_target_test.c`, `haproxy_spop_response_companion_lifetime_test.c`: inkludieren den Unity-Header;
  - `test_haproxy_spop_runtime_source.py`: neue Tests für das Modullayout, die Makefile-Liste, kaputte Layouts und Definitionssuchen;
  - 13 weitere SPOP-Vertragstests: Definitionssuchen und Unity-Includes;
  - `test_haproxy_htx_filter_security_contract` (neu auf `master` mit #247): findet die Hilfsfunktionen der nativen Brücke über `runtime_file_defining` statt über die Teildatei `haproxy_spop_runtime_native_bridge.h`.
- `connector_suite/config/testing/active-cases.json`: Quell-Digests mit `update-inventory-bindings.py --apply` aktualisiert; Aktivierung unverändert.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| `python -P -m unittest test_haproxy_spop_runtime_source` | 0 | 13 Tests OK, einschließlich des Skripts ohne Pfade | `b9spop` (`fwtest/sfnew`, `fwtest/sfold`) |
| `test_sonar_native_ci`, `test_sonar_native_security_mapping`, `test_haproxy_spop_request_target`, `test_haproxy_transaction_contract_binding`, beide Parent-Stände | 0 | OK | `b9spop` (`fwtest/sfnew`, `fwtest/sfold`) |
| `test_sonar_analysis_contract` | 0 | 21 Tests OK | `b9spop` |
| 24 SPOP-Testdateien mit `ON_DEMAND_TESTS=1`, Parent mit Modulen, nach dem Merge von `master` | 1 | 16 Dateien OK; 8 scheitern | `b9spop` (`fwtest/new7`) |
| Dasselbe, Parent-`master` (Teile-Layout) | 1 | dieselben 16 Dateien OK; dieselben 8 scheitern mit denselben 26 Testfällen | `b9spop` (`fwtest/old7`) |
| `connector_native_tests/run.py --target haproxy-spop-runtime`, beide Parent-Stände | 0 | nativer Selbsttest `passed` | `b9spop` (`native/`) |
| `check-connector-parser-fuzz.sh`, `FUZZ_SECONDS=5`, beide Parent-Stände, Rezept schreibt den Unity-Header | 0 | drei Ziele bestanden, `PASS` | `b9spop` (`fuzz-sfnew`, `fuzz-sfold`) |
| `sonar-native-security/build-target.py`, HAProxy-Quellliste | 0 | 60 Quellen mit Modulen, 48 im Teile-Layout | `b9spop` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` nach der Neuerzeugung | 0 | verifiziert, Archiv stimmt | n/a |

## Sicherheitsauswirkung

Zur Laufzeit keine. Ein kaputtes Modullayout (fehlende oder doppelte Liste, zusätzliches oder fehlendes Modul, Hauptdatei nicht zuerst, Link, leere Datei) scheitert geschlossen, statt einen Vertrag nur einen Teil der Runtime lesen zu lassen.

## Dokumentation und Runtime-Evidenz

Der Parent-Pull-Request dokumentiert das Modullayout im README der HAProxy-Quellen und in der Source-Map. Es fand kein Host-Runtime-Lauf statt.

## Nicht ausgeführte Prüfungen

- Die native Erfassung für SonarQube Cloud mit dem Modullayout läuft nach dem Submodul-Update in der Parent-CI.
- Host-Runtime-Läufe mit HAProxy.

## Einschränkungen und Restrisiko

Acht SPOP-Testdateien scheitern mit diesem Framework bereits an Parent-`master`, in beiden Layouts mit denselben Testfällen. Sie prüfen extrahierte Selbsttests oder Quelltexte, die der Parent nicht mehr enthält:

- `test_haproxy_header_validation_contract`
- `test_haproxy_i10_binding_callers`
- `test_haproxy_i12_spop_samples`
- `test_haproxy_i12_spop_wire`
- `test_haproxy_spop_response_timeout_contract`
- `test_native_host_fallback_contract`
- `test_native_request_body_limit_adapter_contract`
- `test_sonar_reliability_contract`

Sie hängen nicht mit dem Modullayout zusammen und bleiben offen.

## Finaler Diff- und Review-Status

Die Layoutregeln des Lesers, die Definitionssuchen und die Unity-Includes gemeinsam prüfen.
