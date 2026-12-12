# Die Common-Runtime als einzeln kompilierte Module lesen

**Sprache** | [English](CR-20261212-b9-runtime-modules.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261212-b9-runtime-modules |
| UTC-Datum | 2026-12-12 |
| Framework-Basisrevision | `275c016859c9b154d2a889d7db0ac8aa0a544fa9` |

## Motivation und Problemstellung

Review-Punkt B9, zweiter Teil: Die Common-Runtime des Parents
(`common/runtime/msconnector_runtime.c`, 5.218 Zeilen) wird als eine
Übersetzungseinheit kompiliert. Die Parent-Änderung teilt sie in eine
Hauptdatei und acht Module (`msconnector_runtime_<area>.c`) mit gemeinsamem
privaten Header (`msconnector_runtime_internal.h`); 37 Funktionen, die
mehrere Module aufrufen, verlieren `static` und erhalten Prototypen mit
versteckter Sichtbarkeit.

Framework-Quellverträge, Harnesses und Rezepte lesen oder kompilieren nur
die Hauptdatei oder suchen Definitionen als `static <Typ> <name>(`. Gegen
das Modul-Layout würden sie eine unvollständige Runtime sehen,
Linkfehler bekommen oder gemeinsame Funktionen verpassen. Das Framework
muss das Modul-Layout also lernen, bevor der Parent ändert.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung ergänzt einen Common-Runtime-Leser neben dem SPOP-Leser und
stellt jeden Common-Consumer darauf um: die SonarQube-Cloud-Native-Erfassung
und ihr Build-Ziel, das Parser-Fuzz-Rezept, die
Lighttpd-Stock-/Diagnose-/Qualifizierungswerkzeuge, die HAProxy- und
Apache-i12-Captures und -Azeptanznachweise, die Extraktion der
Konfigurationsreferenz und die Common-Vertragstests. Produktcode,
Workflows und Laufzeitnachweise bleiben unverändert. Die Verträge prüfen
weiter dieselben Common-Grenzen: Native-Entscheidungen Fail-closed,
Ereignisintegrität, Capability-Lebensdauer der Response-Companions,
Body-Limit-Zurückweisung, vertraute Provenienz und Transaktionsvertrag.

## Akzeptanzkriterien

- `common_runtime_source.py` liest beide Layouts:
  - Im Ein-Datei-Layout ändert sich nichts.
  - Im Modul-Layout muss der führende Kommentar der Hauptdatei genau die
    Module auf dem Datenträger nennen, in Quellreihenfolge. Eine
    Ein-Datei-Kopie des erweiterten Texts (Liste erhalten, privater Include
    fehlt) bleibt ein gültiges Ein-Datei-Layout; eine Hauptdatei, die
    Module nennt und den privaten Include enthält, während die Module
    fehlen, scheitert abweisend.
  - Der erweiterte Text setzt den privaten Header an das Include der
    Hauptdatei und hängt die Module in Quellreihenfolge an; beide Layouts
    ergeben dieselbe Funktionsreihenfolge.
- Definitionssuchen matchen mit und ohne `static` und überspringen
  Prototypen (`definition_index`, `runtime_file_defining`,
  `runtime_file_containing`).
- Harnesses, die die ganze Runtime brauchen, binden einen generierten
  Unity-Header (`msconnector_runtime_unity.h`) mit Hauptdatei und allen
  Modulen ein; der Parallel-Transaktions-Probe und die SonarQube-Cloud-
  Projektion nutzen ihn.
- Mutationstools bearbeiten die eine Übersetzungseinheit, die ein Fragment
  hält (`runtime_file_containing`).
- Empfangs-Digests decken jeden Runtime-Teil in Teile-Reihenfolge ab
  (`runtime_receipt_bytes`); im Ein-Datei-Layout ist das genau die eine
  Datei.
- Gegen Parent-`master` (eine Datei) und gegen den Parent mit Modulen
  liefert jeder Framework-Test dasselbe Ergebnis.

## Untersuchte Alternativen

- Die Common-Runtime im Parent weiter als eine Übersetzungseinheit
  kompilieren: löst B9 nicht.
- Eine feste Modulliste im Framework: koppelt das Framework an
  Parent-Dateinamen. Die dokumentierte Liste der Hauptdatei ist die einzige
  Quelle der Modulreihenfolge; das Framework gleicht sie mit dem
  Verzeichnis ab.
- Mutationstools den erweiterten Text patchen und als eine Datei
  zurückschreiben lassen: würde die Modulgrenzen umschreiben und die
  Kompilierung pro Datei in den Diagnose-Builds verlieren.

## Implementierungsentscheidung

- `connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py`
  (neu): layoutagnostischer Leser mit `runtime_module_paths`,
  `runtime_translation_units`, `runtime_source_names`,
  `runtime_unity_includes`, `runtime_unity_header`,
  `write_runtime_unity_header`, `definition_index`,
  `runtime_file_defining`, `runtime_file_containing`,
  `runtime_receipt_bytes` und `expand_runtime_text`; als Skript gibt er den
  Unity-Header unter `CONNECTOR_ROOT` aus und nimmt keine Pfade
  (S8707-Muster des SPOP-Lesers).
- Textverträge (`test_connector_config_reference`,
  `test_event_runtime_security_contract`,
  `test_haproxy_modsecurity_resolver`, `test_i09_*`,
  `test_modsecurity_request_body_limit_status_contract`, `test_native_*`,
  `test_remote_rules_disabled`, `test_request_body_none_phase2`,
  `test_runtime_*`, `test_traefik_*`,
  `test_reported_security_regressions`, `test_lighttpd_*`,
  `test_phase4_all_connector_budget`, `test_stock_sidecar_contract`,
  `check-common-sdk-contract.py`, `check-remaining-connectors-*.py`,
  `connector_config_reference.py`) lesen den erweiterten Text.
- Typen-Schnitte enden an der gemeinsamen Aufzählung
  (`RUNTIME_EVENT_DROPPED = 2`) statt an `static void set_text_error`; die
  Legacy-Erkennung des Event-Locks matcht mit und ohne `static`.
- Kompilierstellen (`check-connector-parser-fuzz.sh`,
  `test_haproxy_i10_binding_callers`, `test_engine_response_limits`,
  Lighttpd-Listen in `sonar-native-security/build-target.py`,
  `build_runtime_begin_smoke.py`, `stock_capture.py`,
  `stock_link_variant.py`, `test_i12_metadata_recipe_boundaries`)
  kompilieren jede Übersetzungseinheit per Glob oder
  `runtime_source_names`.
- `prepare-sonar-cfamily.py` und `native-cfamily-recipes.py`: der
  Parallel-Transaktions-Probe bindet den projizierten
  `msconnector_runtime_unity.h` ein; ein
  `common_runtime_unity_includes`-Rezept spiegelt das SPOP-Rezept.
- Lighttpd-Diagnosemaschinerie: `diagnostic_fault_capture.py` bearbeitet
  Fragmente in ihren haltenden Einheiten, gibt jeder bearbeiteten Einheit
  genau die Observer-Header ihrer injizierten Aufrufe und strippt je
  Einheit; `diagnostic_native.py` schreibt die Feature-Makros an die erste
  Präprozessorzeile jeder Einheit (hinter dem Modullisten-Kommentar) und
  den Boundary-Fault-Header in die Needle-Einheiten;
  `patched_faults.h`-Hooks sind `static inline`, damit mehrere Einheiten
  sie einbinden können; `diagnostic_configuration.py` liest den erweiterten
  Text und nennt die haltende Einheit als Nachweis.
- Synthetische Fixtures und wegwerfbare Kopien tragen jeden Runtime-Teil
  (`test_lighttpd_i12_offline_preparation`,
  `test_lighttpd_i12_diagnostic_fault_capture`).
- `i12_current_capture.py` (HAProxy) und der Apache-i12-Azeptanznachweis
  zählen die Runtime-Einheiten als Produktquellen auf.
- `stock_failed_constructor.py` nennt die Einheit, die die kompilierten
  Begin-Symbole hält.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`,
  `ci/checks/analysis/prepare-sonar-cfamily.py`
- `connector_suite/adapters/haproxy/harness/i12_current_capture.py`
- `connector_suite/adapters/lighttpd/build/build_runtime_begin_smoke.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`
- `connector_suite/modsecurity_connector_ci/checks/analysis/sonar-native-security/build-target.py`
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`,
  `check-common-sdk-contract.py`
- `connector_suite/modsecurity_connector_ci/checks/connectors/all/check-remaining-connectors-common-adoption.py`,
  `check-remaining-connectors-host-integration.py`
- `connector_suite/modsecurity_connector_ci/checks/documentation/connector_config_reference.py`
- `connector_suite/modsecurity_connector_ci/lib/common_runtime_source.py` (neu)
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/i12/lighttpd/`:
  `diagnostic_configuration.py`, `diagnostic_fault_capture.py`,
  `diagnostic_native.py`, `patched_faults.h`, `stock_capture.py`,
  `stock_failed_constructor.py`, `stock_link_variant.py`
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/apache-i12/acceptance/cases.py`
- `connector_suite/modsecurity_connector_tests/`: `test_common_runtime_source.py`
  (neu, 8 Tests) und 26 Vertrags-/Harness-Testdateien auf den Leser oder
  die Einheitenlisten umgestellt
- `tests/security_regression/test_sonar_analysis_contract.py`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kompaktes Ergebnis | Run-ID oder Nachweispfad |
| --- | --- | --- | --- |
| `python -P -m unittest test_common_runtime_source` | 0 | 8 Tests OK, beide Layouts und Unity-CLI | `b9rt` |
| 87 Framework-Testdateien mit `ON_DEMAND_TESTS=1`, Parent-`master` (eine Datei) | 1 | 44 Dateien OK; 43 scheitern mit der bekannten Umgebungsliste | `b9rt` (`fwtest/verify-old`) |
| Dasselbe, Parent mit Modulen | 1 | 44 Dateien OK; dieselben 43 mit denselben Fällen | `b9rt` (`fwtest/verify-new`) |
| Vergleich der Fehlermengen alt gegen neu | 0 | identische Fehlermengen, kein layoutbedingter Unterschied | `b9rt` |
| Alle 16 Dateien, die vor der Anpassung nur im Modul-Layout scheiterten | 0 | OK gegen den Parent im Modul-Layout | `b9rt` (`verify/`) |
| Parent-seitige Builds und Unit-/Concurrency-Tests im Modul-Layout | 0 | siehe Parent-Change-Record | `b9rt` |

## Sicherheitsauswirkung

Keines zur Laufzeit. Ein defektes Modul-Layout (Modul genannt, aber fehlend;
Modul vorhanden, aber ungenannt; privater Header fehlt; leere Datei;
symlinkter Teil) scheitert abweisend, statt dass ein Vertrag oder Harness
einen Teil der Runtime kompiliert oder liest. Versteckte Sichtbarkeit hält
die 37 gemeinsamen Funktionen aus den dynamischen Symboltabellen der
Connectoren; die exportierte Oberfläche ist byteidentisch zum
Ein-Datei-Build.

## Dokumentation und Runtime-Evidenz

Der Parent-Pull-Request dokumentiert das Modul-Layout im Common-README und
in der Quellkarte. In dieser Framework-Änderung lief kein Host-Laufzeitlauf.

## Nicht ausgeführte Prüfungen

- Die SonarQube-Cloud-Native-Erfassung mit dem Modul-Layout läuft in der
  Parent-CI nach dem Submodul-Update.
- Der versiegelte Traefik-i12-Capture-Vertrag pinnt Inhalts-Digests der
  aktuellen Runtime-Datei; er muss nach dem Parent-Flip über die
  Capture-Pipeline neu generiert werden. Dasselbe gilt für den
  Current-Source-Identitäts-Pin des Envoy-i12-Inventars.
- Host-Laufzeitläufe mit lighttpd oder HAProxy.

## Einschränkungen und Restrisiko

Dreiundvierzig Framework-Testdateien scheitern auf Parent-`master` mit
diesem Framework, in beiden Layouts identisch mit denselben Testfällen.
Das ist die bekannte Umgebungsmenge dieser Maschine und Pipeline
(Netzwerk-Downloads, Sonar-Grenz-Fixtures, lastempfindliche Zeitläufe und
die beiden SPOP-Dateien, die auf ihren Parent-Change warten).
`test_phase4_all_connector_budget` behält seine bereits bestehende
veraltete Zusicherung (`SIZE_MAX -
transaction->response_body.bytes_seen`), unverändert auf `master`.

## Finaler Diff- und Review-Status

- Eine Vertragserwartung änderte nur den Wortlaut dort, wo der Runtime-Pfad
  in den projizierten Unity-Header wandert (`test_sonar_analysis_contract`).
- Die `.i12-disposable-source-copy`-Semantik bleibt unverändert; die
  Kopien tragen nun die vollständige Runtime-Teilemenge.
