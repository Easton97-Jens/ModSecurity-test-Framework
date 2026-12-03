# HAProxy-SPOP-Runtime als eine Übersetzungseinheit lesen

**Sprache** | [English](CR-20261203-b11-spop-runtime-reader.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-b11-spop-runtime-reader |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `3d7ac0666e924a1cb36118b3efa6a1e93e48c3be` |

## Motivation und Problemstellung

Review-Punkt B11 teilt die 6153 Zeilen lange Parent-Datei `connectors/haproxy/src/haproxy_spop_diagnostic_runtime.c` in dreizehn private Teile `haproxy_spop_runtime_<bereich>.h`. Die Hauptdatei bindet sie in fester Reihenfolge ein. Der Agent bleibt damit eine Übersetzungseinheit mit unveränderter Bindung der Symbole.

Framework-Quellverträge, die HAProxy-Common-Adoptionsprüfung, die Konfigurationsreferenz und der H2-Beobachter lesen oder ändern die Runtime als eine Datei. Nach dem Schnitt sähen sie den Code nicht mehr, der in die Teile gewandert ist.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft Framework-Leser von Parent-Quelltext: 18 Contract-Testmodule, `check-haproxy-common-adoption.py`, `connector_config_reference.py`, den H2-Testbuild-Beobachter und seine Abnahmeprüfung sowie den HAProxy-I12-Current-Capture. Produktcode, Compiler-Flags und Runtime-Harnesses bleiben unverändert.

## Akzeptanzkriterien

Jeder Leser liefert für die heutige Einzeldatei und für das geteilte Layout dasselbe Ergebnis. Ein Teil muss eine reguläre, lesbare, nicht leere Datei sein. Er wird höchstens einmal eingebunden und bindet keinen anderen Teil ein. Mutationstests und der H2-Beobachter ändern genau die Datei, die das Fragment genau einmal enthält.

## Untersuchte Alternativen

Getrennte Übersetzungseinheiten bräuchten exportierte Fassungen der `static`-Funktionen, die White-Box-Tests aufrufen, und jede Prüfung auf `static` würde sich ändern. Alle `haproxy_spop_*`-Dateien nach Namen sortiert zu lesen, verlöre die Include-Reihenfolge, auf der ausschnittbasierte Verträge beruhen.

## Implementierungsentscheidung

`modsecurity_connector_ci/lib/haproxy_spop_runtime_source.py` stellt `read_runtime_source`, `expand_runtime_text`, `runtime_part_paths` und `runtime_file_containing` bereit. Der Leser setzt jeden Teil an seiner Include-Zeile ein. Für eine Einzeldatei gibt er den Text unverändert zurück.

Die Konfigurationsreferenz nennt die Datei, die `config_set` enthält. Nach dem Schnitt verweist die Konfigurationsinventur des Parent daher auf den Konfigurationsteil. Der H2-Beobachter ändert und protokolliert die Datei mit dem Anker für das Owner-Stream-Ende. Der I12-Current-Capture prüft jeden Teil wie die Hauptdatei, überträgt historische Runtime-Deltas auf den eingesetzten Text und schreibt ihn als eine Datei in seine Wegwerfkopie zurück.

## Geänderte Dateien und Tests

- Neu: der Leser und `test_haproxy_spop_runtime_source.py` (8 Fälle, wie andere neue Module on demand).
- Umgestellte Leser: 18 Contract-Testmodule, die Adoptionsprüfung, die Konfigurationsreferenz, `prepare-haproxy-spop-h2-test-build.py`, `haproxy_spop_h2_acceptance.py` sowie `i12_current_capture.py` mit einem neuen Fall in `test_haproxy_i12_current_capture.py`.
- `active-cases.json`: die Quell-Digests von `test_haproxy_i12_spop_wire.py` und `i12_current_capture.py`; `test-selection-archive.generated.json` neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| `python -P -m unittest` von `test_haproxy_spop_runtime_source` und `test_haproxy_i12_current_capture`, gegen den geteilten und den ungeteilten Parent | 0 | je Layout 25 Tests OK | `b11split`, `b11unsplit` |
| HAProxy-Vertragsauswahl (alle `test_haproxy_*`-Module, Native-Host-Fallback, Request-Body-Limit-Adapter, Sonar-Zuverlässigkeit, Konfigurationsreferenz) mit `ON_DEMAND_TESTS=1`: Framework `master` gegen den ungeteilten Parent | 1 | 526 Tests: 31 Failures, 14 Errors, 1 übersprungen. Bestehende Basis; zwei der Errors sind Module, die `pytest` brauchen | `b11-spop-split-20261203` |
| Dieselbe Auswahl, dieser Branch gegen den ungeteilten Parent | 1 | 534 Tests: 31 Failures, 27 Errors, 1 übersprungen | `b11-spop-split-20261203-new-fw-unsplit` |
| Dieselbe Auswahl, dieser Branch gegen den geteilten Parent | 1 | 534 Tests: dieselben 51 fehlschlagenden Tests wie im ungeteilten Lauf | `b11-spop-split-20261203-new-fw-split` |
| `test_haproxy_spop_h2_acceptance` und `test_haproxy_evidence_projection` mit kurzer Run-ID, gegen den geteilten Parent | 0 | 37 Tests OK | `b11s` |
| `update-inventory-bindings.py --check` | 0 | `INVENTORY_BINDINGS_VERIFIED` | n/a |
| `update-test-archive.py --check` nach Neuerzeugung | 0 | Archiv stimmt | n/a |
| Aktiver Runner `--check` gegen den geteilten und den ungeteilten Parent | 0 | PASS | `b11split`, `b11unsplit` |
| Parent `generate-connector-config-reference.py --check` und `check-connector-config-reference.py` gegen den geteilten Parent | 0 | PASS | `b11-spop-split-20261203` |
| Parent `make check-connector-parser-fuzz` mit `ON_DEMAND_TESTS=1` gegen den geteilten Parent | 0 | PASS; 420055 SPOP-Payload-Eingaben | `b11-spop-split-20261203` |
| `make check-bilingual-docs`, `check-doc-links`, `check-change-records` | 0 | PASS | n/a |

Dieser Branch bringt gegenüber `master` 13 Errors hinzu, der geteilte Parent keinen. Elf sind Workflow-Verträge, die die im Parent gepinnte Framework-Revision verlangen; der lokale Lauf nutzt stattdessen diesen Branch. Zwei überschreiten unter dem längeren Run-Verzeichnis die Pfadgrenze für Unix-Sockets und bestehen mit der kurzen Run-ID.

## Sicherheitsauswirkung

Das Produktverhalten bleibt gleich. Der Leser lehnt fehlende, verlinkte, unlesbare, leere, doppelte und verschachtelte Teile ab. Ein Vertrag kann daher nicht still bestehen, wenn er Code nicht gelesen hat.

## Dokumentation und Runtime-Evidenz

Dieser Record deckt Quellverträge und Build-Beobachter ab. Host-Laufzeitnachweise behalten ihre eigene Runner-Bindung.

## Nicht ausgeführte Prüfungen

- Live-Host-Läufe und der H2-Testbuild: Das kompilierte Runtime-Objekt ist unverändert.
- Der HAProxy-I12-Current-Capture `prepare` vollständig: Auf `master` mit dem ungeteilten Parent bricht er schon vor dem Übertragen ab, weil sich das Registry-Objekt `5b7d8fa7…` aus keinem exportierten Baum auflösen lässt. Dieser Fehler besteht schon vor dieser Änderung; der neue Fall deckt das Übertragen auf eine geteilte Runtime ab.
- `test_haproxy_i12_batch` und `test_haproxy_i12_native_sequences` brauchen `pytest`, das lokal fehlt; keines der Module liest die Runtime.

## Einschränkungen und Restrisiko

Der Leser erwartet, dass der Parent das Include-Muster `#include "haproxy_spop_runtime_<bereich>.h"` mit Teilen im selben Verzeichnis beibehält. Ein anderes Layout scheitert laut, statt nur teilweise gelesen zu werden.

## Finaler Diff- und Review-Status

Leser, Unit-Test, umgestellte Leser und Inventar-Digest gemeinsam prüfen.
