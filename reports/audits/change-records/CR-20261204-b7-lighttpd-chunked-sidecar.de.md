# Chunked Transfer Coding im Stock-lighttpd-Sidecar testen

**Sprache** | [English](CR-20261204-b7-lighttpd-chunked-sidecar.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261204-b7-lighttpd-chunked-sidecar |
| UTC-Datum | 2026-12-04 |
| Framework-Basisrevision | `add6253a79ec90424642e0bee040a6cc7803809d` |

## Motivation und Problemstellung

Review-Punkt B7: Der Stock-lighttpd-Sidecar im Parent lehnt `Transfer-Encoding: chunked` in beide Richtungen ab (Requests mit 400, Upstream-Responses mit 502). Der Betreiber hat entschieden, Chunked Transfer Coding mit Größenlimits umzusetzen. Die Parent-Änderung ergänzt `sidecar_chunked_*`-Helfer, die die extrahierten Sidecar-Funktionen aufrufen.

`native-cfamily-recipes.py` extrahiert für die i10-Aufrufer-Fixture und die native Erfassung für SonarQube Cloud eine geschlossene Liste von Sidecar-Funktionen. Ohne diese Änderung scheitern diese Builds am neuen Parent, weil die extrahierten Aufrufer nicht extrahierte Helfer referenzieren. Auch die On-Demand-Vertragssuite prüft die alte Ablehnung und würde am neuen Parent scheitern.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft das lighttpd-Sidecar-Rezept, die On-Demand-Vertragssuite des Sidecars und den i10-Adaptertest. Produktcode, Workflows und Runtime-Evidenz bleiben unverändert. Die Tests prüfen die Grenze, an der Chunked-Framing nicht ungeprüft zum Upstream oder zum Client gelangen darf: Smuggling-Signale, Trailer, zu lange Zeilen und das Spool-Budget.

## Akzeptanzkriterien

- Das Rezept extrahiert jeden vom Sidecar definierten `sidecar_chunked_*`-Helfer in Quellreihenfolge vor seinen Aufrufern. Ein referenzierter Helfer ohne Definition scheitert weiterhin geschlossen.
- Gegen einen Parent, der Chunked ablehnt, bestehen alle Tests und prüfen die alte Ablehnung; die Whitebox-Tests für den Decoder werden übersprungen.
- Gegen einen Parent mit Decoder prüfen die Tests:
  - Dekodierung, Spooling und Replay mit `Content-Length`;
  - P2 auf dem dekodierten Body;
  - geschlossen scheiternde Framing-Fehler;
  - das Spool-Budget;
  - das neue Framing zum Client mit dem letzten Chunk erst nach P4;
  - keinen letzten Chunk bei Strict-Abbruch oder defektem Upstream-Body;
  - HEAD-Responses.

## Untersuchte Alternativen

Stubs in der Fixture würden die echten Helfer ungeprüft lassen und den Build am alten Parent über ungenutzte Funktionen brechen. Eine feste Helferliste im Rezept würde das Framework an die genauen Parent-Helfernamen binden. Die Präfixregel behält die bestehende Regel bei, dass jeder Helfer geschlossen scheitert.

## Implementierungsentscheidung

- `LIGHTTPD_SIDECAR_CHUNKED_PREFIX = "sidecar_chunked_"`. `lighttpd_parts` sammelt alle referenzierten Namen mit diesem Präfix und fügt ihre Definitionen in Quellreihenfolge vor `sidecar_receive_response_chunk` ein, oder vor `sidecar_read_response_body`, wenn dieser Helfer fehlt.
- Die Vertragssuite erkennt die Decoder-Unterstützung an der Parent-Quelle (`sidecar_chunked_decode`) und prüft den passenden Vertrag.
- Im Test für unsicheres Framing trägt der Chunked-Fall jetzt zusätzlich `Content-Length`. Beide Parent-Stände lehnen ihn mit 400 ab.

## Geänderte Dateien und Tests

- `ci/checks/analysis/native-cfamily-recipes.py`
- `connector_suite/adapters/lighttpd/tests/test_stock_sidecar_contract.py`:
  - neue Whitebox-Tests:
    - `test_chunked_decoder_framing_bounds_and_split_input`
    - `test_chunked_spool_growth_extends_one_reservation`
  - sieben Loopback-Tests; sechs prüfen den Vertrag des jeweiligen Parent, und der Test für fehlerhafte Requests erwartet von beiden Parent-Ständen 400;
  - entfernt: `test_chunked_backend_response_remains_rejected`, ersetzt durch die versionsabhängigen Response-Tests.
- `connector_suite/modsecurity_connector_tests/test_lighttpd_i10_adapter_errors.py`: `test_selected_sidecar_extraction_includes_chunked_helpers`.
- `connector_suite/config/testing/active-cases.json`: Quell-Digests mit `update-inventory-bindings.py --apply` aktualisiert; Aktivierung unverändert.
- `connector_suite/reports/testing/test-selection-archive.generated.json`: neu erzeugt.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzergebnis | Run-ID oder freigegebener Evidence-Pfad |
| --- | --- | --- | --- |
| `ON_DEMAND_TESTS=1 test_stock_sidecar_contract.py -k chunked -k unsafe_framing`, Parent mit Decoder | 0 | 10 Tests OK | `b7chunk` |
| Dasselbe, Parent `master` ohne Decoder | 0 | 10 Tests OK, 2 Whitebox-Tests übersprungen | `b7chunk` |
| `test_stock_sidecar_contract.py` vollständig, Parent mit Decoder | 1 | 75 Tests; nur `test_supplied_argv_profiles_start_as_unprivileged_service_uid` scheitert (4 Subtests). Er scheitert auf `master` mit derselben Meldung (`unsafe sticky directory child` durch den lokalen temporären Pfad); ohne Bezug zu dieser Änderung. | `b7chunk` |
| `ON_DEMAND_TESTS=1 python -P -m unittest modsecurity_connector_tests.test_lighttpd_i10_adapter_errors`, Parent mit Decoder und Parent `master` | 0 | jeweils 14 Tests OK | `b7chunk` |
| Dasselbe mit Framework-`master` (altes Rezept) gegen den Parent mit Decoder | 1 | Der Fixture-Build scheitert: `sidecar_chunked_*` sind implizit deklariert. Das belegt die Abhängigkeit. | `b7chunk` |
| `update-inventory-bindings.py --check`, `update-test-archive.py --check` nach der Neuerzeugung | 0 | verifiziert, Archiv stimmt überein | n/a |

## Sicherheitsauswirkung

Zur Laufzeit keine. Die Tests verlangen geschlossenes Scheitern bei:

- einer Codierung neben einer Länge;
- anderen Codierungen;
- doppelten Feldern;
- Whitespace, nacktem LF oder fehlendem CRLF;
- zu langen Größenzeilen und Größenüberlauf;
- Trailern;
- dem Spool-Budget.

Eine Client-Nachricht ist erst nach P4 vollständig.

## Dokumentation und Runtime-Evidenz

Der Parent-Pull-Request dokumentiert die Chunked-Unterstützung im Sidecar-README. Es fand kein Host-Runtime-Lauf statt.

## Nicht ausgeführte Prüfungen

- Host-Runtime-Läufe mit einem Stock-lighttpd-Backend.
- Die native Erfassung für SonarQube Cloud läuft nach dem Submodul-Update in der Parent-CI.

## Einschränkungen und Restrisiko

`connector_suite/adapters/lighttpd/tests/test_i09_api_returns.py::test_checked_commit_stops_append_eos_and_reentry` scheitert bereits auf Parent-`master`: Das native Modul ruft `mod_msconnector_abort_committed_response` auf, das der Test nicht extrahiert. Das hat keinen Bezug zu dieser Änderung und bleibt offen.

## Finaler Diff- und Review-Status

Die Rezeptregel, die Vertragstests für beide Parent-Stände und den Archiv-Digest gemeinsam prüfen.
