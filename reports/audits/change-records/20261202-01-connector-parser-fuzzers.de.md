# Change Record

**Sprache:** [English](20261202-01-connector-parser-fuzzers.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-01-connector-parser-fuzzers |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue oder Pull Request | Framework-Pull-Request für den Branch `claude/b10-parser-fuzzers-20261202` |

## Motivation und Problemstellung

Review-Punkt B10 verlangte Fuzzer für drei Parent-Protokollparser, die nur
beispielbasierte Tests hatten: den HTTP-Parser des Common-Autorisierungsdienstes,
das native Traefik-Engine-Protokoll und die HAProxy-SPOP-Payload-Decoder. Nur
die Common-Header-Hilfen hatten ein libFuzzer-Target.

## Betroffene Komponenten und Sicherheitsgrenzen

- `connector_suite/fuzz/` (drei Targets und ein Seed-Generator)
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh`
- `connector_suite/connector.mk` (On-Demand-Target `check-connector-parser-fuzz`)
- Generator-eigenes Binding in `active-cases.json` und Testauswahl-Archiv

Die Targets lesen die Parent-Quellen des gewählten Connector-Checkouts und
ändern sie nicht. Parent-Gitlink unverändert; MRTS nur lesend.

## Akzeptanzkriterien

- Jedes Target bindet seine Parent-Übersetzungseinheit ein und treibt den
  statischen Parser genau so, wie das Produkt ihn aufruft:
  - `find_header_end`, `parse_request_line`, `parse_header_lines`,
    `prepare_request_body`, `request_uri`, die Duplikatprüfung und
    `request_hostname`;
  - `traefik_engine_parse_begin` und `traefik_engine_parse_response_headers`;
  - `parse_hello_payload` und `parse_notify_payload` / `free_notify_request`.
- Die Builds nutzen `-fsanitize=fuzzer,address,undefined` und `-Werror` und
  linken die gepinnte libModSecurity aus `MODSECURITY_INCLUDE_DIR` und
  `MODSECURITY_LIB_DIR`.
- `make check-connector-parser-fuzz` läuft nur mit `ON_DEMAND_TESTS=1`. Es
  versorgt jedes Target mit gültigen Seeds und lässt jedes `FUZZ_SECONDS` lang
  laufen (Standard 30). Jeder Absturz, Sanitizer-Bericht oder Timeout lässt den
  Lauf scheitern.

## Untersuchte Alternativen

Die Parser zuerst in eigene Module herauszulösen, wurde für diesen Schritt
verworfen. Das würde Parent-Produktcode, die nativen Extraktions-Manifeste und
die Sonar-Build-Rezepte berühren. Das Einbinden der Übersetzungseinheit prüft
den ausgelieferten Code unverändert, wie es `runtime_parallel_transactions_probe.c`
bereits tut.

## Implementierungsentscheidung

Die Traefik- und SPOP-Quellen enthalten `main()`; ihre Builds benennen es mit
`-Dmain=…` um. Die Seeds erzeugt `parser_fuzz_seeds.py` zur Laufzeit; es gibt nur Seed-Namen oder Seed-Bytes auf stdout aus, und der Runner schreibt die Korpusdateien nach Prüfung jedes Namens (Folgeänderung zu SonarCloud `pythonsecurity:S8707`)
(Big-Endian-u16-Framing für Traefik, SPOP-Varints und typisierte Werte), sodass
das Repository keinen binären Korpus enthält. Das RSS-Limit beträgt 2048 MiB,
weil die Targets libModSecurity unter ASan linken.

## Geänderte Dateien und Tests

- `connector_suite/fuzz/http_authorization_request_fuzz.c` (neu)
- `connector_suite/fuzz/traefik_engine_protocol_fuzz.c` (neu)
- `connector_suite/fuzz/haproxy_spop_payload_fuzz.c` (neu)
- `connector_suite/fuzz/parser_fuzz_seeds.py` (neu)
- `connector_suite/modsecurity_connector_ci/checks/common/check-connector-parser-fuzz.sh` (neu)
- `connector_suite/connector.mk`
- `ci/checks/analysis/native-cfamily-recipes.py` und `ci/checks/analysis/prepare-sonar-cfamily.py`:
  die drei Targets kommen mit ihren `*_SOURCE`- und `-Dmain=`-Definitionen ins
  geschlossene native Sonar-Inventar (Folgeänderung nach dem ersten Pull-Request-Lauf)
- `connector_suite/config/testing/active-cases.json`, `connector_suite/reports/testing/test-selection-archive.generated.json` (werkzeuggeneriert)
- `reports/audits/change-records/20261202-01-connector-parser-fuzzers.md` und `.de.md`

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| Jedes Target 60 s gegen Parent-`master` `d056959c`, libModSecurity v3.0.17 | 0 | Autorisierung 1 846 390 Läufe; Traefik 2 224 005 Läufe (cov 340); SPOP 1 186 611 Läufe (cov 620 mit Seeds, 163 ohne); kein Absturz und kein Sanitizer-Bericht | `b10-fuzzers-20261202` |
| `make check-connector-parser-fuzz ON_DEMAND_TESTS=1 FUZZ_SECONDS=20` aus einem Parent-Worktree mit `TEST_ROOT` auf diesem Branch | 0 | alle drei Targets bestanden | `b10-fuzzers-20261202` |
| `shellcheck` auf dem Runner | 0 | sauber | `b10-fuzzers-20261202` |
| Sonar-Native-Compile-Flags (`-std=c17 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fPIC`) für die drei Targets; `native_inventory()` gegen `NATIVE_UNITS` | 0 | alle drei übersetzen; Inventar stimmt (88 Einheiten) | `b10-fuzzers-20261202` |
| `update-inventory-bindings.py --check`, `sync-maintenance-test-views.py --check` (nach `--apply`/`--write`) | 0 | verifiziert | `b10-fuzzers-20261202` |
| `make check-documentation check-github-actions-workflows test-makefile-contract` | 0 | bestanden | `b10-fuzzers-20261202` |
| `make lint` (enthält die CI-Security-Suite) | 2 | zwei Fehler bei Host-Load 24–32: der Test der CRS-Vertragsansichten und der Bootstrap-Test mit FIFO ohne Schreiber. Beide bestehen einzeln wiederholt, auf diesem Branch und auf unverändertem `master` `8d5e702` | `b10-fuzzers-20261202` |
| `make test-ci-security-contract` | 2 | 432 Tests, 1 Fehler: die Zeitgrenze von 1,0 s in `test_pathological_platform_is_rejected_in_linear_time`, die einzeln wiederholt besteht | `b10-fuzzers-20261202` |

## Sicherheitsauswirkung

Keine Produktänderung. Die Targets ergänzen sanitizer-gestützte Abdeckung der
Verarbeitung nicht vertrauenswürdiger Eingaben in drei netzseitigen Protokollen.

## Dokumentation und Runtime-Evidenz

Keine Änderung an Dokumentation für Leser. Die Fuzz-Läufe sind lokale Evidenz
für die Robustheit der Parser über die genannten Laufzeiten, kein Beweis für
die Abwesenheit von Fehlern.

## Nicht ausgeführte Prüfungen

- Keine lange Kampagne über 60 s pro Target hinaus.
- Der Parent-Workflow, der dieses Target täglich ausführt, ist eine eigene
  Parent-Änderung.

## Einschränkungen und Restrisiko

- libModSecurity selbst ist nicht instrumentiert.
- Die Targets decken Payload-Decoder ab, nicht Socket-Framing, Timeouts oder
  die Runtime-Aufrufe nach einem erfolgreichen Parse.

## Finaler Diff- und Review-Status

Gestagter Diff und Whitespace vor dem Commit geprüft; nur Framework-Dateien.
Parent-Gitlink-Disposition: `update_required` nach dem Merge.
