# HAProxy-HTX-Harness

**Sprache:** [English](README.md) | Deutsch

HAProxy HTX ist die einzige aktive HAProxy-Integration. Der anfrageseitige
SPOP-/SPOA-Agent, seine Laufzeit, sein Smoke-Runner und sein H2-Adapter wurden
ohne Kompatibilitätsalias entfernt. Frühere Ergebnisse bleiben historisch und
sind keine HTX-Ergebnisse. Die Rust-Migration umfasst neun Profile; die
vollständige Abnahme bleibt bei 0/9.

## Nativer Rust-HTX-Pfad

Der aktuelle Rust-Caller ist
[`connector_native_tests.haproxy_direct_native`](../../../../connector_native_tests/haproxy_direct_native.py).
Er wählt `CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native` und verwendet den
Rust-HTX-Filter des Parents, Core Runtime und modsecurity-rs auf der ursprünglichen
nativen Transaktion. Sein begrenzter HTTP/1-Pfad nutzt `nbthread 1` und Off/Safe;
er startet weder einen anfrageseitigen Agenten noch einen MRC1-Dienst.

Im Parent-Checkout bleiben diese Make-Ziele erhalten:

- `make -C connectors/haproxy build-htx-overlay`: ruft den nativen Rust-Builder
  mit explizitem `HAPROXY_HTX_SOURCE_DIR`, `HAPROXY_HTX_ARCHIVE` und externen
  Buildwurzeln auf. `build-starter` ist ein Alias für diesen Build.
- `make -C connectors/haproxy check-htx-overlay` und `test-htx-overlay`: Quell-
  und Helperprüfungen; `self-test` wählt Letzteres. Diese Prüfungen belegen
  keinen echten Hostlauf.
- `make -C connectors/haproxy runtime-smoke-haproxy-htx`: verwendet den fertigen
  `HAPROXY_HTX_BUILD_REVIEW`, dessen `HAPROXY_HTX_BUILD_REVIEW_SHA256` und
  `MODSECURITY_VERSION`; native Ausführung verlangt `ON_DEMAND_TESTS=1`.

Der Build enthält stets die direkte native Engine. Geprüfte Quell-/Archiv-,
Compiler-, native SDK-, Host- und Staticlib-Identitäten müssen zum gewählten
Lauf passen. Verwende den Framework-eigenen Python, explizite Parent-/Framework-
Revisionen sowie externe Cargo-, Beleg- und temporäre Wurzeln gemäß der
[Anleitung der nativen Pfade](../../../../connector_native_tests/README.de.md).
Im Framework-Checkout mit bereits ausgewähltem Kontext:

```sh
ON_DEMAND_TESTS=1 CONNECTOR_TEST_PROFILE=haproxy-rust-htx-direct-native \
  "$PYTHON" -B -P -m connector_native_tests.haproxy_direct_native \
  --haproxy-build-review "$HAPROXY_BUILD_REVIEW" \
  --haproxy-build-review-sha256 "$HAPROXY_BUILD_REVIEW_SHA256" \
  --modsecurity-version "$MODSECURITY_VERSION"
```

Ein Build, das Laden einer Konfiguration, ein Helpertest oder eine fehlende
Voraussetzung ist keine Hostlaufzeit-Abnahme. Generische alte HAProxy-Stage- und
Matrix-Einstiege können diesen quellgebundenen nativen Pfad nicht ersetzen.

## Gemeinsame YAML- und Originalfälle

Das Framework besitzt den [gemeinsamen YAML-Korpus](../../../../tests/cases/)
und den [Fallrunner](../../../../tests/runners/case_cli.py). Der getrennte Caller
[`haproxy_catalog`](../../../../connector_native_tests/haproxy_catalog.py)
führt die zwei bestehenden P1-Fälle `deny_header_marker_403.yaml` und
`deny_with_alternative_status.yaml` mit ursprünglichen Regeln, Anfragen und
Erwartungen aus. Er verlangt dieselbe native Buildprüfung, dasselbe SDK und den
expliziten Kontext des direkten Pfads sowie wiederholte `--case`-Argumente und
`ON_DEMAND_TESTS=1`. Er prüft Clientstatus 403/429, ursprüngliche Audit-Regel-IDs
und Meldungen, Transaktionszuordnung und normalen Cleanup. Er macht weder den
gesamten Korpus noch ein altes No-CRS-/CRS-Ergebnis zu einer bestandenen HTX-Matrix.

## Expliziter HTX-H2-Spezialpfad

Die erhaltene H2-CLI ist
[`haproxy_h2_acceptance.py`](haproxy_h2_acceptance.py) mit der Bundle-Identität
`haproxy_htx_h2`. Sie verlangt ein eigenes kompatibles vorbereitetes Buildmanifest
sowie Quell-/Laufidentitäten. Dieses Manifest hat einen anderen Vertrag als die
Buildprüfung des direkten Rust-Pfads; kein Ergebnis qualifiziert die andere Route.

Im Framework-Checkout nach Auswahl dieses Spezialkontexts:

```sh
"$PYTHON" connector_suite/adapters/haproxy/harness/haproxy_h2_acceptance.py \
  --connector-root "$CONNECTOR_ROOT" \
  --framework-root "$TEST_ROOT" \
  --runtime-root "$HAPROXY_H2_RUNTIME_ROOT" \
  --build-manifest "$HAPROXY_H2_BUILD_MANIFEST" \
  --run-id "$RUN_ID"
```

Ohne `--case` wählt die CLI zwölf Spezialfälle: `allow`, `phase1`, `phase2`,
`phase3`, `phase4_safe`, `phase4_strict`, `client_cancel`, `upstream_reset`,
`phase4_off`, `limit_reject`, `limit_high_control` und `limit_mime_control`.
Das ist eine Fallauswahl und keine Behauptung, dass der aktuelle Rust-Filter alle
zwölf besteht. Sie ergänzt keine Fälle im Standardinventar.

Eine explizite `--case`-Auswahl ist ein Teilnachweis. Ausgewählte Originale können
bestehen, während `complete_profile` weiterhin false bleibt. Der Validator
[`haproxy_h2_bundle`](../../../../modsecurity_test_framework/haproxy_h2_bundle.py)
öffnet ursprüngliche Belege erneut, prüft Hashes sowie Quell-/Laufidentität und
berechnet die Ergebnisse neu. Alle zwölf sind mit `--require-complete-profile`
oder `required_cases=CASES` zu verlangen; ein fehlender Pflichtfall lässt die
Prüfung scheitern. `catalog_promotion` bleibt `not_performed`. Das native
HTX-Bundle verlangt keinen Companion-Socket.

P2-Belege binden tatsächlich gesendete Bytes an native Regel-/Phasenentscheidung
und EOS; Clientbytes allein belegen keine nativen Inspektionszähler. Gesunde
P4-Belege verlangen die erwarteten Regelmatches und genau eine vollständige
native Phasenbeobachtung. Engineentscheidungen, Hostaktionen, Client-/Stream-
Wirkungen und Cleanup bleiben getrennte Beobachtungen; ein Snapshot allein
belegt keine Hostaktion.

## Gemeinsame MRC1- und Response-Companion-Verträge

Erhaltener HTX-Observer, gemeinsame Bindung und die Core-MRC1-Response-Companion-
Schnittstelle sind vom entfernten Anfragetransport getrennt. Eine explizit
gewählte Companion-Konfiguration benötigt weiter einen kompatiblen privaten
Producer, den gültigen ursprünglichen Core-Kontext/-Handle und passende
Owner-Credentials. Fehlender Owner oder Producer aktiviert keinen anderen
Transport. Der direkte Rust-Pfad oben startet keinen solchen Dienst; native
HTX-H2-Belege sind kein Companion-Nachweis.

Für passende Companion-Verbraucher verlangt der typisierte Body-Limit-Pfad
wirkliches natives Owner-EOS, die Zielstream-Aktion des Hosts und ursprüngliche
Client-/Streambeobachtungen. Ein erfundener Common-BODY_LIMIT-Eintrag ersetzt
diesen Nachweis nicht. Gemeinsame Ownership- und Einmal-Cleanup-Vorgaben bleiben
bestehen.

## Historisches HTX-H2-Ergebnis

Das aufgezeichnete Paar Parent `d8b629e135d8090ce4130b61bbf05a7a8f6e3162` /
Framework `15dfb99ed7bb8294e4bf2872b7e7da8b288de61a` erzeugte
`h2-htx-dec12-06`: Zwölf native HTX-Profilfälle und die getrennte erneute
Bundle-Prüfung bestanden mit `complete_profile=true`. Das HTX-Bundle-Receipt
lautet `02f62d7984cc63735648ea976a31860e550cc8489a8e93c967700c5ae88feb52`.

Dieses Ergebnis qualifiziert ausschließlich das historische Quellpaar und den
ausgewählten Build. Es liefert keine aktuelle Rust-HTX-H2-, Vollprofil-, Matrix-
oder PR-Gate-Abnahme. Frühere SPOP-Ergebnisse werden weder übertragen noch
umbenannt. Jeder spätere Stand benötigt eigene passende Hostbelege und Gates;
die vollständige Migrationsabnahme bleibt bei 0/9.
