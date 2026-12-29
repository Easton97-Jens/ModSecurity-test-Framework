# HAProxy-Harness

**Sprache:** [English](README.md) | Deutsch

> Der Connector enthält die SPOA/SPOP-Laufzeit und den Response-Companion nicht
> mehr. Der einzige aktuelle HAProxy-Weg ist der HTX-Filter im Prozess
> (`full-lifecycle-haproxy-htx`). Die SPOA/SPOP-Befehle, Zähler und Receipts
> unten sind historisch und mit dem aktuellen Connector nicht wiederholbar.

Status: Framework-Live-YAML-Laufzeit-Einstiegspunkt
Laufzeitstatus: Live-Anfrage-seitige YAML-Ausführung über HAProxy, SPOA/SPOP,
und libmodsecurity. Aktuelle Beweise:
Kein CRS `46 PASS / 0 FAIL / 8 BLOCKED`; Mit-CRS
`48 PASS / 0 FAIL / 7 BLOCKED`.

`run_haproxy_smoke.sh` ist als konnektorseitiger Einstiegspunkt für das Framework vorhanden
Laufzeitrauchläufer. Es listet freigegebene YAML-Fälle mit `case_cli.py` auf.
materialisiert jeden ausgewählten Fall, startet den lokalen HAProxy und die SPOP-Laufzeit live,
und ein lokales Backend sendet die Case-Curl-Anfrage über HAProxy und bestätigt die
beobachteter Status, schreibt pro Fall `result.json`, hängt an
`haproxy-results.jsonl` und gibt den Standard aus
`{ "haproxy": { "summary": ..., "cases": ... } }` Zusammenfassung JSON.

Der Full-Lifecycle-Dispatcher verwendet diesen SPOA/SPOP bewusst nicht wieder
Kompatibilitäts-Einstiegspunkt. Es ruft `runtime-smoke-haproxy-htx` auf
`full-lifecycle-haproxy-htx`, das einen Einweg-gepatchten Framework-synchronisierten HAProxy erstellt
Arbeitsbaum und wählt nur `filter modsecurity-htx` aus. Es lädt die Frameworks
kanonische No-CRS-Regeln und verwendet echte Host-Socket-Anfragen: P1-Regel `1100001`
gibt 403 zurück, die P1-Regel `1100002` gibt 429 zurück und die P3-Regel `1100201` gibt 403 zurück
nachdem eine Upstream-Reaktion beobachtet wurde. P2/P4 bleiben nutzlastfreier Host
Nur Beobachtungen. Der Harness schreibt rohe, begrenzte Host-Beweise separat
von Metadatenereignissen und behält `capability_promotion=not_permitted`; das ist es nicht
sichere/strikte Late-Action, First-Byte, Common-Runtime-Bridge oder Capability-
Beförderungsnachweise.

## Native H1-P4-Phasenabschlüsse

Die ausdrücklich gewählten Modusproben (`HAPROXY_HTX_P4_MODE_PROBES=1`)
bewahren fünf festgelegte Fälle auf: `strict`, `off`, `reject`,
`reject_high_limit` und `reject_mime_excluded`. Zielanfrage und frische
gutartige Folgekontrolle behalten jeweils ihre eigene Transaktionsidentität
und unabhängig geprüfte Wire-Beobachtungen.

Das Common-Protokoll kann außerdem erfolgreiche `phase_complete`-Zeilen
enthalten. Jedes Transaktions-/Phasenpaar muss eindeutig sein. Abschlüsse
des Anfrage-Bodys behalten ihre bisherigen Prüfungen. Ein Abschluss des
Antwort-Bodys muss zur nativen HAProxy-HTX-Identität, erfolgreichem EOS, dem
Grund `native_phase4_matches_complete`, den exakten gesehenen/inspizierten
Bytezahlen und der MIME-Auswahl des festgelegten Falls passen. Die kleine
Folgekontrolle ist bei dieser Beobachtung uncommitted; das zulässige
erfolgreiche große Ziel ist committed. Ein gesperrtes Ziel darf keinen
erfolgreichen P4-Abschluss liefern.

Diese Zeilen zählen nicht als Zielentscheidung. Regel-/Bodylimit-Entscheidungen,
tatsächliche Hostaktionen, Clientbytes, Barrieren und Cleanup behalten ihre
bisherigen Prüfungen. Historische Nachweise ohne optionale Abschlusszeilen
behalten ihren Nachweisumfang. Eine erneute Auswertung erhaltener Artefakte
mit korrigiertem Parser schreibt keinen früher fehlgeschlagenen kanonischen
Lauf um und nimmt keine neue Quellrevision ab; kanonische Promotion benötigt
weiterhin einen frischen validierten Lauf.

## Explizite H2-Spezialabnahme

Der separate Adapter [`haproxy_h2_acceptance.py`](haproxy_h2_acceptance.py)
(`haproxy_htx_h2`) prüft seine Route mit eigenen vorbereiteten Binaries,
Originalbeobachtungen von Host und Client sowie Quellidentitäten. Der frühere
SPOP-Adapter (`haproxy_spop_htx_h2`) ist entfernt. Die explizite
H2-Kampagne ohne `--case` wählt zwölf Fälle aus: `allow`, `phase1`, `phase2`,
`phase3`, `phase4_safe`, `phase4_strict`, `client_cancel`, `upstream_reset`,
`phase4_off`, `limit_reject`, `limit_high_control` und `limit_mime_control`.
Diese Spezialauswahl aktiviert keine zusätzlichen Fälle im Standardinventar.

Eine explizite `--case`-Auswahl liefert einen Teilnachweis des Profils. Die
ausgewählten Originale können mit `status=PASS` validieren; `complete_profile`
bleibt jedoch `false`, bis alle zwölf Fälle vorliegen. Verbraucher, die das
gesamte Profil verlangen, müssen `--require-complete-profile` oder
`required_cases=CASES` verwenden. Ein fehlender Pflichtfall lässt die Prüfung
scheitern. Der Validator
[`haproxy_h2_bundle.py`](../../../../modsecurity_test_framework/haproxy_h2_bundle.py)
öffnet die Originaldateien erneut, prüft Hashes sowie Quell- und Laufidentität
und berechnet die ausgewählten Ergebnisse neu. `catalog_promotion` bleibt
`not_performed`.

P2 bindet gesendete Bodybytes und ihren Hash an die Regel-/Phasenentscheidung
der Zielanfrage. Ein legitimer POST als Folgeanfrage verlangt unabhängig
native gesunde EOS-Beobachtung, `body_bytes_seen`, `body_bytes_inspected` und
`body_truncated` sowie Upstream-Methode, Bodylänge und SHA256. Das abgelehnte
HTX-P2-Ziel verlangt natives EOS. Das abgelehnte SPOP-Ziel im bestehenden
Legacy-Pfad protokolliert seinen nativen Regel-/Phasenblock ohne gesunde
EOS-/Zählerfelder. Die Prüfung erhält diese Beweisgrenze und verlangt weiterhin
den exakten Clientbody. Sie leitet keine nativen Inspektionszähler aus
Clientbytes ab.

Für gesunde P4-Owner verlangt die Zulassung die erwarteten nativen
`rule_match`-Zeilen, gefolgt von genau einem `phase_complete` mit dem Grund
`native_phase4_matches_complete`. Die legitime protokollierte Regel ist
`1100302`; die MIME-Kontrolle verlangt eine vollständige Beobachtung ohne
Matches. Fehlende oder unvollständige Beobachtungen, einschließlich
`observation_incomplete`, lassen die Zulassung scheitern. Phase, Transaktion,
Bodyzähler und erwartete Antwortbytes müssen zusammenpassen. SPOP ordnet
zusätzlich das native Owner-EOS über eindeutige Handle-/Lease-Claims der
HTX-Transaktion und der unabhängig beobachteten Übertragung zu. Ein späteres
`host_outcome` muss nach dem Snapshot stehen und zum selben Owner passen.
Widersprüchliche Allow-/Abort-, Transport- oder sichtbare Statusangaben lassen
die Prüfung scheitern. Ohne OUTCOME bleibt die tatsächliche Hostaktion in den
nativen Snapshots unbeobachtet.

Companion-Reject folgt dem typisierten MRC1-v3-Body-Limit-Pfad. Die Zulassung
verlangt tatsächliches natives Owner-EOS, den Abbruch des Zielstreams durch
den Host und originale Client-/Streambeobachtungen. Ein erfundener
Common-BODY_LIMIT-Eintrag für diese Route wird abgewiesen. Engineentscheidung,
native Hostaktion und Clientwirkung bleiben getrennte Beobachtungen,
einschließlich Nachbarstream und legitimer Folgeanfrage.

Frühere Komponentenprüfungen bestanden 31 HTX-/P4-Validatortests und 30
SPOP-/Bundle-Tests. Nachfolgende Sicherheitskorrekturen ergänzten
Negativmutationen für aufbewahrte disruptive P4-Outcomes, zusätzliche
Abort-/Fehlerzeilen, Precommit-Ablehnungen, unterbrochene Zielanfragen und
doppelte oder fremde Common-Einträge. Der abschließende gemeinsame
HTX-/SPOP-Validatorprüfstand bestand 39/39 Tests (`fix6`). Die spätere
Viermodulregression bestand 65/65 Tests; eine unabhängige Wiederprüfung echter
Fälle mit Positiv- und Negativkontrollen bestand 87/87 Assertions. Der native
H2-Probe protokolliert den SHA256 des tatsächlich gesendeten Requestbodys.
Generische SPOP-Teardown-Fehler verlangen unabhängige Client-RST- oder
Upstream-Abbruchbelege für die ausgewählte Zielanfrage.

Bei Parent `d8b629e135d8090ce4130b61bbf05a7a8f6e3162` und Framework
`15dfb99ed7bb8294e4bf2872b7e7da8b288de61a` bestanden die vorbereiteten
HTX-/SPOP-Builds. `h2-htx-dec12-06` und `h2-spop-dec11-04` bestanden jeweils
alle zwölf nativen Profilfälle und die separate erneute Bundle-Prüfung mit
`complete_profile=true`. Beide Profile enthalten kein fallbezogenes
`NOT_EXECUTED`. Die Bundle-Receipts lauten:

- HTX: `02f62d7984cc63735648ea976a31860e550cc8489a8e93c967700c5ae88feb52`
- SPOP: `86a45865ce5c96e7a682d3cdbb15712c5c6486ec8c80ed18dd6bb63b2af65ef4`

Die Regression nach dem Merge bestand 71/71 H1-Tests und 65/65 H2-Tests.
Inventar-, generierte Archiv- und Dokumentationsprüfungen bestanden mit einem
vollständig bestückten Parent-Checkout. Das H1-P3-Fixture enthält jetzt die
fünf nativen Precommit-Ablehnungsfelder aus der echten Hostzeile; fehlende
oder widersprüchliche Werte werden durch Negativkontrollen geprüft.

Diese Läufe qualifizieren ihr ausgewähltes Quellpaar. `catalog_promotion`
bleibt `not_performed`; der SPOP-Bericht enthält
`full_acceptance_campaign=NOT_RUN`. Die historischen 51 Fälle, vollständige
aktive Matrix, Parent-Gitlink-/Pin-Integration und PR-Gates der aktuellen
Revision bleiben offen.
Die obigen Receipts qualifizieren ausschließlich Framework `15dfb99e` und
das aufgezeichnete Parent-Quellpaar `d8b629e1`. Jeder spätere PR-Stand
benötigt seine eigene Hostqualifikation und die jeweils geltenden Gates.

Das Framework kann eine lokale HAProxy-Binärdatei ohne globale Installation vorbereiten
bis `modules/ModSecurity-test-Framework/ci/provisioning/prepare-haproxy-runtime.sh`.
Der generische SPOA/SPOP-Kompatibilitätsharness verwendet die
Framework-synchronisierte HAProxy-Release, die nur im Framework
`ci/lib/common.sh` angeheftet ist; Ihre offizielle
Prüfsummendatei und Quell-Makefile wurden vor dem Hinzufügen der PIN überprüft. Die
Der vorbereitete Binärpfad lautet:

```text
/src/ModSecurity-conector-build/haproxy-runtime/haproxy/sbin/haproxy
```

Es gibt einen lokalen SPOA-Agent-Starter, der einen lokalen Selbsttest durchführen kann durch:

```sh
make -C connectors/haproxy self-test-spoa
```

Dieser Selbsttest startet HAProxy nicht, analysiert keine SPOP-Frames und lädt nicht
libmodsecurity und darf nicht als HAProxy-Laufzeitrauch gemeldet werden.

Eine separate SPOP-Laufzeitbinärdatei kann wie folgt erstellt werden:

```sh
make -C connectors/haproxy build-spoa-runtime
make -C connectors/haproxy self-test-spoa-runtime
```

Diese Binärdatei überprüft die lokale Analyse von HELLO/AGENT-HELLO, NOTIFY-Anforderungsargumenten,
Verifizierte `set-var txn.modsecdiag.blocked true` ACK-Kodierung und DISCONNECT
Handhabung. Während `make smoke-haproxy` sendet HAProxy `method`, `uri`,
`req.hdrs_bin` mit einem sicheren `req.hdrs`-Fallback und `req.body` zu dieser Laufzeit.
Die Laufzeit leitet diese Bytes an libmodsecurity weiter. Dies ist eine Live-Anfrage auf der Anforderungsseite
Beweise, keine vollständige SPOA-Implementierung in der Produktion.

Framework-Runtime-Smoke-Einstiegspunkt:

```sh
make smoke-haproxy
```

Framework HAProxy-Matrix-Einstiegspunkte:

```sh
make runtime-matrix-haproxy
make test-haproxy-no-crs
make test-haproxy-with-crs
```

`make runtime-matrix-haproxy` führt die Live-No-CRS- und With-CRS-HAProxy-Smokes aus
und aktualisiert dann den Laufzeit-Snapshot aus diesen zusammenfassenden JSON-Dateien. Geteilt
Ziele schreiben ihre eigenen Verzeichnisse:

- `/src/ModSecurity-conector-build/results/no-crs/haproxy-summary.json`
- `/src/ModSecurity-conector-build/results/with-crs/haproxy-summary.json`

Die kombinierte Stammzusammenfassung wird derzeit von der ausgewählten Live-Variante kopiert
Mit-CRS.Der aktuelle Einstiegspunkt `run_haproxy_smoke.sh` schreibt den PASS-Beweis unter
`/src/ModSecurity-conector-build/results/` nur, wenn Live-HAProxy NOTIFY sendet
Zur Laufzeit wertet libmodsecurity die materialisierte Regeldatei HAProxy aus
erzwingt störende 403-Entscheidungen über den Set-Var/Deny-Pfad und die
Der beobachtete Status entspricht der YAML-Erwartung.

Der Einstiegspunkt prüft die HAProxy-Laufzeitvoraussetzungen, bevor Beweise geschrieben werden. Wenn
Wenn die lokale HAProxy-Binärdatei fehlt, wird versucht, den Framework-Vorbereitungshelfer zu verwenden.
Wenn dieser Helfer erfolgreich ist, sind die HAProxy-Binär-/Quellenerfassungsblocker erfolgreich
aus `blocked_reasons` entfernt. Wenn alle Live-Durchsetzungsprüfungen erfolgreich sind:

- `make smoke-haproxy` startet HAProxy und die SPOP-Laufzeit live und sendet lokal
  HTTP-Anfragen über HAProxy und Aufzeichnung neuer Beweise pro Fall;
- `spoe_runtime_status` ist `live-request-side-verified`;
- `modsecurity_binding_status` ist `live-enforcement-verified`;
- `runtime_verified` ist `true` für live ausgeführte PASS/FAIL-Fallzeilen;
- `crs_verified` wird durch den With-CRS `crs_sqli_anomaly_block` PASS nachgewiesen.

Der ModSecurity-Bindungsselbsttest kann direkt ausgeführt werden:

```sh
make -C connectors/haproxy build-modsecurity-binding
make -C connectors/haproxy self-test-modsecurity-binding
make -C connectors/haproxy self-test-modsecurity-binding-crs
```

Dieser Selbsttest überprüft die prozessinterne Phase-1-Headerblockierung und den Anforderungstext
Verarbeitung und CRS-SQLi-Entscheidungen, wenn das CRS-Ziel verwendet wird. Nur
`make smoke-haproxy` kann den Status der Live-Durchsetzung fördern.

Aktuelle Live-Beweise auf Anfrage umfassen:

- `REQUEST_URI`
- `REQUEST_HEADERS` und `REQUEST_HEADERS_NAMES`
- `ARGS` und `ARGS_NAMES`
- `REQUEST_COOKIES` und `REQUEST_COOKIES_NAMES`
– `REQUEST_BODY` für URL-codierte, JSON-, XML- und mehrteilige Anfragen
- `FILES`
- Blockierung von CRS-SQLi-Anomalien mit der vorbereiteten CRS-Präambel

Der Anforderungshauptpfad verwendet die HAProxy-Anforderungspufferung `tune.bufsize 65536`.
SPOE `max-frame-size 65532` und ein `req.body`-Argument. Größer, gestreamt, oder
Mehrrahmenkarosserien bleiben außerhalb der bewährten Fläche.

Zukünftige HAProxy-Förderungen über den aktuellen Teilstatus hinaus erfordern weiterhin:

- Vollständiger Nachweis der SPOA/SPOP-Implementierung in der Produktion oder eine ausgewählte Alternative
  Integrationspfad
- Antwort-Header/Body-Phase-Nachweis
- Audit-/Protokollbehauptungsnachweise
- Umleitung und nicht-403-störende Statuszuordnung
- umfassendere Leistungs- und Fehlermodusnachweise

Ausführbare Fälle und Läufer sind Eigentum des Frameworks, zum Beispiel:

- `modules/ModSecurity-test-Framework/tests/cases/`
- `modules/ModSecurity-test-Framework/tests/runners/case_cli.py`

Ein angekündigtes `body_len`, das vom empfangenen `req.body`-Sample abweicht, wird als unvollständiges, nicht unterstütztes Transport-Sample abgewiesen (Admission-Status 503), ohne BODY_LIMIT-Klassifizierung. Das vollständige Sample eines Frames wird libModSecurity übergeben; diese Route implementiert keinen inkrementellen Transport des gesamten Bodys.
