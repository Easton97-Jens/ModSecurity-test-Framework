# Matrix- und CI-Follow-up

**Sprache:** [English](CR-20261227-matrix-ci-follow-up.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261227-matrix-ci-follow-up |
| UTC-Datum | 2026-12-27 |
| Validierung der Runtime-Wartung | 2026-12-28 |
| Framework-Basisrevision | 69ae009bf59514a70cc064af30a9536b59d7b157 |
| Status | PUBLICATION APPROVED / CI PENDING |

Die Basis bezeichnet den Beginn dieses Framework-Follow-ups. Der Maintainer hat
die Veröffentlichung in PR #330 ausdrücklich freigegeben. Die Runtime-Code-Prüfung
verwendet `db6a405662bab121e029c9ee1358ec5c75c5dfe4`; die aktuelle Record-Änderung
passt nur den Veröffentlichungsstatus an. Ein öffentliches Release oder neueres
gehostetes Gate werden nicht behauptet.

## Motivation und Problemstellung

Inventarbibliothek und Lifecycle-Matrix benötigten nach der nativen
Quellprofilarbeit ein begrenztes Follow-up. Bibliothekskomplexität soll sinken,
während der vollständige Zulassungsvertrag erhalten bleibt. Matrixclients
benötigen ausdrückliche Grenzen für Programm, Argumente, Header, Formulardaten
und TLS, ohne die bestehenden P1-P4-Erwartungen zu ändern.

Dies ist ein Framework-Change-Record. Native HTX-Produktkorrekturen, temporäre
Stabilitäts-/Benchmarktreiber und ihre Abnahmerecords bleiben getrennt.

## Betroffene Komponenten und Sicherheitsgrenzen

- Inventarladen, nativer Projektionsnachweis, Quellenbindungen und
  Ausführungsauswahl bleiben Framework-eigen und geschlossen geprüft.
- Matrixdaten, Hostrenderer, Clientaufruf und Unit-Regressionen bleiben im
  Framework-Runnerumfang.
- Native Curl-Zulassung und Aufruf als Argumentliste erhalten ausdrückliche
  Client-/Request-Grenzen. Formulardaten nutzen stdin; verschlüsselte Profile
  verwenden die lokale Fixture-CA.
- Das native Produkt bleibt getrennt. Eine begrenzte Core-Auswahl auf seiner
  privaten Basis ist Integrationsnachweis, keine Veröffentlichungs-/Releasefreigabe.

Geschlossenes natives Profil, Defaultauswahl, Quellen-/Eigentümer-/Hash-/
Revisionsprüfungen, externer Inventarnachweis, Materialisierung nach Zulassung
und 100-Fälle-Obergrenze bleiben gültig. Keine Suppression oder Testausnahme
wird als Abkürzung eingeführt.

## Akzeptanzkriterien

- Fachliche Inventar-/CLI-Teilaufgaben ohne Entfernung von Zulassungsprüfungen auslagern.
- Phasen-/Aktions-/Modus-/Protokollerwartungen und Unterscheidung vollständiger
  und abgeschnittener Antworten einschließlich Timeout-Ablehnung erhalten.
- Nativen Curl-Aufruf, Header, POST-stdin und CA-Prüfung ausdrücklich halten.
- HTTPS-Redirect-Fixture verwenden, ohne dem Redirect zu folgen.
- Die zwei betroffenen Inventarmetadaten mit offiziellen Wartungstools regenerieren.
- Tatsächliche Fehler, ungetestete Skips und begrenzten Integrationsumfang erhalten.
- Erst nach ausdrücklicher Maintainerfreigabe veröffentlichen; rohe Nachweise privat halten.

## Untersuchte Alternativen

Eine Unterdrückung der Komplexitätsbefunde ließe die verschränkte Steuerung
bestehen. Entfernte Validierung oder gelockerte Matrixerwartungen würden den
geprüften Vertrag abschwächen. Die gewählte Refaktorierung trennt Vorbereitung,
Zulassung und Ergebnisprüfung bei erhaltenen Entscheidungen.

Die aktuellen fokussierten Ergebnisse werden unabhängig vom älteren breiten
Framework-Lauf aufgezeichnet. Dieser Lauf bleibt fehlgeschlagen und wird durch
diese Arbeit nicht umgedeutet.

## Implementierungsentscheidung

`active_test_inventory.py` lagert Eingabebehandlung der nativen Projektion,
vollständige Ausführungszulassung und eigenständige Overlay-Anfrage in benannte
Helfer aus. Materialisierung bleibt nach Zulassung. Die ungenutzte lokale
Bindung in der Projektion entfällt.

Matrixerwartungen und Hostrenderer lagern Antwortabschluss-, Cutoff- und
TLS-Aufgaben aus. Curl-Zulassung und Aufruf nutzen die geprüfte native
Programmgrenze, begrenzte Capability-Probe, Argumentlisten, Loopback-No-Proxy,
kontrollierte Header und POST-stdin. Verschlüsselte Requests verwenden die
erzeugte Fixture-CA. Die Redirect-Fixture lautet `https://matrix.invalid/p`;
dem Redirect wird nicht gefolgt.

Der offizielle Wartungsablauf regeneriert aktives Inventar und generiertes
Auswahlarchiv. `connector_suite/source-map.json` bleibt unverändert.

Die Runtime-Wartung entfernt aktive RTK-Wrapper und geerbte RTK-Pflichtvorgaben
aus gepflegten Befehlen, Richtlinien und Tests. Programmargumente,
Umgebungsgrenzen und Fehlerprüfungen bleiben erhalten. Generische native
HAProxy- und lighttpd-Läufe behalten ihre kanonischen Capability-Manifeste;
das veraltete Downgrade für geschlossene Profile entfällt. Der unabhängige
Evidenzvalidator und das ausdrückliche Full-Lifecycle-Overlay bleiben erhalten.

Die Erweiterung entfernt eine ungenutzte Shellbindung und den veralteten
Go-Host-Snapshot-Test. Unit-Fixtures liefern jetzt die erforderliche
Checkout-Identität und den kanonischen Framework-Produzentenpfad. Die
HTTP-Version-Regression prüft die Ablehnung der nicht verfügbaren
Request-only-API und durchläuft für erlaubte Anfragen den vollständigen nativen
HTX-Lebenszyklus einschließlich genau einmaligem Logging und Cleanup.

Der minimale NGINX-Adapter konfiguriert seinen nativen Ereignissink nun mit
demselben `location_if_missing`-Schalter wie der kanonische Baseline-Adapter.
Der native HAProxy-CRS-Einstieg baut das verifizierte HTX-Overlay und prüft das
gepinnte SQLi-Fixture mit echten Allow- und kodierten Query-Kontrollen. Der
isolierte Host muss übereinstimmende native Interventions- und SDK-Audit-IDs
einschließlich Trigger 942270 und Intervention 949110 liefern. Cleanup und
Upstream-Isolation werden geprüft. Dieser begrenzte H1-/Phase-2-Nachweis behält
die `UNATTESTED`-Kompatibilitätsfelder; Full-Lifecycle-Capabilities werden nicht
hochgestuft. Exakte Runtime-Tupel und spätere Abnahmeergebnisse werden separat
festgehalten.

## Geänderte Dateien und Tests

- `connector_suite/modsecurity_connector_ci/lib/active_test_inventory.py`.
- `tests/runners/live_matrix.py`.
- `tests/runners/live_matrix_hosts.py`.
- `tests/runners/live_matrix_run.py`.
- `tests/runners/test_live_matrix.py`.
- `connector_suite/adapters/haproxy/harness/haproxy_htx_smoke_helper.py`.
- `connector_suite/adapters/haproxy/harness/test_haproxy_htx_crs_case.py`.
- `connector_suite/modsecurity_connector_ci/runtime/lifecycle/run-active-crs-case.sh`.
- `connector_suite/config/testing/active-cases.json`.
- `connector_suite/reports/testing/test-selection-archive.generated.json`.
- Dieses englisch-deutsche Record-Paar und die gepaarten Change-Record-Indizes.
- Die drei aktiven lokalen Richtliniendateien, zehn gepaarte gepflegte
  Dokumentationsdateien, Apache-/NGINX-/HAProxy-Ausführungshilfen, zwei
  Lifecycle-Shellskripte und elf betroffene native Regressionsmodule im privaten Diff.

Regressionen betreffen vollständige/abgeschnittene Antworten, erhaltene
Cutoff-Ergebnisse, CLI-Auswahl und Pfade, Clientzulassung, Header-/Formgrenzen,
TLS-Kontrollen und Host-Cleanup. Bibliotheks- und native Profiltests bleiben
von der Matrix-Unit-Suite getrennt.

## Befehle und Ergebnisse

Dies sind vom Hauptagenten gemeldete private Ergebnisse. Der Record rekonstruiert
keine unbekannten Befehlsargumente und kopiert keine Rohevidenz.

| Gemeldete Prüfung | Ergebnis | Tatsächlicher Umfang |
| --- | --- | --- |
| Matrix-Unit-Suite | 50 PASS | Hostfreie Runner-/Erwartungsregressionen |
| Native Quellprofilregressionen | 18 PASS | Fokussierter geschlossener Profilvertrag |
| Bibliothekssuite | 80 gemeldete Tests: 78 ausgeführt OK, 2 übersprungen | Übersprungene Prüfungen wurden nicht ausgeführt |
| Privater NGINX-Protokoll-/TLS-Lauf | 189 PASS | Echte H1/H2c/H2/H3-Matrix des privaten Kandidaten |
| Positive Kontrolle mit lokaler CA | Akzeptiert | Private TLS-Probe |
| Negative Kontrolle mit falscher CA | Mit Curl-Exit 60 abgewiesen | Erwartete Ablehnung, keine erfolgreiche TLS-Verbindung |
| Begrenzte native Integrationsauswahl | 20 Ausführungen / 23 Fälle PASS | Native Basis `bd8f79e`, privater Framework-Kandidat |
| Regressionen der Runtime-Wartung | 108 PASS | Zwölf Module, private native Basis `8fc33cd`; echte libModSecurity-3.0.18-Probes und kontrollierte Shell-/Git-Fixtures |
| Native CRS-Audit-Kontrollen | 10 PASS | Isolierte Transaktionsidentität, kanonischer Trigger, native Intervention, doppelte Records/Felder und Allow-Kontrollen |
| Inventarbindungen und Auswahlarchiv | PASS | Beide offiziellen Generatoren und Prüfungen; 60 Standardfälle, feste Obergrenze 100 |

Der vollständige Standard-Core-Lauf auf Native `bd8f79e` / Framework `d9a2c10`
endete mit 44 bestandenen, drei fehlgeschlagenen und drei blockierten
Ausführungen von insgesamt 50. Die spätere Runtime-Wartung gehört nicht zu
diesem Tupel. Korrekturen an Manifesten und Umgebungsparametern benötigen neue
Laufzeit-/CI-Prüfungen; die früheren Fehler bleiben dokumentiert.

Das ältere breite Framework-Ergebnis bleibt **FAIL**: 155 Tests, 8 Failures,
15 Errors und 2 Skips. Es ist ein anderer Lauf und wird durch die obigen
fokussierten Erfolge nicht ersetzt.

## Sicherheitsauswirkung

Das Follow-up erhält geschlossene Quellen-/Ausführungsverträge und macht
Client-/TLS-Grenzen ausdrücklich. Erwartetes negatives TLS-Verhalten gehört zur
privaten Validierung. Dieser Record enthält weder Credentials noch private
Schlüssel oder Scanner-Rohbefunde.

Der Kandidat erhielt vor der ausdrücklichen Veröffentlichungsfreigabe des
Maintainers einen privaten Quellreview. Rohe Befunde und Nachweise bleiben privat;
die Veröffentlichungsfreigabe belegt weder ein Release noch ein grünes gehostetes Gate.

## Dokumentation und Runtime-Evidenz

Record-Paar und Indexeintrag beschreiben ausschließlich das Framework-Follow-up.
Private Quellrecords erhalten Kandidatenidentität, Befehlsresultate und
Artefaktkorrelation. Rohpayloads, private Serveradressen und Schlüsselmaterial
werden ausgelassen.

Der NGINX-Lauf mit 189 Fällen ist tatsächlicher Protokoll-/TLS-Nachweis für seine
benannte private Matrix. Er belegt kein Vier-Host- oder CRS-Releaseergebnis.
Die Core-Auswahl mit 20/23 ist ein begrenzter Integrationsausschnitt, nicht das
vollständige Defaultinventar. Die 50 Unit-Tests belegen Logik-/Aufrufverträge,
keine native Hostqualifikation.

Auf sauberem `db6a405` bestehen 118 Regressionstests, offizielle Inventar-/Archiv-
Prüfungen, ShellCheck und sechs Dokumentationssprachpaare. Der kanonische native
HTX-CRS-Einstieg besteht seine begrenzten H1-Allow-/Block-/kodierten Block-Proben
mit nativer Transaktions-/Regelzuordnung und Cleanup. Zwei NGINX-Callback-Fälle
bestehen über die offizielle Core-CLI. Die übrigen 49 Default-Core-Ausführungen
laufen getrennt, weil der Callback seinen eigenen geschützten Root benötigt.
Dies promoviert weder vollständige Hostkompatibilität noch ein Release-Tupel.

## Nicht ausgeführte Prüfungen

- Neueres gehostetes Sonar-Quality-Gate oder vollständiger gehosteter CI-Erfolg
  werden nicht behauptet.
- Die Veröffentlichung ist freigegeben; endgültiger Produkt-Abhängigkeitshandoff
  und Releasefreigabe bleiben offen.
- Vollständiges Defaultinventar, Vier-Host-, CRS- und Last-/Stabilitätsqualifikation
  werden durch die ausgewählten Prüfungen dieses Records nicht belegt.
- Record-/Quellprüfungen bestehen am geprüften Runtime-Code-Kandidaten; die
  Statusaktualisierung erhält dieselben fokussierten Dokumentationsprüfungen.

## Einschränkungen und Restrisiko

Zwei Bibliotheksprüfungen wurden übersprungen und bleiben ungetestet. Der ältere
breite Lauf mit 155 Tests behält seine gemeldeten Failures und Errors. Keine
dieser Einschränkungen wird ausgenommen.

Private Kandidatenergebnisse qualifizieren kein späteres öffentliches
Quell-/Pin-Tupel automatisch. Native Produktkorrekturen und temporäre Messtools
haben eigenen Umfang und dürfen diese Framework-Ergebnisse nicht übernehmen.

## Finaler Diff- und Review-Status

Das lokale Record-Paar folgt dem Framework-Schema mit dreizehn Abschnitten und
erhält identische verpflichtende Identitätswerte. Gemeldete fokussierte Tests,
echter NGINX-TLS-/Protokolllauf und begrenzte Core-Integration sind mit ihren
Grenzen dokumentiert. Die zwei offiziellen Metadatenausgaben gehören zum Umfang;
die Source-Map bleibt unverändert. Fokussierte Hauptagentenprüfungen bestehen und
die Veröffentlichung ist ausdrücklich freigegeben. Aktuelle gehostete CI,
Integration und Release-Abnahme bleiben offen.
