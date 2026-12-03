# Change Record

**Sprache:** [English](20261202-02-traefik-mrc1-provenance.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-02-traefik-mrc1-provenance |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue oder Pull Request | Lokaler Folgeschritt; Lieferung ausstehend |

## Motivation und Problemstellung

Der ausgewählte klassische MRC1-H1-Producer konfigurierte nur den gewöhnlichen
Response-Observer. Seinen nativen Transaktionen fehlten deshalb vertrauenswürdige
Run-Provenienz und die zugehörigen nicht disruptiven Phasenabschluss- und Cleanup-Ereignisse.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Traefik-`runtime_smoke.py`, fokussierte Provenienztests und dieser gepaarte
Nachweis. Parent-Produktunterstützung ist eine externe Abhängigkeit, anhand der Quelle
bei `d056959c8c6ee7ff79d816ed6932481c0b58b963` geprüft. Der Parent-Gitlink bleibt
unverändert; MRTS bleibt schreibgeschützt. Der Standardkatalog wird nicht erweitert.

## Akzeptanzkriterien

Der ausgewählte Producer konfiguriert äußeren Provenienz-Observer, ForwardAuth
und inneren Bestätigungs-Observer in dieser Reihenfolge. Beide privaten Sockets
müssen vor Hostverkehr zugelassen und nach Cleanup entfernt sein. Die gewöhnliche
Diagnosekonfiguration bleibt verfügbar. Reale Hostabnahme und finale Lieferung
stehen außerhalb dieser lokalen Änderung noch aus.

## Untersuchte Alternativen

Client-Requestheader als vertrauenswürdige Provenienz zu übernehmen würde die
Vertrauensgrenze verletzen. Eine konfigurierte Auswahlkennung mit getrennten
Request-/Transaktions- und Wire-Identitäten bewahrt den bestehenden Parent-Reservierungsvertrag.

## Implementierungsentscheidung

Betreiberkonfiguration liefert die validierte Run-ID und den festen Transportfall
`traefik_mrc1_h1_v1`. Dieser Fall bezeichnet die H1-Auswahl mit mehreren Requests,
nicht jeden einzelnen Katalogfall. Einzelne Fälle bleiben durch dauerhafte
Requestzeilen und reale Clientbelege korreliert. Nur die einmalige
Reservierungs-Capability wird an ForwardAuth weitergeleitet; dessen Antwortkapazität
beträgt 32768 Bytes und die innere `confirmProvenance`-Instanz ist erforderlich.
Ein neuer benachbarter MTP1-Socket liegt im dienst-eigenen 0700-Verzeichnis;
seine tatsächliche 0600-Identität wird ohne Verbindung geprüft und Cleanup verlangt.
Gewöhnliche Diagnose-Dienststarts ignorieren geerbte Provenienz-Socketeinstellungen.

## Geänderte Dateien und Tests

`connector_suite/adapters/traefik/scripts/runtime_smoke.py` und
`connector_suite/modsecurity_connector_tests/test_traefik_mrc1_provenance.py`.
Fokussierte Tests prüfen atomare Kette, begrenzte Einstellungen, Standardverhalten,
Listener-Umgebungsisolation, private Socketmodi, alte Sockets und Symlinks.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzergebnis | Run-ID oder genehmigter Evidenzpfad |
| --- | --- | --- | --- |
| Framework-Python `-m unittest modsecurity_connector_tests.test_traefik_mrc1_provenance modsecurity_connector_tests.test_traefik_runtime_smoke_security` | 0 | 31 Tests ausgeführt; zwei erwartete Host-Skips | `runs/t07-resume-20261202/mrc1-provenance-plan.md` |
| Framework-Python `-m unittest modsecurity_connector_tests.test_traefik_trusted_provenance` | 0 | 11 Tests ausgeführt; zwei erwartete Host-Skips | Isolierter Framework-Worktree |
| `make check-documentation` mit Framework-Interpreter | 0 | Links, Sprachpaare, 2298 Pfadreferenzen und Change-Record-Vertrag bestanden | Isolierter Framework-Worktree |
| `git diff --check` | 0 | Abgegrenzter Diff bestanden | Isolierter Framework-Worktree |

## Sicherheitsauswirkung

Vertrauenswürdige Kennungen stammen aus Betreiberkonfiguration. Der vorhandene äußere
Parent-Observer entfernt Client-Capabilities; die innere Bestätigung bindet die private
Reservierung vor Backend-Eintritt. Dieser Nachweis enthält keine rohe Capability,
Bodies, Audit-Treffer oder Zugangsdaten. Der Socketbeleg öffnet keine Reservierungssitzung.
Lokales Sonar bleibt gemäß aktueller Nutzeranweisung ausgesetzt.

## Dokumentation und Runtime-Evidenz

Dieser Nachweis beschreibt Auswahlidentität und Socketgrenzen. Der Parent-Observer
liefert opake Tupelkorrelation mit Reuse=false. Eine reale Keepalive-Aussage benötigt
weiterhin die unabhängige Client-Socketmessung. Unit-/Konfigurationsprüfungen ersetzen
keine Hostabnahme auf dem aktuellen Revisionspaar.

## Nicht ausgeführte Prüfungen

Dieser Worker führte weder realen MRC1-Host noch gehostetes CI/SonarCloud aus.
P4-Sentinelbeweis, Collector, Stager und Katalogauswahl bleiben separate Arbeit.

## Einschränkungen und Restrisiko

Die neue Kette ermöglicht vertrauenswürdige native Ereignisausgabe, beweist allein
aber weder einen P4-Regeltreffer noch Wire-Ergebnis, physische Verbindungswiederverwendung
oder vollständige P1–P4-Unterstützung. Die gewöhnliche späte MRC1-Intervention bleibt
gemäß Produktvertrag log-only.

## Finaler Diff- und Review-Status

Abgegrenzte Implementierung, Tests und gepaarte Dokumentation lokal geprüft. Die
Änderung ist für einen separaten Framework-Commit vorbereitet. Integration in den
gemeinsamen Kandidaten, Hostabnahme und Lieferung bleiben ausstehend.
