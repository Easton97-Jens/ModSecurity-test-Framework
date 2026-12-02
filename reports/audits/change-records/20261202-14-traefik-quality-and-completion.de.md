# Änderungsnachweis

**Sprache:** Deutsch | [English](20261202-14-traefik-quality-and-completion.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-14-traefik-quality-and-completion |
| UTC date | 2026-12-02 |
| Framework base revision | f3137637dcd455757667651f7cbb40d6a5798430 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation und Problemstellung

Die gehostete Analyse von PR #222 auf fa4fce12 meldete 25 neue Befunde, darunter zwei Schwachstellen, und null neue Security-Hotspots. Die gehostete Inventarprüfung fand außerdem 13 veraltete Quelldigests. Ein späterer echter klassischer MRC1-H1-Lauf erreichte acht P1–P4-Clientbeobachtungen mit erwarteten HTTP-Statuswerten, sein Source-Ergebnis scheiterte jedoch: Der Sentinel-Auditdigest wurde erfasst, während Audit-Schreiber noch anhängen konnten; Readiness-/Folgeclients konnten vor dem nativen Transaktionsabschluss schließen. Diese Beobachtungen belegten keine kanonische Abnahme.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Traefik-Abnahmerunner, kanonische Katalog-/Eventvalidierung, nativer Preflight, CRS-Include-Identität, Quellsammlung und Artefaktstaging sowie deren Tests und generierte Digestbindungen/Archiv. Parent-Connectorimplementierung und Gitlink bleiben unverändert; MRTS bleibt nur lesbar. Kontrollen für private Pfade, Identität, Fehler und Promotion bleiben wirksam.

## Akzeptanzkriterien

Die akzeptierte Laufzeitsemantik bei Behebung der gemeldeten Qualitätsbefunde erhalten. Evidenzdateien nur mit expliziter Rootbegrenzung sowie No-follow-/Regular-File-Prüfungen lesen. Jeden eindeutigen CRS-Include innerhalb der vorhandenen Zyklus-/Dateianzahl-/Größengrenzen einmal lesen. Vor dem Schließen erfolgreicher Readiness-/Folgeclients normalen P4-Abschluss und Cleanup für exakten Run und Transaktion verlangen. Sentinel-Hashes nach dem Stoppen der Host-/Dienst-Audit-Schreiber erfassen. Nur den zusätzlichen öffentlichen Timeoutwert `transaction` akzeptieren; technische Fehlerklassifikation und Abweisung unbekannter Werte bleiben erhalten. Die geschlossene Kataloganzahl mit ihren 169 Fällen einschließlich Traefik-P4-Allow-Sentinel abgleichen.

## Untersuchte Alternativen

Gehostete Prüfungen abzuschalten, technische Lifecycle-Events zu ignorieren, beliebige Timeoutstrings anzunehmen oder einen veränderlichen Auditdigest zu erfassen würde Evidenz schwächen. Wiederholtes Lesen bereits besuchter CRS-Dateien würde Eingabearbeit ohne zusätzliche Closure-Evidenz verstärken. Diese Ansätze wurden verworfen.

## Implementierungsentscheidung

Die integrierte Folge lautet f3137637 (sichere gestagte Hostversion), 3a54ffa3 (Traefik-Qualitätsrefactorings), 580b9645 (Evidenzlesen und Validierungsverträge), e617b616 (eindeutige CRS-Lesezugriffe), 160dfaa0 (MRC1-Abschlussbarrieren und finale Sentinel-Erfassung) f903515c (exaktes Common-Transaktions-Timeoutvokabular) und 1de69ee6 (strikte finale MRC1-Event-Endzeilenprüfung). Inventarfix 1de65737 und Startreihenfolgefix 02abc018 liegen davor. Benannte Helfer und Konstanten vereinfachen die Validierung unter Erhalt ihrer Entscheidungen. Nativer Abschluss bleibt an Run, Connector, Integrationsmodus und Transaktion gebunden; fehlerhaftes Cleanup bleibt ein Fehler. Live-Eventpolling darf bei aktiven Schreibern eine unvollständige letzte Zeile zurückstellen; die finale Prüfung nach Writer-Stopp verwirft eine nicht abgeschlossene Endzeile einschließlich vollständigem Fehlerobjekt ohne Newline. Die Katalogprüfung wechselt von 168 auf 169 entsprechend dem aktuellen geschlossenen Katalog.

## Geänderte Dateien und Tests

Änderungen betreffen `ci/checks/catalog/no_crs_baseline.py`, das no-CRS-Eventschema, Traefik-H2-/Native-/MRC1-Runnerhelfer, Hostruntime-Preflight, CRS-Identität, Collector-/Stagervalidierung und fokussierte Regressionen. Native Generatoren erneuern Active-Case-Quelldigests und das Testauswahlarchiv während der Integration. Dieser Record und beide Indizes liefern gepaarte Nachverfolgbarkeit.

## Befehle und Ergebnisse

RTK-umhüllte fokussierte Framework-Unittestläufe meldeten: 127 Traefik-Tests bestanden; 58 primäre und 104 sekundäre Vertragstests bestanden bei drei Kontext-Skips; 36 MRC1-Lifecycle-/Sentineltests bestanden; sieben Timeoutvokabulartests bestanden. Die gezielte geschlossene Katalogprüfung bestand nach der Korrektur von 168 auf 169. Unabhängige Prüfung reproduzierte die Duplicate-Include-Regression mit 62 Lesezugriffen und bestätigte den Fix mit drei eindeutigen Lesezugriffen. Die tatsächliche vorbereitete H2-CRS-Identität behielt 32 Dateien und denselben Closuredigest. Fünf echte MRC1-Timeout-Events validieren unter Erhalt von `engine_timeout`/`error`. Kompilierung, Shell-/JSON-Syntax und Diffprüfungen der begrenzten Änderungen bestanden. Genaue Verfahren liegen extern in den Validierungsplänen unter `t07-resume-20261202`; die Zahlen beschreiben jeweilige fokussierte Läufe, keine gemeinsame Gesamtsuite.

Die finale gemeinsame fokussierte Integrationssuite auf Framework `23ff4cfc9ed124fefda80bc98ccf52cfcaa0c4f9` meldete 320 Tests, 316 bestanden und vier erwartete Kontext-Skips, Exit 0. Native Inventar-/Archivprüfung `--check`, Dokumentation (390 EN/DE-Paare, 2330 Pfade), Change Records und Diffchecks bestanden auf dieser Revision. Verfahren und Logs liegen extern unter `t07-resume-20261202/pr-final-validation/`.

## Sicherheitsauswirkung

Die beiden Evidenz-Lesesinks verweigern Traversal, Symlinks und nicht reguläre Dateien durch explizite Roots und deskriptorbasierten No-follow-Zugriff. CRS-Closureprüfungen verwerfen Zyklen und überzählige Dateien vor weiterem Inhaltslesen. Unabhängige Negativkontrollen umfassten fremde Pfade, Traversal, Symlinks und FIFOs. Die Enummerweiterung `transaction` erfasst einen echten Producerfehler; sie macht die Transaktion nicht gesund und lockert kein PASS-Gate.

## Dokumentation und Runtime-Evidenz

Frische direkte Hostwiederholungen auf exakt Parent `5f7af932df89d434904c1c812d1901a165b9db01` / Framework `23ff4cfc9ed124fefda80bc98ccf52cfcaa0c4f9` bestanden Native-TLS-H2 in elf Aufrufen/22 Fällen (Off 2/Safe 8/Strict 2, sieben Response-Policy-Kontrollen, CRS 3) und MSC2/Traefik-forwardAuth-Composite-TLS-H2 in acht Fällen mit frischem 182-Quellbuild und geprüfter Engine-Verknüpfung. Preflights, Quell-/Artefakthashes und unabhängiger Cleanup bestanden. Strict maß TLS1.3/h2-Zielstream 3 mit 33 Bytes und anschließend `RST_STREAM(2)`; gesunder Peer 1/Folgestream 5 beendeten je 10-Byte-Entities mit `END_STREAM` auf derselben Verbindung. Belege extern unter `t07-resume-20261202/`: `h2-batch-final-head/summary.json`, `h2-batch-final-head/independent-cleanup.json`, `msc2-final-head/verified-summary.json` und `msc2-final-head/build-receipt.json`. Diese Ergebnisse behalten dieses exakte Quellpaar.

Native-H1-Lauf h auf diesem Paar erreichte kanonisches PASS mit sieben echten Requestfällen und vier abgeleiteten Ergebniskriterien; sein separater Hostruntime-Record blieb BLOCKED mit `missing_evidence_object`. Das ist keine vollständige Hostruntime-Attestierung. Klassisches MRC1-h erreichte acht echte Diagnoseproben und Source-PASS für alle sechs ausgewählten Fälle, sein kanonischer Finalizer blieb jedoch FAIL, weil kein Echt-Host-First-Byte-Artefakt vorlag; der generische synthetische Fallback durfte den Hostclaim korrekt nicht promovieren. H1-CRS-c scheiterte vor Hostausführung am Regelwrapper außerhalb vorbereiteter Roots, trotz bestandenem 32-Dateien-CRS-Abschluss und Präambelvorbereitung. Die engen Folgefixes stehen in [Record 15](20261202-15-traefik-host-artifact-boundaries.de.md); ihre frischen Wiederholungen stehen aus.

Nativer Cleanup belegt Backend-Abschluss; direkter Empfang eines terminalen RELEASE-/FINISH-ACK durch den Observer ist nicht unabhängig aufgezeichnet. Das ausgewählte forwardAuth-H2-Profil ist MSC2 Composite; dessen Evidenz belegt keine klassische MRC1-H2-Unterstützung.

## Nicht ausgeführte Prüfungen

Frische Hostwiederholungen nach den Folgefixes, vollständige Hostruntime-Attestierung und gehostete SonarCloud-/CI-Gates für den finalen Framework-PR-Head stehen aus. Der gehostete Fehler des alten Heads ist kein Ergebnis für einen neuen Head. Lokale Sonar-CLI und Hooks bleiben durch ausdrückliche Nutzeranweisung ausgesetzt; ein lokaler Secrets-PASS wird nicht behauptet. Dieser Dokumentationstask führte keinen Host oder Scanner aus; separate Hosttasks erzeugten die Receipts oben und prüften sie unabhängig.

## Einschränkungen und Restrisiko

Bestandene fokussierte Tests oder einzelne HTTP-Beobachtungen belegen weder vollständige Matrixabdeckung noch H1-CRS-Attestierung, direkten terminalen ACK-Nachweis oder Produktionsreife. Native-h-Kanonik-PASS und sein separater BLOCKED-Hostruntime-Record beschreiben unterschiedliche Evidenzschichten. Nachfolgende MRC1-H1- und CRS-Wiederholungen müssen ihr exaktes integriertes Quellpaar verwenden und ehrliche Fehler-/Cleanup-Evidenz bewahren.

## Finaler Diff- und Review-Status

Begrenzte Änderungen und unabhängige Sicherheitsbeobachtungen sind ohne Payloads, Secrets oder rohe sensible Logs dokumentiert. Dieser gepaarte Record beschreibt die integrierten Qualitätsfixes und exakte 23ff-Evidenz; nachfolgende generierte Bindungen, gehostete Gates und frische Folgehostreceipts gehören zur Root-Integration. Dieser Dokumentationstask führt keinen Push oder Merge aus.
