# Change Record

**Sprache:** [English](20261202-04-traefik-native-p4-allow-proof.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-04-traefik-native-p4-allow-proof |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | e828ee130968fecd8e4be6b76f7591d6dbcb84b5 |
| Issue oder Pull Request | Noch nicht veröffentlicht |

## Motivation und Problemstellung

Die Native-H1-Auswahl ließ die positive nicht disruptive P4-Regel1100399 aus.
Ein Audittreffer allein konnte native Phasenvollendung und Cleanup nicht ersetzen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Native-Runner, Stager fester Artefakte, Collector, Proofvalidator,
benannte optionale Auswahl, Regressionstests und gepaarte Dokumentation.
Parent-Auswirkung: externe Abhängigkeit von der operatorseitigen Engineoption
`--run-id` und der Common-API für reine Laufidentität in Parent
`5f7af932df89d434904c1c812d1901a165b9db01`; hier keine Parent-Quelländerung.
Parent-Gitlink: unverändert. MRTS: standardmäßig read-only. Aktives Standardinventar
und dessen Budget bleiben unverändert.

## Akzeptanzkriterien

Das Native-H1-Profil verlangt sieben Pflichten einschließlich positivem P4-Sentinel.
Eindeutiger transaktionsgebundener Audittreffer, exakte kanonische Basisregeln und
wirksames Overlay mit Hashes, native P4-Vollendung und normales Cleanup sowie
vollständige echte Cliententity mit Folgerequest am selben Socket müssen passen.
Fehlende, mehrdeutige, veraltete, vertauschte oder manipulierte Proofs werden abgewiesen.

## Untersuchte Alternativen

Ein allgemeiner P4-Auditfallback würde native Events durch eine schwächere Quelle ersetzen.
Common-Regel-ID-Entscheidungen mussten für diesen ergänzenden Beleg nicht geändert werden.
Vollständiges Responsebuffering qualifiziert den progressiven Precommit-Pfad nicht.

## Implementierungsentscheidung

Die kanonische Native-Ausführung übergibt die ausgewählte Lauf-ID per Engine-CLI.
Ältere Parents ohne diese Option werden abgewiesen. Nur feste Audit-/Regeldateien
werden gestagt. Exakter Regelabschluss sowie eindeutige native Vollendung/Cleanup
werden vor einer ausdrücklich auditabgeleiteten `native_audit_rule_match`-Projektion
geprüft. Native Rohereignisse und das allgemeine P4-Auditfallback-Verbot bleiben erhalten.
Reine Laufprovenienz behauptet keine Downstreamverbindung oder Transportfallidentität;
Wire-Reuse stammt aus dem tatsächlichen Socketvergleich des Clients.

## Geänderte Dateien und Tests

Native-Runner, Lifecycle-Collector/-Stager, `traefik_sentinel_proof.py`, benannte
Katalogauswahl, fokussierte Collection-/Staging-/Native-/CLI-/Common-Tests, gepaarte
Test-/Variablendokumentation und generiertes Spezialisten-Testarchiv.

## Befehle und Ergebnisse

| Befehl | Exitcode | Kurzes Ergebnis | Run-ID oder freigegebener Evidenzpfad |
| --- | --- | --- | --- |
| Fokussierte Framework-Proof-/Stager-/Native-/CLI-/Common-Unittestmodule | 0 | 83 Tests am eingefrorenen Parent 5f7af932df89d434904c1c812d1901a165b9db01 bestanden | Externer Tasklauf t07-resume-20261202 |
| `git diff --check` | 0 | Abgegrenzter Diff ohne Whitespacefehler | Framework-Native-Proof-Kandidat |

## Sicherheitsauswirkung

Proofjoins verwerfen doppelte Auditfelder/-meldungen, falsche Phase/Transaktion/Lauf,
fehlende native Events, veränderte Hashes/Regeln, fremde oder Symlinkpfade und
unvollständige Wireentities. Native Entscheidungen und Hostaktionen bleiben Quellfakten.
Rohbodies und Auditlogs werden nicht committet. Lokales Sonar bleibt vom Nutzer ausgesetzt;
gehostete Qualitätsgates bleiben für Lieferung erforderlich.

## Dokumentation und Runtime-Evidenz

Gepaarte Guides beschreiben sieben Native- gegenüber fünf klassischen MRC1-Pflichten
und die ausdrückliche Parent-Abhängigkeit. Unitfixtures sind Vertragsbelege.
Frische echte Hostreceipts müssen das finale Parent-/Framework-Revisionspaar binden.

## Nicht ausgeführte Prüfungen

Frische Hostabnahme und gehostete CI-/SonarCloud-Gates stehen aus. Lokale Sonar-CLI/Hooks
entfallen gemäß ausdrücklicher Nutzeranweisung.

## Einschränkungen und Restrisiko

Diese Änderung qualifiziert weder P4-Deny vor Commit am progressiven Hostpfad noch
vollständige Spezialisten-/H2-Abdeckung, den positiven MRC1-Sentinel oder volle P4-CRS-Abdeckung.
Der echte Host muss die neue Evidenzanforderung unabhängig erfüllen.

## Finaler Diff- und Review-Status

Abgegrenzte Implementierung und fokussierte Prüfungen sind zum Integrationsreview bereit.
Dieser Worker führt keinen Push, PR oder Master-Merge aus.
