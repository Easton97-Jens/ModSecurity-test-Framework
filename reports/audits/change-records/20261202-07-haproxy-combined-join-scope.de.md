# Combined-H1-Ergebnisse auf gemessene Hostchecks begrenzen

**Sprache:** Deutsch | [English](20261202-07-haproxy-combined-join-scope.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-07-haproxy-combined-join-scope |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `3273076` |
| Issue oder Pull Request | Lokale Fortsetzung; kein PR erstellt |

## Motivation und Problemstellung

Der Combined-SPOP/HTX-H1-Harness akzeptierte irgendeine verarbeitete Request-Phase-2-Zeile und veröffentlichte danach p1-p2-ack-handle unter den bestandenen Checks. Gewöhnliche aktuelle Binaries protokollieren keine ursprünglichen Handoff-Handle-/Lease- und erfolgreichen HTX-Claim-Zeugen. Eine Phase-2-Entscheidung und ein Antwortstatus beweisen nicht dieselbe native Transaktion über den Companion-Transport.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Combined-H1-Summary, Benennung der Request-only-P2-Prüfung und fokussierte Regressionstests. Parent-Implementierung und MRTS sind externe nur lesende Abhängigkeiten. Parent-Gitlink-Disposition: unverändert.

## Akzeptanzkriterien

Erfolgreiche gemessene Hostchecks bleiben erkennbar. Das Summary weist den Companion-Transaktionsjoin und den kombinierten Lifecycle ausdrücklich als NOT_EXECUTED mit dem fehlenden Zeugen aus. Fremde P2-Ereignisse und erfundene Status-/Handle-/Lease-Labels dürfen den fehlenden Join nicht promoten.

## Untersuchte Alternativen

Ein Join aus passenden Statuswerten oder irgendeiner Phase-2-Zeile würde die falsche Aussage erhalten. Vollständige Observer-Build-Integration braucht die zugelassenen protokollierenden SPOP-Handoff-/Claim-/Owner-EOS- und HTX-Claim-Observer der getrennten H2-Builder, exakte Quell-/Buildprovenienz und unabhängige Clientzuordnung; das bleibt Folgeimplementierung.

## Implementierungsentscheidung

Bestehende Hostoperationen und technische Fail-closed-Prüfungen bleiben erhalten. Die Assertion heißt ausdrücklich Request-only-P2. Das Summary veröffentlicht result_scope=host_measurements_only, lifecycle_result=NOT_EXECUTED und companion_transaction_join=NOT_EXECUTED mit genauer Ursache fehlender Originalzeugen. Das unbelegte p1-p2-ack-handle-Label entfällt. Keine IDs werden erfunden.

## Geänderte Dateien und Tests

Combined-Shellrunner, fokussiertes Vertragstestmodul, generierte Quellbindungen/Archiv und dieses EN/DE-Paar. Die ausführbare Negativregression führt die echten P2-/Summary-Shellfunktionen mit fremder Transaktion und erfundenen Handle-/Lease-/Claim-Labels aus; daraus entsteht kein Lifecycle- oder Join-PASS.

## Befehle und Ergebnisse

Fokussiertes Framework-Unittestmodul: 24 Tests PASS, keine Skips. Shellsyntax, native Inventar-/Archivgenerierung und Checks, Dokumentation und Diffchecks sind im externen Laufbericht chat05-spop-companion-join-20261202 aufgezeichnet.

## Sicherheitsauswirkung

Evidenzaussagen sind auf ihre tatsächlichen Zeugen begrenzt. Bestehende Runtime-Fail-closed-Prüfungen bleiben erhalten. Die Änderung schwächt keine Hostvalidierung und ändert kein Connectorverhalten.

## Dokumentation und Runtime-Evidenz

Vollständige EN/DE-Begleiter beschreiben fehlende Originalidentitätszeugen und ausstehende Observer-Integration. Für diese begrenzte Summarykorrektur wurde kein frischer Host oder Build ausgeführt.

## Nicht ausgeführte Prüfungen

Keine neue Runtimeabnahme, Sonar, Push, PR, CI, Cloud-Ergebnis oder Merge. Lokaler Sonar/Hooks wurden für diese Implementierung ausdrücklich ausgenommen.

## Einschränkungen und Restrisiko

Der vollständige P1/P2-zu-ACK-Handle-zu-MRC1-Claim/Lease-zu-P3/P4-Transaktionsjoin bleibt NOT_EXECUTED. Sichere Implementierung benötigt Originalobserver und exakte Request-/Clientbindung; gewöhnliche aktuelle Logs liefern diese nicht. Strict/Off/Reject und kanonischer SPOP-Lifecycle bleiben getrennte koordinierte Aufgaben.

## Finaler Diff- und Review-Status

Fokussierte Framework-Korrektur in isoliertem Arbeitsbaum. Parent und MRTS bleiben unverändert. Finaler unveränderlicher Commit und Prüfungen stehen im externen Bericht; Remoteauslieferung bleibt bei der Koordination.
