# Änderungsnachweis

**Sprache:** Deutsch | [English](20261202-13-traefik-host-version.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-13-traefik-host-version |
| UTC date | 2026-12-02 |
| Framework base revision | 02abc018fd90c5049259b7f4c969cc68a0675289 |
| Issue or pull request | [Framework #222](https://github.com/Easton97-Jens/ModSecurity-test-Framework/pull/222) |

## Motivation und Problemstellung

Die kanonische Traefik-Inventarisierung im Full-Lifecycle-Profil las ein geerbtes Binary oder einen Shared-Cache-Standard, nachdem der Kindprozess sein eigenes gepinntes Binary gestagt hatte. Ein erfolgreicher Hostlauf konnte deshalb mit host_version=not_provisioned finalisiert werden.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-no-CRS-Inventarisierung und Regression mit ausgeführtem Shellausschnitt. Parent-Quelle/Gitlink unverändert; MRTS bleibt nur lesbar. Vorhandene Prüfungen für Symlinks, Eigentümer, Linkanzahl und Berechtigungen bleiben wirksam.

## Akzeptanzkriterien

Jedes Traefik-Artefaktprofil löst ausschließlich das feste gestagte Binary unter dem aktuellen Connector-Buildroot auf. Fehlende, unsichere oder fremde Stagekandidaten dürfen nicht auf geerbte Binaries zurückfallen.

## Untersuchte Alternativen

Die Weitergabe von Umgebungsvariablen des Kindprozesses würde einen weiteren veränderlichen Zustandskanal schaffen. Ein geerbtes oder gecachtes Binary identifiziert den tatsächlich gestarteten Host nicht.

## Implementierungsentscheidung

Den vorhandenen Resolver für gestagte Hosts für generische und Full-Lifecycle-Traefik-Inventare verwenden. Bei fehlendem oder unsicherem Binary bleibt not_provisioned; das abschließende Pass-Gate bleibt wirksam.

## Geänderte Dateien und Tests

`run-no-crs-baseline.sh`, `test_resolve_traefik_host_binary.py`, generierte Active-Case-Digestbindungen/Archiv und gepaarte Change Records/Indizes. Die Shellregression prüft beide Profile, eine gültige Stage, fehlende Stage, Symlink und fremde Stage bei vorhandenem unabhängigem geerbtem Binary.

## Befehle und Ergebnisse

Fokussierter Unittestlauf mit Framework-Python: 21 Tests bestanden (Exit 0). Die erweiterte Regression scheiterte gegen die alte Quelle an vier Full-Lifecycle-Prüfungen (Exit 1). Genaue Validierung und Metadaten-/Dokumentationsprüfungen stehen extern unter `t07-resume-20261202/host-version-fix/plan.md`.

## Sicherheitsauswirkung

Keine neue Ausführungsberechtigung und keine gelockerte Kontrolle. Das Inventar verwendet den etablierten Resolver mit festem Pfad und verwirft unsichere Kandidaten, statt ein anderes Binary einzusetzen.

## Dokumentation und Runtime-Evidenz

Gepaarte Records dokumentieren die Änderung. Nur Beleg aus ausgeführter Shellregression; dieser Worker erhob keinen neuen kanonischen Hostnachweis.

## Nicht ausgeführte Prüfungen

Frische Hostabnahme und gehostete PR-/Cloud-Gates gehören zur Integration. Lokale Sonar-CLI/Hooks sind durch ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Eine konkrete Hostversion allein belegt weder Laufzeitfähigkeit noch vollständige Matrixabdeckung oder Produktionsreife.

## Finaler Diff- und Review-Status

Begrenzten Quell-/Testdiff geprüft; keine Secrets oder rohen sensiblen Daten dokumentiert. Sauberer Taskcommit zur Integration vorbereitet; kein Push oder Merge durch diesen Worker.
