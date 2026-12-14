# Change Record: CR-20261214-framework-coverage-summary-refresh

**Sprache:** [English](CR-20261214-framework-coverage-summary-refresh.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261214-framework-coverage-summary-refresh |
| UTC | 2026-12-14 |
| Framework-Basis | `148f300c359b4de2200983257bbd879a965b1703` |

## Motivation und Problemstellung

Eine Repository-Auswertung stufte die Wurzel-Abdeckungsübersicht seit 2026-07-13 als veraltet ein. Diese Änderung erzeugt die kanonische Abdeckungsübersicht und ihre generierten Begleitdateien aus dem aktuellen `tests/cases`-Baum mit dem hauseigenen Generator neu.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur generiertes Reporting: `TEST-COVERAGE-SUMMARY.md`, `docs/testing/test-coverage-overview.md` und die generierten Coverage-/Runtime-Dokumente unter `docs/testing/generated/`. Kein Testfall, Validierer, CI-Gate, aktives Inventar und kein generierter Bericht unter `reports/` wurde geändert. MRTS blieb read-only (der Generator liest den gepinnten MRTS-Checkout).

## Akzeptanzkriterien

`make generate-test-matrix` schreibt alle geänderten Dateien; `make check-coverage-summary-freshness` besteht mit einem Stempel, der die Übersicht an die exakte HEAD-`tests/cases`-Baum-ID bindet; die deutsche Begleitdatei behält ihren designbedingten Nur-Stempel-Zustand.

## Untersuchte Alternativen

Handeditieren der Übersichten, Neuerzeugen der deutschen Begleitdatei per Übersetzung und `--mark-stale` wurden verworfen: Die Übersichten gehören zum Generator, die deutsche Begleitdatei ist dem Design nach nur gestempelt (ihr Stempel bleibt idempotent), und Stempeln als veraltet würde die frischen Zahlen verwerfen.

## Implementierungsentscheidung

Neu erzeugt über den kanonischen Pfad `make generate-test-matrix` unter dem kanonischen with-MRTS-Profil (Feature-Demo ausgeschlossen; siehe nicht ausgeführte Prüfungen). Der englische Stempel lautet jetzt `revision=148f300c… cases-tree=3b5ebbf5… generated=2026-12-14 status=current`; die Freshness-Zeile meldet aktuell per 2026-12-14.

## Geänderte Dateien und Tests

11 generatorgeschriebene Dateien (+2.330/−2.315): Wurzelübersicht, Testing-Übersicht, fünf Coverage-Generates, vier Runtime-Generates. Die deutsche Übersicht hat dem Design entsprechend keinen Diff. Wesentliche Zahlendeltas gegenüber 2026-07-13: YAML-Fälle gesamt 559→554 (MRTS importiert 399→383; Feature-Demo 16→0, siehe nicht ausgeführte Prüfungen), frühere XFAIL 95→98, RESPONSE_BODY 28→36 bzw. 37→45, MRTS-Golden-Drift unverändert (upstream tests/rules 157|157|157|0 und 15|15|15|0), Runtime-Matrix PASS Apache/NGINX/HAProxy 54/60/105→53/56/103.

## Befehle und Ergebnisse

- `make generate-test-matrix` (gepinnte Umgebung, laufbezogene Build-Roots): Exit 0.
- `make check-coverage-summary-freshness`: `coverage summary freshness: ok`.
- Sämtliche temporären Build-/Paketdaten unter dem Task-Run-Verzeichnis; Haupt-Checkouts als clean verifiziert.

## Sicherheitsauswirkung

Keine; reine Reporting-Regenerierung. Kein Check, Validierer oder Gate wird geschwächt, keine generierte Datei handeditiert.

## Dokumentation und Runtime-Evidenz

Die generierten Runtime-Dokumente spiegeln die getrackten historischen Runtime-Snapshot-Zählungen (Attempted-Counts unverändert); es wird keine neue Host-Runtime-Evidenz behauptet.

## Nicht ausgeführte Prüfungen

`MODSECURITY_MRTS_INCLUDE_FEATURE_DEMO=1` ist am aktuellen MRTS-Pin BLOCKED (`feature-demo has duplicate rule IDs with upstream-config-tests`, MRTS-seitige Kollisionsprüfung); die 16 Feature-Demo-Fälle des alten Berichts fehlen daher in den frischen Zahlen, bis die MRTS-Seite die doppelten Regel-IDs auflöst. MRTS ist in diesem Task read-only, ein MRTS-Fix wurde nicht versucht.

## Einschränkungen und Restrisiko

Die deutsche Begleitdatei bleibt als `stale` gestempelt (Design: nur Stempel); maßgeblich für aktuelle Zahlen ist bis auf Weiteres die englische Übersicht. Die Feature-Demo-Lücke liegt bei MRTS.

## Finaler Diff- und Review-Status

Entwurf zur Review. Generatorgeschrieben und Freshness-Check bestanden; kein Commit auf `master`, kein Merge, keine Parent- oder Gitlink-Änderung.
