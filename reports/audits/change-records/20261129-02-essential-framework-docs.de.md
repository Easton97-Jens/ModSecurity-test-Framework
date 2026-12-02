# Change Record zur wesentlichen Framework-Dokumentation

**Sprache:** [English](20261129-02-essential-framework-docs.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-02-essential-framework-docs |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `3ee3ac86a76e4b732a366bd3c72ca3e9213f0216` |
| Issue oder Pull Request | Bereinigung der Framework-Dokumentation |

## Motivation und Problemstellung

Im längsten Leitfaden standen aktuelle Test- und Nachweisanleitungen neben
datierten Migrations-, CI- und Lieferberichten. Im Dokumentationsindex fehlte
der direkte Link zum Leitfaden für die Test-Suite.

## Betroffene Komponenten und Sicherheitsgrenzen

Dokumentationsindex, Test-Suite-Handbuch und Nachweisleitfaden ändern sich in
beiden Sprachfassungen. Eingabezulassung, Zuständigkeit für gepinnte Quellen,
geschützte Testaufrufe und Nachweise geschützter Hostläufe bleiben beschrieben.

## Akzeptanzkriterien

Beide Sprachfassungen erläutern aktuelle Testauswahl, Aufrufe, Integration
und Nachweisgrenzen. Frühere Aufzeichnungen bleiben über feste Revisionen
oder Change Records erreichbar. Die nativen Dokumentationsprüfungen bestehen.

## Untersuchte Alternativen

Eine separate Kopie des alten Handbuchs würde die veröffentlichte Historie
doppeln. Die veröffentlichte Basisrevision enthält bereits den Originaltext.

## Implementierungsentscheidung

Den Index nach Aufgaben gliedern. Aktuelle Befehle und Verträge im Handbuch
belassen und historische Details an die feste Revision verlinken. Für die
beiden Diagnoseläufe mit bereits gebauten NGINX-Artefakten auf die vorhandenen
Change Records verweisen.

## Geänderte Dateien und Tests

- `docs/README.md` und `docs/README.de.md`
- `docs/connector-test-suite.md` und `docs/connector-test-suite.de.md`
- `docs/testing-and-evidence.md` und `docs/testing-and-evidence.de.md`
- Dieses Change-Record-Paar

Die bisherigen Inhalte der Testdefinitionen, Fixtures und generierten Ausgaben
bleiben erhalten.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | ---: | --- | --- |
| `make check-documentation` | 0 | Relative Links, Sprachpaare, Variablenabdeckung, Pfadreferenzen und Record-Format geprüft | Lokaler Framework-Worktree |
| `make check-no-crs-doc-consistency` | 0 | Prüfung des kanonischen No-CRS-Katalogs mit 166 Fällen | Lokaler Framework-Worktree |
| `git diff --check` | 0 | Whitespace-Prüfung für die Leitfadenänderungen bestanden | Lokaler Framework-Worktree |

## Sicherheitsauswirkung

Die redaktionelle Änderung erhält die ausführbaren Kontrollen und die
Referenzdokumentation für private Eingaben, Ausgabepfade und geschützte Hostprüfungen.

## Dokumentation und Runtime-Evidenz

Die drei englischen und deutschen Leitfadenpaare und dieser Record decken
den redaktionellen Umfang ab. Es wurden keine neuen Laufzeit- oder
Lifecycle-Nachweise erfasst.

## Nicht ausgeführte Prüfungen

Hostausführung und erneute Berichterstellung lagen außerhalb der
Leitfadenänderungen. Die historischen Diagnosen stehen in den ursprünglichen
Change Records.

## Einschränkungen und Restrisiko

Historische Aussagen gelten für die jeweils aufgezeichnete Revision. Im
Framework gibt es derzeit kein `examples/`-Verzeichnis und keine
`pr-*`-Leitfäden unter `docs/`.

## Finaler Diff- und Review-Status

Der Diff umfasst Framework-Dokumentation und diesen Record. Historische
Berichtsinhalte bleiben über Verweise erreichbar. Der Framework-Pull-Request
dokumentiert Veröffentlichung und CI-Nachweise.
