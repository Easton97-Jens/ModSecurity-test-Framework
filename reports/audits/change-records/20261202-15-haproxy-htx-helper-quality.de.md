# HAProxy-HTX-H1-Modusbelege vereinfachen

**Sprache:** Deutsch | [English](20261202-15-haproxy-htx-helper-quality.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change ID | 20261202-15-haproxy-htx-helper-quality |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `74b440e2` |
| Issue oder Pull Request | Framework PR #220 |

## Motivation und Problemstellung

Die aktuelle Cloud-Analyse meldet wiederholte Literale, komplexe Funktionen, uneindeutige Schleifen-Closures und Regex-Stilbefunde im optionalen H1-P4-Helfer. Ein grünes Quality Gate lässt diese offenen Issues weiter sichtbar.

## Betroffene Komponenten und Sicherheitsgrenzen

Der Framework-eigene HTX-Helfer behält seine geschlossene Fixture mit fünf Fällen und sämtliche Originalbelegprüfungen. Parent-Quellcode, sein Gitlink und MRTS liegen außerhalb dieser Änderung. Die Umstrukturierung promoviert keine kanonische Lifecycle-Unterstützung und erzeugt keine Hostbelege.

## Akzeptanzkriterien

Der Helfer verwendet benannte MIME- und Artefaktkonstanten, begrenzte Prüfschritte, an den jeweiligen Fall gebundene Upstream- und First-Byte-Factories sowie gleichwertige ASCII-Regexe. Bestehende Ablehnungstests und unabhängige Factory-Identitätsregressionen bestehen. Generierte Quellenbindungen bleiben konsistent und die aktive Auswahl bleibt bei 80 Ausführungen / 100 Fällen.

## Untersuchte Alternativen

Regelunterdrückungen oder gelockerte Belegprüfungen würden das Qualitäts- oder Belegproblem offenlassen. Die bestehende Logik bleibt in kleineren Funktionen erhalten.

## Implementierungsentscheidung

Beobachtungs-, Client-, Followup-, Cleanup- und native Entscheidungsprüfungen werden ohne Änderung ihrer Reihenfolge oder Prädikate ausgelagert. Ein unveränderlicher Laufkontext führt dieselben fünf Fälle durch einen Helfer pro Fall aus. Upstream und First-Byte-Callbacks entstehen in Factories, sodass jeder Aufruf seine eigene Fallidentität bindet. Vier Leerzeichen werden durch eine exakte Wiederholung ersetzt; `re.ASCII` erhält die Beschränkung der Startzeit auf ASCII-Ziffern.

## Geänderte Dateien und Tests

HTX-Helfer, fokussierte Helfertests, generierte Inventar-/Archivdaten und dieser zweisprachige Change Record ändern sich. Zwei neue Tests ohne Sockets erzeugen mehrere Factories vor ihrer Nutzung, prüfen deren ursprüngliche Anfrage-/Fallpfade und dass jeder Callback nur seinen eigenen Upstream freigibt. Die Cleanup-Mutationen lehnen zusätzlich eine Nicht-ASCII-Ziffer ab.

## Befehle und Ergebnisse

Die abschließende fokussierte Helfersuite bestand mit 37/37 Tests in 35,762 Sekunden; die P4-Auswahl bestand mit 13/13. Inventarbindungen, Archiv und Vertragkatalog bestanden jeweils mit `--check`. Alle 80 Ausführungen / 100 Fälle und Nicht-Bindungsfelder des aktiven Inventars bleiben unverändert; nur eine Quellen-SHA ändert sich. Das Archiv erhält zwei zusätzliche optionale Definitionen. Der Dokumentationscheck bestand nach Anpassung der deutschen Überschriften an die Vorlage. Der Diffcheck bestand.

## Sicherheitsauswirkung

Alle Prüfungen von Ziel, Kontrolle, nativer Entscheidung, Originalartefakt, wirksamer Konfiguration und Cleanup bleiben erforderlich. Kein Test, Scanner, Authentifizierung, Isolation oder Quality Gate wird abgeschwächt.

## Dokumentation und Runtime-Evidenz

Dieser Bericht hat eine englische Begleitdatei. Bestehende native Receipts bleiben an ihre tatsächliche Quellenrevision gebunden; ein neuer nativer Hostbefund wird hier nicht behauptet.

## Nicht ausgeführte Prüfungen

In dieser isolierten Umstrukturierung laufen kein nativer Host, keine vollständige aktive Suite, keine lokale Sonar-Analyse und keine Cloud-Analyse des neuen Heads.

## Einschränkungen und Restrisiko

Das Schließen der Cloud-Issues erfordert die Analyse des später veröffentlichten PR-Heads. Native Aussagen benötigen neue Quellenbindung und die passenden Hostbelege.

## Finaler Diff- und Review-Status

Die Auslagerung erhält alle 41 ursprünglichen `_p4_require`-Bedingungen. Fokussierte Validierung und eigener Diffreview sind abgeschlossen. Unabhängiger Integrationsreview und Cloud-Analyse folgen am späteren PR-Head.
