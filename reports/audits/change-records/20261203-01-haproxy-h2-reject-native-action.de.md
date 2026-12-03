# H2-Reject-Beleg an die native HTX-Aktion binden

**Sprache:** Deutsch | [English](20261203-01-haproxy-h2-reject-native-action.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261203-01-haproxy-h2-reject-native-action |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `7964529b90820120ec9a289e8c96545e0b9de98b` |
| Issue oder Pull Request | Lokaler Nachlauf; keine Auslieferung in diesem Bericht |

## Motivation und Problemstellung

Der optionale HTX-H2-Reject-Reader erwartete eine Postcommit-Aktion namens `response body`. Der native Producer verwendet `native response body failure`. Die synthetische Fixture wiederholte den falschen Wortlaut des Readers und erkannte die Abweichung daher nicht. Ein echter HTX-Vierfallversuch bewahrte drei PASS-Ergebnisse und einen Reject-FAIL. Diese Änderung korrigiert den Reader und klassifiziert den ursprünglichen Versuch nicht um.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-HTX-H2-Reader, unabhängige synthetische Fixture, Korruptionskontrollen und generiertes Testdefinitionsarchiv. Parent-Produktquelle und dessen Gitlink bleiben externe Abhängigkeiten; MRTS bleibt read-only. Die aktive Auswahl mit80 Ausführungen/100 Fällen und die acht bestehenden H2-Standardfälle bleiben unverändert.

## Akzeptanzkriterien

HTX-Reject verlangt genau eine ursprüngliche Aktion `native response body failure` für die Zieltransaktion. Der SPOP-Companion behält seine Aktion `response-companion body`. Fehlende oder doppelte Aktionen, fremde Transaktionen, Transaktionssuffixe und falsche Aktionsnamen müssen scheitern. Alle bisherigen Body-Limit-, Wire-, Nachbar-/Folgeverkehrs-, Chronologie-, Provenienz- und Cleanup-Gates gelten weiter.

## Untersuchte Alternativen

Beide Aktionsphrasen zuzulassen würde einen unbelegten Zeugen behalten. Das Umschreiben alter Hostbelege würde deren ursprüngliche Identität verlieren. Der Reader folgt stattdessen der genauen Aktion des nativen Producers und bewahrt den alten Fehler als beobachtetes Ergebnis.

## Implementierungsentscheidung

Nur die erwartete Aktion ohne Companion ändert sich. Negative Tests durchlaufen den vollständigen Fallvalidator für beide Routen und erhalten die Transaktionsgrenze sowie die Eindeutigkeit des Zeugen. Synthetisches PASS belegt keine native Unterstützung.

## Geänderte Dateien und Tests

HTX-Reader, Extra-Mode-Fixture/-Tests, generiertes Definitionsarchiv und dieses englisch/deutsche Berichtspaar. Der neue Test prüft fehlende, doppelte, fremde und mit Suffix versehene Transaktionszeugen sowie eine falsche Aktionsstufe in beiden Routen.

## Befehle und Ergebnisse

Fokussierte Extra-Mode-Tests bestanden9/9; die vier H2-Testmodule bestanden47/47 in46,942s. Inventar-/Archiv-/Contract-Kataloggeneratoren und ihre Prüfungen waren erfolgreich. Die aktive Auswahl blieb bytegleich bei80 Ausführungen/100 Fällen. Der erste Viermodullauf scheiterte ausschließlich an zu langen synthetischen UDS-Pfaden im externen Tempverzeichnis; sein Fehlerbeleg blieb erhalten. Mit einer kurzen privaten externen Tempwurzel bestanden die unveränderten Tests. Dokumentations- und Diffprüfungen sind im Ausführungsplan dokumentiert.

## Sicherheitsauswirkung

Die Änderung korrigiert einen falschen Evidenzfehler. Sie schwächt keine Engine-Limit- oder Clientwirkungsprüfung ab, ändert kein Produktverhalten und hebt keine kanonische Lifecycle-Abdeckung an. Lokale Sonar-Prüfungen und Hooks bleiben durch die aktuelle Nutzeranweisung ausgesetzt; CI-Qualitätsgates gelten weiterhin vor Auslieferung.

## Dokumentation und Runtime-Evidenz

Dieser Bericht besitzt eine englische Begleitdatei. Der vorherige native Hostversuch bleibt FAIL. Vor einer Abnahmebehauptung ist ein frischer nativer Lauf mit Manifesten der korrigierten Framework-Revision erforderlich; dessen Ausführung besitzt der Koordinator.

## Nicht ausgeführte Prüfungen

Native Hosts/Builds, vollständige aktive Suite, CI und aktuelle Cloud-Analyse liegen außerhalb dieses Quellkorrekturschritts.

## Einschränkungen und Restrisiko

Die Korrektur allein liefert keine neue Laufzeitquittung. Sie hängt vom expliziten Aktionswortlaut des nativen Producers ab; künftige Wortlautänderungen müssen Producer-/Reader-Verträge gemeinsam aktualisieren.

## Finaler Diff- und Review-Status

Lokaler isolierter Nachlauf ab der angegebenen Basis zur unabhängigen Prüfung. Kein Push, Merge, Parent-Eingriff oder MRTS-Eingriff.
