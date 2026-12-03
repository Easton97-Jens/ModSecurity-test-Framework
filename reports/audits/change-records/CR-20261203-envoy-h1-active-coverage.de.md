# Weitere Envoy-No-CRS-Fälle am nativen Host ausführen

**Sprache** | [English](CR-20261203-envoy-h1-active-coverage.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | CR-20261203-envoy-h1-active-coverage |
| UTC-Datum | 2026-12-03 |
| Framework-Basisrevision | `5e2dfc171db9b382b40ca764aff9ff19c7bcd256` |

## Motivation und Problemstellung

Der vollständige Envoy-Lifecycle wählte 80 Fälle aus. Der letzte finalisierte Bericht enthielt 26 bestandene und 54 nicht ausgeführte Fälle. Der H1-Runner erfasste bereits einige passende Client- und Engine-Beobachtungen. Für drei P1-Verhalten fehlten aktive Proben.

## Betroffene Komponenten und Sicherheitsgrenzen

Die Änderung betrifft den Framework-Envoy-Runner, seinen HTTP-Client, den Lifecycle-Collector und die Fallnormalisierung. Die Proben nutzen privaten TLS-Loopback und synthetische Marker aus der vorhandenen No-CRS-Fixture.

## Akzeptanzkriterien

429 und 302 mit der exakten P1-Regel und Transaktions-ID beobachten, das Redirect-Ziel prüfen und für die Schreibweisenprüfung einen kleingeschriebenen Headernamen senden. P3-Deny vor Commit und P4-Log-only an die passenden Client- und nativen Ereignisse binden. Die bestehende Auswahl beibehalten.

## Untersuchte Alternativen

Ein Status aus der Laufzusammenfassung kann eine Clientbeobachtung und eine Regelentscheidung aus verschiedenen Anfragen zusammenführen. Der Collector prüft deshalb Clientbeobachtung und natives Ereignis gemeinsam.

## Implementierungsentscheidung

Die H1-Baseline sendet drei zusätzliche Anfragen. Der Collector bindet den P3-403 und den P4-First-Byte-Beleg an das jeweilige native Ereignis. Die P3-Statusmetadaten verlangen das Hostereignis, da Envoy zusätzlich die Engine-Entscheidung ausgibt.

## Geänderte Dateien und Tests

Der Envoy-H1-Shellrunner und sein Client, der No-CRS-Collector und der Finalizer sowie ihre bestehenden fokussierten Testmodule sind aktualisiert. Die nativen Inventarbindungen und das Spezialtestarchiv wurden regeneriert.

## Befehle und Ergebnisse

Die gezielten Python-Prüfungen waren erfolgreich. 85 Tests wurden gemeldet, davon drei übersprungen. Nativer Build und H1-Hostlauf bestanden. Der Collector verifizierte 15 Fälle. Die Normalisierung und Aliasauflösung über diese Evidenz ergab 34 bestandene Zeilen der unveränderten 80er-Auswahl, einschließlich aller vorher bestandenen Zeilen. Fünf direkte H2-Läufe auf dem sauberen gepinnten Paar bestanden separat.

### Konflikt- und Sonar-Nacharbeit

Die Nacharbeit übernimmt master `5963900cf3a89c66253dc7c9a79e6f6cbd7be70a` in den ursprünglichen PR-Head `21e8fd9133f1fe6763d80512579739ba54ac4b8f`. Der Collector erhält die einmal berechnete Event-Evidenz des Masters für HAProxy-Safe-Wiederverwendung und Envoy-Outcome-Fälle. Die Quellpoolvereinigung bewahrt die Receipt-Bindung des Masters und alle Envoy-Verweise: 536 Bindungen bei unveränderter Auswahl von 80 Ausführungen/100 Fällen. Die kanonischen Generatoren aktualisieren Inventardigests und Spezialistenarchiv. Die ungenutzte `listen`-Bindung im Strict-H1-Helper wird für Sonar `python:S1481` zu `_`; das Verhalten bleibt gleich.

Mit Framework-Python 3.15.2 bestanden vor der anschließenden NGINX-Writer-Integration 16 gezielte Tests: sieben Envoy-/Normalisierungsprüfungen, sechs HAProxy-Safe-Event-Wiederverwendungsprüfungen, zwei Receipt-Collector-Prüfungen und ein kanonischer Receipt-/Finalizer-/Writer-Roundtrip. Dies sind lokale Vertragstests, keine neue native Hostqualifizierung.

### Integration der gemergten PR227- und PR228-Änderungen

Der tatsächliche Master-Tree `e6f5ebc27df7c6582ec47ed3dbc638a27e15fcaa` wurde auf Gleichheit mit dem bei der lokalen Vorbereitung verwendeten PR228-Kandidaten geprüft; die Veröffentlichung bindet den oben genannten tatsächlichen Master-Commit als Integrationselternteil. Bei dieser zusätzlichen Integration war nur das generierte Spezialistenarchiv konfliktbehaftet. Seine kanonische Regeneration erhält die exakte Vereinigung der 722 enthaltenen Quellpfade, 95 nativen Quellpfade und Testdefinitionen beider Eltern. Das Inventar bleibt bytegleich mit 536 Bindungen, 80 Ausführungen und 100 Fällen. Collector und Strict-H1-Sonar-Korrektur bleiben bytegleich zum zuvor geprüften PR229-Kandidaten; der gemeinsame Writer entspricht exakt master.

Sechs gezielte Integrationstests des gemeinsamen Writers bestanden mit Python 3.15.2: der kanonische HAProxy-Receipt-/Finalizer-/Writer-Roundtrip und fünf Projektionsprüfungen für explizite Evidenz mit PASS, unvollständiger Evidenz, BLOCKED und FAIL. Inventar-, Archiv-, Framework-Vertragskatalog-, Dokumentations- und Diff-Prüfungen bestanden. Bereits geprüfte unveränderte Envoy- und Collector-Pfade wurden nicht erneut getestet. Eine frische SonarQube-Cloud-Analyse des veröffentlichten Heads mit null Befunden und feste Repository-Vorgaben sind Merge-Voraussetzungen; gemäß ausdrücklicher Nutzeranweisung muss übrige CI nach frischem Sonar 0 nicht erneut abgewartet werden, sichtbare Fehler bleiben jedoch Blocker. RTK und lokales Sonar entfallen gemäß ausdrücklicher Ausnahme für diese Aufgabe. Parent-Produktcode, dessen Framework-Gitlink und MRTS bleiben unverändert.

## Sicherheitsauswirkung

Die Normalisierung verlangt den exakten Lauf, die Transaktion und eine native Hostintervention. Negativtests prüfen eine fremde Anfrage, einen anderen Lauf, widersprüchliche Interventionsdaten und doppelte native Hostereignisse.

## Dokumentation und Runtime-Evidenz

Die Änderung erfasst zusätzliche Evidenz im bestehenden Laufpfad. Der lokale Lauf und der exportierte Vergleich halten native und normalisierte Beobachtungen fest.

### Native Transportabdeckung

Der vollständige Lifecycle führt die fünf gepflegten H2-Proben und einen eigenen Strict-H1-Prüfer für die ausgewählten Fälle aus. Ein unabhängiger Client beobachtet das Ende des HTTP/2-Streams oder die unvollständige HTTP/1.1-Antwort. Kontrollverbindung und Folgeanfrage werden getrennt gemessen. Der Finalizer bewahrt die Rohbelege auf, öffnet sie erneut und bindet ihre Digests an Lauf und Quellrevisionen. Das Common-Engine-Ereignis und die gemessenen Transportfakten bleiben getrennt.

Die H1-Safe-Fixture sendet den P4-Marker über zwei Response-Chunks. Der Collector übernimmt den Split-Beleg nach Clientbeobachtung des ersten Teils an der Barriere, vollständig übertragenem Body und passender nativer Regelentscheidung samt Laufzeitabschluss. Die Ereignis-Allowlist nimmt dafür das zusätzliche boolesche Feld auf.

Die privaten H1-Lifecycle-Proben führen einen Einzelrequest mit anschließendem Shutdown und eine zusammenhängende 200/403/200-Folge aus. Die private P1-Fixture konfiguriert den unterstützten Header für die Transaktionskennung. Das Audit lässt Header- und Body-Abschnitte weg und bindet Regel-IDs an HTTP-Antworten und native Completions. Die zusätzlichen Hostbelege werden anhand ihrer versiegelten Dateien erneut geprüft.

## Nicht ausgeführte Prüfungen

Der kanonische Zielaufruf erreichte den Host und schrieb einen Endbericht mit 34 bestandenen und 46 nicht ausgeführten ausgewählten Fällen. Die Gesamtvalidierung stoppte an der Provenienzprüfung des geänderten Framework-Arbeitsbaums. Für die Abnahme fehlen ein sauberer Kandidat und die vollständige Abdeckung.

## Einschränkungen und Restrisiko

46 ausgewählte Fälle haben im lokalen H1-Vergleich weiterhin keinen PASS. H2-Evidenz liegt gesondert vor und benötigt die Anbindung an die kanonische Auswertung. Der ausgewählte P4-Vertrag `minimal` braucht eine fachliche Klärung, da Envoy Off, Safe und Strict zulässt.

## Finaler Diff- und Review-Status

Der Kandidat wurde lokal gegen Parent `5e2199dc` geprüft. Der Framework-Pin bleibt `5e2dfc17`.
