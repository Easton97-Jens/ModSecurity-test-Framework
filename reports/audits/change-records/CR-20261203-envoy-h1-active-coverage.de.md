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
