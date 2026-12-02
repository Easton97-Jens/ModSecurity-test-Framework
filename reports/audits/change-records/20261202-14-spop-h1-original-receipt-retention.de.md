# Originale SPOP-H1-Observer-Receipts aufbewahren und erneut prüfen

**Sprache:** Deutsch | [English](20261202-14-spop-h1-original-receipt-retention.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-14-spop-h1-original-receipt-retention |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `57c28cc6` |
| Issue oder Pull Request | Folgearbeit zu Framework-PR #220 |

## Motivation und Problemstellung

Die Receipt-Aufnahme allein transportierte Originalbelege noch nicht durch Rohcollector und kanonischen Finalizer. Eine spätere abgeleitete Summary könnte die genaue Owner-Transaktion, Lease, wirksame Konfiguration oder Cleanupbelege verlieren.

## Betroffene Komponenten und Sicherheitsgrenzen

Nur Framework-Änderungen ergänzen einen geschlossenen NoCRS-Receipt-Deskriptor und eine reine Transportbeilage. Parent-Quelle/Gitlink und MRTS bleiben unverändert. Der Observer bleibt test_only_observer. Der Collector verlangt alle drei ausdrücklichen Argumente: `--spop-h1-observer-receipt`, `--spop-h1-observer-sha256` und `--spop-h1-observer-profile haproxy_spop_h1_observer_v1`.

## Akzeptanzkriterien

Ein ausdrücklich benanntes, unvermischtes Receipt wird aufgenommen und kopiert, danach erneut nach inventory/spop-h1-observer kopiert. validate --check all öffnet aufbewahrte Originale erneut und weist Korruption ab. Der Gesamtstatus bleibt NOT_EXECUTED und kein kanonischer Fall wird PASS.

## Untersuchte Alternativen

Das Umschreiben absoluter Konfigurationspfade würde Originalbelege verändern. Eine Einordnung als generischer nativer HTX-Pfad würde Produzentenidentität und fehlende Lifecycle-Verpflichtungen verlieren.

## Implementierungsentscheidung

Die geschlossene Originaldateimenge, das Originalreceipt, Bytekopien beider Buildmanifeste und die erneut berechenbare Aufnahmeprojektion bleiben erhalten. Die ursprüngliche Produzentenwurzel wird für die Konfigurationsdarstellung ausdrücklich gebunden, während kopierte Runtimebytes gelesen werden. Native Manifestaufnahme prüft weiterhin die ursprünglichen Buildbäume und Bibliotheken; die kopierten Manifesthashes müssen zum Receipt passen. Die Prüfungen ihrer Binär-/Quellpfade bleiben erhalten.

## Geänderte Dateien und Tests

Aufnahmemodul, Observer-Validierung der aufbewahrten Herkunft, Rohcollector-Argumente, Finalizer-Aufbewahrung/Status-/Schemaprüfungen, Result-/Receiptschemas, realistische Round-Trip- und neu versiegelte Negativtests, generiertes Inventar/Archiv und dieser EN/DE-Eintrag.

## Befehle und Ergebnisse

Fokussierte Tests prüfen originale Aufnahme, Finalisierung und validate --check all mit realistisch geformten Wires und Metadaten. Synthetische Buildaufnahme und Quellsauberkeit sind ausdrücklich gemockt. Der gemeinsame Aufnahme-, Retention-, Observer-, Collector- und NoCRS-Satz bestand 206 Tests mit drei bestehenden Kontext-Skips (203 bestanden), Exit0. Inventar-/Archivgenerierung und Prüfungen, vollständige Dokumentation und Diffchecks bestanden.

## Sicherheitsauswirkung

Der Transport weist gemischte Fallquellen, fremde Quell-/Laufidentität, ausbrechende Quellwurzeln, Schemaergänzungen und abgeleitetes PASS ab. Originalbytes werden privat kopiert und hashgebunden. UUID-/Handle-/Lease-/Regel- und Cleanupsemantik werden unabhängig erneut geprüft.

## Dokumentation und Runtime-Evidenz

Dieser Eintrag besitzt eine vollständige englische Begleitfassung. Unit-Round-Trips belegen nur Transportverträge. Ein frischer revisionsgleicher Observer-Host und Wiederprüfung seiner aufbewahrten Originale bleiben für eine Laufzeitaussage erforderlich.

## Nicht ausgeführte Prüfungen

Für diesen Meilenstein wurden kein nativer Build, Host, vollständiger aktiver Satz oder Cloud-Analyse ausgeführt. Lokale manuelle Sonar-Prüfung und Hooks bleiben durch den Nutzer ausgenommen; Liefergates bleiben anwendbar.

## Einschränkungen und Restrisiko

Kein neuer ausgewählter Lifecycle-Alias oder Hostdispatch wird ergänzt. P1/P2-Deny-Kontrollen, Strict/Off/Reject und FirstByte bleiben NOT_EXECUTED. Der Transport nutzt eine generische NoCRS-Hülle mit eigenem benanntem Receiptprofil; canonical_import bleibt NOT_EXECUTED. Die ursprünglichen nativen Buildbäume bleiben Validierungsvoraussetzung, auch nachdem Runtimeoriginale entfernt wurden.

## Finaler Diff- und Review-Status

Der begrenzte unabhängige Quellreview fand keine materielle Abschwächung und bestätigte die tatsächliche Wiederprüfungskette sowie die Aufnahme über originale Buildpfade. Ein frischer revisionsgleicher Host-Round-Trip bleibt vor einer Runtime-Promotion erforderlich. Die aktive Auswahl bleibt 80 Ausführungen/100 Fälle; diese Route bleibt ausdrücklich Opt-in.
