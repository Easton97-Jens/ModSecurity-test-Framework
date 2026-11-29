# Change Record

**Sprache:** [English](20261129-01-envoy-phase4-host-evidence.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261129-01-envoy-phase4-host-evidence |
| UTC-Datum | 2026-11-29 |
| Framework-Basisrevision | `e69e60b36fd754f64388b8c631f6492853a19dbe` |
| Issue oder Pull Request | Lokaler Arbeitsbaum |

## Motivation und Problemstellung

Die Envoy-H1-Lifecycle-Probes wählten Vektormarker, während der kanonische Aufruf die Baseline-Regeln lud. Für Envoy H2 fehlten ein legitimer P2-POST und ein passiver P4-Off-Fall mit unabhängig gemessenen Response-Digests.

## Betroffene Komponenten und Sicherheitsgrenzen

Das Framework besitzt Envoy-H1/H2-Fixtures, Wire-Beobachtungen, Opt-in-Register und Quellenbindungen. Der gemeinsame Wireclient hasht empfangene DATA ohne Payloadspeicherung.

## Akzeptanzkriterien

Beide Envoy-H2-Adapter bieten die zwei zusätzlichen Opt-in-Fälle. TLS, Streamidentität, Zielcleanup, gesunder Nachbar und Folge, native Regelkorrelation und Entity-Digests bleiben geprüft. Das Standardinventar bleibt bei höchstens 100 expandierten Fällen. Die kanonische H1-Qualifikation benötigt zusätzlich terminale Host- und Collectorresultate.

## Untersuchte Alternativen

Die kanonische Baseline bleibt der ausgewählte Regelsatz. Die explizite Fixtureauswahl erhält die Vektorprobe. Ein eigener passiver Regelsatz wählt den Off-Sentinel.

## Implementierungsentscheidung

Der H1-Runner wählt passende Baseline- oder Vektorerwartungen. Die H2-Fixture liest begrenzte Chunked-Requestentities und prüft den Kontrollbody. P4 Off trifft die passive Regel 1100399. Strict prüft den erwarteten Digest des empfangenen Bodys zusammen mit dem Streamreset.

Für B4 erhält `connector_suite/adapters/envoy/config/envoy-ext-authz-smoke.yaml.in` das HTTP-Autorisierungsziel. Der Envoy-Transportvertragstest prüft die Bindung an das Request-Target im klassischen Dienst und beide pfadändernden Konfigurationsfelder.

Der Folgepatch verwendet direkte Zuordnungen für die H2-Fallauswahl und eigene Funktionen für den Companion-Preflight sowie die Reset- und Requestbody-Prüfung. Die nativen Assertions prüfen dieselben Ereignisse und Transportergebnisse.

## Geänderte Dateien und Tests

Envoy-Runner/Helper und Vertragstests, direkter und Companion-H2-Runner, native_h2_probe.py, non_nginx_h2_acceptance.py, dessen Registertests, Off-Regelsatz, zweisprachige Protokolldokumentation und nativ generierte Inventar-/Archivausgaben.

## Befehle und Ergebnisse

Der fokussierte unittest-Aufruf für `test_envoy_h2_acceptance` und `test_non_nginx_h2_registry` bestand 19 Tests. Sechs erhaltene native Reports für beide Envoy-Routen und phase2_allow, phase4_off und phase4_strict melden PASS und Cleanup PASS. Die aufbewahrte Laufkennung lautet `e06-h2-register`. Native Inventarbindungen und Archiv wurden generiert. Danach bestand `make check-active-inventory` mit 100 automatisch expandierten Fällen. Die fokussierte H1-Suite bestand 31 Tests. Change-Record-, zweisprachige Variablendokumentations- und Diff-Prüfung bestanden. Natives H1-Kind und First-Byte-Receipt bestanden. Der vollständige Parent-Finalizer besitzt eigene Abnahmeanforderungen.

Der H1-Source-Collector bestand zehn native Fälle. Der vollständige Parent-Finalizer braucht ein eigenes terminales Resultat. Die fokussierten Envoy- und HTTP-Autorisierungssuiten bestanden nach B4 mit 39 Tests. Der reguläre TLS-Safe-Smoke und ein separater Pfad-und-Query-Kontrolllauf bestanden. Das neu erzeugte Spezialarchiv und das Standardinventar mit 100 Fällen bestanden ihre Prüfungen.

## Sicherheitsauswirkung

Die Evidenzvalidatoren erhalten die native Quellen-/Artefaktzulassung und weisen veränderte Korrelation, Bodyzählung und Digests zurück. Fixture-Eingaben und -Ausgaben bleiben begrenzt.

## Dokumentation und Runtime-Evidenz

Aktualisiert wurden `docs/protocol-acceptance-preparation.md` und das deutsche Gegenstück. Echte Envoy-Läufe erzeugten die sechs oben genannten revisionsgebundenen Reports. Native H1-Lifecycle-Evidenz ist ein eigener Abschlusspunkt.

## Nicht ausgeführte Prüfungen

Gehostete CI und Remote-Sonar-Analyse lagen außerhalb dieser lokalen Änderung. Lokale Sonarprüfungen sind durch den aktuellen Nutzerauftrag ausgesetzt.

## Einschränkungen und Restrisiko

Das Framework-Ergebnis beschreibt die gewählte Hostprofil-/Quellenkombination. Der Koordinator muss den kanonischen H1-Abschluss und finale generierte Bindungen nach allen H1-Quelländerungen abgleichen.

## Finaler Diff- und Review-Status

Die Änderungen wurden auf den aktuellen Framework-master übertragen. Die fokussierte H1/H2-, HTTP-Autorisierungs- und Registersuite bestand 58 Tests gegen den ausgewählten gepatchten Parent-Checkout. Native Inventarbindungen und Spezialarchiv wurden aus den aktuellen Quellen regeneriert. Das Standardinventar enthält weiterhin 100 expandierte Fälle. Dokumentations- und Diffprüfungen bestanden. Die Parent-Runtime-Finalisierung hat eigene Ergebnis- und Provenienzanforderungen. Parent und MRTS besitzen eine eigene Auslieferung.
