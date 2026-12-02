# Beobachtete HAProxy-No-CRS-Host-Lifecycle-Receipts

**Sprache:** Deutsch | [English](20261202-01-haproxy-no-crs-hostruntime-receipt.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-01-haproxy-no-crs-hostruntime-receipt |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `8d5e7025f1ab0c07d91f58c61a69b5eca29a6654` |
| Issue oder Pull Request | Lokale Fortsetzung; kein PR erstellt |

## Motivation und Problemstellung

Der kanonische No-CRS-Finalizer lieferte kein sechsdimensionales Hostruntime-Evidenzobjekt. Der getrennte Writer meldete deshalb korrekt `BLOCKED/missing_evidence_object`, selbst wenn die minimale Allow-/Deny-Fallauswertung bestand. Vorhandene Fähigkeiten, ein Clientstatus oder das feste CRS-Workflow-Receipt belegen nicht alle sechs benötigten Beobachtungen.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-eigene HAProxy-SPOE-/SPOP-Minimal-Smoke- und native HTX-Harnesses, gemeinsamer No-CRS-Collector/Finalizer und geschlossenes Ergebnisschema. Der neue Helper besitzt die Grenze zwischen tatsächlichen Prozess-/Konfigurations-/Listenerbeobachtungen und aufbewahrten Metadaten. Parent-Produktquellen und MRTS sind externe unveränderte Grenzen.

## Akzeptanzkriterien

Der Producer muss das lebende ausgewählte Host-Executable mit ausgewählter Konfiguration, eine erfolgreiche native Konfigurationsprüfung sowie Eigentümerschaft und Bereitschaft seines Listeners beobachten. Erfolgreiche Fallauswertung und Cleanup derselben Prozessidentitäten schließen das Receipt ab. Die Collector-Aufnahme bindet private Rohartefakte, Lauf, Quellrevisionen, Modus und Kernfall. Die Finalisierung verlangt genau Allow- und Deny-Receipt mit passenden normalisierten PASS-Fällen. Fehlende, fremde, veränderte oder mehrdeutige Receipts liefern kein Evidenzobjekt; kanonisches erneutes Lesen erkennt eine veränderte Projektion.

## Untersuchte Alternativen

Das Kopieren von `evidence_stages` oder Fähigkeitsdeklarationen würde unbeobachtete Lifecycle-Schritte bestätigen. Ein Alias auf das CRS-Receipt würde dessen feste Workflow-/Fallgrenze überschreiten. Das getrennte No-CRS-Receipt entsteht an den tatsächlichen Hostoperationen und bewahrt nur begrenzte Metadaten und Digests auf.

## Implementierungsentscheidung

Der Helper erfasst PID-/Startzeit-/Executable-Digests, prüft das Konfigurationsargument des Hostprozesses, führt die native Prüfung `-c -f` aus, identifiziert den hosteigenen Listening-Socket und verbindet sich über Loopback. Der Abschluss verlangt das echte erfolgreiche Fallartefakt und die Abwesenheit der erfassten Prozessidentitäten nach Harness-Cleanup. Der kanonische Runner übergibt die exakte private Rohwurzel. Der Collector liest eingeschlossene Receipt-/Konfigurations-/Ergebnisartefakte, prüft Digests und Fallidentität und transportiert die geprüften Metadaten im Quellartefakt. Der Finalizer validiert Identität und Kernfallergebnisse, erzeugt das optionale geschlossene Objekt `hostruntime_evidence` und prüft dessen Digest-Projektion erneut gegen aufbewahrte Quellreceipts. Bestehende Writer-Gates und aggregierter Ergebnisstatus bleiben erhalten. Das maßgebliche aktive Inventar ergänzt das neue gemeinsame Modul als explizite Quellabhängigkeit; die Ordinalmigration erhält jede bisherige Quellreferenz und dieselben 80 Ausführungen/100 Fälle.

## Geänderte Dateien und Tests

`modsecurity_test_framework/hostruntime_receipt.py`; beide HAProxy-Harnesses; `run-no-crs-baseline.sh`; `collect-no-crs-source.py`; `ci/checks/catalog/no_crs_baseline.py`; `result.schema.json`; acht fokussierte Receipt-Tests; gepaarte Records und nativ erzeugte Bindungen/Archiv. Tests prüfen lebende Prozess-/Socketbeobachtung, Konfigurations-/Listenerablehnung, vollständiges Cleanup, fehlgeschlagenes Clientergebnis, Artefaktdigest-/Symlinkablehnung, fremde/fehlende/doppelte Evidenz und tatsächliche kanonische Finalizer-zu-Writer-Projektion samt erneutem Lesen. Synthetische Fixtures beanspruchen keine Hostruntime-Qualifizierung.

## Befehle und Ergebnisse

Framework-eigener Interpreter und explizite Quellwurzeln wurden verwendet. Fokussierte Receipt-/Writer-/HTX-Helper-/Collector-Auswahl: 109 registrierte Tests, 106 bestanden, 3 bestehende Gitlink-Kontext-Skips, Exit 0 in 14,696 Sekunden. Drei geänderte Shellskripte bestehen `sh -n`; `git diff --check` besteht. Exakte Befehle/Ergebnisse liegen unter externer Run-ID `chat05-hostruntime-20261202`; vier betroffene kanonische Regressionen bestanden ebenfalls. Native Inventarbindungs-Anwendung/-Prüfung, Archivgenerierung/-Prüfung und vollständige Framework-Dokumentationschecks bestanden; die Inventar-Quellmigration erhielt alle alten Referenzen und die Auswahl80/100.

## Sicherheitsauswirkung

Die Receipt-Aufnahme erhält Einschlussgrenzen, No-Follow-Artefaktlesezugriffe, begrenzte geschlossene Metadaten, Quell-/Lauf-/Profilidentität und bestehende Writer-Validierung. Sie speichert keine Konfigurationsinhalte, Befehlszeilen, Clientbodies oder nativen Diagnosen. Kein Laufzeitgate oder Promotionskontrollpunkt wird abgeschwächt. Dies ist Evidenztransport; keine Behebung einer Produktlücke wird behauptet.

## Dokumentation und Runtime-Evidenz

Dieser Record hat einen vollständigen englischen Begleiter. Auf diesem Receipt-Branch wurde kein frischer Hostbuild oder Runtime-Lauf erhoben. Unit-/Prozess-/Socket- und synthetische Finalizer-Tests belegen nur ihre jeweiligen Verträge. Echte kanonische minimale SPOE-/SPOP- und native HTX-Läufe bleiben erforderlich, bevor diese Implementierung als Abschluss der realen Hostruntime-Lücke gilt.

## Nicht ausgeführte Prüfungen

Schwere Hostbuilds/Runtime, vollständiges `test-active` und CRS wurden von diesem Worker nicht ausgeführt, weil die koordinierende Aufgabe den bestehenden P3-Hostlauf am aktuellen Paar getrennt betreibt. Lokaler Sonar-Scan/Hooks entfielen auf ausdrückliche Nutzeranweisung. Kein GitHub-Push, CI- oder Cloudanalyse hat diesen lokalen Branch bewertet.

## Einschränkungen und Restrisiko

Das neue Receipt deckt derzeit nur HAProxy-No-CRS-Kernfälle Allow/Deny ab. Andere Connectors, CRS-Workflowevidenz und breitere Full-Lifecycle-Fallabnahme behalten eigene Verträge. Ein natives Full-Lifecycle-Aggregat kann trotz zweier gültiger Kern-Lifecycle-Receipts `NOT_EXECUTED` bleiben; der Writer muss den Quellergebnisstatus erhalten. Hostvalidierung und unabhängiger finaler Diffreview bleiben vor Lieferung nötig.

## Finaler Diff- und Review-Status

Quell-/Test-/Schemadiff sind task-eigen und auf Framework begrenzt. Kein Parent-Gitlink, keine MRTS-Datei und keine Lieferhistorie wurden geändert. Der lokale Arbeitsbaum bleibt für koordinierte Gegenprüfung und echte Hostvalidierung erhalten; Push, PR oder Merge werden nicht behauptet.
