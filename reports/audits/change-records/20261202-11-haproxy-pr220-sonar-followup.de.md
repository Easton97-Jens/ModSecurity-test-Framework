# Neue HAProxy-Befunde in Framework-PR #220 beheben

**Sprache:** Deutsch | [English](20261202-11-haproxy-pr220-sonar-followup.md)

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-11-haproxy-pr220-sonar-followup |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | `53498a1` plus aktueller master `89d437b` |
| Issue oder Pull Request | Framework PR #220 |

## Motivation und Problemstellung

Der erste PR-Head hatte 19 neue offene SonarQubeCloud-Issues: zwei S8705-Sicherheitsbefunde an der H2-Bundle-Git-Grenze und 17 Code-Smells in Bundle, Collector, Katalog, Receipt und Receipt-Tests. Das Security Rating für neuen Code war C statt des geforderten A. Der separate Katalog-Importfehler hat den gepaarten Record 20261202-10.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-Evidenzvalidatoren und ihre Tests. Parent-Produktquellen und Gitlink bleiben unverändert; MRTS bleibt nur lesend. Diese Änderung erklärt keine neue Hostfähigkeit und keinen kanonischen PASS.

## Akzeptanzkriterien

Ungültige H2-Quellwurzeln und Revisionsselektoren vor dem Git-Aufruf ablehnen; alle Quell-, Transaktions-, Artefakt- und Cleanup-Prüfungen erhalten. Alle 19 neuen PR-Issues durch eine neue revisionsgleiche CI-/Cloud-Analyse schließen. Der Nutzer verlangt null neue OPEN- oder CONFIRMED-Issues.

## Untersuchte Alternativen

Regeln abzuschalten, Befunde zu unterdrücken, beliebige Git-Optionen zu akzeptieren oder Evidenzprüfungen zu reduzieren würde bestehende Gates schwächen. Die Umsetzung behält die Prüfungen und reduziert Komplexität mit kleinen Helfern.

## Implementierungsentscheidung

Das H2-Bundle verlangt absolute bestehende Quellwurzeln ohne Aliasse und erlaubt nur feste Revisionsselektoren; Git bekommt feste Argumentlisten und ein explizites Arbeitsverzeichnis. H2-Report-, Receipt- und Fallaufnahme wurden in Helfer aufgeteilt. Receipt- und Collector-Funktionen wurden ohne Lockerung der Identitäts- oder Pfadprüfungen zerlegt. Wiederholte Zeichenfolgen und reguläre Ausdrücke sind explizit, wobei ASCII-Semantik für Prozess- und Socketwerte erhalten bleibt. Der Katalog verwendet `dict.fromkeys` für dieselben ausschließlich wahren Dimensionen.

## Geänderte Dateien und Tests

`haproxy_h2_bundle.py` und fokussierter Test, `hostruntime_receipt.py` und fokussierter Test, `collect-no-crs-source.py` und fokussierter Test, `no_crs_baseline.py`, generiertes Inventar/Archiv und dieses EN/DE-Paar. Die Importkontextkorrektur hat einen eigenen gepaarten Record.

## Befehle und Ergebnisse

Auf isolierten Quellslices bestanden H2-Bundle-Tests 11/11, Receipt-Tests 10/10 und Collector-/Receipt-Tests 59 bestanden mit drei bestehenden Skips von 62. Die CI-Importkorrektur bestand die beiden ursprünglich fehlerhaften Vertragsmodule 39/39. Integrationsgeneratoren, Dokumentation, Host und CI werden getrennt belegt; dieser Record behauptet keinen Cloud-Quality-Gate-PASS.

## Sicherheitsauswirkung

Ungültige oder mehrdeutige H2-Quellpfade und nicht erlaubte Git-Selektoren werden vor dem Subprozess abgewiesen. Ursprüngliche Hostartefakt-, Transaktions-, Receipt-, Prozess- und Cleanup-Prüfungen bleiben verpflichtend. Auf ausdrücklichen Nutzerwunsch läuft kein lokaler manueller Sonar-Scan/Hook; die CI-Cloud-Analyse bleibt Liefergate.

## Dokumentation und Runtime-Evidenz

Dieser Record hat einen vollständigen englischen Begleiter. Ältere native H2-Hostbelege gehören zu Framework `53498a1`; ein späterer Framework-Commit benötigt neue revisionsgebundene Hostbelege für aktuelle Runtime-Aussagen.

## Nicht ausgeführte Prüfungen

Hier werden kein Cloud-Quality-Gate am finalen Head, keine Null-Issue-Abfrage, keine vollständige aktive Suite und kein Parent-Pin behauptet. Das folgt nach Integration und CI durch die Koordination.

## Einschränkungen und Restrisiko

Die Schließung der Cloud-Issues kann nur die Analyse des neu gepushten PR-Heads bestätigen. Statische Refaktoren und lokale Tests allein machen das Gate nicht grün.

## Finaler Diff- und Review-Status

Die Quelländerungen wurden additiv in den Draft-Branch integriert. Generierte Verträge, finaler Diffreview und CI-/Cloud-Bewertung des aktuellen Heads bleiben erforderlich.
