# Change Record

**Sprache:** [English](20261202-06-traefik-mrc1-p4-allow-proof.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-06-traefik-mrc1-p4-allow-proof |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 9198280 |
| Issue oder Pull Request | Noch nicht veröffentlicht |

## Motivation und Problemstellung

Dem klassischen MRC1-H1-Profil fehlte die positive nicht disruptive P4-Regel1100399.
Die reale Diagnoseantwort war vorhanden, ihr Audittreffer allein qualifizierte
jedoch weder nativen Abschluss und Cleanup noch die Clientauslieferung.

## Betroffene Komponenten und Sicherheitsgrenzen

Framework-MRC1-Runner, gemeinsamer Traefik-Sentinelvalidator, benannte Auswahl,
fokussierte Tests, Spezialistenarchiv und gepaarte Dokumentation. Die bestehende
private MTP1-Reservierung mit Observerbestätigung liefert die native Laufidentität.
Parent-Auswirkung: keine Quelländerung; Prüfung mit externem Parent5f7af932.
Parent-Gitlink: unverändert. MRTS: standardmäßig read-only. Standardinventar unverändert.

## Akzeptanzkriterien

Die MRC1-Auswahl verlangt sechs Pflichten einschließlich des positiven P4-Sentinels.
Exakte Regelsnapshots, ein eindeutiger Phase4-Audittreffer, native P4-Vervollständigung,
normales Cleanup, vollständige Cliententity und gleichverbundener Folgerequest
müssen zu demselben Lauf und derselben Transaktion gehören. Ungültige oder
fehlende Belege verweigern die Promotion.

## Untersuchte Alternativen

Einem reinen Auditfallback fehlt unabhängige Lifecycle-Evidenz. Der MSC2-Dienst
würde den gewählten Adapter ändern. Der gemeinsame ergänzende Validator erhält
die klassische MRC1-Grenze und die bestehende generische P4-Fallbacksperre.

## Implementierungsentscheidung

Die bereits vom Traefik-Stager unterstützten festen Audit-/Basisregel-/Overlay-Artefakte
bleiben erhalten. Der klassische Producer prüft vollständige Responsegröße und
Digest gegen den kontrollierten Upstream und bindet die Folgesocketidentität.
Der Collector prüft den gemeinsamen Beleg nach Verlagerung erneut und ergänzt
einen ausdrücklich auditabgeleiteten Regeltreffer neben den nativen Lifecycle-Events.

## Geänderte Dateien und Tests

MRC1-Runner, gemeinsamer Sentinelhelper, benannte Katalogauswahl, kanonische
Beleg- und Producertests, MRC1-Verlagerungstest, gepaarter Evidenzguide und Archiv.
Dieselben Mutationen für fehlende, alte, doppelte oder veränderte Belege prüfen
beide Adapter.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Fokussierte MRC1-Producer-, Diagnose-, Provenienz-, Collector- und Stager-Unittestmodule | 0 | 36 Tests mit Parent5f7af932 bestanden | Externer Tasklauf t07-resume-20261202 |

## Sicherheitsauswirkung

Der Validator verwirft falschen Lauf, Transaktion, Phase, Regel, Cleanup,
Quellhash, Artefaktpfad und unvollständige oder veränderte Entity. Die physische
Verbindungswiederverwendung misst der echte Clientsocket; die MTP1-Auswahlidentität
gilt nicht als einzelne Fall- oder Downstream-Verbindungsidentität. Kein Rohaudit
wird versioniert.

## Dokumentation und Runtime-Evidenz

Die gepaarten Evidenzguides beschreiben sieben Native- und sechs MRC1-Pflichten.
Unitfixtures und synthetische lokale Clientproben belegen Framework-Verträge.
Frische Traefik-Hostabnahme bleibt am finalen Revisionspaar erforderlich.

## Nicht ausgeführte Prüfungen

Dieser Worker führte keinen Traefik-Host und keine gehosteten CI-/SonarCloud-Gates aus.
Lokale Sonar-CLI/Hooks bleiben auf ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Dies qualifiziert weder klassisches MRC1-Strict nach Commit noch Native-P4-Deny
vor Commit, vollständige Spezialistenmatrizen oder P4-CRS-Abdeckung. Producer-PASS
unterliegt weiterhin der kanonischen Collector-Abnahme und unabhängigen Hostbelegen.

## Finaler Diff- und Review-Status

Begrenzte Implementierung und fokussierte Tests geprüft; abschließende Dokumentations-,
Generator- und Whitespaceprüfungen stehen im externen Ausführungsplan.
Kein Push, PR oder Master-Merge durch diesen Worker.
