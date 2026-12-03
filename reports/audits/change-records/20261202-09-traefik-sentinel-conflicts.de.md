# Change Record

**Sprache:** [English](20261202-09-traefik-sentinel-conflicts.md) | Deutsch

## Identität

| Feld | Wert |
| --- | --- |
| Change-ID | 20261202-09-traefik-sentinel-conflicts |
| UTC-Datum | 2026-12-02 |
| Framework-Basisrevision | 5b83900b607452231ddf0f5ad287f51f04889d0d |
| Issue oder Pull Request | Noch nicht veröffentlicht |

## Motivation und Problemstellung

Der P4-Allow-Sentinelvalidator akzeptierte eine disruptive Engineentscheidung
derselben Transaktion mit nachfolgender Allow-Vervollständigung und normalem
Cleanup. Der kanonische Collector konnte dadurch einen ungültigen Nachweis für
nicht-disruptives Allow veröffentlichen.

## Betroffene Komponenten und Sicherheitsgrenzen

Gemeinsamer Framework-Traefik-Sentinelvalidator und fokussierte Vertragstests für
Native und klassisches MRC1. Parent-Quelle und Gitlink bleiben unverändert;
MRTS bleibt read-only. Dies ist eine Korrektur der Evidenzintegrität.

## Akzeptanzkriterien

Der bestehende saubere Lifecycle bleibt gültig. Entscheidung, terminaler Fehler,
widersprüchliche Aktion oder fehlgeschlagener Transport derselben Transaktion
verhindern den Nachweis unabhängig von ihrer Position um Vervollständigung und
Cleanup. Fehler anderer Transaktionen bleiben getrennt. Der Collector verweigert
den reproduzierten falschen PASS.

## Untersuchte Alternativen

Nur die abschließenden Completionfelder zu prüfen verwirft widersprüchliche
Beobachtungen. Native Ereignisse umzuschreiben würde Hostevidenz verbergen.
Der vollständige Transaktionsereignissatz wird vor dem Zusatznachweis validiert.

## Implementierungsentscheidung

Disruptive Entscheidungsereignisse, blocked/error-Status, Nicht-Allow-Aktionen
und explizite Cancel-/Disconnect-/Abortflags der ausgewählten Transaktion werden
abgewiesen. Exakte Run-/Adapter-/Connectoridentität sowie unabhängige Audit-,
Regel-, Completion-, Cleanup- und Wireprüfungen bleiben erhalten. Native
Eingabeereignisse bleiben unverändert.

## Geänderte Dateien und Tests

`traefik_sentinel_proof.py`, neues Sentinelkonflikt-Testmodul, generiertes
Spezialistenarchiv und dieses gepaarte Change Record. Tests prüfen beide Adapter,
Widersprüche vor und nach Cleanup, terminale Fehlervarianten, Isolation fremder
Transaktionen und den kanonischen Collectorpfad.

## Befehle und Ergebnisse

| Befehl | Exit-Code | Kurzes Ergebnis | Run-ID oder zulässiger Evidenzpfad |
| --- | --- | --- | --- |
| Framework-Unittestmodule Sentinelkonflikt, kanonischer Collector und MRC1-Kanonik | 0 | 19 Tests nach Korrektur bestanden | Externer Taskrun t07-resume-20261202 |

## Sicherheitsauswirkung

Die ursprüngliche widersprüchliche Engineentscheidung sowie alternative Aktions-,
Terminal- und Flagvarianten werden für beide Adapter abgewiesen. Der Test
reproduzierte zuerst falsche Annahme und Collectorpromotion und bestand danach.
Kein entfernter Connector-Exploit wird behauptet; abgewiesen wird widersprüchliche
Hostevidenz.

## Dokumentation und Runtime-Evidenz

EN/DE-Change-Records beschreiben die Validierungsgrenze. Unitfixtures belegen den
Frameworkvertrag. Hier wurde keine Traefik-Hostevidenz erhoben.

## Nicht ausgeführte Prüfungen

Hosted-CI/SonarCloud und frische Hostabnahme bleiben Integrationsaufgaben.
Lokale Sonar-CLI/Hooks sind auf ausdrückliche Nutzeranweisung ausgesetzt.

## Einschränkungen und Restrisiko

Dies belegt weder P4-Precommit-Deny noch vollständige Runtimematrizen oder
Produktionsreife. Ein sauberer Zusatznachweis benötigt weiterhin alle bestehenden
Regel-, Audit-, Lifecycle-, Identitäts- und Wireprüfungen.

## Finaler Diff- und Review-Status

Begrenzter Quell-/Testdiff geprüft; Dokumentations-, Archiv- und Whitespacechecks
sind im externen Ausführungsplan erfasst. Kein Push, PR oder Mastermerge durch
diesen Worker. Lokale Secretsanalyse blieb gemäß Sonaraussetzung ungestartet.
